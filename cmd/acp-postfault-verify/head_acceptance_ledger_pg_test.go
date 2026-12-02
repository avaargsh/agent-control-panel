package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/avaargsh/agent-control-panel/internal/postfault"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestHeadAcceptanceLedgerPostgresCASAndRevocation(t *testing.T) {
	dsn := os.Getenv("PGTEST_DSN")
	if dsn == "" {
		t.Skip("requires disposable PostgreSQL")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	admin, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	var nonce [12]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		t.Fatal(err)
	}
	database := "acp_head_test_" + hex.EncodeToString(nonce[:])
	identifier := pgx.Identifier{database}.Sanitize()
	if _, err := admin.Exec(ctx, "CREATE DATABASE "+identifier); err != nil {
		t.Fatal(err)
	}
	defer func() {
		cleanup, stop := context.WithTimeout(context.Background(), 10*time.Second)
		defer stop()
		if _, err := admin.Exec(cleanup, "DROP DATABASE "+identifier); err != nil {
			t.Errorf("drop disposable database: %v", err)
		}
	}()
	pool := func() *pgxpool.Pool {
		t.Helper()
		c := cfg.Copy()
		c.ConnConfig.Database = database
		db, err := pgxpool.NewWithConfig(ctx, c)
		if err != nil {
			t.Fatal(err)
		}
		return db
	}
	a, b := pool(), pool()
	defer a.Close()
	defer b.Close()
	migration, err := os.ReadFile("../../migrations/head-acceptance/0001_checkpoint_ledger.sql")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.Exec(ctx, string(migration)); err != nil {
		t.Fatal(err)
	}
	pub, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keys := make(map[string]ed25519.PublicKey)
	for _, role := range []string{"runtime", "sandbox", "agentd", "guard"} {
		key, _, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		keys[role] = key
	}
	store := func(db *pgxpool.Pool) *postfault.HeadAcceptanceLedger {
		t.Helper()
		s, err := postfault.NewHeadAcceptanceLedger(db, pub, keys)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	first, second := store(a), store(b)
	now := time.Date(2026, 11, 23, 10, 0, 0, 0, time.UTC)
	binding := headAcceptanceTestBinding()
	statement := headAcceptanceStatement{
		Schema: headAcceptanceSchema, Binding: binding, Revision: 1,
		AcceptedAt: now.Add(-time.Minute), ExpiresAt: now.Add(time.Minute),
	}
	var empty postfault.HeadAcceptanceCheckpoint
	if _, err := first.Current(ctx, binding); err == nil {
		t.Fatal("missing ledger scope accepted")
	}
	raw := signAcceptedHead(t, statement, private)
	initial, err := first.Append(ctx, binding, raw, empty, now)
	if err != nil || initial.Revision != 1 {
		t.Fatalf("initial acceptance: %v", err)
	}
	if got, err := second.Current(ctx, binding); err != nil || got != initial {
		t.Fatalf("independent connection did not see committed checkpoint: %v", err)
	}
	if _, err := second.Append(ctx, binding, raw, empty, now); err == nil {
		t.Fatal("duplicate initial acceptance")
	}
	statement.Revision = 3
	if _, err := second.Append(ctx, binding, signAcceptedHead(t, statement, private), initial, now); err == nil {
		t.Fatal("revision gap accepted")
	}
	statement.Revision = 2
	invalid := statement
	invalid.Binding.AgentDHead = &agentDHeadBinding{InspectCount: 2, JournalVersion: 2, Digest: "sha256:" + strings.Repeat("c", 64)}
	if _, err := second.Append(ctx, invalid.Binding, signAcceptedHead(t, invalid, private), initial, now); err == nil {
		t.Fatal("Inspect head rollback accepted")
	}
	invalid.Binding.AgentDHead = &agentDHeadBinding{InspectCount: 3, JournalVersion: 3, Digest: "sha256:" + strings.Repeat("c", 64)}
	if _, err := second.Append(ctx, invalid.Binding, signAcceptedHead(t, invalid, private), initial, now); err == nil {
		t.Fatal("same Inspect ordinal equivocation accepted")
	}
	foreign := binding
	foreign.Subject.RunID = "foreign-run"
	ref := *binding.AgentDRef
	ref.RunID = foreign.Subject.RunID
	foreign.AgentDRef = &ref
	if _, err := second.Current(ctx, foreign); err == nil {
		t.Fatal("foreign original Run borrowed accepted checkpoint")
	}
	r1 := signAcceptedHead(t, statement, private)
	statement.ExpiresAt = statement.ExpiresAt.Add(time.Second)
	r2 := signAcceptedHead(t, statement, private)
	type result struct {
		checkpoint postfault.HeadAcceptanceCheckpoint
		err        error
	}
	start := make(chan struct{})
	results := make(chan result, 2)
	for i, s := range []*postfault.HeadAcceptanceLedger{first, second} {
		candidate := [][]byte{r1, r2}[i]
		go func(s *postfault.HeadAcceptanceLedger, candidate []byte) {
			<-start
			got, err := s.Append(ctx, binding, candidate, initial, now)
			results <- result{got, err}
		}(s, candidate)
	}
	close(start)
	var current postfault.HeadAcceptanceCheckpoint
	success := 0
	for range 2 {
		got := <-results
		if got.err == nil {
			success++
			current = got.checkpoint
		}
	}
	if success != 1 || current.Revision != 2 {
		t.Fatalf("CAS must commit one winner: %d", success)
	}
	a.Close()
	b.Close()
	fresh := pool()
	defer fresh.Close()
	reopened := store(fresh)
	if got, err := reopened.Current(ctx, binding); err != nil || got != current {
		t.Fatalf("reopened ledger lost current checkpoint: %v", err)
	}
	if err := postfault.VerifyHeadAcceptanceAtCheckpoint(raw, binding, pub, keys, now, current); err == nil {
		t.Fatal("old signed acceptance passed current checkpoint")
	}
	if err := reopened.Revoke(ctx, binding, initial); err == nil {
		t.Fatal("stale checkpoint revoked a newer acceptance")
	}
	if err := reopened.Revoke(ctx, binding, current); err != nil {
		t.Fatal(err)
	}
	if _, err := reopened.Current(ctx, binding); err == nil {
		t.Fatal("revoked ledger exposed current acceptance")
	}
	statement.Revision = 4
	if _, err := reopened.Append(ctx, binding, signAcceptedHead(t, statement, private), current, now); err == nil {
		t.Fatal("revoked original scope resurrected")
	}
	var count int
	if err := fresh.QueryRow(ctx, "SELECT count(*) FROM public.acp_g05_head_acceptance_ledger").Scan(&count); err != nil || count != 3 {
		t.Fatalf("expected exactly two accepts and one revocation: %d %v", count, err)
	}
	t.Log("ACP_G05_HEAD_LEDGER_CAS_PASS: independent connections, reopened checkpoint, revocation tombstone")
}
