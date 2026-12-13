package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/avaargsh/agent-control-panel/internal/postfault"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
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
	for _, name := range []string{"0001_checkpoint_ledger.sql", "0002_signed_envelope.sql", "0003_operation_identity.sql"} {
		migration, err := os.ReadFile("../../migrations/head-acceptance/" + name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := a.Exec(ctx, string(migration)); err != nil {
			t.Fatal(err)
		}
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
	// Provision a distinct authenticated read-only LOGIN in the disposable
	// database only. The trusted writer remains the owner fixture.
	readerName := "acp_head_reader_" + hex.EncodeToString(nonce[:])
	readerIdent := pgx.Identifier{readerName}.Sanitize()
	password := hex.EncodeToString(nonce[:])
	if _, err := admin.Exec(ctx, "CREATE ROLE "+readerIdent+" LOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD '"+password+"'"); err != nil {
		t.Fatal(err)
	}
	defer func() {
		cleanup, stop := context.WithTimeout(context.Background(), 10*time.Second)
		defer stop()
		if _, err := fresh.Exec(cleanup, "DROP OWNED BY "+readerIdent); err != nil {
			t.Errorf("drop disposable reader grants: %v", err)
		}
		if _, err := admin.Exec(cleanup, "DROP ROLE "+readerIdent); err != nil {
			t.Errorf("drop disposable reader: %v", err)
		}
	}()
	for _, sql := range []string{
		"REVOKE TEMPORARY ON DATABASE " + identifier + " FROM PUBLIC",
		"REVOKE CREATE ON SCHEMA public FROM PUBLIC",
		"GRANT CONNECT ON DATABASE " + identifier + " TO " + readerIdent,
		"GRANT USAGE ON SCHEMA public TO " + readerIdent,
		"GRANT SELECT ON public.acp_g05_head_acceptance_ledger TO " + readerIdent,
	} {
		if _, err := fresh.Exec(ctx, sql); err != nil {
			t.Fatal(err)
		}
	}
	readerConfig := cfg.Copy()
	readerConfig.ConnConfig.Database = database
	readerConfig.ConnConfig.User = readerName
	readerConfig.ConnConfig.Password = password
	readerDB, err := pgxpool.NewWithConfig(ctx, readerConfig)
	if err != nil {
		t.Fatal(err)
	}
	defer readerDB.Close()
	reader := postfault.NewHeadAcceptanceReader(readerDB)
	if got, err := reader.Current(ctx, binding); err != nil || got != current {
		t.Fatalf("independent reader cannot see exact checkpoint: %v", err)
	}
	if _, err := postfault.NewHeadAcceptanceReader(fresh).Current(ctx, binding); err == nil {
		t.Fatal("privileged owner accepted as read-only reader")
	}
	for _, sql := range []string{
		"INSERT INTO public.acp_g05_head_acceptance_ledger SELECT * FROM public.acp_g05_head_acceptance_ledger WHERE false",
		"UPDATE public.acp_g05_head_acceptance_ledger SET revoked=true",
		"DELETE FROM public.acp_g05_head_acceptance_ledger",
		"TRUNCATE public.acp_g05_head_acceptance_ledger",
		"CREATE TEMP TABLE acp_head_shadow (id integer)",
	} {
		_, err := readerDB.Exec(ctx, sql)
		var pgErr *pgconn.PgError
		if !errors.As(err, &pgErr) || pgErr.Code != "42501" {
			t.Fatalf("reader mutation not denied with insufficient privilege: %v", err)
		}
	}
	// Column-only write grants must also invalidate the reader preflight.
	if _, err := fresh.Exec(ctx, "GRANT UPDATE (revoked) ON public.acp_g05_head_acceptance_ledger TO "+readerIdent); err != nil {
		t.Fatal(err)
	}
	if _, err := reader.Current(ctx, binding); err == nil {
		t.Fatal("column-only writer grant escaped reader boundary")
	}
	if _, err := fresh.Exec(ctx, "REVOKE UPDATE (revoked) ON public.acp_g05_head_acceptance_ledger FROM "+readerIdent); err != nil {
		t.Fatal(err)
	}
	if got, err := reader.Current(ctx, binding); err != nil || got != current {
		t.Fatalf("reader did not recover after grant removal: %v", err)
	}
	if err := reopened.Revoke(ctx, binding, initial); err == nil {
		t.Fatal("stale checkpoint revoked a newer acceptance")
	}
	// Determine which of the two valid signed statements won CAS using
	// the independent current checkpoint, never the candidate's revision alone.
	acceptedRaw := r1
	if err := postfault.VerifyHeadAcceptanceAtCheckpoint(r1, binding, pub, keys, now, current); err != nil {
		acceptedRaw = r2
	}
	recovered, err := reader.RecoverCurrent(ctx, binding, current, pub, keys, now)
	if err != nil || !bytes.Equal(recovered, acceptedRaw) {
		t.Fatalf("reopened reader did not recover exact signed bytes: %v", err)
	}
	if raw, err := reader.RecoverCurrent(ctx, binding, initial, pub, keys, now); err == nil || len(raw) != 0 {
		t.Fatal("stale revision recovered")
	}
	if raw, err := reader.RecoverCurrent(ctx, binding, current, pub, keys, now.Add(time.Hour)); err == nil || len(raw) != 0 {
		t.Fatal("expired receipt recovered")
	}
	wrong := current
	wrong.PayloadDigest = "sha256:" + strings.Repeat("f", 64)
	if raw, err := reader.RecoverCurrent(ctx, binding, wrong, pub, keys, now); err == nil || len(raw) != 0 {
		t.Fatal("wrong candidate digest recovered")
	}
	// Deliberate owner corruption in this disposable fixture must not
	// turn a different stored envelope into a valid receipt.
	for _, altered := range [][]byte{raw, nil} {
		if _, err := fresh.Exec(ctx, "UPDATE public.acp_g05_head_acceptance_ledger SET envelope=$1 WHERE revision=2", altered); err != nil {
			t.Fatal(err)
		}
		if raw, err := reader.RecoverCurrent(ctx, binding, current, pub, keys, now); err == nil || len(raw) != 0 {
			t.Fatal("corrupt or missing envelope recovered")
		}
	}
	if _, err := fresh.Exec(ctx, "UPDATE public.acp_g05_head_acceptance_ledger SET envelope=$1 WHERE revision=2", acceptedRaw); err != nil {
		t.Fatal(err)
	}
	calls := 0
	verifySource := func(context.Context, time.Time) error {
		calls++
		return nil
	}
	if err := reader.VerifyCurrentAcceptance(ctx, raw, binding, pub, keys, now, verifySource); err == nil || calls != 0 {
		t.Fatal("stale signed acceptance reached source verification")
	}
	if err := reader.VerifyCurrentAcceptance(ctx, acceptedRaw, binding, pub, keys, now, verifySource); err != nil || calls != 1 {
		t.Fatalf("current signed acceptance rejected: calls=%d err=%v", calls, err)
	}
	sourceErr := errors.New("source verification failed")
	if err := reader.VerifyCurrentAcceptance(ctx, acceptedRaw, binding, pub, keys, now,
		func(context.Context, time.Time) error { return sourceErr }); !errors.Is(err, sourceErr) {
		t.Fatal("source verification failure was not propagated")
	}
	cancelled, stopVerify := context.WithCancel(ctx)
	if err := reader.VerifyCurrentAcceptance(cancelled, acceptedRaw, binding, pub, keys, now,
		func(context.Context, time.Time) error { stopVerify(); return nil }); err == nil {
		t.Fatal("cancelled verification returned success")
	}
	stopVerify()
	// Commit a real revocation during the trusted source callback. The
	// second independent read must prevent a successful acceptance result.
	revokedDuringSource := false
	err = reader.VerifyCurrentAcceptance(ctx, acceptedRaw, binding, pub, keys, now,
		func(sourceCtx context.Context, _ time.Time) error {
			if err := reopened.Revoke(sourceCtx, binding, current); err != nil {
				return err
			}
			revokedDuringSource = true
			return nil
		})
	if !revokedDuringSource || !errors.Is(err, postfault.ErrHeadAcceptance) {
		t.Fatalf("revocation during source verification did not fail closed: %v", err)
	}
	t.Log("ACP_G05_HEAD_CONSUMER_RECHECK_PASS: stale preflight denied, source error and cancellation denied, concurrent revocation denied")
	if _, err := reopened.Current(ctx, binding); err == nil {
		t.Fatal("revoked ledger exposed current acceptance")
	}
	if _, err := reader.Current(ctx, binding); err == nil {
		t.Fatal("read-only consumer exposed revoked checkpoint")
	}
	if raw, err := reader.RecoverCurrent(ctx, binding, current, pub, keys, now); err == nil || len(raw) != 0 {
		t.Fatal("revoked receipt recovered")
	}
	// An operator's RLS policy drift must not hide the newest tombstone
	// and turn a still-valid older envelope into the current acceptance.
	// The independent reader's ordinary SELECT proves the visibility gap.
	if _, err := fresh.Exec(ctx, "CREATE POLICY acp_test_hide_revocation ON public.acp_g05_head_acceptance_ledger FOR SELECT TO "+readerIdent+" USING (NOT revoked)"); err != nil {
		t.Fatal(err)
	}
	if _, err := fresh.Exec(ctx, "ALTER TABLE public.acp_g05_head_acceptance_ledger ENABLE ROW LEVEL SECURITY"); err != nil {
		t.Fatal(err)
	}
	var visibleRevision int64
	if err := readerDB.QueryRow(ctx, "SELECT max(revision) FROM public.acp_g05_head_acceptance_ledger").Scan(&visibleRevision); err != nil || visibleRevision != int64(current.Revision) {
		t.Fatalf("RLS fixture did not conceal latest tombstone: revision=%d err=%v", visibleRevision, err)
	}
	if _, err := reader.Current(ctx, binding); err == nil {
		t.Fatal("RLS-filtered ledger exposed an old checkpoint")
	}
	if raw, err := reader.RecoverCurrent(ctx, binding, current, pub, keys, now); err == nil || len(raw) != 0 {
		t.Fatal("RLS-filtered ledger recovered revoked acceptance")
	}
	before := calls
	if err := reader.VerifyCurrentAcceptance(ctx, acceptedRaw, binding, pub, keys, now, verifySource); err == nil || calls != before {
		t.Fatal("RLS-filtered ledger reached source or accepted revoked proof")
	}
	if _, err := fresh.Exec(ctx, "ALTER TABLE public.acp_g05_head_acceptance_ledger DISABLE ROW LEVEL SECURITY"); err != nil {
		t.Fatal(err)
	}
	if _, err := fresh.Exec(ctx, "DROP POLICY acp_test_hide_revocation ON public.acp_g05_head_acceptance_ledger"); err != nil {
		t.Fatal(err)
	}
	if _, err := reader.Current(ctx, binding); err == nil {
		t.Fatal("revocation not preserved after removing RLS drift")
	}
	t.Log("ACP_G05_HEAD_LEDGER_RLS_DRIFT_PASS: hidden tombstone reproduced, stale checkpoint and recovery denied before source")
	t.Log("ACP_G05_HEAD_ENVELOPE_RECOVERY_PASS: exact bytes, stale expired missing corrupt revoked denied")
	// Test both a correctly consecutive stale expected revision and a
	// correctly consecutive tombstone revision. A revision-gap failure
	// would not prove that the terminal revoked state is enforced.
	statement.Revision = 3
	if _, err := reopened.Append(ctx, binding, signAcceptedHead(t, statement, private), current, now); err == nil {
		t.Fatal("revoked scope accepted stale expected revision")
	}
	tombstone := current
	tombstone.Revision++
	statement.Revision = 4
	if _, err := reopened.Append(ctx, binding, signAcceptedHead(t, statement, private), tombstone, now); err == nil {
		t.Fatal("revoked original scope resurrected")
	}
	t.Log("ACP_G05_HEAD_LEDGER_READER_PASS: distinct LOGIN, write and TEMP denial, column grant drift, revoked read denial")
	var count int
	if err := fresh.QueryRow(ctx, "SELECT count(*) FROM public.acp_g05_head_acceptance_ledger").Scan(&count); err != nil || count != 3 {
		t.Fatalf("expected exactly two accepts and one revocation: %d %v", count, err)
	}
	t.Log("ACP_G05_HEAD_LEDGER_CAS_PASS: independent connections, reopened checkpoint, revocation tombstone")
	verifyLostCommitACK(t, ctx, cfg, database, reopened, reader, binding, pub, private, keys, now)
}
