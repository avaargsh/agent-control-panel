//go:build linux

package agentdsourcee2e

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/avaargsh/agent-control-panel/internal/postfault"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// The acceptance authority has its own disposable PG16 instance, not the
// source AgentD database. The issuer and non-AgentD observations are test
// fixtures, not independently deployed authority services.
func verifyIndependentAcceptance(t *testing.T, ctx context.Context, bundle postfault.Bundle,
	keys map[string]ed25519.PublicKey, expected postfault.ExpectedAgentDWait,
	head postfault.HeadAcceptanceHead, endpoint string, credentials *tls.Config,
	now time.Time, sourceReads *atomic.Int64) {
	t.Helper()
	cfg, err := pgxpool.ParseConfig(os.Getenv("G05_ACCEPTANCE_TEST_DSN"))
	if err != nil || cfg.ConnConfig.Host != "127.0.0.1" || cfg.ConnConfig.Port != 5433 ||
		cfg.ConnConfig.Database != "g05_acceptance" || cfg.ConnConfig.User != "acceptance_ci" ||
		len(cfg.ConnConfig.Fallbacks) != 0 {
		t.Fatal("requires separately provisioned disposable acceptance DB on loopback 5433")
	}
	owner, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(owner.Close)
	var database, login string
	if err := owner.QueryRow(ctx, "SELECT current_database(), session_user").Scan(&database, &login); err != nil ||
		database != "g05_acceptance" || login != "acceptance_ci" {
		t.Fatal("acceptance DB identity mismatch")
	}
	for _, name := range []string{"0001_checkpoint_ledger.sql", "0002_signed_envelope.sql", "0003_operation_identity.sql"} {
		migration, err := os.ReadFile("../../migrations/head-acceptance/" + name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := owner.Exec(ctx, string(migration)); err != nil {
			t.Fatal(err)
		}
	}
	var nonce [24]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		t.Fatal(err)
	}
	role := "g05_acceptance_reader_" + hex.EncodeToString(nonce[:8])
	roleSQL := pgx.Identifier{role}.Sanitize()
	password := hex.EncodeToString(nonce[:])
	if _, err := owner.Exec(ctx, "CREATE ROLE "+roleSQL+" LOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD '"+password+"'"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if _, err := owner.Exec(cleanup, "DROP OWNED BY "+roleSQL); err != nil {
			t.Errorf("cleanup acceptance reader grants: %v", err)
		}
		if _, err := owner.Exec(cleanup, "DROP ROLE "+roleSQL); err != nil {
			t.Errorf("cleanup acceptance reader: %v", err)
		}
	})
	for _, query := range []string{
		"REVOKE TEMPORARY ON DATABASE g05_acceptance FROM PUBLIC",
		"REVOKE CREATE ON SCHEMA public FROM PUBLIC",
		"GRANT USAGE ON SCHEMA public TO " + roleSQL,
		"GRANT SELECT ON public.acp_g05_head_acceptance_ledger TO " + roleSQL,
	} {
		if _, err := owner.Exec(ctx, query); err != nil {
			t.Fatal(err)
		}
	}
	readerConfig := cfg.Copy()
	readerConfig.ConnConfig.User = role
	readerConfig.ConnConfig.Password = password
	reader, err := pgxpool.NewWithConfig(ctx, readerConfig)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(reader.Close)
	if err := reader.QueryRow(ctx, "SELECT session_user").Scan(&login); err != nil || login != role {
		t.Fatal("acceptance reader did not authenticate independently")
	}
	acceptorPub, acceptorPrivate := sourcePublicPrivate(t)
	ledger, err := postfault.NewHeadAcceptanceLedger(owner, acceptorPub, keys)
	if err != nil {
		t.Fatal(err)
	}
	consumer := postfault.NewHeadAcceptanceReader(reader)
	binding := postfault.HeadAcceptanceBinding{
		Schema:                 postfault.HeadAcceptanceBindingVersion,
		Subject:                bundle.Subject,
		FaultID:                bundle.Fault.ID,
		FaultAt:                bundle.Fault.At,
		AgentDRef:              &expected.Ref,
		AgentDGuardOperationID: expected.GuardOperationID,
		AgentDHead:             &head,
	}
	mint := func(revision uint64) []byte {
		t.Helper()
		payload, err := json.Marshal(postfault.HeadAcceptanceStatement{
			Schema:     postfault.HeadAcceptanceSchema,
			Binding:    binding,
			Revision:   revision,
			AcceptedAt: now,
			ExpiresAt:  now.Add(time.Minute),
		})
		if err != nil {
			t.Fatal(err)
		}
		raw, err := json.Marshal(postfault.HeadAcceptanceEnvelope{
			PayloadB64: base64.StdEncoding.EncodeToString(payload),
			SignatureB64: base64.StdEncoding.EncodeToString(
				ed25519.Sign(acceptorPrivate, append([]byte(postfault.HeadAcceptanceDomain), payload...))),
		})
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	started := time.Now()
	clock := func() time.Time { return now.Add(time.Since(started)) }
	verify := func(raw []byte) error {
		return consumer.VerifyAcceptedAgentDRecovery(ctx, raw, binding, acceptorPub, keys,
			endpoint, credentials, bundle, clock())
	}
	assertDeniedBeforeSource := func(raw []byte) {
		t.Helper()
		before := sourceReads.Load()
		if err := verify(raw); !errors.Is(err, postfault.ErrHeadAcceptance) || sourceReads.Load() != before {
			t.Fatalf("unaccepted statement reached source or passed: %v", err)
		}
	}
	publisher, err := postfault.NewHeadAcceptancePublisher(ledger, acceptorPrivate)
	if err != nil {
		t.Fatal(err)
	}
	_, wrongSigner := sourcePublicPrivate(t)
	if _, err := postfault.NewHeadAcceptancePublisher(ledger, wrongSigner); err == nil {
		t.Fatal("foreign signing key accepted")
	}
	assertDeniedBeforeSource(mint(1))
	var empty postfault.HeadAcceptanceCheckpoint
	invalid := bundle
	invalid.Receipts = nil
	before := sourceReads.Load()
	if raw, _, err := publisher.Publish(ctx, binding, empty, invalid, endpoint, credentials, clock(), time.Minute); err == nil ||
		len(raw) != 0 || sourceReads.Load() != before {
		t.Fatal("publisher signed an invalid source bundle")
	}
	if _, err := ledger.Current(ctx, binding); err == nil {
		t.Fatal("failed publication mutated ledger")
	}
	firstOp, err := postfault.NewHeadAcceptanceOperation("initial-acceptance", binding, empty, bundle, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	first, initial, err := publisher.PublishOperation(ctx, firstOp, binding, empty, bundle, endpoint, credentials, clock(), time.Minute)
	if err != nil || initial.Revision != 1 || sourceReads.Load() != before+1 {
		t.Fatalf("initial publisher must verify one real source before commit: %v", err)
	}
	assertDeniedBeforeSource(mint(2))
	higher := binding
	advanced := head
	advanced.InspectCount++
	advanced.JournalVersion++
	higher.AgentDHead = &advanced
	before = sourceReads.Load()
	if raw, _, err := publisher.Publish(ctx, higher, initial, bundle, endpoint, credentials, clock(), time.Minute); err == nil ||
		len(raw) != 0 || sourceReads.Load() != before {
		t.Fatal("publisher advanced Inspect head without independent extension proof")
	}
	secondOp, err := postfault.NewHeadAcceptanceOperation("renew-acceptance", binding, initial, bundle, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	second, current, err := publisher.PublishOperation(ctx, secondOp, binding, initial, bundle, endpoint, credentials, clock(), time.Minute)
	if err != nil || current.Revision != 2 || sourceReads.Load() != before+1 {
		t.Fatalf("same-head renewal must verify real source before commit: %v", err)
	}
	assertDeniedBeforeSource(first)
	// Simulate losing the successful response bytes after commit. Recover
	// only the exact known current ticket from the independent reader.
	before = sourceReads.Load()
	recovered, err := consumer.RecoverCurrent(ctx, binding, current, acceptorPub, keys, clock())
	if err != nil || !bytes.Equal(recovered, second) || sourceReads.Load() != before {
		t.Fatalf("readback did not recover exact committed envelope without source calls: %v", err)
	}
	// The operation identity was retained before calling PublishOperation.
	// Discard both response fields: recovery receives no revision or digest.
	lostRaw, lostTicket := second, current
	second = nil
	current = empty
	second, current, err = consumer.RecoverOperation(ctx, binding, secondOp, acceptorPub, keys, clock())
	if err != nil || !bytes.Equal(second, lostRaw) || current != lostTicket || sourceReads.Load() != before {
		t.Fatalf("whole-response recovery failed: %v", err)
	}
	wrongOp := secondOp
	wrongOp.RequestDigest = firstOp.RequestDigest
	for _, operation := range []postfault.HeadAcceptanceOperation{firstOp, wrongOp, {ID: "missing", RequestDigest: secondOp.RequestDigest}} {
		if raw, ticket, err := consumer.RecoverOperation(ctx, binding, operation, acceptorPub, keys, clock()); err == nil || len(raw) != 0 || ticket != empty {
			t.Fatal("stale, mismatched or missing operation recovered")
		}
	}
	reused, err := postfault.NewHeadAcceptanceOperation(secondOp.ID, binding, current, bundle, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	for _, operation := range []postfault.HeadAcceptanceOperation{secondOp, reused} {
		if raw, _, err := publisher.PublishOperation(ctx, operation, binding, current, bundle, endpoint, credentials, clock(), time.Minute); err == nil ||
			len(raw) != 0 || sourceReads.Load() != before {
			t.Fatal("operation replay or reuse reached source")
		}
	}
	if err := verify(second); err != nil || sourceReads.Load() != before+1 {
		t.Fatalf("current acceptance did not verify exactly one actual source request: %v", err)
	}
	// Run the installed executable using the actual wall clock, rather than
	// the library fixture's one-second-ahead clock.
	if delay := time.Until(clock()); delay > 0 {
		time.Sleep(delay)
	}
	installed := newInstalledCLI(t, binding, bundle, keys, acceptorPub, endpoint, credentials, role, password, sourceReads)
	installed(first, false, true, false)
	installed(second, false, false, false)
	installed(second, false, true, true)
	installed(second, true, true, false)
	if err := ledger.Revoke(ctx, binding, current); err != nil {
		t.Fatal(err)
	}
	assertDeniedBeforeSource(second)
	installed(second, false, true, false)
	t.Log("ACP_G05_INSTALLED_CLI_TLS_PASS: current one source request, stale missing config foreign CA revoked denied")
	if raw, err := consumer.RecoverCurrent(ctx, binding, current, acceptorPub, keys, clock()); err == nil || len(raw) != 0 {
		t.Fatal("revoked receipt recovered")
	}
	if raw, ticket, err := consumer.RecoverOperation(ctx, binding, secondOp, acceptorPub, keys, clock()); err == nil || len(raw) != 0 || ticket != empty {
		t.Fatal("revoked operation recovered")
	}
	t.Log("ACP_G05_HEAD_OPERATION_READBACK_PASS: whole response discarded, exact operation recovered, replay reuse stale revoked denied")
	t.Log("ACP_G05_PUBLISHER_RECEIPT_READBACK_PASS: exact signed bytes recovered without another source call; revoked denied")
	before = sourceReads.Load()
	if raw, _, err := publisher.Publish(ctx, binding, current, bundle, endpoint, credentials, clock(), time.Minute); err == nil ||
		len(raw) != 0 || sourceReads.Load() != before {
		t.Fatal("revoked scope reached publisher source verification")
	}
	t.Log("ACP_G05_INDEPENDENT_LEDGER_REAL_MTLS_PASS: separate PG16 reader, current acceptance one source request, missing stale revoked denied before source")
	t.Log("ACP_G05_HEAD_PUBLISHER_SOURCE_GATE_PASS: source before signing, invalid bundle and foreign key denied, same-head renewal, revoked publication denied")
}
