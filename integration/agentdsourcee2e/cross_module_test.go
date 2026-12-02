//go:build linux

package agentdsourcee2e

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/avaargsh/agent-control-panel/internal/postfault"
	"github.com/avaargsh/agent-control-panel/services/sandbox-journal/agentd"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// This integration deliberately uses BOTH real independently version-pinned
// Go modules. It does not authorize or dispatch production commands: a
// disposable PostgreSQL owner seeds a TEST-ONLY attempt for a real child PID.
func testSourceDB(t *testing.T) *pgxpool.Pool {
	t.Helper()
	dsn := os.Getenv("AGENTD_CROSS_MODULE_TEST_DSN")
	if dsn == "" {
		t.Skip("requires disposable PostgreSQL 16 with AgentD source SHA pinned in go.work")
	}
	ctx := context.Background()
	// The 0017 migration revokes PUBLIC TEMP database-wide. Never apply
	// this destructive fixture to a shared or nonlocal database.
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		t.Fatal("invalid disposable source DSN")
	}
	if cfg.ConnConfig.Host != "127.0.0.1" || cfg.ConnConfig.Database != "agentd_cross_module" ||
		cfg.ConnConfig.User != "sandbox_ci" {
		t.Fatal("requires the dedicated loopback AgentD cross-module database and owner")
	}
	for _, fallback := range cfg.ConnConfig.Fallbacks {
		if fallback.Host != "127.0.0.1" {
			t.Fatal("nonlocal source DSN fallback")
		}
	}
	db, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(db.Close)
	var database, login string
	if err := db.QueryRow(ctx, "SELECT current_database(), session_user").Scan(&database, &login); err != nil ||
		database != "agentd_cross_module" || login != "sandbox_ci" {
		t.Fatal("connected source database or owner does not match disposable fixture")
	}
	migrationRoot := os.Getenv("PINNED_AGENTD_MIGRATION_DIR")
	if migrationRoot == "" {
		t.Fatal("missing pinned AgentD source migration directory")
	}
	// go test executes with the package directory as cwd, not the repo
	// workspace root where the pinned independent source checkout lives.
	if !filepath.IsAbs(migrationRoot) {
		migrationRoot = filepath.Join("..", "..", migrationRoot)
	}
	for _, migration := range []string{
		"0013_agentd_attempt_terminal.sql",
		"0014_agentd_inspect_events.sql",
		"0015_agentd_evidence_reader_rls.sql",
		"0016_agentd_reader_login_oid_fence.sql",
		"0017_agentd_reader_database_temp_fence.sql",
	} {
		raw, err := os.ReadFile(filepath.Join(migrationRoot, migration))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec(ctx, string(raw)); err != nil {
			t.Fatalf("source migration %s: %v", migration, err)
		}
	}
	if _, err := db.Exec(ctx, "TRUNCATE public.sandbox_agentd_inspect_events,public.sandbox_agentd_terminal_receipts,public.sandbox_agentd_attempts"); err != nil {
		t.Fatal(err)
	}
	return db
}

// A real authenticated PostgreSQL LOGIN with strictly scoped source SELECT
// permissions is mandatory. Never pass the owner/writer pool into the HTTP
// evidence reader: that bypasses the AgentD RLS and identity contract.
func newTenantEvidenceReader(t *testing.T, owner *pgxpool.Pool, tenant string) *pgxpool.Pool {
	t.Helper()
	if tenant == "" {
		t.Fatal("test requires an original authenticated tenant")
	}
	ctx := context.Background()
	role := fmt.Sprintf("acp_g05_reader_%d", time.Now().UnixNano())
	roleSQL := pgx.Identifier{role}.Sanitize()
	passwordBytes := make([]byte, 24)
	if _, err := rand.Read(passwordBytes); err != nil {
		t.Fatal(err)
	}
	password := hex.EncodeToString(passwordBytes)
	if _, err := owner.Exec(ctx,
		"CREATE ROLE "+roleSQL+" LOGIN INHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD '"+password+"'"); err != nil {
		t.Fatalf("create dedicated AgentD reader LOGIN: %v", err)
	}
	t.Cleanup(func() {
		_, _ = owner.Exec(context.Background(), "DELETE FROM public.sandbox_agentd_evidence_reader_tenants WHERE login_role=$1", role)
		_, _ = owner.Exec(context.Background(), "REVOKE sandbox_agentd_evidence_reader FROM "+roleSQL)
		_, _ = owner.Exec(context.Background(), "DROP OWNED BY "+roleSQL)
		_, _ = owner.Exec(context.Background(), "DROP ROLE "+roleSQL)
	})
	if _, err := owner.Exec(ctx, "GRANT sandbox_agentd_evidence_reader TO "+roleSQL); err != nil {
		t.Fatalf("grant least-privilege AgentD reader role: %v", err)
	}
	tag, err := owner.Exec(ctx, `INSERT INTO public.sandbox_agentd_evidence_reader_tenants(login_role,login_oid,tenant_id)
		SELECT r.rolname,r.oid,$2 FROM pg_catalog.pg_roles r WHERE r.rolname=$1 AND r.rolcanlogin`,
		role, tenant)
	if err != nil || tag.RowsAffected() != 1 {
		t.Fatalf("bind authenticated AgentD LOGIN and original role OID: rows=%d err=%v", tag.RowsAffected(), err)
	}
	cfg, err := pgxpool.ParseConfig(os.Getenv("AGENTD_CROSS_MODULE_TEST_DSN"))
	if err != nil {
		t.Fatal(err)
	}
	cfg.ConnConfig.User = role
	cfg.ConnConfig.Password = password
	cfg.MaxConns = 2
	reader, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatalf("connect independent AgentD evidence reader LOGIN: %v", err)
	}
	// Cleanup callbacks are LIFO: close the reader connection before revoking
	// its role; the source owner remains available until testSourceDB cleanup.
	t.Cleanup(reader.Close)
	var identity string
	if err := reader.QueryRow(ctx, "SELECT session_user").Scan(&identity); err != nil || identity != role {
		t.Fatalf("evidence query did not use distinct authenticated LOGIN: %q %v", identity, err)
	}
	// The evidence reader must not create TEMP objects that shadow trusted
	// source objects. Exercise the actual database privilege, not just role metadata.
	if _, err := reader.Exec(ctx, "CREATE TEMP TABLE acp_g05_temp_probe (id integer)"); err == nil {
		t.Fatal("AgentD evidence reader unexpectedly created a TEMP table")
	} else {
		var pgErr *pgconn.PgError
		if !errors.As(err, &pgErr) || pgErr.Code != "42501" {
			t.Fatalf("TEMP creation did not fail with insufficient privilege: %v", err)
		}
	}
	t.Log("ACP_AGENTD_SOURCE_TEMP_FENCE_PASS: independent LOGIN cannot create TEMP objects")
	return reader
}

func realOriginalAttempt(t *testing.T, db *pgxpool.Pool) (*exec.Cmd, agentd.Ref) {
	t.Helper()
	// The only process created is a disposable shell with an actual OS Wait.
	// No Guard Permit is minted or dispatched to a production provider.
	command := exec.Command("/bin/sh", "-c", "sleep 0.3; exit 7")
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if command.ProcessState == nil {
			_ = command.Process.Kill()
			_ = command.Wait()
		}
	})
	boot, ticks, err := agentd.CaptureLinuxProcessIdentity(command.Process.Pid)
	if err != nil {
		t.Fatal(err)
	}
	ref := agentd.Ref{
		TenantID: "tenant-a", RunID: "11111111-1111-4111-8111-111111111111",
		RuntimeAttemptID: "runtime-attempt-1", SandboxUID: "sandbox-uid-1",
		CommandID: "command-1", AttemptID: "command-attempt-1",
		ProviderCommandUID: "process-uid-1",
		RequestDigest:      "sha256:" + strings.Repeat("a", 64),
		GuardPermitID:      "permit-1", PermitEpoch: 8,
		ProcessPID: command.Process.Pid, ProcessStartTicks: ticks, HostBootID: boot,
	}
	_, err = db.Exec(context.Background(), `INSERT INTO public.sandbox_agentd_attempts
		(tenant_id,run_id,runtime_attempt_id,sandbox_uid,command_id,attempt_id,
		provider_command_uid,request_digest,guard_permit_id,permit_epoch,
		process_pid,process_start_ticks,host_boot_id)
		VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)`,
		ref.TenantID, ref.RunID, ref.RuntimeAttemptID, ref.SandboxUID,
		ref.CommandID, ref.AttemptID, ref.ProviderCommandUID, ref.RequestDigest,
		ref.GuardPermitID, ref.PermitEpoch, ref.ProcessPID, ref.ProcessStartTicks, ref.HostBootID)
	if err != nil {
		t.Fatal(err)
	}
	return command, ref
}

func sourcePublicPrivate(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return public, private
}

type testCA struct {
	root  *x509.Certificate
	raw   []byte
	key   ed25519.PrivateKey
	roots *x509.CertPool
}

func realTestCA(t *testing.T) testCA {
	t.Helper()
	public, private := sourcePublicPrivate(t)
	now := time.Now().UTC()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "temporary-test-ca"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	raw, err := x509.CreateCertificate(rand.Reader, template, template, public, private)
	if err != nil {
		t.Fatal(err)
	}
	root, err := x509.ParseCertificate(raw)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(root)
	return testCA{root: root, raw: raw, key: private, roots: pool}
}

func (ca testCA) issue(t *testing.T, server bool, scope string) tls.Certificate {
	t.Helper()
	public, private := sourcePublicPrivate(t)
	serial, err := rand.Int(rand.Reader, big.NewInt(1<<60))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	leaf := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: "not-authorization"},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	if server {
		leaf.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
		leaf.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		if scope != "" {
			uri, err := url.Parse(scope)
			if err != nil {
				t.Fatal(err)
			}
			leaf.URIs = []*url.URL{uri}
		}
	} else {
		uri, err := url.Parse(scope)
		if err != nil {
			t.Fatal(err)
		}
		leaf.URIs = []*url.URL{uri}
	}
	raw, err := x509.CreateCertificate(rand.Reader, leaf, ca.root, public, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{raw, ca.raw}, PrivateKey: private}
}

func realPostfaultBundle(t *testing.T, original agentd.Ref, before, after agentd.JournaledInspection,
	beforeObservation, faultAt, afterObservation, now time.Time,
	agentdSigner ed25519.PrivateKey) (postfault.Bundle, map[string]ed25519.PublicKey, postfault.ExpectedAgentDWait) {
	t.Helper()
	subject := postfault.Subject{
		TenantID: original.TenantID, RunID: original.RunID,
		SessionID: "session-1", WorkflowID: "agent-run/v1/" + original.RunID,
		GuardOperationID: "guard-operation-1",
	}
	bundle := postfault.Bundle{
		Schema:  postfault.BundleVersion,
		Subject: subject,
		Fault:   postfault.Fault{ID: "worker-sigkill-1", Kind: "worker_sigkill", At: faultAt},
	}
	keys := make(map[string]ed25519.PublicKey)
	privateKeys := make(map[string]ed25519.PrivateKey)
	for _, authority := range []string{"runtime", "sandbox", "agentd", "guard"} {
		if authority == "agentd" {
			keys[authority] = agentdSigner.Public().(ed25519.PublicKey)
			privateKeys[authority] = agentdSigner
		} else {
			public, private := sourcePublicPrivate(t)
			keys[authority], privateKeys[authority] = public, private
		}
	}
	for _, authority := range []string{"runtime", "sandbox", "agentd", "guard"} {
		for _, phase := range []string{"before_fault", "after_recovery"} {
			pre := phase == "before_fault"
			at := afterObservation
			if pre {
				at = beforeObservation
			}
			obs := postfault.Observation{
				Schema: postfault.ObservationVersion, Authority: authority,
				Phase: phase, ObservedAt: at, Subject: subject, FaultID: bundle.Fault.ID,
			}
			switch authority {
			case "runtime":
				obs.Runtime = &postfault.RuntimeObservation{
					Status: "RUNNING", HistoryDigest: "sha256:" + strings.Repeat("a", 64),
					CheckpointDigest: "sha256:" + strings.Repeat("b", 64),
					BreakerState:     "CLOSED", BreakerEpoch: 4, BreakerVersion: 7,
					Recovered: !pre,
				}
			case "sandbox":
				obs.Sandbox = &postfault.SandboxObservation{
					LeaseID: "lease-1", SandboxUID: original.SandboxUID,
					WorkspaceID: "workspace-1", Generation: 3,
					RootPath: "/workspace/agent", SentinelPath: ".acp-continuity",
					SentinelDigest:   "sha256:" + strings.Repeat("c", 64),
					ReadbackVerified: true, ProviderState: "ACTIVE",
				}
			case "agentd":
				event := after
				if pre {
					event = before
				}
				obs.Command = &postfault.CommandObservation{
					CommandID: original.CommandID, AttemptID: original.AttemptID,
					ProviderCommandUID: original.ProviderCommandUID,
					JournalVersion:     event.Event.JournalVersion, State: event.Event.State,
					DispatchCount: 1, InspectCount: event.Event.InspectCount,
					Source: "agentd.inspect", ExitReceiptDigest: event.Event.ExitReceiptDigest,
				}
			case "guard":
				obs.Guard = &postfault.GuardObservation{
					PermitID: original.GuardPermitID, PermitEpoch: original.PermitEpoch,
					Status: "VALID", PermitExpiresAt: now.Add(10 * time.Minute),
					ActionDigest: "sha256:" + strings.Repeat("d", 64),
					Revalidated:  !pre,
				}
			}
			raw, err := json.Marshal(obs)
			if err != nil {
				t.Fatal(err)
			}
			signature := ed25519.Sign(privateKeys[authority], append([]byte(postfault.SignatureDomain), raw...))
			bundle.Receipts = append(bundle.Receipts, postfault.Receipt{
				Authority: authority, Phase: phase,
				PayloadB64:   base64.StdEncoding.EncodeToString(raw),
				SignatureB64: base64.StdEncoding.EncodeToString(signature),
			})
		}
	}
	expected := postfault.ExpectedAgentDWait{
		GuardOperationID: subject.GuardOperationID,
		Ref: postfault.AgentDWaitRef{
			TenantID: original.TenantID, RunID: original.RunID,
			RuntimeAttemptID: original.RuntimeAttemptID, SandboxUID: original.SandboxUID,
			CommandID: original.CommandID, AttemptID: original.AttemptID,
			ProviderCommandUID: original.ProviderCommandUID, RequestDigest: original.RequestDigest,
			GuardPermitID: original.GuardPermitID, PermitEpoch: original.PermitEpoch,
			ProcessPID: original.ProcessPID, ProcessStartTicks: original.ProcessStartTicks,
			HostBootID: original.HostBootID,
		},
	}
	return bundle, keys, expected
}

func TestAgentDRealCrossModuleOriginalWaitInspectAndMTLS(t *testing.T) {
	ctx := context.Background()
	db := testSourceDB(t)
	command, original := realOriginalAttempt(t, db)
	reader := newTenantEvidenceReader(t, db, original.TenantID)
	// Positive existence control: there really is an unrelated tenant's
	// Attempt in the same database, even with colliding Sandbox/Command IDs.
	// RLS may hide it; an absent target alone is not a security negative.
	foreignAttempt := original
	foreignAttempt.TenantID = "tenant-b"
	foreignAttempt.RunID = "22222222-2222-4222-8222-222222222222"
	foreignAttempt.RuntimeAttemptID = "runtime-attempt-b"
	foreignAttempt.ProviderCommandUID = "process-uid-b"
	if _, err := db.Exec(ctx, `INSERT INTO public.sandbox_agentd_attempts
		(tenant_id,run_id,runtime_attempt_id,sandbox_uid,command_id,attempt_id,
		provider_command_uid,request_digest,guard_permit_id,permit_epoch,
		process_pid,process_start_ticks,host_boot_id)
		VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)`,
		foreignAttempt.TenantID, foreignAttempt.RunID, foreignAttempt.RuntimeAttemptID, foreignAttempt.SandboxUID,
		foreignAttempt.CommandID, foreignAttempt.AttemptID, foreignAttempt.ProviderCommandUID,
		foreignAttempt.RequestDigest, foreignAttempt.GuardPermitID, foreignAttempt.PermitEpoch,
		foreignAttempt.ProcessPID, foreignAttempt.ProcessStartTicks, foreignAttempt.HostBootID); err != nil {
		t.Fatalf("seed actual foreign-tenant original Attempt: %v", err)
	}
	var ownerForeign, readerForeign int
	if err := db.QueryRow(ctx,
		"SELECT count(*) FROM public.sandbox_agentd_attempts WHERE tenant_id=$1",
		foreignAttempt.TenantID).Scan(&ownerForeign); err != nil || ownerForeign != 1 {
		t.Fatalf("missing positive control for foreign tenant: count=%d err=%v", ownerForeign, err)
	}
	if err := reader.QueryRow(ctx,
		"SELECT count(*) FROM public.sandbox_agentd_attempts WHERE tenant_id=$1",
		foreignAttempt.TenantID).Scan(&readerForeign); err != nil || readerForeign != 0 {
		t.Fatalf("authenticated reader leaked foreign tenant Attempt: count=%d err=%v", readerForeign, err)
	}
	tx, err := reader.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, "SELECT set_config('app.tenant_id',$1,true)", foreignAttempt.TenantID); err != nil {
		_ = tx.Rollback(ctx)
		t.Fatal(err)
	}
	var forgedForeign, retainedOwn int
	if err := tx.QueryRow(ctx,
		"SELECT count(*) FROM public.sandbox_agentd_attempts WHERE tenant_id=$1",
		foreignAttempt.TenantID).Scan(&forgedForeign); err != nil {
		_ = tx.Rollback(ctx)
		t.Fatal(err)
	}
	if err := tx.QueryRow(ctx,
		"SELECT count(*) FROM public.sandbox_agentd_attempts WHERE tenant_id=$1",
		original.TenantID).Scan(&retainedOwn); err != nil {
		_ = tx.Rollback(ctx)
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if forgedForeign != 0 || retainedOwn != 1 {
		t.Fatalf("mutable tenant GUC overrode authenticated LOGIN/OID fence: foreign=%d own=%d",
			forgedForeign, retainedOwn)
	}
	sourcePub, sourcePrivate := sourcePublicPrivate(t)

	before, err := agentd.InspectAndJournal(ctx, db, original, sourcePub, sourcePrivate)
	if err != nil || before.Result.State != agentd.Unknown ||
		before.Result.ExitReceiptDigest != "" || before.Result.CanRetry {
		t.Fatalf("initial source Inspect must remain UNKNOWN/HOLD: %+v %v", before, err)
	}
	// Demonstrate that this independent LOGIN really reads its own original
	// source row and validates the owner's complete signed Inspect chain.
	// Do not diagnose a 409 by weakening the HTTP authority checks.
	var ownRows int
	if err := reader.QueryRow(ctx, "SELECT count(*) FROM public.sandbox_agentd_attempts WHERE tenant_id=$1",
		original.TenantID).Scan(&ownRows); err != nil || ownRows != 1 {
		t.Fatalf("authenticated AgentD reader cannot see its own RLS row: count=%d err=%v", ownRows, err)
	}
	history, err := agentd.LoadInspectChain(ctx, reader, original, sourcePub, time.Now().UTC())
	if err != nil || len(history) != 1 {
		t.Fatalf("authenticated AgentD reader cannot verify original signed Inspect: events=%d err=%v", len(history), err)
	}
	// Reproduce the exact read-only path that the HTTP handler will execute.
	// This is a positive control, never a fallback for a rejected HTTP read.
	var terminalRows int
	if err := reader.QueryRow(ctx,
		"SELECT count(*) FROM public.sandbox_agentd_terminal_receipts WHERE tenant_id=$1",
		original.TenantID).Scan(&terminalRows); err != nil || terminalRows != 0 {
		t.Fatalf("reader cannot prove absence of uncommitted OS Wait: rows=%d err=%v", terminalRows, err)
	}
	snapshot, err := agentd.InspectCommand(ctx, reader, original, sourcePub)
	if err != nil || snapshot.State != agentd.Unknown || snapshot.NextAction != agentd.Hold {
		t.Fatalf("reader cannot prove original UNKNOWN/HOLD before HTTP: state=%q action=%q err=%v",
			snapshot.State, snapshot.NextAction, err)
	}
	beforeObservation := time.Now().UTC()
	faultAt := time.Now().UTC()

	// Use the real independently controlled local floor/CAS implementation
	// rather than a mutable in-memory Head callback. The signing authority
	// remains a disposable TEST issuer, not a deployed ACP/Guard publisher.
	pinned := agentd.InspectHead{
		InspectCount:   before.Event.InspectCount,
		JournalVersion: before.Event.JournalVersion,
		Digest:         before.Digest,
	}
	authorityPub, authorityPrivate := sourcePublicPrivate(t)
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	store, err := agentd.OpenPinnedHeadStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	type grantPair struct {
		raw []byte
		sig []byte
	}
	var grant atomic.Pointer[grantPair]
	mint := func(head agentd.InspectHead) *grantPair {
		t.Helper()
		now := time.Now().UTC()
		raw, err := json.Marshal(struct {
			Schema    string             `json:"schema"`
			Ref       agentd.Ref         `json:"ref"`
			Head      agentd.InspectHead `json:"head"`
			IssuedAt  string             `json:"issued_at"`
			ExpiresAt string             `json:"expires_at"`
		}{
			Schema: "acp.agentd-pinned-head-grant/v1", Ref: original, Head: head,
			IssuedAt:  now.Add(-time.Second).Format(time.RFC3339Nano),
			ExpiresAt: now.Add(time.Minute).Format(time.RFC3339Nano),
		})
		if err != nil {
			t.Fatal(err)
		}
		return &grantPair{raw: raw, sig: ed25519.Sign(authorityPrivate, append([]byte("acp.agentd-pinned-head-grant/v1\x00"), raw...))}
	}
	initialGrant := mint(pinned)
	grant.Store(initialGrant)
	if err := store.Enroll(original, pinned); err != nil {
		t.Fatal(err)
	}
	readHead, err := agentd.NewAcceptedHeadLookup(store, authorityPub, sourcePub,
		func(ctx context.Context, ref agentd.Ref) ([]byte, []byte, error) {
			current := grant.Load()
			if ref != original || current == nil || ctx.Err() != nil {
				return nil, nil, agentd.ErrUnverified
			}
			return current.raw, current.sig, nil
		}, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	ca := realTestCA(t)
	var sourceReads atomic.Int64
	handler := agentd.NewReadOnlyEvidenceHandler(reader, sourcePub, "sandbox.test", readHead)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sourceReads.Add(1)
		handler.ServeHTTP(w, r)
	}))
	srv.TLS = &tls.Config{
		Certificates: []tls.Certificate{ca.issue(t, true, "spiffe://sandbox.test/role/agentd-evidence-server")},
		ClientAuth:   tls.RequireAndVerifyClientCert, ClientCAs: ca.roots,
		MinVersion: tls.VersionTLS13,
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	clientScope := "spiffe://sandbox.test/tenant/" + original.TenantID +
		"/run/" + original.RunID + "/role/evidence-reader"
	credentials := &tls.Config{
		RootCAs:      ca.roots,
		Certificates: []tls.Certificate{ca.issue(t, false, clientScope)},
		MinVersion:   tls.VersionTLS13,
		// The CLI requires an explicit independently configured server name.
		// The disposable server leaf is issued for this loopback IP SAN.
		ServerName: "127.0.0.1",
	}
	httpClient := &http.Client{
		Transport: &http.Transport{TLSClientConfig: credentials.Clone(), Proxy: nil},
		Timeout:   5 * time.Second,
	}
	sourceRequest, err := json.Marshal(agentd.EvidenceReadRequest{Ref: original})
	if err != nil {
		t.Fatal(err)
	}
	readUnknown := func() agentd.EvidenceReadResponse {
		t.Helper()
		response, err := httpClient.Post(srv.URL+agentd.EvidenceReadPath,
			"application/json", bytes.NewReader(sourceRequest))
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		if response.StatusCode != http.StatusOK {
			// Only controlled, sanitized handler errors from this disposable
			// local test server are logged. Never expose source record bytes.
			reason, _ := io.ReadAll(io.LimitReader(response.Body, 256))
			t.Fatalf("original source evidence read: HTTP %d (%q)",
				response.StatusCode, strings.TrimSpace(string(reason)))
		}
		var result agentd.EvidenceReadResponse
		if err := json.NewDecoder(response.Body).Decode(&result); err != nil {
			t.Fatal(err)
		}
		return result
	}
	// Cross-tenant HTTP scope denial must hold even when a real original
	// attempt with colliding command identifiers exists in the source DB.
	forgedRequest, err := json.Marshal(agentd.EvidenceReadRequest{Ref: foreignAttempt})
	if err != nil {
		t.Fatal(err)
	}
	denied, err := httpClient.Post(srv.URL+agentd.EvidenceReadPath,
		"application/json", bytes.NewReader(forgedRequest))
	if err != nil {
		t.Fatal(err)
	}
	deniedBody, readErr := io.ReadAll(io.LimitReader(denied.Body, 512))
	_ = denied.Body.Close()
	if readErr != nil || denied.StatusCode != http.StatusForbidden ||
		bytes.Contains(deniedBody, []byte("payload_b64")) ||
		bytes.Contains(deniedBody, []byte("signature_b64")) {
		t.Fatalf("foreign Tenant/Run gained source evidence: HTTP %d readErr=%v", denied.StatusCode, readErr)
	}

	assertHeadDenied := func() {
		t.Helper()
		resp, err := httpClient.Post(srv.URL+agentd.EvidenceReadPath,
			"application/json", bytes.NewReader(sourceRequest))
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(io.LimitReader(resp.Body, 512))
		if err != nil || resp.StatusCode != http.StatusServiceUnavailable ||
			bytes.Contains(body, []byte("payload_b64")) || bytes.Contains(body, []byte("signature_b64")) {
			t.Fatalf("unaccepted Head exported evidence: HTTP %d err=%v", resp.StatusCode, err)
		}
	}
	unknown := readUnknown()
	if unknown.State != agentd.Unknown || unknown.NextAction != agentd.Hold ||
		unknown.Terminal != nil || unknown.CanRetry || len(unknown.Inspections) != 1 {
		t.Fatalf("source mTLS falsely declared UNKNOWN command completed: %+v", unknown)
	}

	if err := command.Wait(); err == nil || command.ProcessState.ExitCode() != 7 {
		t.Fatalf("must use actual OS Wait, exit 7: %v", err)
	}
	if _, err := agentd.RecordWaitOutcome(ctx, db, original, command.ProcessState, sourcePrivate); err != nil {
		t.Fatalf("actual OS Wait was not committed: %v", err)
	}
	// The OS Wait now confirms a terminal process state, but the latest
	// signed Inspect is still UNKNOWN. The newer source handler MUST refuse
	// to export a misleading mixed-state proof (409), not synthesize a
	// terminal from the Wait or return a supposedly complete UNKNOWN.
	staleResponse, err := httpClient.Post(srv.URL+agentd.EvidenceReadPath,
		"application/json", bytes.NewReader(sourceRequest))
	if err != nil {
		t.Fatal(err)
	}
	defer staleResponse.Body.Close()
	staleBody, err := io.ReadAll(io.LimitReader(staleResponse.Body, 512))
	if err != nil || staleResponse.StatusCode != http.StatusConflict ||
		staleResponse.Header.Get("Cache-Control") != "no-store" ||
		bytes.Contains(staleBody, []byte("payload_b64")) ||
		bytes.Contains(staleBody, []byte("signature_b64")) {
		t.Fatalf("Wait with stale signed Inspect must fail closed without exporting source bytes: HTTP %d err=%v",
			staleResponse.StatusCode, err)
	}
	after, err := agentd.InspectAndJournal(ctx, db, original, sourcePub, sourcePrivate)
	if err != nil || after.Result.State != agentd.FailedConfirmed ||
		after.Event.PreviousDigest != before.Digest ||
		after.Event.InspectCount != before.Event.InspectCount+1 ||
		after.Result.CanRetry || after.Result.CanDeclareReleased {
		t.Fatalf("source failed to durably reconcile original OS Wait: %+v %v", after, err)
	}
	next := agentd.InspectHead{
		InspectCount:   after.Event.InspectCount,
		JournalVersion: after.Event.JournalVersion, Digest: after.Digest,
	}
	nextGrant := mint(next)
	grant.Store(nextGrant)
	assertHeadDenied()
	if floor, err := store.Read(original); err != nil || floor != pinned {
		t.Fatalf("HTTP read promoted the independent floor: %v", err)
	}
	// The independently accepted extension must authenticate the actual
	// persisted source history, including the previous floor at its ordinal.
	history, err = agentd.LoadInspectChain(ctx, reader, original, sourcePub, time.Now().UTC())
	if err != nil || len(history) != 2 {
		t.Fatalf("complete signed source extension unavailable: %v", err)
	}
	accepted, err := store.AdvanceContext(ctx, original, pinned, nextGrant.raw, nextGrant.sig,
		history, authorityPub, sourcePub, time.Now())
	if err != nil || accepted != next {
		t.Fatalf("independent Head CAS failed: %v", err)
	}
	// Reopen independently to verify that the accepted floor is durable.
	reopened, err := agentd.OpenPinnedHeadStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = reopened.Close() })
	if floor, err := reopened.Read(original); err != nil || floor != next {
		t.Fatalf("reopened accepted Head mismatch: %v", err)
	}
	pinned = next
	grant.Store(initialGrant)
	assertHeadDenied()
	grant.Store(nil)
	assertHeadDenied()
	grant.Store(nextGrant)
	t.Log("ACP_G05_DURABLE_HEAD_GATE_PASS: unaccepted, replayed and missing grants denied; accepted extension reopened")
	afterObservation := time.Now().UTC()
	now := afterObservation.Add(time.Second)
	bundle, keys, expected := realPostfaultBundle(t, original, before, after,
		beforeObservation, faultAt, afterObservation, now, sourcePrivate)
	if err := postfault.Verify(bundle, keys, now); err != nil {
		t.Fatalf("precondition eight independently signed G05 reports: %v", err)
	}
	// This invokes REAL AgentD PostgreSQL query and mTLS Handler, not a
	// contract mock. ACP independently validates every signed source record.
	if err := postfault.FetchAndVerifyAgentDEvidence(ctx,
		srv.URL+agentd.EvidenceReadPath, credentials,
		bundle, keys, expected,
		postfault.TrustedAgentDInspectHead{
			InspectCount:   pinned.InspectCount,
			JournalVersion: pinned.JournalVersion, Digest: pinned.Digest,
		}, now); err != nil {
		t.Fatalf("actual source PostgreSQL -> real AgentD mTLS -> ACP G05 failed: %v", err)
	}
	var count int
	if err := db.QueryRow(ctx,
		"SELECT count(*) FROM public.sandbox_agentd_inspect_events").Scan(&count); err != nil || count != 2 {
		t.Fatalf("HTTP export created new Inspect or lost original: %d %v", count, err)
	}
	// The authenticated endpoint MUST NOT leak a 'complete' proof when
	// the independent trusted Head is behind a newer source Inspector event.
	stale := pinned
	grant.Store(initialGrant)
	if err := postfault.FetchAndVerifyAgentDEvidence(ctx, srv.URL+agentd.EvidenceReadPath,
		credentials, bundle, keys, expected,
		postfault.TrustedAgentDInspectHead{
			InspectCount: stale.InspectCount, JournalVersion: stale.JournalVersion,
			Digest: stale.Digest,
		}, now); err == nil {
		t.Fatal("stale source Head or truncated real Inspector history bypassed fail-closed")
	}
	grant.Store(nextGrant)
	foreign := expected
	foreign.Ref.AttemptID = "other-original-attempt"
	if err := postfault.FetchAndVerifyAgentDEvidence(ctx, srv.URL+agentd.EvidenceReadPath,
		credentials, bundle, keys, foreign,
		postfault.TrustedAgentDInspectHead{
			InspectCount: stale.InspectCount, JournalVersion: stale.JournalVersion,
			Digest: stale.Digest,
		}, now); err == nil {
		t.Fatal("foreign original AttemptID accessed signed source evidence")
	}
	verifyIndependentAcceptance(t, ctx, bundle, keys, expected, postfault.HeadAcceptanceHead{
		InspectCount:   pinned.InspectCount,
		JournalVersion: pinned.JournalVersion,
		Digest:         pinned.Digest,
	}, srv.URL+agentd.EvidenceReadPath, credentials, now, &sourceReads)
	t.Log("SOURCE_REAL_OS_WAIT_PG16_MTLS_ACP_G05_CONSISTENT; GUARD_ISSUER_PEP_AND_PHYSICAL_RELEASE_NOT_TESTED")
}
