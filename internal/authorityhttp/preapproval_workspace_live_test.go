package authorityhttp

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/avaargsh/agent-control-panel/internal/runintent"
	runpg "github.com/avaargsh/agent-control-panel/internal/runintent/postgres"
	"github.com/avaargsh/agent-control-panel/internal/runtimeinspect"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestPreApprovalWorkspaceLivePostgresAndPinnedRelease(t *testing.T) {
	dsn := os.Getenv("PGTEST_DSN")
	if dsn == "" {
		t.Skip("PGTEST_DSN is not set; PostgreSQL integration test skipped")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	root, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close(context.Background())
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	database := "preapproval_db_" + suffix
	role := "preapproval_reader_" + suffix
	if _, err := root.Exec(ctx, "CREATE DATABASE "+database); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if _, err := root.Exec(context.Background(), "DROP DATABASE "+database+" WITH (FORCE)"); err != nil {
			t.Error(err)
		}
	}()
	adminCfg, err := pgx.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	adminCfg.Database = database
	admin, err := pgx.ConnectConfig(ctx, adminCfg)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close(context.Background())
	if _, err := admin.Exec(ctx, "REVOKE TEMPORARY ON DATABASE "+database+" FROM PUBLIC"); err != nil {
		t.Fatal(err)
	}
	schema := "test_preapproval_" + suffix
	if _, err := admin.Exec(ctx, "CREATE SCHEMA "+schema); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if _, err := admin.Exec(context.Background(), "DROP SCHEMA "+schema+" CASCADE"); err != nil {
			t.Error(err)
		}
	}()
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	cfg.ConnConfig.Database = database
	cfg.ConnConfig.RuntimeParams["search_path"] = schema
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	if err := runpg.Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	repo := runpg.New(pool)
	passwordBytes := make([]byte, 24)
	if _, err := rand.Read(passwordBytes); err != nil {
		t.Fatal(err)
	}
	password := fmt.Sprintf("%x", passwordBytes)
	if _, err := admin.Exec(ctx, "CREATE ROLE "+role+" LOGIN PASSWORD '"+password+"'"); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if _, err := admin.Exec(context.Background(), "DROP OWNED BY "+role); err != nil {
			t.Error(err)
		}
		if _, err := admin.Exec(context.Background(), "DROP ROLE "+role); err != nil {
			t.Error(err)
		}
	}()
	if _, err := admin.Exec(ctx, "GRANT USAGE ON SCHEMA "+schema+" TO "+role); err != nil {
		t.Fatal(err)
	}
	for _, table := range []string{"run_intents", "admission_tenants", "admission_projects", "admission_principals", "admission_memberships", "admission_releases", "admission_sessions"} {
		if _, err := admin.Exec(ctx, "GRANT SELECT ON "+schema+"."+table+" TO "+role); err != nil {
			t.Fatal(err)
		}
	}
	readerCfg := cfg.Copy()
	readerCfg.ConnConfig.User = role
	readerCfg.ConnConfig.Password = password
	reader, err := pgxpool.NewWithConfig(ctx, readerCfg)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	var login string
	if err := reader.QueryRow(ctx, "SELECT session_user").Scan(&login); err != nil || login != role {
		t.Fatalf("independent reader LOGIN not established: %s %v", login, err)
	}
	for _, statement := range []string{
		"UPDATE " + schema + ".admission_projects SET enabled=false",
		"DELETE FROM " + schema + ".run_intents",
		"INSERT INTO " + schema + ".admission_tenants VALUES ('foreign',true)",
		"CREATE TEMP TABLE run_intents (id uuid)",
	} {
		_, err := reader.Exec(ctx, statement)
		var pgErr *pgconn.PgError
		if !errors.As(err, &pgErr) || pgErr.Code != "42501" {
			t.Fatalf("expected PostgreSQL insufficient_privilege for %s: %v", statement, err)
		}
	}
	now := time.Now().UTC().Truncate(time.Second)
	a, input, raw, q := protectedFixture(t, now)
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := pool.Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec("INSERT INTO admission_tenants VALUES ('tenant-1',true)")
	exec("INSERT INTO admission_projects VALUES ('tenant-1','project-1',true,'policy-1')")
	exec("INSERT INTO admission_principals VALUES ('tenant-1','https://identity.example.test','alice','principal-1','subject-1',true)")
	exec("INSERT INTO admission_memberships VALUES ('tenant-1','project-1','principal-1','original-client','RUNNER',true)")
	exec("INSERT INTO admission_releases VALUES ('tenant-1','project-1','agent-1','release-1',$1,true)", a.ConfigDigest)
	exec("INSERT INTO admission_sessions VALUES ('tenant-1','project-1','session-1','agent-1','release-1','principal-1',true)")
	intent := runintent.Intent{
		ID: a.RunIntentID, TenantID: a.TenantID, PrincipalID: a.PrincipalID,
		ProjectID: a.ProjectID, AgentID: a.AgentID, ReleaseID: a.AgentReleaseID,
		SessionID: a.SessionID, IdempotencyKey: "preapproval-fixture", Version: 1, Status: runintent.Pending,
	}
	intent.RequestDigest, err = runintent.ExecutionInputDigest(intent, input)
	if err != nil {
		t.Fatal(err)
	}
	claims := runpg.CatalogClaims{Issuer: "https://identity.example.test", Subject: "alice", ClientID: "original-client", ExpiresAt: now.Add(time.Hour)}
	binding, err := repo.ResolveCatalogAuthorization(ctx, intent, claims)
	if err != nil {
		t.Fatal(err)
	}
	intent.PrincipalSnapshot = binding.Snapshot
	event := runpg.Event{
		ID: "33333333-3333-4333-8333-333333333333", Producer: "agent-control-panel",
		Type: "agent.run-intent.created", SchemaVersion: 1, TenantID: intent.TenantID,
		AggregateType: "run_intent", AggregateID: intent.ID, AggregateVersion: 1,
		OccurredAt: now, CorrelationID: "preapproval-integration",
		Payload: json.RawMessage(`{"run_intent_id":"11111111-1111-4111-8111-111111111111"}`),
	}
	if _, created, err := repo.CreateWithCatalog(ctx, intent, event, input, claims); err != nil || !created {
		t.Fatalf("create original intent: %v %v", created, err)
	}
	dir := t.TempDir()
	path := filepath.Join(dir, sha256Hex(raw)+".json")
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	_, signer, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p, err := NewPublisher(dir, signer)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	checkDenied := func(tenant, run, workspace string, want error) {
		t.Helper()
		got, err := resolveCurrentProtectedWorkspace(ctx, reader, p, tenant, run, workspace)
		if !errors.Is(err, want) || got != (protectedWorkspaceResolution{}) {
			t.Fatalf("expected zero projection / %v, got %+v / %v", want, got, err)
		}
	}
	checkDenied(a.TenantID, a.RunID, q.WorkspaceID, ErrProtectedWorkspaceDenied)
	exec("UPDATE run_intents SET status='ACCEPTED',runtime_run_id=$2,workflow_id=$3,version=version+1 WHERE id=$1::uuid", intent.ID, a.RunID, "agent-run/v1/"+a.RunID)
	got, err := resolveCurrentProtectedWorkspace(ctx, reader, p, a.TenantID, a.RunID, q.WorkspaceID)
	if err != nil || got.Observation.ConfigDigest != a.ConfigDigest ||
		got.Observation.ToolBindingDigest != q.ToolBindingDigest || got.Observation.Audience != q.Audience ||
		got.Observation.SubjectID != a.SubjectID || got.RequestDigest != intent.RequestDigest ||
		got.RunIntentID != intent.ID || got.ProjectID != a.ProjectID {
		t.Fatalf("live projection mismatch: %+v %v", got, err)
	}
	// The production role verifier must reject both elevated and missing
	// privileges on the same independently authenticated pool.
	if result, err := resolveCurrentProtectedWorkspace(ctx, pool, p, a.TenantID, a.RunID, q.WorkspaceID); !errors.Is(err, ErrPublicationUnavailable) || result != (protectedWorkspaceResolution{}) {
		t.Fatalf("admin pool accepted: %+v %v", result, err)
	}
	exec("GRANT SELECT ON " + schema + ".outbox_events TO " + role)
	checkDenied(a.TenantID, a.RunID, q.WorkspaceID, ErrPublicationUnavailable)
	exec("REVOKE SELECT ON " + schema + ".outbox_events FROM " + role)
	exec("GRANT UPDATE (enabled) ON " + schema + ".admission_projects TO " + role)
	checkDenied(a.TenantID, a.RunID, q.WorkspaceID, ErrPublicationUnavailable)
	exec("REVOKE UPDATE (enabled) ON " + schema + ".admission_projects FROM " + role)
	exec("REVOKE SELECT ON " + schema + ".admission_sessions FROM " + role)
	checkDenied(a.TenantID, a.RunID, q.WorkspaceID, ErrPublicationUnavailable)
	exec("GRANT SELECT ON " + schema + ".admission_sessions TO " + role)
	roleRecovered, err := resolveCurrentProtectedWorkspace(ctx, reader, p, a.TenantID, a.RunID, q.WorkspaceID)
	if err != nil || roleRecovered != got {
		t.Fatalf("role recovery changed projection: %+v %v", roleRecovered, err)
	}
	t.Log("ACP_PREAPPROVAL_WORKSPACE_ROLE_PASS independent_login=true admin=denied write=denied temp=denied extra_select=denied column_update=denied missing_select=denied recovered=true")
	checkDenied("tenant-2", a.RunID, q.WorkspaceID, ErrProtectedWorkspaceDenied)
	checkDenied(a.TenantID, a.RunID, "workspace-2", ErrProtectedWorkspaceDenied)
	exec("UPDATE admission_memberships SET enabled=false WHERE client_id='original-client'")
	checkDenied(a.TenantID, a.RunID, q.WorkspaceID, ErrProtectedWorkspaceDenied)
	exec("UPDATE admission_memberships SET enabled=true WHERE client_id='original-client'")
	if err := os.WriteFile(path, append(append([]byte(nil), raw...), ' '), 0600); err != nil {
		t.Fatal(err)
	}
	checkDenied(a.TenantID, a.RunID, q.WorkspaceID, ErrPublicationUnavailable)
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	checkDenied(a.TenantID, a.RunID, q.WorkspaceID, ErrPublicationUnavailable)
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	recovered, err := resolveCurrentProtectedWorkspace(ctx, reader, p, a.TenantID, a.RunID, q.WorkspaceID)
	if err != nil || recovered != got {
		t.Fatalf("restored catalog/release changed projection: %+v %v", recovered, err)
	}
	stopped, stop := context.WithCancel(ctx)
	stop()
	if result, err := resolveCurrentProtectedWorkspace(stopped, reader, p, a.TenantID, a.RunID, q.WorkspaceID); !errors.Is(err, ErrPublicationUnavailable) || result != (protectedWorkspaceResolution{}) {
		t.Fatalf("cancelled source returned %+v %v", result, err)
	}
	t.Log("ACP_PREAPPROVAL_WORKSPACE_PG_FILE_PASS accepted=true revoked=denied cross_tenant=denied tampered=unavailable missing=unavailable restored=true production=false")
	t.Run("ProtectedComputeCurrentCatalog", func(t *testing.T) {
		computeNow := time.Now().UTC().Truncate(time.Second)
		a, input, release, q, deleteQ := computeLifecycleFixture(t, computeNow)
		a.RunIntentID = "44444444-4444-4444-8444-444444444444"
		a.RunID = "55555555-5555-4555-8555-555555555555"
		a.AgentReleaseID, a.SessionID = "release-compute-1", "session-compute-1"
		release.AgentReleaseID = a.AgentReleaseID
		q.RunID, q.ReleaseID, q.SessionID = a.RunID, a.AgentReleaseID, a.SessionID
		q.ResourceRef = "agent-runtime/run/" + a.RunID
		deleteQ.RunID, deleteQ.ReleaseID, deleteQ.SessionID, deleteQ.ResourceRef = q.RunID, q.ReleaseID, q.SessionID, q.ResourceRef
		raw, err := json.Marshal(release)
		if err != nil {
			t.Fatal(err)
		}
		a.ConfigDigest = "sha256:" + sha256Hex(raw)
		exec("INSERT INTO admission_releases VALUES ('tenant-1','project-1','agent-1','release-compute-1',$1,true)", a.ConfigDigest)
		exec("INSERT INTO admission_sessions VALUES ('tenant-1','project-1','session-compute-1','agent-1','release-compute-1','principal-1',true)")
		intent := runintent.Intent{
			ID: a.RunIntentID, TenantID: a.TenantID, PrincipalID: a.PrincipalID,
			ProjectID: a.ProjectID, AgentID: a.AgentID, ReleaseID: a.AgentReleaseID,
			SessionID: a.SessionID, IdempotencyKey: "protected-compute-fixture", Version: 1, Status: runintent.Pending,
		}
		intent.RequestDigest, err = runintent.ExecutionInputDigest(intent, input)
		if err != nil {
			t.Fatal(err)
		}
		binding, err := repo.ResolveCatalogAuthorization(ctx, intent, claims)
		if err != nil {
			t.Fatal(err)
		}
		intent.PrincipalSnapshot = binding.Snapshot
		createdEvent := event
		createdEvent.ID, createdEvent.AggregateID = "66666666-6666-4666-8666-666666666666", intent.ID
		createdEvent.CorrelationID = "protected-compute-integration"
		createdEvent.Payload = json.RawMessage(`{"run_intent_id":"44444444-4444-4444-8444-444444444444"}`)
		if _, created, err := repo.CreateWithCatalog(ctx, intent, createdEvent, input, claims); err != nil || !created {
			t.Fatalf("create original compute intent: %v %v", created, err)
		}
		file := filepath.Join(dir, sha256Hex(raw)+".json")
		if err := os.WriteFile(file, raw, 0600); err != nil {
			t.Fatal(err)
		}
		check := func(scope string, selector protectedComputeSelector, db *pgxpool.Pool, want error) {
			t.Helper()
			got, err := resolveCurrentProtectedCompute(ctx, db, p, scope, selector)
			if !errors.Is(err, want) || got != (protectedComputeObservation{}) {
				t.Fatalf("expected zero observation / %v, got %+v / %v", want, got, err)
			}
		}
		check(a.TenantID, q, reader, ErrProtectedComputeDenied)
		if origin := os.Getenv("ACP_COMPUTE_RUNTIME_ORIGIN"); origin != "" {
			roots := x509.NewCertPool()
			rootPEM, err := os.ReadFile(os.Getenv("ACP_COMPUTE_RUNTIME_CA"))
			if err != nil || !roots.AppendCertsFromPEM(rootPEM) {
				t.Fatal("invalid dedicated Runtime fixture roots")
			}
			credential, err := tls.LoadX509KeyPair(os.Getenv("ACP_COMPUTE_RUNTIME_CERT"), os.Getenv("ACP_COMPUTE_RUNTIME_KEY"))
			if err != nil {
				t.Fatal(err)
			}
			client, err := runtimeinspect.NewClient(origin, os.Getenv("ACP_COMPUTE_RUNTIME_SPIFFE"), roots, credential)
			if err != nil {
				t.Fatal(err)
			}
			acceptor, err := runtimeinspect.NewDevelopmentAcceptor(client, repo)
			if err != nil {
				t.Fatal(err)
			}
			accepted, err := runtimeinspect.DispatchOnce(ctx, repo, acceptor, intent.TenantID, intent.ID, "isolated-compute-lifecycle", 15*time.Second)
			if err != nil || accepted.Status != runintent.Accepted || accepted.RunID == a.RunID || !idPattern.MatchString(accepted.RunID) || accepted.WorkflowID != "agent-run/v1/"+accepted.RunID {
				t.Fatalf("real Runtime returned no canonical acceptance: %v", err)
			}
			// The original admitted input and release are unchanged; only the
			// Runtime-owned identifier comes from its real mTLS receipt.
			a.RunID = accepted.RunID
			q.RunID, deleteQ.RunID = a.RunID, a.RunID
			q.ResourceRef, deleteQ.ResourceRef = "agent-runtime/run/"+a.RunID, "agent-runtime/run/"+a.RunID
			replay, err := runtimeinspect.DispatchOnce(ctx, repo, acceptor, intent.TenantID, intent.ID, "isolated-compute-lifecycle", 15*time.Second)
			if err != nil || replay != accepted {
				t.Fatalf("accepted intent replay drift: %v", err)
			}
			var events int
			if err := pool.QueryRow(ctx, "SELECT count(*) FROM outbox_events WHERE aggregate_id=$1 AND aggregate_type='run_intent'", intent.ID).Scan(&events); err != nil || events != 3 {
				t.Fatalf("expected create/dispatch/accept only, got %d: %v", events, err)
			}
			t.Log("ACP_PROTECTED_COMPUTE_REAL_RUNTIME_ACCEPTANCE_PASS original_catalog=true actual_runtime_mtls=true durable_cas=true replay_unchanged=true temporal_execution=false")
		} else {
			// Ordinary repository test: explicit synthetic Runtime acceptance.
			exec("UPDATE run_intents SET status='ACCEPTED',runtime_run_id=$2,workflow_id=$3,version=version+1 WHERE id=$1::uuid", intent.ID, a.RunID, "agent-run/v1/"+a.RunID)
		}
		got, err := resolveCurrentProtectedCompute(ctx, reader, p, a.TenantID, q)
		ref, refErr := capabilityReference(release.Capabilities[0])
		if err != nil || refErr != nil || got.Selector != q || got.ContractSHA256 != ref.ContractSHA256 ||
			got.Authority.RequestDigest != intent.RequestDigest || got.Authority.RunIntentID != intent.ID ||
			got.Authority.ConfigDigest != a.ConfigDigest || !got.ReleaseValidUntil.Equal(release.ExpiresAt) {
			t.Fatalf("live compute observation mismatch: %+v %v %v", got, err, refErr)
		}
		check("tenant-2", q, reader, ErrProtectedComputeDenied)
		check(a.TenantID, q, pool, ErrPublicationUnavailable)
		changed := q
		changed.ResourceRef = "sandbox-provider/sandbox-claim/other"
		check(a.TenantID, changed, reader, ErrProtectedComputeDenied)
		exec("GRANT UPDATE (enabled) ON " + schema + ".admission_projects TO " + role)
		check(a.TenantID, q, reader, ErrPublicationUnavailable)
		exec("REVOKE UPDATE (enabled) ON " + schema + ".admission_projects FROM " + role)
		exec("UPDATE admission_releases SET enabled=false WHERE release_id='release-compute-1'")
		check(a.TenantID, q, reader, ErrProtectedComputeDenied)
		exec("UPDATE admission_releases SET enabled=true WHERE release_id='release-compute-1'")
		if err := os.WriteFile(file, append(append([]byte(nil), raw...), ' '), 0600); err != nil {
			t.Fatal(err)
		}
		check(a.TenantID, q, reader, ErrPublicationUnavailable)
		if err := os.WriteFile(file, raw, 0600); err != nil {
			t.Fatal(err)
		}
		recovered, err := resolveCurrentProtectedCompute(ctx, reader, p, a.TenantID, q)
		if err != nil || recovered != got {
			t.Fatalf("restored compute source changed observation: %+v %v", recovered, err)
		}
		stopped, stop := context.WithCancel(ctx)
		stop()
		if obs, err := resolveCurrentProtectedCompute(stopped, reader, p, a.TenantID, q); !errors.Is(err, ErrPublicationUnavailable) || obs != (protectedComputeObservation{}) {
			t.Fatalf("cancelled compute read: %+v %v", obs, err)
		}
		setEnabled := func(enabled bool) {
			exec("UPDATE admission_releases SET enabled=$1 WHERE release_id='release-compute-1'", enabled)
		}
		testProtectedComputeObservationMTLS(t, reader, p, got, setEnabled)
		deleteGot, err := resolveCurrentProtectedCompute(ctx, reader, p, a.TenantID, deleteQ)
		deleteRef, refErr := capabilityReference(release.Capabilities[1])
		if err != nil || refErr != nil || deleteGot.Authority != got.Authority || deleteGot.Selector != deleteQ ||
			deleteGot.ContractSHA256 != deleteRef.ContractSHA256 || deleteGot.ContractSHA256 == got.ContractSHA256 ||
			deleteGot.Selector.ToolBindingDigest == got.Selector.ToolBindingDigest {
			t.Fatalf("same admitted Run did not resolve both exact operation contracts: %v %v", err, refErr)
		}
		testProtectedComputeObservationMTLS(t, reader, p, deleteGot, setEnabled)
		t.Log("ACP_PROTECTED_COMPUTE_SAME_RUN_LIFECYCLE_PASS pg=real mtls=real explicit_create_delete=true separate_contracts=true separate_permits_required=true production=false")
		t.Log("ACP_PROTECTED_COMPUTE_LIVE_PG_FILE_PASS accepted=true revoked=denied cross_tenant=denied role_drift=denied tampered=unavailable restored=true production=false permit=false mtls=false")
	})
}
