package admission

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	runpg "github.com/avaargsh/agent-control-panel/internal/runintent/postgres"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Candidate internal preflight only: explicit trace scope plus live VIEWER
// membership. This must not become an HTTP read grant or a route credential.
func TestTraceReadPreflightLiveCatalog(t *testing.T) {
	dsn := os.Getenv("PGTEST_DSN")
	if dsn == "" {
		t.Skip("PGTEST_DSN is not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	admin, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close(context.Background())
	schema := fmt.Sprintf("test_trace_read_%d", time.Now().UnixNano())
	if _, err := admin.Exec(ctx, "CREATE SCHEMA "+schema); err != nil {
		t.Fatal(err)
	}
	defer admin.Exec(context.Background(), "DROP SCHEMA "+schema+" CASCADE")
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	cfg.ConnConfig.RuntimeParams["search_path"] = schema
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	if err := runpg.Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	for _, tenant := range []string{"tenant-a", "tenant-b"} {
		subject := tenant + "-subject"
		for _, stmt := range []struct {
			sql  string
			args []any
		}{
			{"INSERT INTO admission_tenants VALUES ($1,true)", []any{tenant}},
			{"INSERT INTO admission_projects VALUES ($1,'project-shared',true,'rev-1'),($1,'project-other',true,'rev-1')", []any{tenant}},
			{"INSERT INTO admission_principals VALUES ($1,$2,$3,'principal-shared',$3,true)", []any{tenant, testIssuer, subject}},
			{"INSERT INTO admission_memberships VALUES ($1,'project-shared','principal-shared','trace-client','VIEWER',true)", []any{tenant}},
			{"INSERT INTO admission_memberships VALUES ($1,'project-other','principal-shared','trace-client','RUNNER',true)", []any{tenant}},
		} {
			if _, err := pool.Exec(ctx, stmt.sql, stmt.args...); err != nil {
				t.Fatal(err)
			}
		}
	}
	repo := runpg.New(pool)
	a := Identity{Issuer: testIssuer, Subject: "tenant-a-subject", ClientID: "trace-client", Scope: traceReadScopeCandidate, ExpiresAt: time.Now().Add(time.Hour)}
	b := a
	b.Subject = "tenant-b-subject"
	allow := func(id Identity, tenant string) {
		t.Helper()
		got, err := checkTraceReadPreflightCandidate(ctx, repo, id, tenant, "project-shared")
		if err != nil || got.TenantID != tenant || got.ProjectID != "project-shared" || got.PrincipalID != "principal-shared" || got.PolicyRevision != "rev-1" || got.Role != "VIEWER" {
			t.Fatalf("expected current scoped candidate: %+v %v", got, err)
		}
	}
	deny := func(id Identity, tenant, project string) {
		t.Helper()
		got, err := checkTraceReadPreflightCandidate(ctx, repo, id, tenant, project)
		if err == nil || got != (runpg.ProjectMembershipSnapshot{}) {
			t.Fatalf("unexpected preflight success: %+v", got)
		}
	}
	allow(a, "tenant-a")
	allow(b, "tenant-b")
	// The production catalog projection intentionally returns either stored
	// role as data. The unratified test-only policy is not a service grant.
	for _, tc := range []struct{ project, role string }{
		{"project-shared", "VIEWER"},
		{"project-other", "RUNNER"},
	} {
		got, err := repo.ResolveProjectMembership(ctx, "tenant-a", tc.project, runpg.CatalogClaims{
			Issuer: a.Issuer, Subject: a.Subject, ClientID: a.ClientID, ExpiresAt: a.ExpiresAt,
		})
		if err != nil || got.TenantID != "tenant-a" || got.ProjectID != tc.project || got.Role != tc.role ||
			got.PrincipalID != "principal-shared" || got.PolicyRevision != "rev-1" {
			t.Fatalf("membership fact mismatch: %+v %v", got, err)
		}
	}
	deny(a, "tenant-b", "project-shared")
	deny(b, "tenant-a", "project-shared")
	deny(a, "tenant-a", "project-other")
	deny(a, "tenant-a", "missing-project")
	for _, stmt := range []string{
		"UPDATE admission_tenants SET enabled=false WHERE tenant_id='tenant-a'",
		"UPDATE admission_projects SET enabled=false WHERE tenant_id='tenant-a' AND project_id='project-shared'",
		"UPDATE admission_principals SET enabled=false WHERE tenant_id='tenant-a'",
	} {
		if _, err := pool.Exec(ctx, stmt); err != nil {
			t.Fatal(err)
		}
		deny(a, "tenant-a", "project-shared")
		allow(b, "tenant-b")
		if _, err := pool.Exec(ctx, strings.Replace(stmt, "enabled=false", "enabled=true", 1)); err != nil {
			t.Fatal(err)
		}
		allow(a, "tenant-a")
	}
	for _, scope := range []string{RunIntentCreateScope, traceReadScopeCandidate + ":extra", "", traceReadScopeCandidate + " "} {
		id := a
		id.Scope = scope
		deny(id, "tenant-a", "project-shared")
	}
	id := a
	id.ClientID = "wrong-client"
	deny(id, "tenant-a", "project-shared")
	id = a
	id.ExpiresAt = time.Now().Add(-time.Second)
	deny(id, "tenant-a", "project-shared")
	if _, err := pool.Exec(ctx, "UPDATE admission_memberships SET enabled=false WHERE tenant_id='tenant-a' AND project_id='project-shared'"); err != nil {
		t.Fatal(err)
	}
	deny(a, "tenant-a", "project-shared")
	allow(b, "tenant-b")
	var intents, events int
	if err := pool.QueryRow(ctx, "SELECT (SELECT count(*) FROM run_intents), (SELECT count(*) FROM outbox_events)").Scan(&intents, &events); err != nil || intents != 0 || events != 0 {
		t.Fatalf("preflight changed business state: %d %d %v", intents, events, err)
	}
	pool.Close()
	if got, err := checkTraceReadPreflightCandidate(ctx, repo, b, "tenant-b", "project-shared"); !errors.Is(err, ErrPolicyUnavailable) || got != (runpg.ProjectMembershipSnapshot{}) {
		t.Fatalf("closed authority did not fail closed: %+v %v", got, err)
	}
}
