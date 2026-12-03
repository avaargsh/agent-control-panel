package authorityhttp

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestPostgresReviewerPermissionFreshExactGrant(t *testing.T) {
	dsn := os.Getenv("PGTEST_DSN")
	if dsn == "" {
		t.Skip("requires disposable PostgreSQL")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	schema := fmt.Sprintf("reviewer_test_%d", time.Now().UnixNano())
	s := "\"" + schema + "\""
	exec := func(stmt string) {
		t.Helper()
		if _, err := pool.Exec(ctx, strings.ReplaceAll(stmt, "__SCHEMA__", s)); err != nil {
			t.Fatal(err)
		}
	}
	exec("CREATE SCHEMA __SCHEMA__")
	defer func() {
		if _, err := pool.Exec(context.Background(), "DROP SCHEMA "+s+" CASCADE"); err != nil {
			t.Error(err)
		}
	}()
	// Install the existing catalog migration in the disposable schema, not
	// a rewritten fake catalog. Use one connection for its explicit BEGIN.
	catalog, err := os.ReadFile("../../migrations/0011_admission_catalog.sql")
	if err != nil {
		t.Fatal(err)
	}
	conn, err := pool.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	func() {
		defer conn.Release()
		if _, err := conn.Exec(ctx, "SET search_path="+s); err != nil {
			t.Fatal(err)
		}
		defer func() {
			_, _ = conn.Exec(context.Background(), "RESET search_path")
		}()
		if _, err := conn.Exec(ctx, string(catalog)); err != nil {
			_, _ = conn.Exec(context.Background(), "ROLLBACK")
			t.Fatal(err)
		}
	}()
	ddl, err := os.ReadFile("testdata/reviewer_grants_candidate.sql")
	if err != nil {
		t.Fatal(err)
	}
	exec(string(ddl))
	for _, stmt := range []string{
		"INSERT INTO __SCHEMA__.admission_tenants VALUES ('tenant-a',true),('tenant-b',true)",
		"INSERT INTO __SCHEMA__.admission_projects VALUES ('tenant-a','project-1',true,'policy-1')",
		"INSERT INTO __SCHEMA__.admission_principals VALUES ('tenant-a','https://id.example','alice','principal-1','reviewer-1',true)",
		"INSERT INTO __SCHEMA__.admission_memberships VALUES ('tenant-a','project-1','principal-1','client-1','RUNNER',true)",
	} {
		exec(stmt)
	}
	var guardCalls, failAt int
	var backendPID int32
	guard := func(ctx context.Context, tx pgx.Tx) error {
		var pid int32
		var readOnly string
		if err := tx.QueryRow(ctx, "SELECT pg_backend_pid(), current_setting('transaction_read_only')").Scan(&pid, &readOnly); err != nil {
			return err
		}
		if readOnly != "on" || (guardCalls%2 == 1 && pid != backendPID) {
			return errors.New("guard not bound to the same readonly backend")
		}
		backendPID = pid
		guardCalls++
		if guardCalls == failAt {
			return errors.New("injected role drift")
		}
		return nil
	}
	if _, err := NewPostgresReviewerReader(pool, schema, nil); err == nil {
		t.Fatal("missing transaction guard accepted")
	}
	reader, err := NewPostgresReviewerReader(pool, schema, guard)
	if err != nil {
		t.Fatal(err)
	}
	q := GuardReviewerPermissionRequest{
		SchemaVersion: GuardReviewerPermissionSchema,
		ActorID:       "reviewer-1",
		OperationID:   "11111111-1111-4111-8111-111111111111",
		ActionHash:    strings.Repeat("a", 64),
		Permission:    "approval.decide",
		Challenge:     strings.Repeat("b", 32),
	}
	check := func(tenant string, request GuardReviewerPermissionRequest, want error) {
		t.Helper()
		if err := reader.VerifyReviewerPermission(ctx, tenant, request); !errors.Is(err, want) {
			t.Fatalf("permission=%v want=%v", err, want)
		}
	}
	check("tenant-a", q, ErrReviewerPermissionDenied)
	_, err = pool.Exec(ctx, "INSERT INTO "+s+".admission_reviewer_grants VALUES ($1,$2,$3,$4,$5::uuid,$6,$7,$8,clock_timestamp()+interval '5 minutes',NULL)",
		"tenant-a", "project-1", "principal-1", "client-1", q.OperationID, q.ActionHash, q.Permission, "policy-1")
	if err != nil {
		t.Fatal(err)
	}
	check("tenant-a", q, nil)
	// Fail the postflight check after a positive SQL result. No allow may
	// escape, and a subsequent clean transaction must recover.
	failAt = guardCalls + 2
	check("tenant-a", q, ErrReviewerPermissionUnavailable)
	failAt = 0
	check("tenant-a", q, nil)
	check("tenant-b", q, ErrReviewerPermissionDenied)
	other := q
	other.ActorID = "alice" // external identity is not the internal subject
	check("tenant-a", other, ErrReviewerPermissionDenied)
	other = q
	other.OperationID = "11111111-1111-4111-8111-111111111112"
	check("tenant-a", other, ErrReviewerPermissionDenied)
	other = q
	other.ActionHash = strings.Repeat("c", 64)
	check("tenant-a", other, ErrReviewerPermissionDenied)
	other = q
	other.Permission = "approval.revoke"
	check("tenant-a", other, ErrReviewerPermissionDenied)
	for _, tc := range []struct {
		name, change, restore string
	}{
		{"disabled reviewer", "UPDATE __SCHEMA__.admission_principals SET enabled=false", "UPDATE __SCHEMA__.admission_principals SET enabled=true"},
		{"disabled membership", "UPDATE __SCHEMA__.admission_memberships SET enabled=false", "UPDATE __SCHEMA__.admission_memberships SET enabled=true"},
		{"disabled project", "UPDATE __SCHEMA__.admission_projects SET enabled=false", "UPDATE __SCHEMA__.admission_projects SET enabled=true"},
		{"disabled tenant", "UPDATE __SCHEMA__.admission_tenants SET enabled=false", "UPDATE __SCHEMA__.admission_tenants SET enabled=true"},
		{"policy drift", "UPDATE __SCHEMA__.admission_projects SET policy_revision='policy-2'", "UPDATE __SCHEMA__.admission_projects SET policy_revision='policy-1'"},
		{"revoked grant", "UPDATE __SCHEMA__.admission_reviewer_grants SET revoked_at=clock_timestamp()", "UPDATE __SCHEMA__.admission_reviewer_grants SET revoked_at=NULL"},
		{"expired grant", "UPDATE __SCHEMA__.admission_reviewer_grants SET expires_at=clock_timestamp()-interval '1 second'", "UPDATE __SCHEMA__.admission_reviewer_grants SET expires_at=clock_timestamp()+interval '5 minutes'"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			exec(tc.change)
			check("tenant-a", q, ErrReviewerPermissionDenied)
			exec(tc.restore)
			check("tenant-a", q, nil)
		})
	}
	exec("DROP TABLE __SCHEMA__.admission_reviewer_grants")
	check("tenant-a", q, ErrReviewerPermissionUnavailable)
}
