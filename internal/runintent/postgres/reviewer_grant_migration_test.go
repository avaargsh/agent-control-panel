package postgres

import (
	"context"
	"errors"
	"testing"
)

func TestReviewerGrantV15ForwardMigration(t *testing.T) {
	_, pool := testRepository(t)
	ctx := context.Background()
	// Reconstruct a v14 schema from a disposable migrated database; preserve
	// all earlier migration history. This is not a historical binary test.
	var oldChecksum string
	if err := pool.QueryRow(ctx, "SELECT checksum FROM schema_migrations WHERE version=14").Scan(&oldChecksum); err != nil {
		t.Fatal(err)
	}
	for _, stmt := range []string{
		"DROP TABLE das_entitlement_revocations",
		"DROP TABLE das_entitlements",
		"DROP FUNCTION reject_das_entitlement_mutation()",
		"DELETE FROM schema_migrations WHERE version=21",
		"DROP TABLE admission_reviewer_grants",
		"DROP FUNCTION guard_reviewer_grant_mutation()",
		"DELETE FROM schema_migrations WHERE version=16",
		"DELETE FROM schema_migrations WHERE version=15",
	} {
		if _, err := pool.Exec(ctx, stmt); err != nil {
			t.Fatal(err)
		}
	}
	if err := Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	if err := Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	var version, grants int
	var checksum string
	if err := pool.QueryRow(ctx, "SELECT (SELECT count(*) FROM schema_migrations),(SELECT count(*) FROM admission_reviewer_grants),(SELECT checksum FROM schema_migrations WHERE version=14)").Scan(&version, &grants, &checksum); err != nil || version != 17 || grants != 0 || checksum != oldChecksum {
		t.Fatalf("v15 history or empty authority: %d %d %v", version, grants, err)
	}
}

func TestReviewerGrantV15RejectsDrift(t *testing.T) {
	for _, tc := range []struct {
		name, stmt string
	}{
		{"unlogged", "ALTER TABLE admission_reviewer_grants SET UNLOGGED"},
		{"missing primary key", "ALTER TABLE admission_reviewer_grants DROP CONSTRAINT admission_reviewer_grants_pkey"},
		{"weakened permission", "ALTER TABLE admission_reviewer_grants DROP CONSTRAINT admission_reviewer_grants_permission_check"},
		{"public select", "GRANT SELECT ON admission_reviewer_grants TO PUBLIC"},
		{"public column", "GRANT UPDATE(revoked_at) ON admission_reviewer_grants TO PUBLIC"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, pool := testRepository(t)
			ctx := context.Background()
			if _, err := pool.Exec(ctx, tc.stmt); err != nil {
				t.Fatal(err)
			}
			if err := Migrate(ctx, pool); !errors.Is(err, ErrSchemaDrift) {
				t.Fatalf("reviewer grant drift accepted: %v", err)
			}
		})
	}
}
