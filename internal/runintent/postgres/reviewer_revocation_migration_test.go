package postgres

import (
	"context"
	"errors"
	"testing"
)

func TestReviewerRevocationV16RejectsCatalogDrift(t *testing.T) {
	for _, stmt := range []string{
		"ALTER TABLE admission_reviewer_grants DISABLE TRIGGER reviewer_grant_row_guard",
		"ALTER TABLE admission_reviewer_grants ENABLE TRIGGER reviewer_grant_row_guard",
		"DROP TRIGGER reviewer_grant_truncate_guard ON admission_reviewer_grants",
		"GRANT EXECUTE ON FUNCTION guard_reviewer_grant_mutation() TO PUBLIC",
		"CREATE OR REPLACE FUNCTION guard_reviewer_grant_mutation() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS 'BEGIN RETURN NEW; END;'",
	} {
		t.Run(stmt, func(t *testing.T) {
			_, pool := testRepository(t)
			ctx := context.Background()
			if _, err := pool.Exec(ctx, stmt); err != nil {
				t.Fatal(err)
			}
			if err := Migrate(ctx, pool); !errors.Is(err, ErrSchemaDrift) {
				t.Fatalf("terminal grant catalog drift accepted: %v", err)
			}
		})
	}
}
