package postgres

import (
	"context"
	"errors"
	"testing"
)

func TestReviewerPolicyV16LegacyGoalReplay(t *testing.T) {
	_, pool := testRepository(t)
	ctx := context.Background()
	exec := func(stmt string) {
		t.Helper()
		if _, err := pool.Exec(ctx, stmt); err != nil {
			t.Fatal(err)
		}
	}
	exec("CREATE ROLE acp_goal_dev LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS")
	defer func() {
		if _, err := pool.Exec(ctx, "DROP OWNED BY acp_goal_dev"); err != nil {
			t.Error(err)
		}
		if _, err := pool.Exec(ctx, "DROP ROLE acp_goal_dev"); err != nil {
			t.Error(err)
		}
	}()
	for _, table := range []string{"admission_tenants", "admission_projects", "admission_principals", "admission_memberships", "admission_releases", "admission_sessions"} {
		exec("ALTER TABLE " + table + " ENABLE ROW LEVEL SECURITY")
		exec("GRANT SELECT, UPDATE(enabled) ON " + table + " TO acp_goal_dev")
		exec("CREATE POLICY preview_goal_catalog_read ON " + table + " FOR SELECT TO acp_goal_dev USING (true)")
		exec("CREATE POLICY preview_goal_catalog_lock ON " + table + " FOR UPDATE TO acp_goal_dev USING (true) WITH CHECK (false)")
		exec("CREATE POLICY preview_goal_catalog_no_write ON " + table + " AS RESTRICTIVE FOR UPDATE TO acp_goal_dev USING (true) WITH CHECK (false)")
	}
	if err := Migrate(ctx, pool); err != nil {
		t.Fatalf("exact legacy Goal catalog rejected: %v", err)
	}
	for _, probe := range []struct {
		mutate, restore string
	}{
		{"DROP POLICY preview_goal_catalog_no_write ON admission_tenants", "CREATE POLICY preview_goal_catalog_no_write ON admission_tenants AS RESTRICTIVE FOR UPDATE TO acp_goal_dev USING (true) WITH CHECK (false)"},
		{"GRANT SELECT ON admission_reviewer_grants TO acp_goal_dev", "REVOKE SELECT ON admission_reviewer_grants FROM acp_goal_dev"},
		{"CREATE POLICY rogue ON admission_projects FOR SELECT TO acp_goal_dev USING (true)", "DROP POLICY rogue ON admission_projects"},
		{"GRANT TRUNCATE ON admission_projects TO acp_goal_dev", "REVOKE TRUNCATE ON admission_projects FROM acp_goal_dev"},
	} {
		exec(probe.mutate)
		if err := Migrate(ctx, pool); !errors.Is(err, ErrSchemaDrift) {
			t.Errorf("legacy policy drift accepted: %s: %v", probe.mutate, err)
		}
		exec(probe.restore)
	}
	if err := Migrate(ctx, pool); err != nil {
		t.Fatalf("restored legacy profile rejected: %v", err)
	}
}
