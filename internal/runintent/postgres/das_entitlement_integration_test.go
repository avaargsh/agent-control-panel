package postgres

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"
)

func TestDASEntitlementMigration(t *testing.T) {
	ctx := context.Background()
	t.Run("v16_upgrade_and_reapply", func(t *testing.T) {
		_, pool := testRepository(t)
		for _, stmt := range []string{
			"DROP TABLE das_entitlement_revocations",
			"DROP TABLE das_entitlements",
			"DROP FUNCTION reject_das_entitlement_mutation()",
			"DELETE FROM schema_migrations WHERE version=21",
		} {
			if _, err := pool.Exec(ctx, stmt); err != nil {
				t.Fatal(err)
			}
		}
		var oldChecksum string
		if err := pool.QueryRow(ctx, "SELECT checksum FROM schema_migrations WHERE version=16").Scan(&oldChecksum); err != nil {
			t.Fatal(err)
		}
		for range 2 {
			if err := Migrate(ctx, pool); err != nil {
				t.Fatal(err)
			}
		}
		var empty bool
		if err := pool.QueryRow(ctx, `SELECT
			(SELECT count(*)=0 FROM das_entitlements) AND
			(SELECT count(*)=0 FROM das_entitlement_revocations) AND
			(SELECT count(*)=1 FROM schema_migrations WHERE version=21 AND name='0021_das_entitlements.sql') AND
			(SELECT checksum=$1 FROM schema_migrations WHERE version=16) AND
			NOT EXISTS (SELECT 1 FROM schema_migrations WHERE version BETWEEN 17 AND 20) AND
			NOT EXISTS (SELECT 1 FROM admission_reviewer_grants)`, oldChecksum).Scan(&empty); err != nil || !empty {
			t.Fatalf("v21 changed historical migration or seeded entitlement: %v", err)
		}
	})
	for _, tc := range []struct{ name, sql string }{
		{"weakened_validity", "ALTER TABLE das_entitlements DROP CONSTRAINT das_entitlements_check"},
		{"disabled_revocation_trigger", "ALTER TABLE das_entitlement_revocations DISABLE TRIGGER das_entitlement_revocations_no_update_delete"},
		{"unforced_rls", "ALTER TABLE das_entitlements NO FORCE ROW LEVEL SECURITY"},
		{"public_column_grant", "GRANT SELECT(subscription_id) ON das_entitlements TO PUBLIC"},
		{"changed_policy", "ALTER POLICY das_entitlements_tenant ON das_entitlements USING (true)"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, pool := testRepository(t)
			if _, err := pool.Exec(ctx, tc.sql); err != nil {
				t.Fatal(err)
			}
			if err := Migrate(ctx, pool); !errors.Is(err, ErrSchemaDrift) {
				t.Fatalf("unsafe drift accepted: %v", err)
			}
		})
	}
	t.Log("DAS_ENTITLEMENT_MIGRATION_PASS: empty_v16_upgrade durable_ledger weakened_schema_denied")
}

func TestDASEntitlementRestrictedReader(t *testing.T) {
	_, pool := testRepository(t)
	ctx := context.Background()
	exec := func(q string) {
		t.Helper()
		if _, err := pool.Exec(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	exec("INSERT INTO admission_tenants VALUES ('tenant-a',true),('tenant-b',true)")
	exec("INSERT INTO admission_principals VALUES ('tenant-a','https://id.test','alice','principal-a','subject-a',true),('tenant-b','https://id.test','alice','principal-a','subject-a',true)")
	exec("INSERT INTO das_entitlements VALUES ('tenant-a','sub-1','principal-a','package-1','policy-1',clock_timestamp()-interval '1 hour',clock_timestamp()+interval '1 hour'),('tenant-b','sub-1','principal-a','package-1','policy-1',clock_timestamp()-interval '1 hour',clock_timestamp()+interval '1 hour')")
	exec("INSERT INTO das_entitlement_revocations(tenant_id,subscription_id) VALUES ('tenant-b','sub-1')")
	var schema string
	if err := pool.QueryRow(ctx, "SELECT current_schema()").Scan(&schema); err != nil {
		t.Fatal(err)
	}
	role := fmt.Sprintf("das_reader_%d", time.Now().UnixNano())
	exec("CREATE ROLE " + role + " NOLOGIN")
	t.Cleanup(func() {
		_, _ = pool.Exec(context.Background(), "DROP OWNED BY "+role)
		_, _ = pool.Exec(context.Background(), "DROP ROLE "+role)
	})
	exec("GRANT USAGE ON SCHEMA " + schema + " TO " + role)
	exec("GRANT SELECT ON " + schema + ".das_entitlements," + schema + ".das_entitlement_revocations TO " + role)
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	if _, err := tx.Exec(ctx, "SET LOCAL ROLE "+role); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, "SELECT set_config('app.tenant_id','tenant-a',true)"); err != nil {
		t.Fatal(err)
	}
	var grants, revokes int
	if err := tx.QueryRow(ctx, "SELECT (SELECT count(*) FROM das_entitlements),(SELECT count(*) FROM das_entitlement_revocations)").Scan(&grants, &revokes); err != nil || grants != 1 || revokes != 0 {
		t.Fatalf("restricted reader saw foreign data: %d/%d %v", grants, revokes, err)
	}
	if _, err := tx.Exec(ctx, "SELECT set_config('app.tenant_id','tenant-b',true)"); err != nil {
		t.Fatal(err)
	}
	if err := tx.QueryRow(ctx, "SELECT (SELECT count(*) FROM das_entitlements),(SELECT count(*) FROM das_entitlement_revocations)").Scan(&grants, &revokes); err != nil || grants != 1 || revokes != 1 {
		t.Fatalf("restricted scope did not expose own revocation: %d/%d %v", grants, revokes, err)
	}
	// A trusted service sets tenant scope; RLS does not authenticate the GUC.
	// No privilege to append even within this reader's tenant.
	var writerACL bool
	if err := tx.QueryRow(ctx, `SELECT
		has_table_privilege('das_entitlements','INSERT,UPDATE,DELETE,TRUNCATE') OR
		has_table_privilege('das_entitlement_revocations','INSERT,UPDATE,DELETE,TRUNCATE') OR
		has_any_column_privilege('das_entitlements','INSERT,UPDATE') OR
		has_any_column_privilege('das_entitlement_revocations','INSERT,UPDATE')`).Scan(&writerACL); err != nil || writerACL {
		t.Fatalf("reader has writer ACL: %v", err)
	}
	if _, err := tx.Exec(ctx, "INSERT INTO das_entitlement_revocations(tenant_id,subscription_id) VALUES ('tenant-a','sub-1')"); err == nil {
		t.Fatal("read-only principal appended revocation")
	}
	t.Log("DAS_ENTITLEMENT_RESTRICTED_READER_PASS: tenant_scope read_only no_cross_tenant")
}
