package main

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/avaargsh/agent-control-panel/internal/admission"
	runpg "github.com/avaargsh/agent-control-panel/internal/runintent/postgres"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// The unscoped RED test is retained in #198. This candidate exercises
// the same isolation assertions against the explicit policy installer.
func TestReviewerWriterTenantRLSPrototype(t *testing.T) {
	testReviewerWriterTenantIsolation(t, true)
}

func testReviewerWriterTenantIsolation(t *testing.T, scoped bool) {
	dsn := os.Getenv("PGTEST_DSN")
	if dsn == "" {
		t.Skip("PGTEST_DSN is not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	admin, database := isolatedAuthorityRoleTestDatabase(t, ctx, dsn)
	defer admin.Close(context.Background())
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	schema, role := "reviewer_isolation_"+suffix, "reviewer_tenant_a_"+suffix
	exec := func(q string) {
		t.Helper()
		if _, err := admin.Exec(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	exec("CREATE SCHEMA " + schema)
	defer admin.Exec(context.Background(), "DROP SCHEMA "+schema+" CASCADE")
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	cfg.ConnConfig.Database = database
	cfg.ConnConfig.RuntimeParams["search_path"] = schema
	owner, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close()
	if err := runpg.Migrate(ctx, owner); err != nil {
		t.Fatal(err)
	}
	for _, tenant := range []string{"tenant-a", "tenant-b"} {
		for _, stmt := range []string{
			"INSERT INTO admission_tenants VALUES ($1,true)",
			"INSERT INTO admission_projects VALUES ($1,'project','true','policy')",
			"INSERT INTO admission_principals VALUES ($1,'https://id.example','alice','principal','reviewer',true)",
			"INSERT INTO admission_memberships VALUES ($1,'project','principal','client','RUNNER',true)",
			"INSERT INTO admission_reviewer_grants VALUES ($1,'project','principal','client','11111111-1111-4111-8111-111111111111',repeat('a',64),'approval.decide','policy',clock_timestamp()+interval '5 minutes',NULL)",
		} {
			if _, err := owner.Exec(ctx, stmt, tenant); err != nil {
				t.Fatal(err)
			}
		}
	}
	secret := make([]byte, 24)
	if _, err := rand.Read(secret); err != nil {
		t.Fatal(err)
	}
	password := fmt.Sprintf("%x", secret)
	exec("CREATE ROLE " + role + " LOGIN PASSWORD '" + password + "'")
	defer func() {
		_, _ = admin.Exec(context.Background(), "DROP OWNED BY "+role)
		if _, err := admin.Exec(context.Background(), "DROP ROLE "+role); err != nil {
			t.Error(err)
		}
	}()
	exec("GRANT USAGE ON SCHEMA " + schema + " TO " + role)
	tables := []string{
		"admission_tenants", "admission_projects", "admission_principals",
		"admission_memberships", "admission_reviewer_grants",
	}
	exec("GRANT SELECT ON " + schema + "." + strings.Join(tables, ", "+schema+".") + " TO " + role)
	exec("GRANT INSERT ON " + schema + ".admission_reviewer_grants TO " + role)
	exec("GRANT UPDATE(revoked_at) ON " + schema + ".admission_reviewer_grants TO " + role)
	writerConfig := cfg.Copy()
	writerConfig.ConnConfig.User, writerConfig.ConnConfig.Password = role, password
	writer, err := pgxpool.NewWithConfig(ctx, writerConfig)
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Close()
	if scoped {
		var oid, legacyOID uint32
		if err := owner.QueryRow(ctx, "SELECT oid FROM pg_catalog.pg_roles WHERE rolname=$1", role).Scan(&oid); err != nil {
			t.Fatal(err)
		}
		legacy := "reviewer_legacy_" + suffix
		exec("CREATE ROLE " + legacy + " LOGIN PASSWORD '" + password + "'")
		defer func() {
			_, _ = admin.Exec(context.Background(), "DROP OWNED BY "+legacy)
			if _, err := admin.Exec(context.Background(), "DROP ROLE "+legacy); err != nil {
				t.Error(err)
			}
		}()
		exec("GRANT USAGE ON SCHEMA " + schema + " TO " + legacy)
		for _, table := range tables[:4] {
			exec("GRANT SELECT ON " + schema + "." + table + " TO " + legacy)
		}
		if err := owner.QueryRow(ctx, "SELECT oid FROM pg_catalog.pg_roles WHERE rolname=$1", legacy).Scan(&legacyOID); err != nil {
			t.Fatal(err)
		}
		bindings := []runpg.ReviewerTenantPolicyBinding{
			{Login: role, RoleOID: oid, Tenant: "tenant-a", Writer: true},
			{Login: legacy, RoleOID: legacyOID, Tenant: "tenant-b", CatalogOnly: true},
		}
		for _, probe := range []struct {
			name    string
			prepare string
			stale   bool
		}{
			{"stale role OID", "", true},
			{"unexpected PUBLIC ACL", "GRANT SELECT ON admission_tenants TO PUBLIC", false},
			{"catalog-only grant ACL", "GRANT SELECT ON admission_reviewer_grants TO " + legacy, false},
			{"existing policy", "CREATE POLICY unexpected ON admission_tenants USING (true)", false},
			{"writer catalog truncate", "GRANT TRUNCATE ON admission_tenants TO " + role, false},
			{"writer grant truncate", "GRANT TRUNCATE ON admission_reviewer_grants TO " + role, false},
			{"writer catalog update", "GRANT UPDATE(enabled) ON admission_projects TO " + role, false},
			{"writer immutable column update", "GRANT UPDATE(action_hash) ON admission_reviewer_grants TO " + role, false},
			{"writer grant delegation", "GRANT INSERT ON admission_reviewer_grants TO " + role + " WITH GRANT OPTION", false},
			{"catalog reader write", "GRANT INSERT ON admission_tenants TO " + legacy, false},
		} {
			t.Run(probe.name, func(t *testing.T) {
				probeTx, err := owner.Begin(ctx)
				if err != nil {
					t.Fatal(err)
				}
				defer probeTx.Rollback(context.Background())
				if probe.prepare != "" {
					if _, err := probeTx.Exec(ctx, probe.prepare); err != nil {
						t.Fatal(err)
					}
				}
				candidate := append([]runpg.ReviewerTenantPolicyBinding(nil), bindings...)
				if probe.stale {
					candidate[0].RoleOID++
				}
				if err := runpg.InstallReviewerTenantPolicyCandidate(ctx, probeTx, schema, candidate); err == nil {
					t.Fatal("unsafe policy installation accepted")
				}
			})
		}
		var historyBefore, historyAfter string
		const historySQL = "SELECT string_agg(version::text || ':' || checksum, ',' ORDER BY version) FROM schema_migrations WHERE version<=16 OR version=21"
		if err := owner.QueryRow(ctx, historySQL).Scan(&historyBefore); err != nil {
			t.Fatal(err)
		}
		// A failed activation must leave neither a marker nor an enabled policy.
		exec("GRANT TRUNCATE ON " + schema + ".admission_tenants TO " + role)
		if err := runpg.MigrateWithReviewerTenantPolicies(ctx, owner, schema, bindings); err == nil {
			t.Fatal("activation accepted excessive Writer ACL")
		}
		exec("REVOKE TRUNCATE ON " + schema + ".admission_tenants FROM " + role)
		var clean bool
		if err := owner.QueryRow(ctx, `
			SELECT to_regclass('reviewer_tenant_policy_activation') IS NULL
			  AND NOT EXISTS (SELECT 1 FROM schema_migrations WHERE version=17)
			  AND NOT EXISTS (
			    SELECT 1 FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
			    WHERE n.nspname=current_schema()
			      AND c.relname IN ('admission_tenants','admission_projects','admission_principals','admission_memberships','admission_reviewer_grants')
			      AND (c.relrowsecurity OR EXISTS (SELECT 1 FROM pg_catalog.pg_policy p WHERE p.polrelid=c.oid))
			  )
		`).Scan(&clean); err != nil || !clean {
			t.Fatalf("failed activation left persistent partial state: %v", err)
		}
		if err := runpg.Migrate(ctx, owner); err != nil {
			t.Fatalf("v16 replay after failed activation: %v", err)
		}
		// Existing manually installed policies must not be adopted by either
		// migration path, even when they happen to use a valid LOGIN.
		exec("CREATE POLICY unversioned_test ON " + schema + ".admission_tenants FOR SELECT TO " + role + " USING (true)")
		if err := runpg.Migrate(ctx, owner); !errors.Is(err, runpg.ErrSchemaDrift) {
			t.Fatalf("unversioned policy accepted by ordinary migration: %v", err)
		}
		if err := runpg.MigrateWithReviewerTenantPolicies(ctx, owner, schema, bindings); !errors.Is(err, runpg.ErrSchemaDrift) {
			t.Fatalf("unversioned policy adopted by v17: %v", err)
		}
		exec("DROP POLICY unversioned_test ON " + schema + ".admission_tenants")
		if err := runpg.MigrateWithReviewerTenantPolicies(ctx, owner, schema, bindings); err != nil {
			t.Fatalf("activate v17: %v", err)
		}
		if err := owner.QueryRow(ctx, historySQL).Scan(&historyAfter); err != nil || historyBefore != historyAfter {
			t.Fatalf("v1-v16 migration history changed: %v", err)
		}
		var versions int
		if err := owner.QueryRow(ctx, "SELECT count(*) FROM schema_migrations").Scan(&versions); err != nil || versions != 18 {
			t.Fatalf("expected 18 migrations (17 plus DAS): %d %v", versions, err)
		}
		// Reordering a trusted binding set is semantically equivalent.
		if err := runpg.MigrateWithReviewerTenantPolicies(ctx, owner, schema, []runpg.ReviewerTenantPolicyBinding{bindings[1], bindings[0]}); err != nil {
			t.Fatalf("v17 replay failed: %v", err)
		}
		if err := runpg.Migrate(ctx, owner); err == nil {
			t.Fatal("activated v17 accepted without explicit trusted bindings")
		}
		mismatch := append([]runpg.ReviewerTenantPolicyBinding(nil), bindings...)
		mismatch[0].Tenant = "tenant-b"
		if err := runpg.MigrateWithReviewerTenantPolicies(ctx, owner, schema, mismatch); err == nil {
			t.Fatal("changed trusted bindings accepted")
		}
		if err := runpg.MigrateWithReviewerTenantPolicies(ctx, owner, "other_schema", bindings); err == nil {
			t.Fatal("wrong activation schema accepted")
		}
		if err := runpg.MigrateWithReviewerTenantPolicies(ctx, owner, schema, bindings); err != nil {
			t.Fatalf("legitimate binding replay after denial failed: %v", err)
		}
		defer func() {
			for _, table := range tables {
				for _, roleOID := range []uint32{oid, legacyOID} {
					for _, verb := range []string{"select", "insert", "update"} {
						exec(fmt.Sprintf("DROP POLICY IF EXISTS reviewer_tenant_%d_%s ON %s.%s", roleOID, verb, schema, table))
					}
				}
			}
		}()
		// Exercise the entire migration runner, not merely the helper.
		// Commit each mutation before replay and restore it afterwards.
		var activationDigest, versionChecksum string
		if err := owner.QueryRow(ctx, "SELECT binding_sha256 FROM reviewer_tenant_policy_activation").Scan(&activationDigest); err != nil {
			t.Fatal(err)
		}
		if err := owner.QueryRow(ctx, "SELECT checksum FROM schema_migrations WHERE version=17").Scan(&versionChecksum); err != nil {
			t.Fatal(err)
		}
		for _, probe := range []struct {
			name    string
			mutate  string
			restore string
		}{
			{"binding digest", "UPDATE reviewer_tenant_policy_activation SET binding_sha256=repeat('f',64)", "UPDATE reviewer_tenant_policy_activation SET binding_sha256='" + activationDigest + "'"},
			{"marker ACL", "GRANT SELECT ON reviewer_tenant_policy_activation TO " + role, "REVOKE SELECT ON reviewer_tenant_policy_activation FROM " + role},
			{"marker column ACL", "GRANT UPDATE(binding_sha256) ON reviewer_tenant_policy_activation TO " + role, "REVOKE UPDATE(binding_sha256) ON reviewer_tenant_policy_activation FROM " + role},
			{"migration checksum", "UPDATE schema_migrations SET checksum=repeat('f',64) WHERE version=17", "UPDATE schema_migrations SET checksum='" + versionChecksum + "' WHERE version=17"},
			{"policy disabled", "ALTER TABLE admission_tenants DISABLE ROW LEVEL SECURITY", "ALTER TABLE admission_tenants ENABLE ROW LEVEL SECURITY"},
		} {
			t.Run("migration_"+probe.name, func(t *testing.T) {
				if _, err := owner.Exec(ctx, probe.mutate); err != nil {
					t.Fatal(err)
				}
				defer func() {
					if _, err := owner.Exec(ctx, probe.restore); err != nil {
						t.Errorf("restore migration drift fixture: %v", err)
					}
				}()
				if err := runpg.MigrateWithReviewerTenantPolicies(ctx, owner, schema, bindings); !errors.Is(err, runpg.ErrSchemaDrift) {
					t.Fatalf("migration accepted drift or failed for unrelated reason: %v", err)
				}
			})
			if err := runpg.MigrateWithReviewerTenantPolicies(ctx, owner, schema, bindings); err != nil {
				t.Fatalf("migration replay after restore: %v", err)
			}
		}
		// Re-attestation must compare the installed policy semantics and the
		// exact operator binding, rather than accepting RLS enabled alone.
		for _, probe := range []struct {
			name    string
			prepare string
		}{
			{"disabled RLS", "ALTER TABLE admission_tenants DISABLE ROW LEVEL SECURITY"},
			{"extra permissive policy", "CREATE POLICY unexpected ON admission_tenants FOR SELECT TO " + role + " USING (true)"},
			{"altered policy predicate", fmt.Sprintf("ALTER POLICY reviewer_tenant_%d_select ON admission_projects USING (true)", oid)},
			{"altered write check", fmt.Sprintf("ALTER POLICY reviewer_tenant_%d_insert ON admission_reviewer_grants WITH CHECK (true)", oid)},
			{"missing select policy", fmt.Sprintf("DROP POLICY reviewer_tenant_%d_select ON admission_memberships", oid)},
			{"extra writer privilege", "GRANT TRUNCATE ON admission_tenants TO " + role},
			{"role membership drift", "GRANT " + legacy + " TO " + role},
			{"role OID/name drift", "ALTER ROLE " + role + " RENAME TO " + role + "_renamed"},
		} {
			t.Run("attestation_"+probe.name, func(t *testing.T) {
				probeTx, err := owner.Begin(ctx)
				if err != nil {
					t.Fatal(err)
				}
				defer probeTx.Rollback(context.Background())
				if _, err := probeTx.Exec(ctx, probe.prepare); err != nil {
					t.Fatal(err)
				}
				if err := runpg.VerifyReviewerTenantPolicyCandidate(ctx, probeTx, schema, bindings); err == nil {
					t.Fatal("drifted tenant policy accepted")
				}
			})
		}
		readTx, err := owner.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer readTx.Rollback(context.Background())
		if err := runpg.VerifyReviewerTenantPolicyCandidate(ctx, readTx, schema, bindings); err != nil {
			t.Fatalf("restored policy rejected: %v", err)
		}
		if err := readTx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
		t.Run("lock_only_profile_candidate", func(t *testing.T) {
			// The activated v17 profile deliberately has SELECT-only
			// catalog ACLs. Do not silently widen its production contract.
			// This disposable trial is reverted before the remaining tests.
			lockSQL := "SELECT t.tenant_id FROM admission_tenants t JOIN admission_projects p ON p.tenant_id=t.tenant_id JOIN admission_principals i ON i.tenant_id=t.tenant_id JOIN admission_memberships m ON m.tenant_id=i.tenant_id AND m.principal_id=i.principal_id AND m.project_id=p.project_id WHERE t.tenant_id=$1 FOR SHARE OF t,p,i,m"
			locked := func(tenant string) (string, error) {
				tx, err := writer.Begin(ctx)
				if err != nil {
					return "", err
				}
				defer tx.Rollback(context.Background())
				var got string
				err = tx.QueryRow(ctx, lockSQL, tenant).Scan(&got)
				return got, err
			}
			var pgErr *pgconn.PgError
			if _, err := locked("tenant-a"); !errors.As(err, &pgErr) || pgErr.Code != "42501" {
				t.Fatalf("SELECT-only role did not reject row locking: %v", err)
			}
			upgrade, err := owner.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer upgrade.Rollback(context.Background())
			if err := runpg.InstallReviewerCatalogLockCandidate(ctx, upgrade, schema, bindings); err != nil {
				t.Fatal(err)
			}
			if err := upgrade.Commit(ctx); err != nil {
				t.Fatal(err)
			}
			for _, table := range tables[:4] {
				relation := schema + "." + table
				defer func() {
					exec(fmt.Sprintf("DROP POLICY reviewer_tenant_%d_catalog_no_write ON %s", oid, relation))
					exec(fmt.Sprintf("DROP POLICY reviewer_tenant_%d_catalog_lock ON %s", oid, relation))
					exec("REVOKE UPDATE(enabled) ON " + relation + " FROM " + role)
				}()
			}
			verify := func() {
				t.Helper()
				check, err := owner.Begin(ctx)
				if err != nil {
					t.Fatal(err)
				}
				defer check.Rollback(context.Background())
				if err := runpg.VerifyReviewerCatalogLockCandidate(ctx, check, schema, bindings); err != nil {
					t.Fatal(err)
				}
			}
			verify()
			if err := runpg.MigrateWithReviewerTenantPolicies(ctx, owner, schema, bindings); !errors.Is(err, runpg.ErrSchemaDrift) {
				t.Fatalf("ordinary v17 replay adopted unversioned lock profile: %v", err)
			}
			for _, probe := range []struct {
				name, sql string
			}{
				{"missing restrictive policy", fmt.Sprintf("DROP POLICY reviewer_tenant_%d_catalog_no_write ON admission_tenants", oid)},
				{"weakened restrictive check", fmt.Sprintf("ALTER POLICY reviewer_tenant_%d_catalog_no_write ON admission_projects WITH CHECK (true)", oid)},
				{"extra column ACL", "GRANT UPDATE(policy_revision) ON admission_projects TO " + role},
				{"missing lock ACL", "REVOKE UPDATE(enabled) ON admission_principals FROM " + role},
				{"reader widened", "GRANT UPDATE(enabled) ON admission_memberships TO " + legacy},
			} {
				t.Run("lock_attestation_"+probe.name, func(t *testing.T) {
					check, err := owner.Begin(ctx)
					if err != nil {
						t.Fatal(err)
					}
					defer check.Rollback(context.Background())
					if _, err := check.Exec(ctx, probe.sql); err != nil {
						t.Fatal(err)
					}
					if err := runpg.VerifyReviewerCatalogLockCandidate(ctx, check, schema, bindings); err == nil {
						t.Fatal("drifted lock profile accepted")
					}
				})
			}
			verify()
			if got, err := locked("tenant-a"); err != nil || got != "tenant-a" {
				t.Fatalf("lock-only role could not lock its own catalog: %q %v", got, err)
			}
			if _, err := locked("tenant-b"); !errors.Is(err, pgx.ErrNoRows) {
				t.Fatalf("foreign catalog row visible to lock-only role: %v", err)
			}
			for _, table := range tables[:4] {
				if _, err := writer.Exec(ctx, "UPDATE "+table+" SET enabled=false WHERE tenant_id='tenant-a'"); !errors.As(err, &pgErr) || pgErr.Code != "42501" {
					t.Fatalf("catalog mutation not rejected: %s: %v", table, err)
				}
				tag, err := writer.Exec(ctx, "UPDATE "+table+" SET enabled=false WHERE tenant_id='tenant-b'")
				if err != nil || tag.RowsAffected() != 0 {
					t.Fatalf("foreign update escaped RLS: %s: %v", table, err)
				}
				var enabled, total int
				if err := owner.QueryRow(ctx, "SELECT count(*) FILTER (WHERE enabled), count(*) FROM "+table).Scan(&enabled, &total); err != nil || enabled != 2 || total != 2 {
					t.Fatalf("catalog changed: %s: %d/%d %v", table, enabled, total, err)
				}
			}
			tx, err := writer.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.Serializable})
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback(context.Background())
			var got string
			if err := tx.QueryRow(ctx, lockSQL, "tenant-a").Scan(&got); err != nil {
				t.Fatal(err)
			}
			other, err := owner.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer other.Rollback(context.Background())
			if _, err := other.Exec(ctx, "SET LOCAL lock_timeout='200ms'"); err != nil {
				t.Fatal(err)
			}
			if _, err := other.Exec(ctx, "UPDATE admission_memberships SET enabled=false WHERE tenant_id='tenant-a'"); !errors.As(err, &pgErr) || pgErr.Code != "55P03" {
				t.Fatalf("non-owner row locks did not block catalog revocation: %v", err)
			}
			if err := other.Rollback(ctx); err != nil {
				t.Fatal(err)
			}
			if err := tx.Rollback(ctx); err != nil {
				t.Fatal(err)
			}

			// Exercise the actual authorization function, not merely the
			// lock SQL, using distinct issuer and recipient principals.
			if _, err := owner.Exec(ctx, "INSERT INTO admission_principals VALUES ('tenant-a','https://id.example','issuer','issuer-principal','issuer-subject',true)"); err != nil {
				t.Fatal(err)
			}
			defer func() {
				_, _ = owner.Exec(ctx, "DELETE FROM admission_principals WHERE tenant_id='tenant-a' AND principal_id='issuer-principal'")
			}()
			if _, err := owner.Exec(ctx, "INSERT INTO admission_memberships VALUES ('tenant-a','project','issuer-principal','issuer-client','RUNNER',true)"); err != nil {
				t.Fatal(err)
			}
			defer func() {
				_, _ = owner.Exec(ctx, "DELETE FROM admission_memberships WHERE tenant_id='tenant-a' AND principal_id='issuer-principal'")
			}()
			now := time.Now().UTC()
			id := admission.Identity{
				Issuer: "https://id.example", Subject: "issuer", ClientID: "issuer-client",
				Scope: admission.ReviewerGrantManageScope, ExpiresAt: now.Add(10 * time.Minute),
			}
			intent := admission.ReviewerGrantIntent{
				TenantID: "tenant-a", ProjectID: "project", PrincipalID: "principal",
				ClientID: "client", OperationID: "44444444-4444-4444-8444-444444444444",
				ActionHash: strings.Repeat("d", 64), Permission: "approval.decide",
				PolicyRevision: "policy", Command: "issue", ExpiresAt: now.Add(5 * time.Minute),
			}
			policy, err := admission.NewReviewerIssuerPolicy(lockOnlyIdentityFixture{id}, runpg.New(writer), now.Add(20*time.Minute), []admission.ReviewerIssuerEntry{{
				Issuer: id.Issuer, Subject: id.Subject, ClientID: id.ClientID, PrincipalID: "issuer-principal", Intent: intent,
			}})
			if err != nil {
				t.Fatal(err)
			}
			for _, probe := range []struct {
				name, mutate, restore string
			}{
				{"exact", "", ""},
				{"issuer_revoked", "UPDATE admission_principals SET enabled=false WHERE tenant_id='tenant-a' AND principal_id='issuer-principal'", "UPDATE admission_principals SET enabled=true WHERE tenant_id='tenant-a' AND principal_id='issuer-principal'"},
				{"recipient_revoked", "UPDATE admission_memberships SET enabled=false WHERE tenant_id='tenant-a' AND principal_id='principal'", "UPDATE admission_memberships SET enabled=true WHERE tenant_id='tenant-a' AND principal_id='principal'"},
				{"policy_changed", "UPDATE admission_projects SET policy_revision='changed' WHERE tenant_id='tenant-a'", "UPDATE admission_projects SET policy_revision='policy' WHERE tenant_id='tenant-a'"},
				{"tenant_disabled", "UPDATE admission_tenants SET enabled=false WHERE tenant_id='tenant-a'", "UPDATE admission_tenants SET enabled=true WHERE tenant_id='tenant-a'"},
			} {
				t.Run(probe.name, func(t *testing.T) {
					live, err := writer.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.Serializable})
					if err != nil {
						t.Fatal(err)
					}
					defer live.Rollback(context.Background())
					var snapshot string
					if err := live.QueryRow(ctx, "SELECT pg_catalog.pg_current_snapshot()::text").Scan(&snapshot); err != nil || snapshot == "" {
						t.Fatalf("establish non-owner snapshot: %v", err)
					}
					if probe.mutate != "" {
						tag, err := owner.Exec(ctx, probe.mutate)
						if err != nil || tag.RowsAffected() != 1 {
							t.Fatalf("commit independent catalog mutation: %v", err)
						}
						defer func() {
							_ = live.Rollback(context.Background())
							if _, err := owner.Exec(ctx, probe.restore); err != nil {
								t.Errorf("restore catalog: %v", err)
							}
						}()
					}
					calls := 0
					err = policy.PreflightInTransaction(ctx, live, schema, "fixture-token", intent, func(_ context.Context, actual pgx.Tx, got admission.ReviewerGrantIntent) error {
						calls++
						if actual != live || got != intent {
							t.Fatal("action preflight lost transaction or intent binding")
						}
						return nil
					})
					if probe.mutate == "" {
						if err != nil || calls != 1 {
							t.Fatalf("non-owner exact preflight failed: %v calls=%d", err, calls)
						}
					} else if (!errors.Is(err, admission.ErrPolicyDenied) && !errors.Is(err, admission.ErrPolicyUnavailable)) || calls != 0 {
						t.Fatalf("non-owner stale authorization escaped: %v calls=%d", err, calls)
					}
				})
			}
			var grantCount int
			if err := owner.QueryRow(ctx, "SELECT count(*) FROM admission_reviewer_grants WHERE operation_id=$1::uuid", intent.OperationID).Scan(&grantCount); err != nil || grantCount != 0 {
				t.Fatalf("preflight created grant state: %d %v", grantCount, err)
			}
		})
		// The test-only ACL changes are gone; v17 must still attest.
		if err := runpg.MigrateWithReviewerTenantPolicies(ctx, owner, schema, bindings); err != nil {
			t.Fatalf("original v17 policy not restored: %v", err)
		}
		t.Run("versioned_catalog_lock_activation", func(t *testing.T) {
			execOwner := func(stmt string) {
				t.Helper()
				if _, err := owner.Exec(ctx, stmt); err != nil {
					t.Fatal(err)
				}
			}
			var historyBefore, historyAfter string
			const history = "SELECT string_agg(version::text || ':' || checksum, ',' ORDER BY version) FROM schema_migrations WHERE version<=17 OR version=21"
			if err := owner.QueryRow(ctx, history).Scan(&historyBefore); err != nil {
				t.Fatal(err)
			}
			execOwner("GRANT TRUNCATE ON " + schema + ".admission_tenants TO " + role)
			if err := runpg.MigrateWithReviewerCatalogLocks(ctx, owner, schema, bindings); err == nil {
				t.Fatal("unsafe v18 activation accepted")
			}
			execOwner("REVOKE TRUNCATE ON " + schema + ".admission_tenants FROM " + role)
			var clean bool
			if err := owner.QueryRow(ctx, "SELECT to_regclass('reviewer_catalog_lock_activation') IS NULL AND NOT EXISTS (SELECT 1 FROM schema_migrations WHERE version=18)").Scan(&clean); err != nil || !clean {
				t.Fatalf("failed v18 activation left ledger state: %v", err)
			}
			if err := runpg.MigrateWithReviewerTenantPolicies(ctx, owner, schema, bindings); err != nil {
				t.Fatalf("v17 not restored after failed activation: %v", err)
			}
			// Inject a late failure: the owner grants default SELECT on
			// newly created tables in this schema. v17 remains valid, but
			// the new v18 marker must reject that ACL after lock installation.
			defaultGrant := "ALTER DEFAULT PRIVILEGES IN SCHEMA " + schema + " GRANT SELECT ON TABLES TO " + legacy
			defaultRevoke := "ALTER DEFAULT PRIVILEGES IN SCHEMA " + schema + " REVOKE SELECT ON TABLES FROM " + legacy
			execOwner(defaultGrant)
			err := runpg.MigrateWithReviewerCatalogLocks(ctx, owner, schema, bindings)
			execOwner(defaultRevoke)
			if !errors.Is(err, runpg.ErrSchemaDrift) || !strings.Contains(err.Error(), "activation marker drift") {
				t.Fatalf("late activation failure not observed: %v", err)
			}
			if err := owner.QueryRow(ctx, "SELECT to_regclass('reviewer_catalog_lock_activation') IS NULL AND NOT EXISTS (SELECT 1 FROM schema_migrations WHERE version=18)").Scan(&clean); err != nil || !clean {
				t.Fatalf("late failure left v18 ledger state: %v", err)
			}
			if err := runpg.MigrateWithReviewerTenantPolicies(ctx, owner, schema, bindings); err != nil {
				t.Fatalf("late failure did not roll back ACL and policies: %v", err)
			}
			if err := runpg.MigrateWithReviewerCatalogLocks(ctx, owner, schema, bindings); err != nil {
				t.Fatalf("activate v18: %v", err)
			}
			// Keep the exact activated profile intact until this disposable
			// schema is dropped. Never simulate a downgrade by stripping
			// permissions while leaving its v18 ledger entry committed.
			if err := owner.QueryRow(ctx, history).Scan(&historyAfter); err != nil || historyBefore != historyAfter {
				t.Fatalf("v18 changed v1-v17 history: %v", err)
			}
			var versions int
			if err := owner.QueryRow(ctx, "SELECT count(*) FROM schema_migrations").Scan(&versions); err != nil || versions != 19 {
				t.Fatalf("expected 19 migrations (18 plus DAS): %d %v", versions, err)
			}
			if err := runpg.MigrateWithReviewerTenantPolicies(ctx, owner, schema, bindings); !errors.Is(err, runpg.ErrSchemaDrift) {
				t.Fatalf("v17-only entry accepted v18: %v", err)
			}
			if err := runpg.Migrate(ctx, owner); !errors.Is(err, runpg.ErrSchemaDrift) {
				t.Fatalf("ordinary entry accepted v18: %v", err)
			}
			if err := runpg.MigrateWithReviewerCatalogLocks(ctx, owner, schema, []runpg.ReviewerTenantPolicyBinding{bindings[1], bindings[0]}); err != nil {
				t.Fatalf("v18 canonical replay: %v", err)
			}
			var digest string
			if err := owner.QueryRow(ctx, "SELECT binding_sha256 FROM reviewer_catalog_lock_activation").Scan(&digest); err != nil {
				t.Fatal(err)
			}
			execOwner("UPDATE reviewer_catalog_lock_activation SET binding_sha256=repeat('f',64)")
			if err := runpg.MigrateWithReviewerCatalogLocks(ctx, owner, schema, bindings); !errors.Is(err, runpg.ErrSchemaDrift) {
				t.Fatalf("changed v18 marker accepted: %v", err)
			}
			execOwner("UPDATE reviewer_catalog_lock_activation SET binding_sha256='" + digest + "'")
			if err := runpg.MigrateWithReviewerCatalogLocks(ctx, owner, schema, bindings); err != nil {
				t.Fatalf("restored v18 marker rejected: %v", err)
			}
			for _, probe := range []struct {
				name, mutate, restore string
			}{
				{"marker_acl", "GRANT SELECT ON reviewer_catalog_lock_activation TO " + role, "REVOKE SELECT ON reviewer_catalog_lock_activation FROM " + role},
				{"marker_column_acl", "GRANT UPDATE(binding_sha256) ON reviewer_catalog_lock_activation TO " + role, "REVOKE UPDATE(binding_sha256) ON reviewer_catalog_lock_activation FROM " + role},
				{"missing_no_write", fmt.Sprintf("DROP POLICY reviewer_tenant_%d_catalog_no_write ON admission_tenants", oid), ""},
			} {
				t.Run("replay_"+probe.name, func(t *testing.T) {
					if probe.restore == "" {
						// Save the exact existing policy definition to reconstruct
						// it after a committed catalog mutation.
						var using, check string
						if err := owner.QueryRow(ctx, "SELECT pg_catalog.pg_get_expr(polqual,polrelid),pg_catalog.pg_get_expr(polwithcheck,polrelid) FROM pg_catalog.pg_policy WHERE polrelid='admission_tenants'::regclass AND polname=$1", fmt.Sprintf("reviewer_tenant_%d_catalog_no_write", oid)).Scan(&using, &check); err != nil {
							t.Fatal(err)
						}
						probe.restore = fmt.Sprintf("CREATE POLICY reviewer_tenant_%d_catalog_no_write ON admission_tenants AS RESTRICTIVE FOR UPDATE TO %s USING (%s) WITH CHECK (%s)", oid, role, using, check)
					}
					if _, err := owner.Exec(ctx, probe.mutate); err != nil {
						t.Fatal(err)
					}
					defer func() {
						if _, err := owner.Exec(ctx, probe.restore); err != nil {
							t.Errorf("restore v18 drift: %v", err)
						}
					}()
					if err := runpg.MigrateWithReviewerCatalogLocks(ctx, owner, schema, bindings); !errors.Is(err, runpg.ErrSchemaDrift) {
						t.Fatalf("v18 accepted committed drift: %v", err)
					}
				})
				if err := runpg.MigrateWithReviewerCatalogLocks(ctx, owner, schema, bindings); err != nil {
					t.Fatalf("v18 replay after restored drift: %v", err)
				}
			}
			// Obtain the expected fingerprint only after the independent
			// owner has verified the complete v18 activation contract.
			expected, err := reviewerCatalogProfileFingerprint(ctx, owner, schema)
			if err != nil {
				t.Fatal(err)
			}
			attest := func(login string, roleOID uint32, fingerprint string) error {
				check, err := writer.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.Serializable})
				if err != nil {
					return err
				}
				defer check.Rollback(context.Background())
				return verifyReviewerLockWriterOnTransaction(ctx, check, schema, login, roleOID, fingerprint)
			}
			if err := attest(role, oid, expected); err != nil {
				t.Fatalf("exact activated Writer runtime profile rejected: %v", err)
			}
			if err := verifyReviewerWriterDatabaseRole(ctx, writer, schema, role); err == nil {
				t.Fatal("legacy Writer profile accepted v18 column ACL")
			}
			if err := attest(role, oid+1, expected); err == nil {
				t.Fatal("incorrect role OID accepted")
			}
			if err := attest(legacy, oid, expected); err == nil {
				t.Fatal("incorrect LOGIN accepted")
			}
			if err := attest(role, oid, strings.Repeat("f", 64)); err == nil {
				t.Fatal("incorrect trusted fingerprint accepted")
			}
			for _, probe := range []struct {
				name, mutate, restore string
			}{
				{"lock_acl_missing", "REVOKE UPDATE(enabled) ON admission_tenants FROM " + role, "GRANT UPDATE(enabled) ON admission_tenants TO " + role},
				{"lock_acl_delegation", "GRANT UPDATE(enabled) ON admission_tenants TO " + role + " WITH GRANT OPTION", "REVOKE GRANT OPTION FOR UPDATE(enabled) ON admission_tenants FROM " + role},
				{"unrelated_column", "GRANT UPDATE(policy_revision) ON admission_projects TO " + role, "REVOKE UPDATE(policy_revision) ON admission_projects FROM " + role},
				{"rls_disabled", "ALTER TABLE admission_tenants DISABLE ROW LEVEL SECURITY", "ALTER TABLE admission_tenants ENABLE ROW LEVEL SECURITY"},
				{"restrictive_check_changed", fmt.Sprintf("ALTER POLICY reviewer_tenant_%d_catalog_no_write ON admission_projects WITH CHECK (true)", oid), fmt.Sprintf("ALTER POLICY reviewer_tenant_%d_catalog_no_write ON admission_projects WITH CHECK (false)", oid)},
				{"extra_permissive_policy", "CREATE POLICY runtime_rogue ON admission_tenants FOR SELECT TO " + role + " USING (true)", "DROP POLICY runtime_rogue ON admission_tenants"},
			} {
				t.Run("runtime_attestation_"+probe.name, func(t *testing.T) {
					if _, err := owner.Exec(ctx, probe.mutate); err != nil {
						t.Fatal(err)
					}
					defer func() {
						if _, err := owner.Exec(ctx, probe.restore); err != nil {
							t.Errorf("restore runtime drift: %v", err)
						}
					}()
					if err := attest(role, oid, expected); err == nil {
						t.Fatal("drifted runtime profile accepted")
					}
				})
				if err := attest(role, oid, expected); err != nil {
					t.Fatalf("restored runtime profile rejected: %v", err)
				}
			}
			// ACL and RLS alone do not protect the terminal grant history
			// if the v16 trigger authority has been changed by maintenance.
			for _, probe := range []struct {
				name, mutate, restore string
			}{
				{"disabled_row_guard", "ALTER TABLE admission_reviewer_grants DISABLE TRIGGER reviewer_grant_row_guard", "ALTER TABLE admission_reviewer_grants ENABLE ALWAYS TRIGGER reviewer_grant_row_guard"},
				{"replica_only_guard", "ALTER TABLE admission_reviewer_grants ENABLE REPLICA TRIGGER reviewer_grant_truncate_guard", "ALTER TABLE admission_reviewer_grants ENABLE ALWAYS TRIGGER reviewer_grant_truncate_guard"},
				{"unsafe_search_path", "ALTER FUNCTION guard_reviewer_grant_mutation() SET search_path TO public", "ALTER FUNCTION guard_reviewer_grant_mutation() SET search_path TO pg_catalog"},
				{"callable_guard", "GRANT EXECUTE ON FUNCTION guard_reviewer_grant_mutation() TO " + role, "REVOKE EXECUTE ON FUNCTION guard_reviewer_grant_mutation() FROM " + role},
			} {
				t.Run("runtime_terminal_"+probe.name, func(t *testing.T) {
					if _, err := owner.Exec(ctx, probe.mutate); err != nil {
						t.Fatal(err)
					}
					defer func() {
						if _, err := owner.Exec(ctx, probe.restore); err != nil {
							t.Errorf("restore terminal authority: %v", err)
						}
					}()
					if err := attest(role, oid, expected); err == nil {
						t.Fatal("drifted terminal grant authority accepted")
					}
				})
				if err := attest(role, oid, expected); err != nil {
					t.Fatalf("restored terminal authority rejected: %v", err)
				}
			}
			// Prove activated permissions still provide the intended
			// non-owner behavior, not just a successful migration receipt.
			live, err := writer.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.Serializable})
			if err != nil {
				t.Fatal(err)
			}
			defer live.Rollback(context.Background())
			var got string
			if err := live.QueryRow(ctx, "SELECT tenant_id FROM admission_tenants WHERE tenant_id='tenant-a' FOR SHARE").Scan(&got); err != nil || got != "tenant-a" {
				t.Fatalf("activated non-owner row lock failed: %q %v", got, err)
			}
			if err := live.Rollback(ctx); err != nil {
				t.Fatal(err)
			}
			var pgErr *pgconn.PgError
			if _, err := writer.Exec(ctx, "UPDATE admission_tenants SET enabled=false WHERE tenant_id='tenant-a'"); !errors.As(err, &pgErr) || pgErr.Code != "42501" {
				t.Fatalf("activated profile permits catalog mutation: %v", err)
			}
			t.Run("grant_mutation_storage_candidate", func(t *testing.T) {
				testReviewerGrantMutationStorage(t, ctx, writer, owner, schema, role, oid, expected)
			})
			t.Run("grant_audit_atomic_candidate", func(t *testing.T) {
				testReviewerGrantAuditCandidate(t, ctx, writer, owner, schema, role, oid)
			})
			t.Run("versioned_owner_audit_ledger", func(t *testing.T) {
				var before, after string
				const history = "SELECT string_agg(version::text || ':' || checksum, ',' ORDER BY version) FROM schema_migrations WHERE version<=18 OR version=21"
				if err := owner.QueryRow(ctx, history).Scan(&before); err != nil {
					t.Fatal(err)
				}
				if _, err := owner.Exec(ctx, "CREATE TABLE reviewer_grant_audit (forged text)"); err != nil {
					t.Fatal(err)
				}
				if err := runpg.MigrateWithReviewerAuditLedger(ctx, owner, schema, bindings); !errors.Is(err, runpg.ErrSchemaDrift) {
					t.Fatalf("unversioned audit relation adopted: %v", err)
				}
				if _, err := owner.Exec(ctx, "DROP TABLE reviewer_grant_audit"); err != nil {
					t.Fatal(err)
				}
				if err := runpg.MigrateWithReviewerAuditLedger(ctx, owner, schema, bindings); err != nil {
					t.Fatalf("activate owner-only v19: %v", err)
				}
				if err := owner.QueryRow(ctx, history).Scan(&after); err != nil || before != after {
					t.Fatalf("v19 changed historical checksums: %v", err)
				}
				var count int
				if err := owner.QueryRow(ctx, "SELECT count(*) FROM schema_migrations").Scan(&count); err != nil || count != 20 {
					t.Fatalf("expected v19 history: %d %v", count, err)
				}
				if err := owner.QueryRow(ctx, "SELECT count(*) FROM reviewer_grant_audit").Scan(&count); err != nil || count != 0 {
					t.Fatalf("v19 seeded audit rows: %d %v", count, err)
				}
				if _, err := writer.Exec(ctx, "SELECT * FROM reviewer_grant_audit"); err == nil {
					t.Fatal("v19 widened existing Writer privileges")
				}
				if err := runpg.MigrateWithReviewerCatalogLocks(ctx, owner, schema, bindings); !errors.Is(err, runpg.ErrSchemaDrift) {
					t.Fatalf("v18-only entry accepted v19: %v", err)
				}
				if err := runpg.MigrateWithReviewerAuditLedger(ctx, owner, schema, []runpg.ReviewerTenantPolicyBinding{bindings[1], bindings[0]}); err != nil {
					t.Fatalf("v19 canonical replay: %v", err)
				}
				for _, probe := range []struct {
					name, mutate, restore string
				}{
					{"extra_acl", "GRANT SELECT ON reviewer_grant_audit TO " + role, "REVOKE SELECT ON reviewer_grant_audit FROM " + role},
					{"default_drift", "ALTER TABLE reviewer_grant_audit ALTER COLUMN recorded_at SET DEFAULT now()", "ALTER TABLE reviewer_grant_audit ALTER COLUMN recorded_at SET DEFAULT pg_catalog.clock_timestamp()"},
					{"disabled_guard", "ALTER TABLE reviewer_grant_audit DISABLE TRIGGER reviewer_audit_row_guard", "ALTER TABLE reviewer_grant_audit ENABLE ALWAYS TRIGGER reviewer_audit_row_guard"},
				} {
					t.Run(probe.name, func(t *testing.T) {
						if _, err := owner.Exec(ctx, probe.mutate); err != nil {
							t.Fatal(err)
						}
						defer func() {
							if _, err := owner.Exec(ctx, probe.restore); err != nil {
								t.Errorf("restore v19 drift: %v", err)
							}
						}()
						if err := runpg.MigrateWithReviewerAuditLedger(ctx, owner, schema, bindings); !errors.Is(err, runpg.ErrSchemaDrift) {
							t.Fatalf("v19 accepted drift: %v", err)
						}
					})
					if err := runpg.MigrateWithReviewerAuditLedger(ctx, owner, schema, bindings); err != nil {
						t.Fatalf("restored v19 rejected: %v", err)
					}
				}
				t.Run("formal_audit_writer_profile", func(t *testing.T) {
					testReviewerFormalAuditProfile(t, ctx, owner, writer, schema, bindings)
				})
				t.Run("versioned_audit_writer_activation", func(t *testing.T) {
					var before, after string
					const history = "SELECT string_agg(version::text || ':' || checksum, ',' ORDER BY version) FROM schema_migrations WHERE version<=19 OR version=21"
					if err := owner.QueryRow(ctx, history).Scan(&before); err != nil {
						t.Fatal(err)
					}
					// A manual permission change must not be adopted as a
					// versioned activation.
					execOwner("GRANT SELECT ON reviewer_grant_audit TO " + role)
					err := runpg.MigrateWithReviewerAuditWriter(ctx, owner, schema, bindings)
					execOwner("REVOKE SELECT ON reviewer_grant_audit FROM " + role)
					if !errors.Is(err, runpg.ErrSchemaDrift) {
						t.Fatalf("v20 adopted unversioned ACL: %v", err)
					}
					var clean bool
					if err := owner.QueryRow(ctx, "SELECT to_regclass('reviewer_audit_writer_activation') IS NULL AND NOT EXISTS (SELECT 1 FROM schema_migrations WHERE version=20)").Scan(&clean); err != nil || !clean {
						t.Fatalf("failed v20 left activation state: %v", err)
					}
					if err := runpg.MigrateWithReviewerAuditLedger(ctx, owner, schema, bindings); err != nil {
						t.Fatalf("v19 replay after failed activation: %v", err)
					}
					if err := runpg.MigrateWithReviewerAuditWriter(ctx, owner, schema, bindings); err != nil {
						t.Fatalf("activate v20: %v", err)
					}
					if err := owner.QueryRow(ctx, history).Scan(&after); err != nil || before != after {
						t.Fatalf("v20 changed historical checksums: %v", err)
					}
					var versions int
					if err := owner.QueryRow(ctx, "SELECT count(*) FROM schema_migrations").Scan(&versions); err != nil || versions != 21 {
						t.Fatalf("expected v20 history: %d %v", versions, err)
					}
					if err := runpg.MigrateWithReviewerAuditLedger(ctx, owner, schema, bindings); !errors.Is(err, runpg.ErrSchemaDrift) {
						t.Fatalf("v19 entry accepted v20: %v", err)
					}
					if err := runpg.MigrateWithReviewerAuditWriter(ctx, owner, schema, []runpg.ReviewerTenantPolicyBinding{bindings[1], bindings[0]}); err != nil {
						t.Fatalf("canonical v20 replay: %v", err)
					}
					var digest string
					if err := owner.QueryRow(ctx, "SELECT binding_sha256 FROM reviewer_audit_writer_activation").Scan(&digest); err != nil {
						t.Fatal(err)
					}
					execOwner("UPDATE reviewer_audit_writer_activation SET binding_sha256=repeat('f',64)")
					err = runpg.MigrateWithReviewerAuditWriter(ctx, owner, schema, bindings)
					execOwner("UPDATE reviewer_audit_writer_activation SET binding_sha256='" + digest + "'")
					if !errors.Is(err, runpg.ErrSchemaDrift) {
						t.Fatalf("v20 accepted marker tamper: %v", err)
					}
					if err := runpg.MigrateWithReviewerAuditWriter(ctx, owner, schema, bindings); err != nil {
						t.Fatalf("restored v20 marker rejected: %v", err)
					}
					var own, foreign int
					if err := writer.QueryRow(ctx, "SELECT count(*) FILTER (WHERE tenant_id='tenant-a'),count(*) FILTER (WHERE tenant_id='tenant-b') FROM reviewer_grant_audit").Scan(&own, &foreign); err != nil || own != 1 || foreign != 0 {
						t.Fatalf("activated audit tenant scope: %d/%d %v", own, foreign, err)
					}
					if err := verifyReviewerWriterDatabaseRole(ctx, writer, schema, role); err == nil {
						t.Fatal("legacy serving role accepted v20")
					}
					t.Run("v20_runtime_attestation", func(t *testing.T) {
						testReviewerV20RuntimeAttestation(t, ctx, owner, writer, schema, role, oid)
					})
					t.Run("v20_grant_audit_transaction", func(t *testing.T) {
						testReviewerFormalGrantTransaction(t, ctx, owner, writer, schema, role, oid)
					})
				})
			})
		})
		legacyCfg := cfg.Copy()
		legacyCfg.ConnConfig.User, legacyCfg.ConnConfig.Password = legacy, password
		legacyPool, err := pgxpool.NewWithConfig(ctx, legacyCfg)
		if err != nil {
			t.Fatal(err)
		}
		defer legacyPool.Close()
		for _, table := range tables[:4] {
			var count, foreign int
			if err := legacyPool.QueryRow(ctx, "SELECT count(*), count(*) FILTER (WHERE tenant_id<>'tenant-b') FROM "+table).Scan(&count, &foreign); err != nil || count != 1 || foreign != 0 {
				t.Fatalf("explicit legacy catalog access changed: table=%s count=%d err=%v", table, count, err)
			}
		}
		if _, err := legacyPool.Exec(ctx, "SELECT * FROM admission_reviewer_grants"); err == nil {
			t.Fatal("legacy catalog role gained reviewer grant access")
		}
		if _, err := writer.Exec(ctx, "SET ROLE "+legacy); err == nil {
			t.Fatal("reviewer writer acquired legacy identity")
		}
	} else {
		// A role name is merely a fixture label, not authenticated tenant
		// binding. GREEN must provision an owner-controlled exact LOGIN binding.
		if err := verifyReviewerWriterDatabaseRole(ctx, writer, schema, role); err != nil {
			t.Fatal(err)
		}
	}
	for _, table := range tables {
		t.Run("raw_read_"+table, func(t *testing.T) {
			var own, foreign int
			query := "SELECT count(*) FILTER (WHERE tenant_id='tenant-a'), count(*) FILTER (WHERE tenant_id='tenant-b') FROM " + table
			if err := writer.QueryRow(ctx, query).Scan(&own, &foreign); err != nil {
				t.Fatal(err)
			}
			wantOwn := 1
			if scoped && table == "admission_reviewer_grants" {
				// Three additional immutable, terminal grants from the
				// storage, audit and formal transaction tests remain.
				wantOwn += 3
			}
			if own != wantOwn || foreign != 0 {
				t.Fatalf("tenant scope broken: own=%d want=%d foreign=%d", own, wantOwn, foreign)
			}
		})
	}
	if scoped {
		t.Run("own_insert_and_revoke", func(t *testing.T) {
			if _, err := writer.Exec(ctx, "INSERT INTO admission_reviewer_grants VALUES ('tenant-a','project','principal','client','33333333-3333-4333-8333-333333333333',repeat('c',64),'approval.decide','policy',clock_timestamp()+interval '5 minutes',NULL)"); err != nil {
				t.Fatal(err)
			}
			tag, err := writer.Exec(ctx, "UPDATE admission_reviewer_grants SET revoked_at=clock_timestamp() WHERE operation_id='33333333-3333-4333-8333-333333333333'")
			if err != nil || tag.RowsAffected() != 1 {
				t.Fatalf("own revoke not accepted: %v", err)
			}
		})
	}
	t.Run("foreign_insert", func(t *testing.T) {
		_, err := writer.Exec(ctx, "INSERT INTO admission_reviewer_grants VALUES ('tenant-b','project','principal','client','22222222-2222-4222-8222-222222222222',repeat('b',64),'approval.decide','policy',clock_timestamp()+interval '5 minutes',NULL)")
		if err == nil {
			t.Error("foreign grant insert accepted")
		}
	})
	t.Run("foreign_revoke", func(t *testing.T) {
		tag, err := writer.Exec(ctx, "UPDATE admission_reviewer_grants SET revoked_at=clock_timestamp() WHERE tenant_id='tenant-b' AND operation_id='11111111-1111-4111-8111-111111111111'")
		if err == nil && tag.RowsAffected() != 0 {
			t.Error("foreign grant revoked")
		}
		var active bool
		if err := owner.QueryRow(ctx, "SELECT revoked_at IS NULL FROM admission_reviewer_grants WHERE tenant_id='tenant-b' AND operation_id='11111111-1111-4111-8111-111111111111'").Scan(&active); err != nil || !active {
			t.Fatalf("foreign grant changed: active=%v err=%v", active, err)
		}
	})
	t.Run("guc_spoof", func(t *testing.T) {
		conn, err := writer.Acquire(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Release()
		if _, err := conn.Exec(ctx, "SET app.tenant_id='tenant-b'"); err != nil {
			t.Fatal(err)
		}
		defer conn.Exec(context.Background(), "RESET app.tenant_id")
		var foreign int
		if err := conn.QueryRow(ctx, "SELECT count(*) FROM admission_reviewer_grants WHERE tenant_id='tenant-b'").Scan(&foreign); err != nil || foreign != 0 {
			t.Fatalf("foreign rows visible after GUC spoof: count=%d err=%v", foreign, err)
		}
	})
}

type lockOnlyIdentityFixture struct {
	id admission.Identity
}

func (f lockOnlyIdentityFixture) Authenticate(context.Context, string) (admission.Identity, error) {
	return f.id, nil
}
