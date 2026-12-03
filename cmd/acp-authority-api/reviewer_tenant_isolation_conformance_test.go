package main

import (
	"context"
	"crypto/rand"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	runpg "github.com/avaargsh/agent-control-panel/internal/runintent/postgres"
	"github.com/jackc/pgx/v5/pgxpool"
)

// RED: least-privilege relation ACLs are not tenant isolation. The intended
// future contract binds authenticated LOGIN identity to one tenant; this
// test deliberately uses unfiltered SQL rather than trusting HTTP filters.
func TestReviewerWriterTenantIsolationConformance(t *testing.T) {
	testReviewerWriterTenantIsolation(t, false)
}

// Disposable, explicit per-LOGIN policies demonstrate a candidate mechanism
// independently of the production role verifier and migration runner. They
// are not registered migrations and must not be installed on shared catalogs.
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
		// A DBA provisions the exact role name and OID in the policy;
		// no custom GUC, caller-provided tenant, or SECURITY DEFINER.
		var oid uint32
		if err := owner.QueryRow(ctx, "SELECT oid FROM pg_catalog.pg_roles WHERE rolname=$1", role).Scan(&oid); err != nil {
			t.Fatal(err)
		}
		binding := fmt.Sprintf("tenant_id='tenant-a' AND session_user=%s::name AND EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname=session_user AND oid=%d::oid AND rolcanlogin AND NOT rolsuper AND NOT rolbypassrls)", "'"+role+"'", oid)
		legacy := "reviewer_legacy_" + suffix
		exec("CREATE ROLE " + legacy + " LOGIN PASSWORD '" + password + "'")
		defer func() {
			_, _ = admin.Exec(context.Background(), "DROP OWNED BY "+legacy)
			if _, err := admin.Exec(context.Background(), "DROP ROLE "+legacy); err != nil {
				t.Error(err)
			}
		}()
		exec("GRANT USAGE ON SCHEMA " + schema + " TO " + legacy)
		// Legacy access must be explicit, never a PUBLIC allow-all policy.
		for _, table := range tables {
			relation := schema + "." + table
			exec("ALTER TABLE " + relation + " ENABLE ROW LEVEL SECURITY")
			exec("CREATE POLICY reviewer_scope ON " + relation + " FOR ALL TO " + role + " USING (" + binding + ") WITH CHECK (" + binding + ")")
			defer admin.Exec(context.Background(), "DROP POLICY reviewer_scope ON "+relation)
			if table != "admission_reviewer_grants" {
				exec("GRANT SELECT ON " + relation + " TO " + legacy)
				exec("CREATE POLICY legacy_read ON " + relation + " FOR SELECT TO " + legacy + " USING (true)")
				defer admin.Exec(context.Background(), "DROP POLICY legacy_read ON "+relation)
			}
		}
		legacyCfg := cfg.Copy()
		legacyCfg.ConnConfig.User, legacyCfg.ConnConfig.Password = legacy, password
		legacyPool, err := pgxpool.NewWithConfig(ctx, legacyCfg)
		if err != nil {
			t.Fatal(err)
		}
		defer legacyPool.Close()
		for _, table := range tables[:4] {
			var count int
			if err := legacyPool.QueryRow(ctx, "SELECT count(*) FROM "+table).Scan(&count); err != nil || count != 2 {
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
			if own != 1 || foreign != 0 {
				t.Fatalf("tenant scope broken: own=%d foreign=%d", own, foreign)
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
