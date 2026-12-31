package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"

	runpg "github.com/avaargsh/agent-control-panel/internal/runintent/postgres"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// DAS v21 is already applied on the ordinary v16 starting profile. Exercise
// the actual local owner entry point, not merely the underlying installers.
func TestLocalReviewerProfileIndependentDASMigration(t *testing.T) {
	dsn := os.Getenv("PGTEST_DSN")
	if dsn == "" {
		t.Skip("PGTEST_DSN is not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	admin, database := isolatedAuthorityRoleTestDatabase(t, ctx, dsn)
	defer admin.Close(context.Background())
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	schema, role, reader := "profile_das_"+suffix, "reviewer_writer_"+suffix, "reviewer_reader_"+suffix
	q := func(n string) string { return pgx.Identifier{n}.Sanitize() }
	exec := func(sql string) {
		t.Helper()
		if _, err := admin.Exec(ctx, sql); err != nil {
			t.Fatal(err)
		}
	}
	exec("CREATE SCHEMA " + q(schema))
	defer admin.Exec(context.Background(), "DROP SCHEMA "+q(schema)+" CASCADE")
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
	if err = runpg.Migrate(ctx, owner); err != nil {
		t.Fatal(err)
	}
	var max int
	var dasChecksum string
	if err = owner.QueryRow(ctx, "SELECT max(version),(SELECT checksum FROM schema_migrations WHERE version=21) FROM schema_migrations").Scan(&max, &dasChecksum); err != nil || max != 21 {
		t.Fatalf("expected independent v21 startup: %d %v", max, err)
	}
	for _, id := range []string{"tenant-a", "tenant-b"} {
		if _, err = owner.Exec(ctx, "INSERT INTO admission_tenants VALUES ($1,true)", id); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{role, reader} {
		exec("CREATE ROLE " + q(name) + " LOGIN")
		exec("GRANT USAGE ON SCHEMA " + q(schema) + " TO " + q(name))
		for _, table := range []string{"admission_tenants", "admission_projects", "admission_principals", "admission_memberships"} {
			exec("GRANT SELECT ON " + pgx.Identifier{schema, table}.Sanitize() + " TO " + q(name))
		}
	}
	defer func() {
		for _, name := range []string{role, reader} {
			_, _ = admin.Exec(context.Background(), "DROP OWNED BY "+q(name))
			if _, e := admin.Exec(context.Background(), "DROP ROLE "+q(name)); e != nil {
				t.Error(e)
			}
		}
	}()
	grant := pgx.Identifier{schema, "admission_reviewer_grants"}.Sanitize()
	exec("GRANT SELECT,INSERT ON " + grant + " TO " + q(role))
	exec("GRANT UPDATE(revoked_at) ON " + grant + " TO " + q(role))
	var oid, readerOID uint32
	if err = owner.QueryRow(ctx, "SELECT oid FROM pg_roles WHERE rolname=$1", role).Scan(&oid); err != nil {
		t.Fatal(err)
	}
	if err = owner.QueryRow(ctx, "SELECT oid FROM pg_roles WHERE rolname=$1", reader).Scan(&readerOID); err != nil {
		t.Fatal(err)
	}
	ownerURL, err := url.Parse(dsn)
	if err != nil {
		t.Fatal(err)
	}
	ownerURL.Path = "/" + database
	dir := t.TempDir()
	dsnFile := filepath.Join(dir, "owner-dsn")
	file := filepath.Join(dir, "profile.json")
	if err = os.WriteFile(dsnFile, []byte(ownerURL.String()), 0600); err != nil {
		t.Fatal(err)
	}
	c := localReviewerProfileConfig{SchemaVersion: "acp.local-reviewer-profile.v1", DatabaseURLFile: dsnFile, Schema: schema, WriterLogin: role, Bindings: []runpg.ReviewerTenantPolicyBinding{{Login: role, RoleOID: oid, Tenant: "tenant-a", Writer: true}, {Login: reader, RoleOID: readerOID, Tenant: "tenant-b", CatalogOnly: true}}}
	raw, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(file, raw, 0600); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		var out bytes.Buffer
		if err = runLocalReviewerProfile(ctx, file, &out); err != nil {
			t.Fatalf("v21 owner profile activation/replay %d: %v", i, err)
		}
		var receipt localReviewerProfileReceipt
		if err = json.Unmarshal(out.Bytes(), &receipt); err != nil || receipt.Version != 20 || receipt.WriterOID != oid || len(receipt.CatalogFingerprint) != 64 {
			t.Fatalf("unexpected profile receipt: %v", err)
		}
	}
	var total, grants int
	var checksum string
	if err = owner.QueryRow(ctx, "SELECT (SELECT count(*) FROM schema_migrations),(SELECT count(*) FROM admission_reviewer_grants),(SELECT checksum FROM schema_migrations WHERE version=21)").Scan(&total, &grants, &checksum); err != nil || total != 21 || grants != 0 || checksum != dasChecksum {
		t.Fatalf("unexpected durable lineage: total=%d grants=%d err=%v", total, grants, err)
	}
	// A new unknown migration or tampered independent DAS checksum remains
	// fail-closed before any owner receipt may be emitted.
	for _, probe := range []struct{ name, mutate, restore string }{
		{"unknown version", "INSERT INTO schema_migrations(version,name,checksum) VALUES(22,'unknown',repeat('f',64))", "DELETE FROM schema_migrations WHERE version=22"},
		{"DAS checksum drift", "UPDATE schema_migrations SET checksum=repeat('f',64) WHERE version=21", "UPDATE schema_migrations SET checksum='" + dasChecksum + "' WHERE version=21"},
	} {
		t.Run(probe.name, func(t *testing.T) {
			if _, err := owner.Exec(ctx, probe.mutate); err != nil {
				t.Fatal(err)
			}
			defer owner.Exec(ctx, probe.restore)
			var out bytes.Buffer
			if err := runLocalReviewerProfile(ctx, file, &out); err == nil || out.Len() != 0 {
				t.Fatal("invalid ledger yielded profile receipt")
			}
		})
	}
}
