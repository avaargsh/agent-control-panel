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

	runpg "github.com/avaargsh/agent-control-panel/internal/runintent/postgres"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestReviewerWriterRoleIsolatedAndTerminal(t *testing.T) {
	dsn := os.Getenv("PGTEST_DSN")
	if dsn == "" {
		t.Skip("PGTEST_DSN is not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	admin, database := isolatedAuthorityRoleTestDatabase(t, ctx, dsn)
	defer admin.Close(context.Background())
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	schema, role := "reviewer_writer_"+suffix, "reviewer_writer_login_"+suffix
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
	for _, stmt := range []string{
		"INSERT INTO admission_tenants VALUES ('tenant-a',true)",
		"INSERT INTO admission_projects VALUES ('tenant-a','project-a',true,'policy-a')",
		"INSERT INTO admission_principals VALUES ('tenant-a','https://id.example','admin','principal-a','issuer-a',true)",
		"INSERT INTO admission_memberships VALUES ('tenant-a','project-a','principal-a','client-a','RUNNER',true)",
	} {
		if _, err := owner.Exec(ctx, stmt); err != nil {
			t.Fatal(err)
		}
	}
	passwordBytes := make([]byte, 24)
	if _, err := rand.Read(passwordBytes); err != nil {
		t.Fatal(err)
	}
	password := fmt.Sprintf("%x", passwordBytes)
	exec("CREATE ROLE " + role + " LOGIN PASSWORD '" + password + "'")
	defer func() {
		_, _ = admin.Exec(context.Background(), "DROP OWNED BY "+role)
		if _, err := admin.Exec(context.Background(), "DROP ROLE "+role); err != nil {
			t.Error(err)
		}
	}()
	exec("GRANT USAGE ON SCHEMA " + schema + " TO " + role)
	exec("GRANT SELECT ON " + schema + "." + strings.Join([]string{
		"admission_tenants", "admission_projects", "admission_principals",
		"admission_memberships", "admission_reviewer_grants",
	}, ", "+schema+".") + " TO " + role)
	exec("GRANT INSERT ON " + schema + ".admission_reviewer_grants TO " + role)
	exec("GRANT UPDATE(revoked_at) ON " + schema + ".admission_reviewer_grants TO " + role)
	writerConfig := cfg.Copy()
	writerConfig.ConnConfig.User, writerConfig.ConnConfig.Password = role, password
	writer, err := pgxpool.NewWithConfig(ctx, writerConfig)
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Close()
	if err := verifyReviewerWriterDatabaseRole(ctx, writer, schema, role); err != nil {
		t.Fatalf("least-privilege writer rejected: %v", err)
	}
	if err := verifyReviewerDatabaseRole(ctx, writer, schema, role); err == nil {
		t.Fatal("writer login accepted as read-only reviewer")
	}
	if err := verifyAuthorityDatabaseRole(ctx, writer); err == nil {
		t.Fatal("writer login accepted as ordinary authority reader")
	}
	_, err = writer.Exec(ctx, "INSERT INTO admission_reviewer_grants VALUES ('tenant-a','project-a','principal-a','client-a','11111111-1111-4111-8111-111111111111',repeat('a',64),'approval.decide','policy-a',clock_timestamp()+interval '5 minutes',NULL)")
	if err != nil {
		t.Fatalf("exact writer insert denied: %v", err)
	}
	if _, err := writer.Exec(ctx, "UPDATE admission_reviewer_grants SET revoked_at=clock_timestamp() WHERE operation_id='11111111-1111-4111-8111-111111111111'"); err != nil {
		t.Fatalf("terminal revoke denied: %v", err)
	}
	_, err = writer.Exec(ctx, "UPDATE admission_reviewer_grants SET revoked_at=NULL WHERE operation_id='11111111-1111-4111-8111-111111111111'")
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != "23514" {
		t.Fatalf("grant resurrection not rejected: %v", err)
	}
	for _, stmt := range []string{
		"UPDATE admission_reviewer_grants SET action_hash=repeat('b',64)",
		"DELETE FROM admission_reviewer_grants",
		"TRUNCATE admission_reviewer_grants",
		"INSERT INTO admission_tenants VALUES ('tenant-b',true)",
	} {
		if _, err := writer.Exec(ctx, stmt); err == nil {
			t.Fatalf("writer exceeded its DML boundary: %s", stmt)
		}
	}
	for _, tc := range []struct {
		name, change, restore string
	}{
		{"extra insert", "GRANT INSERT ON %s.admission_tenants TO %s", "REVOKE INSERT ON %s.admission_tenants FROM %s"},
		{"extra update", "GRANT UPDATE(action_hash) ON %s.admission_reviewer_grants TO %s", "REVOKE UPDATE(action_hash) ON %s.admission_reviewer_grants FROM %s"},
		{"explicit column insert", "GRANT INSERT(action_hash) ON %s.admission_reviewer_grants TO %s", "REVOKE INSERT(action_hash) ON %s.admission_reviewer_grants FROM %s"},
		{"explicit column references", "GRANT REFERENCES(action_hash) ON %s.admission_reviewer_grants TO %s", "REVOKE REFERENCES(action_hash) ON %s.admission_reviewer_grants FROM %s"},
		{"delete", "GRANT DELETE ON %s.admission_reviewer_grants TO %s", "REVOKE DELETE ON %s.admission_reviewer_grants FROM %s"},
		{"truncate", "GRANT TRUNCATE ON %s.admission_reviewer_grants TO %s", "REVOKE TRUNCATE ON %s.admission_reviewer_grants FROM %s"},
		{"insert delegation", "GRANT INSERT ON %s.admission_reviewer_grants TO %s WITH GRANT OPTION", "REVOKE GRANT OPTION FOR INSERT ON %s.admission_reviewer_grants FROM %s"},
		{"revocation delegation", "GRANT UPDATE(revoked_at) ON %s.admission_reviewer_grants TO %s WITH GRANT OPTION", "REVOKE GRANT OPTION FOR UPDATE(revoked_at) ON %s.admission_reviewer_grants FROM %s"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			exec(fmt.Sprintf(tc.change, schema, role))
			if err := verifyReviewerWriterDatabaseRole(ctx, writer, schema, role); err == nil {
				t.Fatal("excess writer privilege accepted")
			}
			exec(fmt.Sprintf(tc.restore, schema, role))
			if err := verifyReviewerWriterDatabaseRole(ctx, writer, schema, role); err != nil {
				t.Fatalf("writer role did not recover: %v", err)
			}
		})
	}
}
