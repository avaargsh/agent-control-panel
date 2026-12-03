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

func TestReviewerDatabaseRoleExactAllowlist(t *testing.T) {
	dsn := os.Getenv("PGTEST_DSN")
	if dsn == "" {
		t.Skip("PGTEST_DSN is not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	admin, database := isolatedAuthorityRoleTestDatabase(t, ctx, dsn)
	defer admin.Close(context.Background())
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	schema := "reviewer_role_" + suffix
	role := "reviewer_login_" + suffix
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
	raw, err := os.ReadFile("../../internal/authorityhttp/testdata/reviewer_grants_candidate.sql")
	if err != nil {
		t.Fatal(err)
	}
	exec(strings.ReplaceAll(string(raw), "__SCHEMA__", schema))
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
	readerConfig := cfg.Copy()
	readerConfig.ConnConfig.User = role
	readerConfig.ConnConfig.Password = password
	reader, err := pgxpool.NewWithConfig(ctx, readerConfig)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	check := func(t *testing.T, allowed bool) {
		t.Helper()
		if err := verifyReviewerDatabaseRole(ctx, reader, schema, role); (err == nil) != allowed {
			t.Fatalf("reviewer role allowed=%v want=%v err=%v", err == nil, allowed, err)
		}
	}
	check(t, true)
	if err := verifyAuthorityDatabaseRole(ctx, reader); err == nil {
		t.Fatal("reviewer login accepted as ordinary authority role")
	}
	if err := verifyReviewerDatabaseRole(ctx, owner, schema, role); err == nil {
		t.Fatal("migration owner accepted as reviewer reader")
	}
	if err := verifyReviewerDatabaseRole(ctx, reader, schema, role+"x"); err == nil {
		t.Fatal("wrong login pin accepted")
	}
	if err := verifyReviewerDatabaseRole(ctx, reader, schema+"x", role); err == nil {
		t.Fatal("wrong schema pin accepted")
	}
	for _, tc := range []struct {
		name, change, restore string
	}{
		{"extra run read", "GRANT SELECT ON %s.run_intents TO %s", "REVOKE SELECT ON %s.run_intents FROM %s"},
		{"grant write", "GRANT INSERT ON %s.admission_reviewer_grants TO %s", "REVOKE INSERT ON %s.admission_reviewer_grants FROM %s"},
		{"column update", "GRANT UPDATE(revoked_at) ON %s.admission_reviewer_grants TO %s", "REVOKE UPDATE(revoked_at) ON %s.admission_reviewer_grants FROM %s"},
		{"missing grant read", "REVOKE SELECT ON %s.admission_reviewer_grants FROM %s", "GRANT SELECT ON %s.admission_reviewer_grants TO %s"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			exec(fmt.Sprintf(tc.change, schema, role))
			check(t, false)
			exec(fmt.Sprintf(tc.restore, schema, role))
			check(t, true)
		})
	}
}
