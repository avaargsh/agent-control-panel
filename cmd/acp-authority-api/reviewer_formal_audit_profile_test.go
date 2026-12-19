package main

import (
	"context"
	"errors"
	"fmt"
	"testing"

	runpg "github.com/avaargsh/agent-control-panel/internal/runintent/postgres"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func testReviewerFormalAuditProfile(t *testing.T, ctx context.Context, owner, writer *pgxpool.Pool, schema string, bindings []runpg.ReviewerTenantPolicyBinding) {
	t.Helper()
	b := bindings[0]
	role := pgx.Identifier{b.Login}.Sanitize()
	rel := pgx.Identifier{schema, "reviewer_grant_audit"}.Sanitize()
	install, err := owner.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer install.Rollback(context.Background())
	if err := runpg.InstallReviewerAuditWriterCandidate(ctx, install, schema, bindings); err != nil {
		t.Fatal(err)
	}
	if err := install.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	// This remains an unversioned trial profile. Do not adopt it into
	// the committed owner-only v19 ledger on replay.
	defer func() {
		for _, stmt := range []string{
			fmt.Sprintf("DROP POLICY reviewer_audit_%d_select ON %s", b.RoleOID, rel),
			fmt.Sprintf("DROP POLICY reviewer_audit_%d_insert ON %s", b.RoleOID, rel),
			"REVOKE SELECT,INSERT ON " + rel + " FROM " + role,
			"ALTER TABLE " + rel + " DISABLE ROW LEVEL SECURITY",
		} {
			if _, err := owner.Exec(ctx, stmt); err != nil {
				t.Errorf("restore v19 owner profile: %v", err)
			}
		}
		if err := runpg.MigrateWithReviewerAuditLedger(ctx, owner, schema, bindings); err != nil {
			t.Errorf("v19 replay after trial restore: %v", err)
		}
	}()
	verify := func() error {
		tx, err := owner.Begin(ctx)
		if err != nil {
			return err
		}
		defer tx.Rollback(context.Background())
		return runpg.VerifyReviewerAuditWriterCandidate(ctx, tx, schema, bindings)
	}
	if err := verify(); err != nil {
		t.Fatal(err)
	}
	if err := runpg.MigrateWithReviewerAuditLedger(ctx, owner, schema, bindings); !errors.Is(err, runpg.ErrSchemaDrift) {
		t.Fatalf("ordinary v19 adopted unversioned Writer profile: %v", err)
	}
	const appendSQL = `
		INSERT INTO reviewer_grant_audit
		  (tenant_id,request_id,project_id,principal_id,client_id,operation_id,action_hash,permission,policy_revision,command,requested_expires_at,issuer_principal,authority_digest,request_digest,changed)
		VALUES ($1,$2::uuid,'project','principal','client','11111111-1111-4111-8111-111111111111',repeat('a',64),'approval.decide','policy','issue',pg_catalog.clock_timestamp()+interval '1 minute','fixture-issuer',repeat('b',64),repeat('c',64),false)`
	// Seed a foreign historical row via the trusted fixture owner.
	if _, err := owner.Exec(ctx, appendSQL, "tenant-b", "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"); err != nil {
		t.Fatal(err)
	}
	if _, err := writer.Exec(ctx, appendSQL, "tenant-a", "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"); err != nil {
		t.Fatalf("own tenant append denied: %v", err)
	}
	if _, err := writer.Exec(ctx, appendSQL, "tenant-b", "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"); err == nil {
		t.Fatal("foreign tenant append allowed")
	}
	var own, foreign int
	if err := writer.QueryRow(ctx, "SELECT count(*) FILTER (WHERE tenant_id='tenant-a'),count(*) FILTER (WHERE tenant_id='tenant-b') FROM reviewer_grant_audit").Scan(&own, &foreign); err != nil || own != 1 || foreign != 0 {
		t.Fatalf("audit tenant isolation failed: %d/%d %v", own, foreign, err)
	}
	for _, stmt := range []string{
		"UPDATE " + rel + " SET issuer_principal='forged'",
		"DELETE FROM " + rel,
		"TRUNCATE " + rel,
	} {
		if _, err := writer.Exec(ctx, stmt); err == nil {
			t.Fatal("Writer audit history mutation accepted")
		}
	}
	for _, probe := range []struct {
		name, mutate string
	}{
		{"public_select", "GRANT SELECT ON " + rel + " TO PUBLIC"},
		{"catalog_only_select", "GRANT SELECT ON " + rel + " TO " + pgx.Identifier{bindings[1].Login}.Sanitize()},
		{"extra_update", "GRANT UPDATE(issuer_principal) ON " + rel + " TO " + role},
		{"delegation", "GRANT INSERT ON " + rel + " TO " + role + " WITH GRANT OPTION"},
		{"missing_insert", "REVOKE INSERT ON " + rel + " FROM " + role},
		{"extra_policy", "CREATE POLICY rogue_audit ON " + rel + " FOR SELECT TO " + role + " USING (true)"},
		{"rls_disabled", "ALTER TABLE " + rel + " DISABLE ROW LEVEL SECURITY"},
	} {
		t.Run(probe.name, func(t *testing.T) {
			tx, err := owner.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback(context.Background())
			if _, err := tx.Exec(ctx, probe.mutate); err != nil {
				t.Fatal(err)
			}
			if err := runpg.VerifyReviewerAuditWriterCandidate(ctx, tx, schema, bindings); err == nil {
				t.Fatal("unsafe audit profile accepted")
			}
		})
	}
	if err := verify(); err != nil {
		t.Fatalf("restored profile rejected: %v", err)
	}
}
