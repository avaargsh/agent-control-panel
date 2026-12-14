package main

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func testReviewerV20RuntimeAttestation(t *testing.T, ctx context.Context, owner, writer *pgxpool.Pool, schema, login string, oid uint32) {
	t.Helper()
	// Fixture owner has just re-attested the entire v20 migration history.
	// Production pins must come from an independent trusted cutover.
	expected, err := reviewerAuditRuntimeFingerprint(ctx, owner, schema)
	if err != nil {
		t.Fatal(err)
	}
	attest := func(name string, id uint32, digest string) error {
		tx, err := writer.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.Serializable})
		if err != nil {
			return err
		}
		defer tx.Rollback(context.Background())
		return verifyReviewerAuditWriterOnTransaction(ctx, tx, schema, name, id, digest)
	}
	if err := attest(login, oid, expected); err != nil {
		t.Fatalf("exact v20 profile rejected: %v", err)
	}
	for _, pin := range []struct {
		name   string
		oid    uint32
		digest string
	}{
		{"wrong_login", oid, expected},
		{login, oid + 1, expected},
		{login, oid, strings.Repeat("f", 64)},
	} {
		if err := attest(pin.name, pin.oid, pin.digest); err == nil {
			t.Fatal("incorrect v20 runtime pin accepted")
		}
	}
	rel := pgx.Identifier{schema, "reviewer_grant_audit"}.Sanitize()
	role := pgx.Identifier{login}.Sanitize()
	policy := fmt.Sprintf("reviewer_audit_%d_insert", oid)
	fn := pgx.Identifier{schema, "guard_reviewer_audit_mutation"}.Sanitize()
	for _, probe := range []struct {
		name, mutate, restore string
	}{
		{"missing_insert", "REVOKE INSERT ON " + rel + " FROM " + role, "GRANT INSERT ON " + rel + " TO " + role},
		{"delegation", "GRANT INSERT ON " + rel + " TO " + role + " WITH GRANT OPTION", "REVOKE GRANT OPTION FOR INSERT ON " + rel + " FROM " + role},
		{"column_update", "GRANT UPDATE(issuer_principal) ON " + rel + " TO " + role, "REVOKE UPDATE(issuer_principal) ON " + rel + " FROM " + role},
		{"rls_disabled", "ALTER TABLE " + rel + " DISABLE ROW LEVEL SECURITY", "ALTER TABLE " + rel + " ENABLE ROW LEVEL SECURITY"},
		{"extra_policy", "CREATE POLICY rogue_runtime_audit ON " + rel + " FOR INSERT TO " + role + " WITH CHECK (true)", "DROP POLICY rogue_runtime_audit ON " + rel},
		{"policy_drift", "ALTER POLICY " + policy + " ON " + rel + " WITH CHECK (true)", "ALTER POLICY " + policy + " ON " + rel + " WITH CHECK (tenant_id='tenant-a' AND session_user='" + login + "'::name AND current_user=session_user AND EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname=session_user AND oid=" + fmt.Sprint(oid) + "::oid AND rolcanlogin AND NOT rolsuper AND NOT rolbypassrls))"},
		{"default_drift", "ALTER TABLE " + rel + " ALTER COLUMN recorded_at SET DEFAULT now()", "ALTER TABLE " + rel + " ALTER COLUMN recorded_at SET DEFAULT pg_catalog.clock_timestamp()"},
		{"trigger_disabled", "ALTER TABLE " + rel + " DISABLE TRIGGER reviewer_audit_row_guard", "ALTER TABLE " + rel + " ENABLE ALWAYS TRIGGER reviewer_audit_row_guard"},
		{"function_search_path", "ALTER FUNCTION " + fn + "() SET search_path TO public", "ALTER FUNCTION " + fn + "() SET search_path TO pg_catalog"},
	} {
		t.Run(probe.name, func(t *testing.T) {
			if _, err := owner.Exec(ctx, probe.mutate); err != nil {
				t.Fatal(err)
			}
			defer func() {
				if _, err := owner.Exec(ctx, probe.restore); err != nil {
					t.Errorf("restore v20 runtime drift: %v", err)
				}
			}()
			if err := attest(login, oid, expected); err == nil {
				t.Fatal("drifted v20 runtime profile accepted")
			}
		})
		if err := attest(login, oid, expected); err != nil {
			t.Fatalf("restored v20 runtime profile rejected: %v", err)
		}
	}
}
