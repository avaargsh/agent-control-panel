package main

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/avaargsh/agent-control-panel/internal/admission"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

func testReviewerGrantAuditCandidate(t *testing.T, ctx context.Context, writer, owner *pgxpool.Pool, schema, login string, oid uint32) {
	t.Helper()
	// Disposable owner-installed profile. This is NOT a v19 migration
	// and the existing production role guard must reject its extra relation.
	setup, err := owner.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer setup.Rollback(context.Background())
	if err := installReviewerGrantAuditCandidate(ctx, setup, schema, login, oid, "tenant-a"); err != nil {
		t.Fatal(err)
	}
	if err := setup.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	defer owner.Exec(context.Background(), "DROP FUNCTION "+pgx.Identifier{schema, "guard_reviewer_audit_candidate_mutation"}.Sanitize()+"()")
	defer owner.Exec(context.Background(), "DROP TABLE "+pgx.Identifier{schema, "reviewer_grant_audit_candidate"}.Sanitize())
	if err := verifyReviewerWriterDatabaseRole(ctx, writer, schema, login); err == nil {
		t.Fatal("trial audit relation accepted by legacy role gate")
	}
	q := admission.ReviewerGrantIntent{
		TenantID: "tenant-a", ProjectID: "project", PrincipalID: "principal", ClientID: "client",
		OperationID: "77777777-7777-4777-8777-777777777777", ActionHash: strings.Repeat("a", 64),
		Permission: "approval.decide", PolicyRevision: "policy", Command: "issue",
		ExpiresAt: time.Now().UTC().Truncate(time.Microsecond).Add(5 * time.Minute),
	}
	evidence := reviewerAuditEvidenceCandidate{
		RequestID:       "88888888-8888-4888-8888-888888888888",
		IssuerPrincipal: "fixture-issuer", AuthorityDigest: strings.Repeat("b", 64),
	}
	apply := func(intent admission.ReviewerGrantIntent, e reviewerAuditEvidenceCandidate) (reviewerGrantMutationResult, error) {
		tx, err := writer.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.Serializable})
		if err != nil {
			return reviewerGrantMutationResult{}, err
		}
		defer tx.Rollback(context.Background())
		result, callErr := applyReviewerGrantAuditCandidate(ctx, tx, schema, intent, e)
		// Even if a caller erroneously commits after a rejected operation,
		// the nested transaction must have rolled back its mutations.
		if err := tx.Commit(ctx); err != nil {
			return reviewerGrantMutationResult{}, err
		}
		return result, callErr
	}
	assertCounts := func(grants, audits int) {
		t.Helper()
		var g, a int
		if err := owner.QueryRow(ctx, "SELECT (SELECT count(*) FROM admission_reviewer_grants WHERE operation_id=$1::uuid),(SELECT count(*) FROM reviewer_grant_audit_candidate WHERE operation_id=$1::uuid)", q.OperationID).Scan(&g, &a); err != nil || g != grants || a != audits {
			t.Fatalf("grant/audit count mismatch: got %d/%d want %d/%d err=%v", g, a, grants, audits, err)
		}
	}
	rel := pgx.Identifier{schema, "reviewer_grant_audit_candidate"}.Sanitize()
	role := pgx.Identifier{login}.Sanitize()
	if _, err := owner.Exec(ctx, "REVOKE INSERT ON "+rel+" FROM "+role); err != nil {
		t.Fatal(err)
	}
	if _, err := apply(q, evidence); err == nil {
		t.Fatal("grant write accepted without audit INSERT")
	}
	assertCounts(0, 0)
	if _, err := owner.Exec(ctx, "GRANT INSERT ON "+rel+" TO "+role); err != nil {
		t.Fatal(err)
	}
	first, err := apply(q, evidence)
	if err != nil || !first.Changed {
		t.Fatalf("first atomic issue: %+v %v", first, err)
	}
	assertCounts(1, 1)
	retry, err := apply(q, evidence)
	if err != nil || retry != first {
		t.Fatalf("historical audit receipt replay: %+v %v", retry, err)
	}
	assertCounts(1, 1)
	for _, options := range []pgx.TxOptions{
		{IsoLevel: pgx.ReadCommitted},
		{IsoLevel: pgx.Serializable, AccessMode: pgx.ReadOnly},
	} {
		wrongTx, err := writer.BeginTx(ctx, options)
		if err != nil {
			t.Fatal(err)
		}
		_, callErr := applyReviewerGrantAuditCandidate(ctx, wrongTx, schema, q, evidence)
		_ = wrongTx.Rollback(context.Background())
		if callErr == nil {
			t.Fatal("historical replay bypassed transaction requirements")
		}
	}
	changed := evidence
	changed.AuthorityDigest = strings.Repeat("c", 64)
	if _, err := apply(q, changed); err == nil {
		t.Fatal("request ID reuse with changed authority accepted")
	}
	revoke := q
	revoke.Command, revoke.ExpiresAt = "revoke", time.Time{}
	revokeEvidence := evidence
	revokeEvidence.RequestID = "99999999-9999-4999-8999-999999999999"
	if _, err := owner.Exec(ctx, "REVOKE INSERT ON "+rel+" FROM "+role); err != nil {
		t.Fatal(err)
	}
	if _, err := apply(revoke, revokeEvidence); err == nil {
		t.Fatal("revoke accepted without audit INSERT")
	}
	var active bool
	if err := owner.QueryRow(ctx, "SELECT revoked_at IS NULL FROM admission_reviewer_grants WHERE operation_id=$1::uuid", q.OperationID).Scan(&active); err != nil || !active {
		t.Fatalf("failed audit did not roll back revoke: %v", err)
	}
	assertCounts(1, 1)
	if _, err := owner.Exec(ctx, "GRANT INSERT ON "+rel+" TO "+role); err != nil {
		t.Fatal(err)
	}
	terminal, err := apply(revoke, revokeEvidence)
	if err != nil || !terminal.Changed || terminal.RevokedAt.IsZero() {
		t.Fatalf("atomic revoke: %+v %v", terminal, err)
	}
	replayed, err := apply(revoke, revokeEvidence)
	if err != nil || replayed.Changed != terminal.Changed || !replayed.RevokedAt.Equal(terminal.RevokedAt) {
		t.Fatalf("terminal receipt replay: %+v %v", replayed, err)
	}
	assertCounts(1, 2)
	// The ordinary Writer ACL checks below are insufficient to protect
	// history against accidental future privilege expansion. Require
	// the independent append-only table boundary to reject mutation even
	// on the owner connection. A hostile owner can still disable triggers.
	for _, stmt := range []string{
		"UPDATE " + rel + " SET issuer_principal='forged'",
		"DELETE FROM " + rel,
		"TRUNCATE " + rel,
	} {
		var pgErr *pgconn.PgError
		if _, err := owner.Exec(ctx, stmt); !errors.As(err, &pgErr) || pgErr.Code != "23514" {
			t.Errorf("owner-side audit mutation not rejected by terminal guard: %s: %v", stmt, err)
		}
	}
	assertCounts(1, 2)
	for _, probe := range []struct {
		name, mutate, restore string
	}{
		{"disabled_row", "ALTER TABLE " + rel + " DISABLE TRIGGER reviewer_audit_candidate_row_guard", "ALTER TABLE " + rel + " ENABLE ALWAYS TRIGGER reviewer_audit_candidate_row_guard"},
		{"replica_only", "ALTER TABLE " + rel + " ENABLE REPLICA TRIGGER reviewer_audit_candidate_truncate_guard", "ALTER TABLE " + rel + " ENABLE ALWAYS TRIGGER reviewer_audit_candidate_truncate_guard"},
	} {
		t.Run(probe.name, func(t *testing.T) {
			if _, err := owner.Exec(ctx, probe.mutate); err != nil {
				t.Fatal(err)
			}
			defer func() {
				if _, err := owner.Exec(ctx, probe.restore); err != nil {
					t.Errorf("restore audit trigger: %v", err)
				}
			}()
			if _, err := apply(revoke, revokeEvidence); err == nil {
				t.Fatal("audit replay accepted drifted terminal authority")
			}
		})
		if _, err := apply(revoke, revokeEvidence); err != nil {
			t.Fatalf("restored audit trigger rejected: %v", err)
		}
	}
	for _, stmt := range []string{"UPDATE " + rel + " SET issuer_principal='forged'", "DELETE FROM " + rel, "TRUNCATE " + rel} {
		if _, err := writer.Exec(ctx, stmt); err == nil {
			t.Fatal("audit history mutation accepted")
		}
	}
}
