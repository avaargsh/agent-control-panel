package main

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/avaargsh/agent-control-panel/internal/admission"
	runpg "github.com/avaargsh/agent-control-panel/internal/runintent/postgres"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func testReviewerFormalGrantTransaction(t *testing.T, ctx context.Context, owner, writer *pgxpool.Pool, schema, login string, oid uint32) {
	t.Helper()
	for _, stmt := range []string{
		"INSERT INTO admission_principals VALUES ('tenant-a','https://id.example','formal-issuer','formal-issuer','formal-issuer',true)",
		"INSERT INTO admission_memberships VALUES ('tenant-a','project','formal-issuer','formal-client','RUNNER',true)",
	} {
		if _, err := owner.Exec(ctx, stmt); err != nil {
			t.Fatal(err)
		}
	}
	defer func() {
		for _, stmt := range []string{
			"DELETE FROM admission_memberships WHERE tenant_id='tenant-a' AND principal_id='formal-issuer'",
			"DELETE FROM admission_principals WHERE tenant_id='tenant-a' AND principal_id='formal-issuer'",
		} {
			if _, err := owner.Exec(ctx, stmt); err != nil {
				t.Errorf("restore issuer fixture: %v", err)
			}
		}
	}()
	pin, err := reviewerAuditRuntimeFingerprint(ctx, owner, schema)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	id := admission.Identity{Issuer: "https://id.example", Subject: "formal-issuer", ClientID: "formal-client", Scope: admission.ReviewerGrantManageScope, ExpiresAt: now.Add(10 * time.Minute)}
	issue := admission.ReviewerGrantIntent{
		TenantID: "tenant-a", ProjectID: "project", PrincipalID: "principal", ClientID: "client",
		OperationID: "cccccccc-cccc-4ccc-8ccc-cccccccccccc", ActionHash: strings.Repeat("e", 64),
		Permission: "approval.decide", PolicyRevision: "policy", Command: "issue", ExpiresAt: now.Add(5 * time.Minute),
	}
	revoke := issue
	revoke.Command, revoke.ExpiresAt = "revoke", time.Time{}
	changed := issue
	changed.ExpiresAt = changed.ExpiresAt.Add(time.Second)
	entries := []admission.ReviewerIssuerEntry{}
	for _, q := range []admission.ReviewerGrantIntent{issue, revoke, changed} {
		entries = append(entries, admission.ReviewerIssuerEntry{Issuer: id.Issuer, Subject: id.Subject, ClientID: id.ClientID, PrincipalID: "formal-issuer", Intent: q})
	}
	policy, err := admission.NewReviewerIssuerPolicy(lockOnlyIdentityFixture{id}, runpg.New(writer), now.Add(20*time.Minute), entries)
	if err != nil {
		t.Fatal(err)
	}
	authority := func(_ context.Context, _ pgx.Tx, req admission.ReviewerActionEvidenceRequest) (admission.ReviewerActionEvidenceReceipt, error) {
		return admission.ReviewerActionEvidenceReceipt{Request: req, SourceDigest: strings.Repeat("b", 64), ExpiresAt: time.Now().UTC().Add(time.Minute)}, nil
	}
	const issueID = "dddddddd-dddd-4ddd-8ddd-dddddddddddd"
	const revokeID = "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee"
	var errReviewerCommitAckLost = errors.New("simulated client lost COMMIT acknowledgement")
	applyWith := func(pool *pgxpool.Pool, activePolicy *admission.ReviewerIssuerPolicy, q admission.ReviewerGrantIntent, request string, commit, loseAck bool) (reviewerFormalGrantReceipt, error) {
		tx, err := pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.Serializable})
		if err != nil {
			return reviewerFormalGrantReceipt{}, err
		}
		defer tx.Rollback(context.Background())
		r, callErr := applyReviewerFormalGrantTransaction(ctx, tx, schema, login, oid, pin, activePolicy, "fixture-token", request, q, authority)
		if commit {
			if err := tx.Commit(ctx); err != nil {
				return reviewerFormalGrantReceipt{}, err
			}
			if loseAck {
				return reviewerFormalGrantReceipt{}, errReviewerCommitAckLost
			}
		}
		return r, callErr
	}
	apply := func(q admission.ReviewerGrantIntent, request string, commit bool) (reviewerFormalGrantReceipt, error) {
		return applyWith(writer, policy, q, request, commit, false)
	}
	counts := func(g, a int) {
		t.Helper()
		var gotG, gotA int
		if err := owner.QueryRow(ctx, "SELECT (SELECT count(*) FROM admission_reviewer_grants WHERE operation_id=$1::uuid),(SELECT count(*) FROM reviewer_grant_audit WHERE operation_id=$1::uuid)", issue.OperationID).Scan(&gotG, &gotA); err != nil || gotG != g || gotA != a {
			t.Fatalf("formal grant/audit state: %d/%d want %d/%d %v", gotG, gotA, g, a, err)
		}
	}
	if r, err := apply(issue, issueID, false); err != nil || !r.Changed {
		t.Fatalf("transaction-local issue: %+v %v", r, err)
	}
	counts(0, 0)
	if _, err := applyWith(writer, policy, issue, issueID, true, true); !errors.Is(err, errReviewerCommitAckLost) {
		t.Fatalf("expected simulated lost COMMIT acknowledgement, got %v", err)
	}
	counts(1, 1)
	// A fresh pool models reconnect after the client cannot determine whether
	// COMMIT succeeded. The exact stable request and issuer must recover the
	// original durable receipt; absence must never be called "aborted".
	recoveryPool, err := pgxpool.NewWithConfig(ctx, writer.Config().Copy())
	if err != nil {
		t.Fatal(err)
	}
	defer recoveryPool.Close()
	recoveryPolicy, err := admission.NewReviewerIssuerPolicy(lockOnlyIdentityFixture{id}, runpg.New(recoveryPool), now.Add(20*time.Minute), entries)
	if err != nil {
		t.Fatal(err)
	}
	recoveryTx, err := recoveryPool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.Serializable})
	if err != nil {
		t.Fatal(err)
	}
	recoveryProof, err := recoveryPolicy.PreflightEvidenceInTransaction(ctx, recoveryTx, schema, "fixture-token", issueID, issue, authority)
	if err != nil {
		_ = recoveryTx.Rollback(context.Background())
		t.Fatal(err)
	}
	recoveryBinding, err := recoveryProof.BindAuditInTransaction(ctx, recoveryTx, schema, issueID, issue)
	if err != nil {
		_ = recoveryTx.Rollback(context.Background())
		t.Fatal(err)
	}
	first, err := recoverReviewerGrantCommit(ctx, recoveryTx, schema, recoveryBinding, issueID, issue)
	if err != nil || !first.Historical || !first.Changed || !reviewerMutationDigest.MatchString(first.AuthorityDigest) {
		_ = recoveryTx.Rollback(context.Background())
		t.Fatalf("recover durable COMMIT receipt: %+v %v", first, err)
	}
	if err := recoveryTx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	counts(1, 1)
	retry, err := apply(issue, issueID, true)
	if err != nil || !retry.Historical || retry.AuthorityDigest != first.AuthorityDigest || retry.RequestDigest != first.RequestDigest {
		t.Fatalf("formal issue replay: %+v %v", retry, err)
	}
	if _, err := apply(changed, issueID, true); err == nil {
		t.Fatal("request ID reuse accepted with altered expiry")
	}
	counts(1, 1)
	terminal, err := apply(revoke, revokeID, true)
	if err != nil || !terminal.Changed || terminal.RevokedAt.IsZero() {
		t.Fatalf("formal revoke: %+v %v", terminal, err)
	}
	counts(1, 2)
	retry, err = apply(revoke, revokeID, true)
	if err != nil || !retry.Historical || !retry.RevokedAt.Equal(terminal.RevokedAt) {
		t.Fatalf("formal revoke replay: %+v %v", retry, err)
	}
	retry, err = apply(issue, issueID, true)
	if err != nil || !retry.Historical || retry.AuthorityDigest != first.AuthorityDigest {
		t.Fatalf("historical issue after revoke: %+v %v", retry, err)
	}
	counts(1, 2)
	var revoked bool
	if err := owner.QueryRow(ctx, "SELECT revoked_at IS NOT NULL FROM admission_reviewer_grants WHERE operation_id=$1::uuid", issue.OperationID).Scan(&revoked); err != nil || !revoked {
		t.Fatalf("historical receipt resurrected grant: %v", err)
	}
}
