package main

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/avaargsh/agent-control-panel/internal/admission"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func testReviewerGrantMutationStorage(t *testing.T, ctx context.Context, writer, owner *pgxpool.Pool, schema, login string, oid uint32, expected string) {
	t.Helper()
	q := admission.ReviewerGrantIntent{
		TenantID: "tenant-a", ProjectID: "project", PrincipalID: "principal", ClientID: "client",
		OperationID: "55555555-5555-4555-8555-555555555555", ActionHash: strings.Repeat("e", 64),
		Permission: "approval.decide", PolicyRevision: "policy", Command: "issue",
		ExpiresAt: time.Now().UTC().Truncate(time.Microsecond).Add(5 * time.Minute),
	}
	apply := func(intent admission.ReviewerGrantIntent, commit bool) (reviewerGrantMutationResult, error) {
		tx, err := writer.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.Serializable})
		if err != nil {
			return reviewerGrantMutationResult{}, err
		}
		defer tx.Rollback(context.Background())
		if err := verifyReviewerLockWriterOnTransaction(ctx, tx, schema, login, oid, expected); err != nil {
			return reviewerGrantMutationResult{}, err
		}
		result, err := applyReviewerGrantMutationCandidate(ctx, tx, schema, intent)
		if err != nil || !commit {
			return result, err
		}
		if err := tx.Commit(ctx); err != nil {
			return reviewerGrantMutationResult{}, err
		}
		return result, nil
	}
	assertAbsent := func(operation string) {
		t.Helper()
		var count int
		if err := owner.QueryRow(ctx, "SELECT count(*) FROM admission_reviewer_grants WHERE operation_id=$1::uuid", operation).Scan(&count); err != nil || count != 0 {
			t.Fatalf("unexpected persisted grant: %d %v", count, err)
		}
	}
	rolledBack, err := apply(q, false)
	if err != nil || !rolledBack.Changed {
		t.Fatalf("transaction-local insert failed: %+v %v", rolledBack, err)
	}
	assertAbsent(q.OperationID)
	first, err := apply(q, true)
	if err != nil || !first.Changed || !first.RevokedAt.IsZero() {
		t.Fatalf("first issue failed: %+v %v", first, err)
	}
	retry, err := apply(q, true)
	if err != nil || retry.Changed || !retry.RevokedAt.IsZero() {
		t.Fatalf("exact issue replay failed: %+v %v", retry, err)
	}
	for _, changed := range []admission.ReviewerGrantIntent{
		func() admission.ReviewerGrantIntent { x := q; x.ExpiresAt = x.ExpiresAt.Add(time.Second); return x }(),
		func() admission.ReviewerGrantIntent { x := q; x.PolicyRevision = "other-policy"; return x }(),
		func() admission.ReviewerGrantIntent { x := q; x.ProjectID = "other-project"; return x }(),
		func() admission.ReviewerGrantIntent { x := q; x.ClientID = "other-client"; return x }(),
	} {
		if _, err := apply(changed, true); err == nil {
			t.Fatal("same primary key with altered binding accepted")
		}
	}
	revoke := q
	revoke.Command, revoke.ExpiresAt = "revoke", time.Time{}
	firstRevoke, err := apply(revoke, true)
	if err != nil || !firstRevoke.Changed || firstRevoke.RevokedAt.IsZero() {
		t.Fatalf("first revoke failed: %+v %v", firstRevoke, err)
	}
	retryRevoke, err := apply(revoke, true)
	if err != nil || retryRevoke.Changed || !retryRevoke.RevokedAt.Equal(firstRevoke.RevokedAt) {
		t.Fatalf("terminal replay changed receipt: %+v %v", retryRevoke, err)
	}
	if _, err := apply(q, true); err == nil {
		t.Fatal("revoked grant resurrected")
	}
	missing := revoke
	missing.OperationID = "66666666-6666-4666-8666-666666666666"
	if _, err := apply(missing, true); err == nil {
		t.Fatal("missing grant revoked")
	}
	foreign := q
	foreign.TenantID, foreign.OperationID = "tenant-b", missing.OperationID
	if _, err := apply(foreign, true); err == nil {
		t.Fatal("foreign grant inserted")
	}
	assertAbsent(missing.OperationID)
	var count int
	var persisted time.Time
	if err := owner.QueryRow(ctx, "SELECT count(*),max(revoked_at) FROM admission_reviewer_grants WHERE operation_id=$1::uuid", q.OperationID).Scan(&count, &persisted); err != nil || count != 1 || !persisted.Equal(firstRevoke.RevokedAt) {
		t.Fatalf("committed terminal history mismatch: %d %v %v", count, persisted, err)
	}
}
