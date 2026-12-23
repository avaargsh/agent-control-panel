package main

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/avaargsh/agent-control-panel/internal/admission"
	"github.com/jackc/pgx/v5"
)

type reviewerFormalGrantReceipt struct {
	Changed         bool
	RevokedAt       time.Time
	Historical      bool
	RequestDigest   string
	AuthorityDigest string
}

// errReviewerCommitNotObserved is deliberately not named "aborted": a fresh
// read that does not see a receipt is not proof that an earlier COMMIT failed.
var errReviewerCommitNotObserved = errors.New("reviewer commit receipt not observed; outcome remains unknown")

// recoverReviewerGrantCommit resolves a lost COMMIT acknowledgement on a
// fresh primary transaction. It requires a new authenticated preflight proof
// and matches the stable request digest plus every persisted intent field.
// The returned authority digest is the original committed attempt's digest.
func recoverReviewerGrantCommit(ctx context.Context, tx pgx.Tx, schema string, proof *admission.ReviewerIssuerEvidence, requestID string, q admission.ReviewerGrantIntent) (reviewerFormalGrantReceipt, error) {
	var zero reviewerFormalGrantReceipt
	if ctx == nil || tx == nil || ctx.Err() != nil || proof == nil ||
		!reviewerMutationSchema.MatchString(schema) || !reviewerMutationUUID.MatchString(requestID) {
		return zero, admission.ErrPolicyUnavailable
	}
	binding, err := proof.BindAuditInTransaction(ctx, tx, schema, requestID, q)
	if err != nil {
		return zero, err
	}
	var serializable bool
	if err := tx.QueryRow(ctx, "SELECT pg_catalog.current_setting('transaction_isolation')='serializable'").Scan(&serializable); err != nil || !serializable {
		return zero, errors.New("reviewer commit recovery requires a serializable primary transaction")
	}
	var expiry any
	if q.Command == "issue" {
		expiry = q.ExpiresAt.UTC()
	}
	relation := pgx.Identifier{schema, "reviewer_grant_audit"}.Sanitize()
	var receipt reviewerFormalGrantReceipt
	var issuer string
	var exact bool
	var revoked *time.Time
	err = tx.QueryRow(ctx, "SELECT issuer_principal,request_digest,authority_digest,changed,revoked_at,(project_id=$3 AND principal_id=$4 AND client_id=$5 AND operation_id=$6::uuid AND action_hash=$7 AND permission=$8 AND policy_revision=$9 AND command=$10 AND requested_expires_at IS NOT DISTINCT FROM $11::timestamptz) FROM "+relation+" WHERE tenant_id=$1 AND request_id=$2::uuid", q.TenantID, requestID, q.ProjectID, q.PrincipalID, q.ClientID, q.OperationID, q.ActionHash, q.Permission, q.PolicyRevision, q.Command, expiry).Scan(&issuer, &receipt.RequestDigest, &receipt.AuthorityDigest, &receipt.Changed, &revoked, &exact)
	if errors.Is(err, pgx.ErrNoRows) {
		return zero, errReviewerCommitNotObserved
	}
	if err != nil {
		return zero, fmt.Errorf("read reviewer commit receipt: %w", err)
	}
	if !exact || issuer != binding.IssuerPrincipal || receipt.RequestDigest != binding.RequestDigest ||
		!reviewerMutationDigest.MatchString(receipt.AuthorityDigest) {
		return zero, errReviewerGrantBindingConflict
	}
	if revoked != nil {
		receipt.RevokedAt = *revoked
	}
	receipt.Historical = true
	return receipt, nil
}

// applyReviewerFormalGrantTransaction is an unmounted candidate. Its receipt
// remains provisional until the caller commits the outer transaction. The
// authority and runtime pin must be trusted service configuration, not
// request inputs. Historical receipts do not establish current permission.
// Neither this function nor its database profile prevents raw SQL forgery.
func applyReviewerFormalGrantTransaction(ctx context.Context, tx pgx.Tx, schema, login string, oid uint32, pin string, policy *admission.ReviewerIssuerPolicy, bearer, requestID string, q admission.ReviewerGrantIntent, authority admission.ReviewerActionEvidenceAuthority) (reviewerFormalGrantReceipt, error) {
	var zero reviewerFormalGrantReceipt
	if err := verifyReviewerAuditWriterOnTransaction(ctx, tx, schema, login, oid, pin); err != nil {
		return zero, err
	}
	if policy == nil || authority == nil || !reviewerMutationUUID.MatchString(requestID) {
		return zero, admission.ErrPolicyUnavailable
	}
	if q.Command == "issue" && !q.ExpiresAt.Equal(q.ExpiresAt.Truncate(time.Microsecond)) {
		return zero, errReviewerGrantBindingConflict
	}
	nested, err := tx.Begin(ctx)
	if err != nil {
		return zero, err
	}
	defer func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = nested.Rollback(cleanup)
	}()
	proof, err := policy.PreflightEvidenceInTransaction(ctx, nested, schema, bearer, requestID, q, authority)
	if err != nil {
		return zero, err
	}
	binding, err := proof.BindAuditInTransaction(ctx, nested, schema, requestID, q)
	if err != nil {
		return zero, err
	}
	var receipt reviewerFormalGrantReceipt
	receipt, err = recoverReviewerGrantCommit(ctx, nested, schema, proof, requestID, q)
	if err != nil && !errors.Is(err, errReviewerCommitNotObserved) {
		return zero, err
	}
	if errors.Is(err, errReviewerCommitNotObserved) {
		mutation, mutationErr := applyReviewerGrantMutationCandidate(ctx, nested, schema, q)
		if mutationErr != nil {
			return zero, mutationErr
		}
		var expiry any
		if q.Command == "issue" {
			expiry = q.ExpiresAt.UTC()
		}
		var revokedValue any
		if !mutation.RevokedAt.IsZero() {
			revokedValue = mutation.RevokedAt
		}
		relation := pgx.Identifier{schema, "reviewer_grant_audit"}.Sanitize()
		_, err = nested.Exec(ctx, "INSERT INTO "+relation+" (tenant_id,request_id,project_id,principal_id,client_id,operation_id,action_hash,permission,policy_revision,command,requested_expires_at,issuer_principal,authority_digest,request_digest,changed,revoked_at) VALUES ($1,$2::uuid,$3,$4,$5,$6::uuid,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16)", q.TenantID, requestID, q.ProjectID, q.PrincipalID, q.ClientID, q.OperationID, q.ActionHash, q.Permission, q.PolicyRevision, q.Command, expiry, binding.IssuerPrincipal, binding.AuthorityDigest, binding.RequestDigest, mutation.Changed, revokedValue)
		if err != nil {
			return zero, fmt.Errorf("append formal reviewer audit: %w", err)
		}
		receipt = reviewerFormalGrantReceipt{Changed: mutation.Changed, RevokedAt: mutation.RevokedAt, RequestDigest: binding.RequestDigest, AuthorityDigest: binding.AuthorityDigest}
	}
	if _, err := proof.BindAuditInTransaction(ctx, nested, schema, requestID, q); err != nil {
		return zero, err
	}
	if err := verifyReviewerAuditWriterOnTransaction(ctx, nested, schema, login, oid, pin); err != nil {
		return zero, err
	}
	// The role/catalog attestation can take time. Check the intersected
	// deadline again before committing the savepoint.
	if _, err := proof.BindAuditInTransaction(ctx, nested, schema, requestID, q); err != nil {
		return zero, err
	}
	if err := nested.Commit(ctx); err != nil {
		return zero, err
	}
	return receipt, nil
}
