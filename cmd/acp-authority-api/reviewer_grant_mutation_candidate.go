package main

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/avaargsh/agent-control-panel/internal/admission"
	"github.com/jackc/pgx/v5"
)

var (
	reviewerMutationSchema = regexp.MustCompile(`^[a-z][a-z0-9_]{0,62}$`)
	reviewerMutationUUID   = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	reviewerMutationDigest = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

type reviewerGrantMutationResult struct {
	Changed   bool
	RevokedAt time.Time
}

var errReviewerGrantBindingConflict = errors.New("reviewer grant absent, terminal or binding conflict")

// applyReviewerGrantMutationCandidate is a private storage primitive, NOT
// an authorization service. Its result is transaction-local until COMMIT.
// A serving caller must authenticate, hold catalog locks, validate trusted
// action, attest the Writer role and persist authenticated audit evidence
// atomically. No such serving caller is wired. Do not expose this function
// to request handlers or treat successful storage as an approval or Permit.
func applyReviewerGrantMutationCandidate(ctx context.Context, tx pgx.Tx, schema string, q admission.ReviewerGrantIntent) (reviewerGrantMutationResult, error) {
	var out reviewerGrantMutationResult
	if ctx == nil || tx == nil || ctx.Err() != nil || !reviewerMutationSchema.MatchString(schema) ||
		strings.HasPrefix(schema, "pg_") || schema == "information_schema" ||
		!reviewerMutationUUID.MatchString(q.OperationID) || !reviewerMutationDigest.MatchString(q.ActionHash) ||
		q.TenantID == "" || q.ProjectID == "" || q.PrincipalID == "" || q.ClientID == "" || q.PolicyRevision == "" {
		return out, errReviewerGrantBindingConflict
	}
	if q.Permission != "approval.query" && q.Permission != "approval.decide" && q.Permission != "approval.revoke" {
		return out, errReviewerGrantBindingConflict
	}
	var serializable bool
	if err := tx.QueryRow(ctx, "SELECT pg_catalog.current_setting('transaction_isolation')='serializable' AND pg_catalog.current_setting('transaction_read_only')='off'").Scan(&serializable); err != nil || !serializable {
		return out, errors.New("reviewer mutation requires a writable serializable transaction")
	}
	relation := pgx.Identifier{schema, "admission_reviewer_grants"}.Sanitize()
	args := []any{q.TenantID, q.ProjectID, q.PrincipalID, q.ClientID, q.OperationID, q.ActionHash, q.Permission, q.PolicyRevision}
	const exact = " WHERE tenant_id=$1 AND project_id=$2 AND principal_id=$3 AND client_id=$4 AND operation_id=$5::uuid AND action_hash=$6 AND permission=$7 AND policy_revision=$8"
	switch q.Command {
	case "issue":
		// PostgreSQL timestamptz has microsecond resolution. Reject a
		// nonrepresentable expiry rather than silently broadening a grant.
		if !q.ExpiresAt.After(time.Now()) || !q.ExpiresAt.Equal(q.ExpiresAt.Truncate(time.Microsecond)) {
			return out, errReviewerGrantBindingConflict
		}
		args = append(args, q.ExpiresAt.UTC())
		tag, err := tx.Exec(ctx, "INSERT INTO "+relation+" (tenant_id,project_id,principal_id,client_id,operation_id,action_hash,permission,policy_revision,expires_at,revoked_at) VALUES ($1,$2,$3,$4,$5::uuid,$6,$7,$8,$9,NULL) ON CONFLICT (tenant_id,principal_id,operation_id,action_hash,permission) DO NOTHING", args...)
		if err != nil {
			return out, fmt.Errorf("insert reviewer grant: %w", err)
		}
		if tag.RowsAffected() == 1 {
			out.Changed = true
			return out, nil
		}
		var matched bool
		err = tx.QueryRow(ctx, "SELECT true FROM "+relation+exact+" AND expires_at=$9::timestamptz AND revoked_at IS NULL AND expires_at>pg_catalog.clock_timestamp() FOR SHARE", args...).Scan(&matched)
		if errors.Is(err, pgx.ErrNoRows) {
			return out, errReviewerGrantBindingConflict
		}
		if err != nil {
			return out, fmt.Errorf("read exact grant replay: %w", err)
		}
		if !matched {
			return out, errReviewerGrantBindingConflict
		}
		return out, nil
	case "revoke":
		if !q.ExpiresAt.IsZero() {
			return out, errReviewerGrantBindingConflict
		}
		err := tx.QueryRow(ctx, "UPDATE "+relation+" SET revoked_at=pg_catalog.clock_timestamp()"+exact+" AND revoked_at IS NULL RETURNING revoked_at", args...).Scan(&out.RevokedAt)
		if err == nil {
			out.Changed = true
			return out, nil
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return reviewerGrantMutationResult{}, fmt.Errorf("revoke reviewer grant: %w", err)
		}
		err = tx.QueryRow(ctx, "SELECT revoked_at FROM "+relation+exact+" AND revoked_at IS NOT NULL FOR SHARE", args...).Scan(&out.RevokedAt)
		if errors.Is(err, pgx.ErrNoRows) {
			return reviewerGrantMutationResult{}, errReviewerGrantBindingConflict
		}
		if err != nil {
			return reviewerGrantMutationResult{}, fmt.Errorf("read terminal grant replay: %w", err)
		}
		return out, nil
	default:
		return out, errReviewerGrantBindingConflict
	}
}
