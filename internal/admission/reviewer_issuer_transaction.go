package admission

import (
	"context"
	"errors"
	"regexp"
	"strings"
	"time"

	runpg "github.com/avaargsh/agent-control-panel/internal/runintent/postgres"
	"github.com/jackc/pgx/v5"
)

var reviewerTransactionSchema = regexp.MustCompile(`^[a-z][a-z0-9_]{0,62}$`)

// ReviewerActionPreflight is a trusted, host-injected action authority.
// The current candidate does not supply a concrete Guard action resolver.
type ReviewerActionPreflight func(context.Context, pgx.Tx, ReviewerGrantIntent) error

// PreflightInTransaction is an unmounted candidate, not a write permit.
// The caller must supply the dedicated attested Writer transaction and a
// trusted action authority. Both issuer and recipient membership reads use
// the same serializable snapshot and hold row locks through transaction end.
// The v17 SELECT-only profile cannot yet acquire those locks: it must fail
// closed until a separately attested lock-only profile is qualified.
// No write, commit, audit receipt or role
// attestation is performed here. Serialization alone does not guarantee
// real-time revocation ordering against an external authority.
func (p *ReviewerIssuerPolicy) PreflightInTransaction(ctx context.Context, tx pgx.Tx, schema, bearer string, requested ReviewerGrantIntent, action ReviewerActionPreflight) error {
	return p.preflightInTransaction(ctx, tx, schema, bearer, requested, action, nil)
}

func (p *ReviewerIssuerPolicy) preflightInTransaction(ctx context.Context, tx pgx.Tx, schema, bearer string, requested ReviewerGrantIntent, action ReviewerActionPreflight, observe func(runpg.CatalogClaims, runpg.ProjectMembershipSnapshot)) error {
	if p == nil || ctx == nil || ctx.Err() != nil || reviewerIssuerNil(tx) || action == nil ||
		!reviewerTransactionSchema.MatchString(schema) || strings.HasPrefix(schema, "pg_") || schema == "information_schema" {
		return ErrPolicyUnavailable
	}
	var usable bool
	if err := tx.QueryRow(ctx, "SELECT current_setting('transaction_isolation')='serializable' AND current_setting('transaction_read_only')='off'").Scan(&usable); err != nil || !usable {
		return ErrPolicyUnavailable
	}
	var identityExpiry time.Time
	err := p.authorizeWithMembership(ctx, bearer, requested, func(ctx context.Context, tenant, project string, claims runpg.CatalogClaims) (runpg.ProjectMembershipSnapshot, error) {
		identityExpiry = claims.ExpiresAt
		current, err := runpg.ResolveProjectMembershipInTransaction(ctx, tx, schema, tenant, project, claims)
		if err == nil && observe != nil {
			observe(claims, current)
		}
		return current, err
	})
	if err != nil {
		return err
	}
	q := normalizeReviewerGrantIntent(requested)
	prefix := pgx.Identifier{schema}.Sanitize() + "."
	var recipient bool
	err = tx.QueryRow(ctx, `
			SELECT true FROM `+prefix+`admission_tenants t
			JOIN `+prefix+`admission_projects p ON p.tenant_id=t.tenant_id
			JOIN `+prefix+`admission_principals i ON i.tenant_id=t.tenant_id
			JOIN `+prefix+`admission_memberships m ON m.tenant_id=i.tenant_id
			  AND m.principal_id=i.principal_id AND m.project_id=p.project_id
			WHERE t.tenant_id=$1 AND p.project_id=$2 AND i.principal_id=$3
			  AND m.client_id=$4 AND p.policy_revision=$5
			  AND t.enabled AND p.enabled AND i.enabled AND m.enabled
			  AND m.role IN ('RUNNER','VIEWER')
			  AND $6::timestamptz > pg_catalog.clock_timestamp()
			FOR SHARE OF t,p,i,m
	`, q.TenantID, q.ProjectID, q.PrincipalID, q.ClientID, q.PolicyRevision, identityExpiry).Scan(&recipient)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrPolicyDenied
	}
	if err != nil {
		return ErrPolicyUnavailable
	}
	if !recipient {
		return ErrPolicyDenied
	}
	if err := action(ctx, tx, q); err != nil {
		if errors.Is(err, ErrPolicyDenied) {
			return ErrPolicyDenied
		}
		return ErrPolicyUnavailable
	}
	now := time.Now()
	if ctx.Err() != nil || !p.expiresAt.After(now) || !validReviewerGrantIntent(q, now, p.expiresAt) {
		return ErrPolicyUnavailable
	}
	if !identityExpiry.After(now) {
		return ErrUnauthenticated
	}
	return nil
}
