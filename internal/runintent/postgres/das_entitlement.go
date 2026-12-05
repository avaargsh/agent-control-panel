package postgres

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/avaargsh/agent-control-panel/internal/researchlock"
	"github.com/avaargsh/agent-control-panel/internal/workspace"
	"github.com/jackc/pgx/v5"
)

// GetLiveDASEntitlement reads only an exact, currently active subscription
// from the authoritative PostgreSQL catalog (not the launch snapshot).
// Tenant context is derived from the persisted lock by the trusted service.
// The DB clock decides validity and the mere presence of a revocation
// permanently denies the original subscription identity. No latest policy,
// replacement subscription, cache, or cross-tenant fallback is permitted.
func (r *Repository) GetLiveDASEntitlement(ctx context.Context, lock researchlock.Lock) (researchlock.Entitlement, error) {
	var empty researchlock.Entitlement
	if r == nil || r.pool == nil {
		return empty, ErrCatalogUnavailable
	}
	if lock.Validate() != nil {
		return empty, researchlock.ErrUnauthorized
	}
	if err := ctx.Err(); err != nil {
		return empty, err
	}
	schema := r.pool.Config().ConnConfig.RuntimeParams["search_path"]
	if schema == "" {
		schema = "public"
	}
	if !executionAuthoritySchema.MatchString(schema) || strings.HasPrefix(schema, "pg_") || schema == "information_schema" {
		return empty, ErrCatalogUnavailable
	}
	tx, err := r.pool.BeginTx(ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly})
	if err != nil {
		return empty, ErrCatalogUnavailable
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	if _, err := tx.Exec(ctx, "SELECT set_config('app.tenant_id',$1,true)", lock.TenantID); err != nil {
		return empty, ErrCatalogUnavailable
	}
	table := func(name string) string { return pgx.Identifier{schema, name}.Sanitize() }
	query := fmt.Sprintf(`
		SELECT g.tenant_id,g.principal_id,g.package_id,g.subscription_id,g.policy_revision,g.valid_from,g.valid_until
		FROM %s g
		WHERE g.tenant_id=$1 AND g.subscription_id=$2 AND g.principal_id=$3
		  AND g.package_id=$4 AND g.policy_revision=$5
		  AND g.valid_from<=statement_timestamp() AND statement_timestamp()<g.valid_until
		  AND NOT EXISTS (SELECT 1 FROM %s v WHERE v.tenant_id=g.tenant_id AND v.subscription_id=g.subscription_id)
	`, table("das_entitlements"), table("das_entitlement_revocations"))
	var grant researchlock.Entitlement
	err = tx.QueryRow(ctx, query, lock.TenantID, lock.SubscriptionID, lock.PrincipalID, lock.PackageID, lock.PolicyRevision).
		Scan(&grant.TenantID, &grant.PrincipalID, &grant.PackageID, &grant.SubscriptionID, &grant.PolicyRevision, &grant.ValidFrom, &grant.ValidUntil)
	if errors.Is(err, pgx.ErrNoRows) {
		return empty, researchlock.ErrUnauthorized
	}
	if err != nil {
		return empty, ErrCatalogUnavailable
	}
	if err := tx.Commit(ctx); err != nil {
		return empty, ErrCatalogUnavailable
	}
	if err := ctx.Err(); err != nil {
		return empty, err
	}
	return grant, nil
}

// ReadCatalogWorkspaceEvidence uses the real authority store for both
// pre- and post-I/O entitlement checks. It does not expose an HTTP endpoint,
// grant Runtime lifecycle authority, or allow callers to select arbitrary pins.
func (r *Repository) ReadCatalogWorkspaceEvidence(ctx context.Context, ref ExecutionAuthorityRef, receipt WorkspaceCommitReceipt, asset workspace.Asset, reader WorkspaceAssetReader) ([]byte, error) {
	return r.ReadAuthorizedWorkspaceEvidence(ctx, ref, receipt, asset, reader, r.GetLiveDASEntitlement)
}
