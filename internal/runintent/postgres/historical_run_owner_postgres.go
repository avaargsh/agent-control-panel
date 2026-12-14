package postgres

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// ResolveHistoricalRunOwner maps an authenticated issuer/subject to the
// canonical owner of an exactly identified accepted Run. It intentionally
// does not require continuation eligibility or return raw execution input.
// This internal candidate is NOT an evidence-read entitlement, event-scope
// authority, or execution grant. Deployment needs a dedicated read-only
// role and independent current entitlement checks before disclosure.
func (r *Repository) ResolveHistoricalRunOwner(ctx context.Context, ref HistoricalRunRef, claims HistoricalRunClaims) (HistoricalRunOwner, error) {
	var empty HistoricalRunOwner
	if r == nil || r.pool == nil || ctx == nil || ctx.Err() != nil {
		return empty, ErrCatalogUnavailable
	}
	if !validHistoricalRunSelector(ref, claims, time.Now()) {
		return empty, ErrCatalogDenied
	}
	schema := r.pool.Config().ConnConfig.RuntimeParams["search_path"]
	if schema == "" {
		schema = "public"
	}
	if !executionAuthoritySchema.MatchString(schema) || strings.HasPrefix(schema, "pg_") || schema == "information_schema" {
		return empty, ErrCatalogUnavailable
	}
	table := func(name string) string {
		return pgx.Identifier{schema, name}.Sanitize()
	}
	query := fmt.Sprintf(`
		SELECT i.tenant_id,i.project_id,u.subject_id,i.id::text,i.runtime_run_id,i.request_digest,u.principal_id
		FROM %s i
		JOIN %s t ON t.tenant_id=i.tenant_id
		JOIN %s p ON p.tenant_id=i.tenant_id AND p.project_id=i.project_id
		JOIN %s u ON u.tenant_id=i.tenant_id AND u.principal_id=i.principal_id
		  AND u.issuer=i.admission_issuer AND u.external_subject=i.admission_external_subject
		WHERE i.tenant_id=$1 AND i.project_id=$2 AND u.subject_id=$3
		  AND i.id=$4::uuid AND i.runtime_run_id=$5 AND i.request_digest=$6
		  AND i.workflow_id='agent-run/v1/'||$5 AND i.status='ACCEPTED'
		  AND u.issuer=$7 AND u.external_subject=$8
		  AND i.admission_client_id IS NOT NULL AND i.admission_client_id<>''
		  AND i.execution_input IS NOT NULL AND i.principal_snapshot_version='acp-principal/v1'
		  AND i.principal_subject_id=u.subject_id AND i.principal_actor_id=u.subject_id
		  AND t.enabled AND p.enabled AND u.enabled
		  AND $9::timestamptz > pg_catalog.clock_timestamp()
	`, table("run_intents"), table("admission_tenants"), table("admission_projects"), table("admission_principals"))
	var owner HistoricalRunOwner
	tx, err := r.pool.BeginTx(ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly})
	if err != nil {
		return empty, ErrCatalogUnavailable
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	err = tx.QueryRow(ctx, query, ref.TenantID, ref.ProjectID, ref.SubjectID, ref.RunIntentID, ref.RunID, ref.RequestDigest, claims.Issuer, claims.Subject, claims.ExpiresAt).Scan(
		&owner.Reference.TenantID, &owner.Reference.ProjectID, &owner.Reference.SubjectID,
		&owner.Reference.RunIntentID, &owner.Reference.RunID, &owner.Reference.RequestDigest, &owner.PrincipalID)
	if errors.Is(err, pgx.ErrNoRows) {
		return empty, ErrCatalogDenied
	}
	if err != nil || owner.Reference != ref || !historicalRunValue(owner.PrincipalID, 255) {
		return empty, ErrCatalogUnavailable
	}
	if err := tx.Commit(ctx); err != nil || ctx.Err() != nil {
		return empty, ErrCatalogUnavailable
	}
	if !claims.ExpiresAt.After(time.Now()) {
		return empty, ErrCatalogDenied
	}
	return owner, nil
}
