package postgres

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

// TraceReadCandidate is a point-in-time catalog projection, not a grant.
// It carries no trace identifiers, route, credential, or execution authority.
type TraceReadCandidate struct {
	TenantID       string
	ProjectID      string
	PrincipalID    string
	PolicyRevision string
}

// ResolveTraceReadCandidate reads the existing ACP catalog with exact
// authenticated identity and requested tenant/project. VIEWER is the narrow
// proposed candidate role; RUNNER is not implicitly a trace reader.
// No new catalog, writer, state transition or public API is introduced.
func (r *Repository) ResolveTraceReadCandidate(ctx context.Context, tenant, project string, claims CatalogClaims) (TraceReadCandidate, error) {
	var out TraceReadCandidate
	if r == nil || r.pool == nil {
		return out, ErrCatalogUnavailable
	}
	if tenant == "" || project == "" || claims.Issuer == "" || claims.Subject == "" ||
		claims.ClientID == "" || !claims.ExpiresAt.After(time.Now()) {
		return out, ErrCatalogDenied
	}
	err := r.pool.QueryRow(ctx, `
		SELECT t.tenant_id, p.project_id, i.principal_id, p.policy_revision
		FROM admission_tenants t
		JOIN admission_projects p ON p.tenant_id=t.tenant_id
		JOIN admission_principals i ON i.tenant_id=t.tenant_id
		JOIN admission_memberships m ON m.tenant_id=i.tenant_id
		  AND m.principal_id=i.principal_id AND m.project_id=p.project_id
		WHERE t.tenant_id=$1 AND p.project_id=$2 AND i.issuer=$3
		  AND i.external_subject=$4 AND m.client_id=$5
		  AND t.enabled AND p.enabled AND i.enabled AND m.enabled
		  AND m.role='VIEWER' AND $6::timestamptz > clock_timestamp()
	`, tenant, project, claims.Issuer, claims.Subject, claims.ClientID, claims.ExpiresAt).
		Scan(&out.TenantID, &out.ProjectID, &out.PrincipalID, &out.PolicyRevision)
	if errors.Is(err, pgx.ErrNoRows) {
		return TraceReadCandidate{}, ErrCatalogDenied
	}
	if err != nil || out.TenantID != tenant || out.ProjectID != project {
		return TraceReadCandidate{}, ErrCatalogUnavailable
	}
	return out, nil
}
