package postgres

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// ProjectMembershipSnapshot is a point-in-time catalog fact, not a grant.
// The caller must authenticate current identity and independently apply an
// approved operation-specific policy; neither membership nor role authorizes
// Trace access, RunIntent creation, protected effects, or backend selection.
type ProjectMembershipSnapshot struct {
	TenantID       string
	ProjectID      string
	PrincipalID    string
	PolicyRevision string
	Role           string
}

// ResolveProjectMembership reads the existing ACP catalog for exact
// authenticated issuer/subject/client and requested tenant/project.
// Return the stored role as data, never translate it into a permission.
// No new catalog, writer, state transition or public API is introduced.
func (r *Repository) ResolveProjectMembership(ctx context.Context, tenant, project string, claims CatalogClaims) (ProjectMembershipSnapshot, error) {
	var out ProjectMembershipSnapshot
	if r == nil || r.pool == nil {
		return out, ErrCatalogUnavailable
	}
	return resolveProjectMembership(ctx, r.pool, "", tenant, project, claims, false)
}

type projectMembershipQuery interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}

// ResolveProjectMembershipInTransaction uses the supplied connection and
// explicitly qualified catalog, never a second connection or search_path.
// It locks the matching catalog rows FOR SHARE until the caller ends the
// transaction. This requires a separately qualified lock-only role profile.
// It returns a fact, not a durable authorization.
func ResolveProjectMembershipInTransaction(ctx context.Context, tx pgx.Tx, schema, tenant, project string, claims CatalogClaims) (ProjectMembershipSnapshot, error) {
	if ctx == nil || tx == nil || !reviewerPolicyName.MatchString(schema) || strings.HasPrefix(schema, "pg_") || schema == "information_schema" {
		return ProjectMembershipSnapshot{}, ErrCatalogUnavailable
	}
	return resolveProjectMembership(ctx, tx, pgx.Identifier{schema}.Sanitize()+".", tenant, project, claims, true)
}

func resolveProjectMembership(ctx context.Context, q projectMembershipQuery, prefix, tenant, project string, claims CatalogClaims, lock bool) (ProjectMembershipSnapshot, error) {
	var out ProjectMembershipSnapshot
	if tenant == "" || project == "" || claims.Issuer == "" || claims.Subject == "" ||
		claims.ClientID == "" || !claims.ExpiresAt.After(time.Now()) {
		return out, ErrCatalogDenied
	}
	sql := `
		SELECT t.tenant_id, p.project_id, i.principal_id, p.policy_revision, m.role
		FROM ` + prefix + `admission_tenants t
		JOIN ` + prefix + `admission_projects p ON p.tenant_id=t.tenant_id
		JOIN ` + prefix + `admission_principals i ON i.tenant_id=t.tenant_id
		JOIN ` + prefix + `admission_memberships m ON m.tenant_id=i.tenant_id
		  AND m.principal_id=i.principal_id AND m.project_id=p.project_id
		WHERE t.tenant_id=$1 AND p.project_id=$2 AND i.issuer=$3
		  AND i.external_subject=$4 AND m.client_id=$5
		  AND t.enabled AND p.enabled AND i.enabled AND m.enabled
		  AND $6::timestamptz > pg_catalog.clock_timestamp()
	`
	if lock {
		sql += " FOR SHARE OF t,p,i,m"
	}
	err := q.QueryRow(ctx, sql, tenant, project, claims.Issuer, claims.Subject, claims.ClientID, claims.ExpiresAt).
		Scan(&out.TenantID, &out.ProjectID, &out.PrincipalID, &out.PolicyRevision, &out.Role)
	if errors.Is(err, pgx.ErrNoRows) {
		return ProjectMembershipSnapshot{}, ErrCatalogDenied
	}
	if err != nil || out.TenantID != tenant || out.ProjectID != project ||
		(out.Role != "RUNNER" && out.Role != "VIEWER") {
		return ProjectMembershipSnapshot{}, ErrCatalogUnavailable
	}
	return out, nil
}
