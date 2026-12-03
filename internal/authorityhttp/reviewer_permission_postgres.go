package authorityhttp

import (
	"context"
	"regexp"
	"strings"

	"github.com/jackc/pgx/v5/pgxpool"
)

var reviewerSchema = regexp.MustCompile(`^[a-z][a-z0-9_]{0,62}$`)

// PostgresReviewerReader is a candidate for a separate dedicated read-only
// role. Its schema must be configured by the operator and attested by the
// mandatory Handler read guard. The existing seven-table authority role
// intentionally cannot read the new reviewer grants table.
type PostgresReviewerReader struct {
	pool   *pgxpool.Pool
	schema string
}

var _ ReviewerPermissionReader = (*PostgresReviewerReader)(nil)

func NewPostgresReviewerReader(pool *pgxpool.Pool, schema string) (*PostgresReviewerReader, error) {
	if pool == nil || !reviewerSchema.MatchString(schema) || strings.HasPrefix(schema, "pg_") || schema == "information_schema" {
		return nil, ErrReviewerPermissionUnavailable
	}
	return &PostgresReviewerReader{pool: pool, schema: "\"" + schema + "\""}, nil
}

// Guard's actor ID must be the exact ACP subject_id, not an external OAuth
// subject or a role name. A live explicit grant is mandatory even for RUNNER.
func (r *PostgresReviewerReader) VerifyReviewerPermission(ctx context.Context, tenant string, q GuardReviewerPermissionRequest) error {
	if r == nil || r.pool == nil || ctx == nil || ctx.Err() != nil {
		return ErrReviewerPermissionUnavailable
	}
	if !validTenant(tenant) || !q.valid() {
		return ErrReviewerPermissionDenied
	}
	s := r.schema
	query := `SELECT EXISTS (
		SELECT 1 FROM ` + s + `.admission_reviewer_grants g
		JOIN ` + s + `.admission_tenants t ON t.tenant_id=g.tenant_id
		JOIN ` + s + `.admission_principals i ON i.tenant_id=g.tenant_id AND i.principal_id=g.principal_id
		JOIN ` + s + `.admission_projects p ON p.tenant_id=g.tenant_id AND p.project_id=g.project_id
		JOIN ` + s + `.admission_memberships m ON m.tenant_id=g.tenant_id AND m.project_id=g.project_id
			AND m.principal_id=g.principal_id AND m.client_id=g.client_id
		WHERE g.tenant_id=$1 AND i.subject_id=$2 AND g.operation_id=$3::uuid
		  AND g.action_hash=$4 AND g.permission=$5
		  AND t.enabled AND i.enabled AND p.enabled AND m.enabled
		  AND g.policy_revision=p.policy_revision
		  AND g.revoked_at IS NULL AND g.expires_at > pg_catalog.clock_timestamp()
	)`
	var allowed bool
	if err := r.pool.QueryRow(ctx, query, tenant, q.ActorID, q.OperationID, q.ActionHash, q.Permission).Scan(&allowed); err != nil {
		return ErrReviewerPermissionUnavailable
	}
	if ctx.Err() != nil {
		return ErrReviewerPermissionUnavailable
	}
	if !allowed {
		return ErrReviewerPermissionDenied
	}
	return nil
}
