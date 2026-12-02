package postfault

import (
	"context"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// HeadAcceptanceReader is the read-only consumer adapter for a dedicated,
// independently provisioned Head acceptance database. It exposes no writer,
// issuer or revocation operation. The operator must provision an exact
// authenticated reader LOGIN; no production credentials or grants are
// provisioned here. This is not a tenant-facing authorization API.
type HeadAcceptanceReader struct {
	pool *pgxpool.Pool
}

func NewHeadAcceptanceReader(pool *pgxpool.Pool) *HeadAcceptanceReader {
	return &HeadAcceptanceReader{pool: pool}
}

// Read the role and ledger row from the same read-only transaction. This
// preflight fences effective privileges on the acceptance table and TEMP
// and public schema creation; it is not a general database security audit.
const headAcceptanceReaderRoleSQL = `SELECT COALESCE((
	SELECT current_user = session_user
		AND r.rolcanlogin AND NOT r.rolsuper AND NOT r.rolbypassrls
		AND NOT r.rolcreaterole AND NOT r.rolcreatedb AND NOT r.rolreplication
		AND NOT pg_has_role(r.oid, c.relowner, 'MEMBER')
		AND has_schema_privilege(r.oid, 'public', 'USAGE')
		AND NOT has_schema_privilege(r.oid, 'public', 'CREATE')
		AND NOT has_database_privilege(r.oid, current_database(), 'CREATE')
		AND NOT has_database_privilege(r.oid, current_database(), 'TEMP')
		AND has_table_privilege(r.oid, c.oid, 'SELECT')
		AND NOT has_table_privilege(r.oid, c.oid, 'INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')
		AND NOT has_any_column_privilege(r.oid, c.oid, 'INSERT,UPDATE,REFERENCES')
		AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_auth_members m WHERE m.member=r.oid)
	FROM pg_catalog.pg_roles r
	JOIN pg_catalog.pg_class c ON c.oid=to_regclass('public.acp_g05_head_acceptance_ledger')
	WHERE r.rolname=current_user AND c.relkind='r'
), false)`

// Current returns only a nonrevoked checkpoint matching the exact requested
// Head and original scope. A result is a snapshot, not a permission lease;
// verify the independently signed statement and expiry at that checkpoint.
func (r *HeadAcceptanceReader) Current(ctx context.Context, binding HeadAcceptanceBinding) (HeadAcceptanceCheckpoint, error) {
	if r == nil || r.pool == nil || ctx == nil {
		return HeadAcceptanceCheckpoint{}, ErrHeadAcceptance
	}
	scope, err := acceptanceLedgerScope(binding)
	if err != nil {
		return HeadAcceptanceCheckpoint{}, err
	}
	tx, err := r.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return HeadAcceptanceCheckpoint{}, ErrHeadAcceptance
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	var allowed bool
	if err := tx.QueryRow(ctx, headAcceptanceReaderRoleSQL).Scan(&allowed); err != nil || !allowed {
		return HeadAcceptanceCheckpoint{}, ErrHeadAcceptance
	}
	row, err := readAcceptanceLedger(ctx, tx, scope)
	if err != nil || row.revoked || row.count != binding.AgentDHead.InspectCount ||
		row.head != binding.AgentDHead.Digest {
		return HeadAcceptanceCheckpoint{}, ErrHeadAcceptance
	}
	if err := tx.Commit(ctx); err != nil || ctx.Err() != nil {
		return HeadAcceptanceCheckpoint{}, ErrHeadAcceptance
	}
	return row.checkpoint, nil
}
