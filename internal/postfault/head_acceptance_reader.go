package postfault

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"time"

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
// and public schema creation. The dedicated ledger must not use RLS: a
// row-filtering policy could conceal a later revocation or renewal from
// the independent LOGIN. This is not a general database security audit.
const headAcceptanceReaderRoleSQL = `SELECT COALESCE((
	SELECT current_user = session_user
		AND r.rolcanlogin AND NOT r.rolsuper AND NOT r.rolbypassrls
		AND NOT r.rolcreaterole AND NOT r.rolcreatedb AND NOT r.rolreplication
		AND NOT pg_has_role(r.oid, c.relowner, 'MEMBER')
		AND NOT c.relrowsecurity AND NOT c.relforcerowsecurity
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
	row, err := r.currentRow(ctx, binding)
	return row.checkpoint, err
}

// RecoverCurrent reconciles only an exact known candidate ticket. It returns
// the original committed bytes after independent role, scope, Head, signature,
// digest and expiry checks. It does not re-sign, retry publication or recover
// an unknown operation ID if the caller lost the entire response.
func (r *HeadAcceptanceReader) RecoverCurrent(ctx context.Context, binding HeadAcceptanceBinding,
	ticket HeadAcceptanceCheckpoint, acceptor ed25519.PublicKey, keys map[string]ed25519.PublicKey,
	now time.Time) ([]byte, error) {
	if now.IsZero() || ticket.Revision == 0 || !validDigest(ticket.PayloadDigest) {
		return nil, ErrHeadAcceptance
	}
	started := time.Now()
	row, err := r.currentRow(ctx, binding)
	if err != nil || row.checkpoint != ticket || ctx.Err() != nil {
		return nil, ErrHeadAcceptance
	}
	if err := VerifyHeadAcceptanceAtCheckpoint(row.envelope, binding, acceptor, keys, now.Add(time.Since(started)), ticket); err != nil {
		return nil, ErrHeadAcceptance
	}
	return row.envelope, nil
}

// RecoverOperation resolves a caller-held request identity, not a guessed
// revision. Only the exact current, nonrevoked, unexpired signed operation
// can be returned. Older operations cannot be used to renew acceptance.
func (r *HeadAcceptanceReader) RecoverOperation(ctx context.Context, binding HeadAcceptanceBinding,
	operation HeadAcceptanceOperation, acceptor ed25519.PublicKey, keys map[string]ed25519.PublicKey,
	now time.Time) ([]byte, HeadAcceptanceCheckpoint, error) {
	var empty HeadAcceptanceCheckpoint
	if !operation.valid() || now.IsZero() {
		return nil, empty, ErrHeadAcceptance
	}
	started := time.Now()
	row, err := r.currentRow(ctx, binding)
	if err != nil || row.operationID != operation.ID || ctx.Err() != nil {
		return nil, empty, ErrHeadAcceptance
	}
	if err := VerifyHeadAcceptanceAtCheckpoint(row.envelope, binding, acceptor, keys, now.Add(time.Since(started)), row.checkpoint); err != nil {
		return nil, empty, ErrHeadAcceptance
	}
	signed, err := verifiedAcceptanceOperation(row.envelope)
	if err != nil || signed == nil || *signed != operation || ctx.Err() != nil {
		return nil, empty, ErrHeadAcceptance
	}
	return row.envelope, row.checkpoint, nil
}

func (r *HeadAcceptanceReader) currentRow(ctx context.Context, binding HeadAcceptanceBinding) (ledgerRow, error) {
	if r == nil || r.pool == nil || ctx == nil {
		return ledgerRow{}, ErrHeadAcceptance
	}
	scope, err := acceptanceLedgerScope(binding)
	if err != nil {
		return ledgerRow{}, err
	}
	tx, err := r.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return ledgerRow{}, ErrHeadAcceptance
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	var allowed bool
	if err := tx.QueryRow(ctx, headAcceptanceReaderRoleSQL).Scan(&allowed); err != nil || !allowed {
		return ledgerRow{}, ErrHeadAcceptance
	}
	row, err := readAcceptanceLedger(ctx, tx, scope)
	if err != nil || row.revoked || row.count != binding.AgentDHead.InspectCount ||
		row.head != binding.AgentDHead.Digest {
		return ledgerRow{}, ErrHeadAcceptance
	}
	if err := tx.Commit(ctx); err != nil || ctx.Err() != nil {
		return ledgerRow{}, ErrHeadAcceptance
	}
	return row, nil
}

// VerifyCurrentAcceptance brackets a TRUSTED read-only source verification
// with independent checkpoint reads. The caller must provision the reader,
// keys, binding, clock and callback independently of any model or source
// response. The callback is not a permission grant or an executor. This
// checks the exact checkpoint twice, not an atomic lease: revocation after
// the last read remains possible and must be checked by the effect owner.
func (r *HeadAcceptanceReader) VerifyCurrentAcceptance(ctx context.Context, raw []byte,
	binding HeadAcceptanceBinding, acceptor ed25519.PublicKey, keys map[string]ed25519.PublicKey,
	now time.Time, verifySource func(context.Context, time.Time) error) error {
	if ctx == nil || ctx.Err() != nil || now.IsZero() || verifySource == nil {
		return ErrHeadAcceptance
	}
	started := time.Now()
	current, err := r.Current(ctx, binding)
	if err != nil {
		return ErrHeadAcceptance
	}
	if err := VerifyHeadAcceptanceAtCheckpoint(raw, binding, acceptor, keys, now.Add(time.Since(started)), current); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := verifySource(ctx, now.Add(time.Since(started))); err != nil {
		return err
	}
	if ctx.Err() != nil {
		return ErrHeadAcceptance
	}
	latest, err := r.Current(ctx, binding)
	if err != nil || latest != current || ctx.Err() != nil {
		return ErrHeadAcceptance
	}
	return VerifyHeadAcceptanceAtCheckpoint(raw, binding, acceptor, keys, now.Add(time.Since(started)), latest)
}

// VerifyAcceptedAgentDRecovery is the concrete read-only recovery consumer.
// It uses the existing canonical AgentD mTLS verifier, not a second parser
// or a new dispatch path. The operator-provisioned independent Reader is
// mandatory. This is also the CLI verification path; no deployed issuer is provided.
func (r *HeadAcceptanceReader) VerifyAcceptedAgentDRecovery(ctx context.Context,
	raw []byte, binding HeadAcceptanceBinding, acceptor ed25519.PublicKey,
	keys map[string]ed25519.PublicKey, endpoint string, credentials *tls.Config,
	bundle Bundle, now time.Time) error {
	if bundle.Subject != binding.Subject || bundle.Fault.ID != binding.FaultID ||
		!bundle.Fault.At.Equal(binding.FaultAt) || binding.AgentDRef == nil || binding.AgentDHead == nil {
		return ErrHeadAcceptance
	}
	return r.VerifyCurrentAcceptance(ctx, raw, binding, acceptor, keys, now,
		func(sourceCtx context.Context, at time.Time) error {
			return FetchAndVerifyAgentDEvidence(sourceCtx, endpoint, credentials, bundle, keys,
				ExpectedAgentDWait{Ref: *binding.AgentDRef, GuardOperationID: binding.AgentDGuardOperationID},
				TrustedAgentDInspectHead{
					InspectCount:   binding.AgentDHead.InspectCount,
					JournalVersion: binding.AgentDHead.JournalVersion,
					Digest:         binding.AgentDHead.Digest,
				}, at)
		})
}
