package postfault

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// HeadAcceptanceLedger is an owner-only persistence candidate. The pool and
// trust roots must be independently provisioned. It is not an issuer, HTTP
// authorization endpoint, source-chain verifier, or production role grant.
// The trusted acceptance owner MUST verify original ACP/Guard state and the
// complete source extension before signing a new acceptance. This ledger
// cannot protect against a malicious database owner or storage rollback.
type HeadAcceptanceLedger struct {
	pool     *pgxpool.Pool
	acceptor ed25519.PublicKey
	keys     map[string]ed25519.PublicKey
}

func NewHeadAcceptanceLedger(pool *pgxpool.Pool, acceptor ed25519.PublicKey, keys map[string]ed25519.PublicKey) (*HeadAcceptanceLedger, error) {
	if pool == nil || len(acceptor) != ed25519.PublicKeySize || len(keys) != 4 {
		return nil, ErrHeadAcceptance
	}
	s := &HeadAcceptanceLedger{pool: pool, acceptor: bytes.Clone(acceptor), keys: make(map[string]ed25519.PublicKey, 4)}
	for _, role := range []string{"runtime", "sandbox", "agentd", "guard"} {
		key := keys[role]
		if len(key) != ed25519.PublicKeySize || bytes.Equal(key, acceptor) {
			return nil, ErrHeadAcceptance
		}
		for _, prior := range s.keys {
			if bytes.Equal(key, prior) {
				return nil, ErrHeadAcceptance
			}
		}
		s.keys[role] = bytes.Clone(key)
	}
	return s, nil
}

func acceptanceLedgerScope(b HeadAcceptanceBinding) (string, error) {
	if b.Schema != HeadAcceptanceBindingVersion || !validSubject(b.Subject) ||
		!safeID(b.FaultID) || b.FaultAt.IsZero() || b.AgentDRef == nil ||
		!validAgentDEvidenceRef(*b.AgentDRef) || b.AgentDRef.TenantID != b.Subject.TenantID ||
		b.AgentDRef.RunID != b.Subject.RunID || b.AgentDGuardOperationID != b.Subject.GuardOperationID ||
		b.AgentDHead == nil || b.AgentDHead.InspectCount == 0 ||
		b.AgentDHead.InspectCount > maxAgentDEvidenceEvents ||
		b.AgentDHead.JournalVersion != b.AgentDHead.InspectCount || !validDigest(b.AgentDHead.Digest) {
		return "", ErrHeadAcceptance
	}
	// Exclude only the mutable Inspect head. Original fault, Run, attempt,
	// process and Permit identity remain immutable parts of the scope.
	b.AgentDHead = nil
	b.FaultAt = b.FaultAt.UTC()
	raw, err := json.Marshal(b)
	if err != nil {
		return "", ErrHeadAcceptance
	}
	digest := sha256.Sum256(raw)
	return "sha256:" + hex.EncodeToString(digest[:]), nil
}

// ErrHeadAcceptanceCommitUnknown identifies a candidate ticket that MUST be
// reconciled against the independent reader before it can be treated as committed.
var ErrHeadAcceptanceCommitUnknown = errors.New("Head acceptance commit outcome unknown")

type ledgerRow struct {
	checkpoint  HeadAcceptanceCheckpoint
	count       uint64
	head        string
	revoked     bool
	envelope    []byte
	operationID string
}

type ledgerQueryer interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}

func readAcceptanceLedger(ctx context.Context, q ledgerQueryer, scope string) (ledgerRow, error) {
	var row ledgerRow
	var revision, count int64
	err := q.QueryRow(ctx, `SELECT revision,payload_digest,inspect_count,head_digest,revoked,envelope,COALESCE(operation_id,'')
		FROM public.acp_g05_head_acceptance_ledger WHERE scope_digest=$1
		ORDER BY revision DESC LIMIT 1`, scope).Scan(&revision, &row.checkpoint.PayloadDigest, &count, &row.head, &row.revoked, &row.envelope, &row.operationID)
	if err != nil {
		return ledgerRow{}, err
	}
	if revision <= 0 || count <= 0 || count > maxAgentDEvidenceEvents ||
		!validDigest(row.checkpoint.PayloadDigest) || !validDigest(row.head) ||
		len(row.envelope) > MaxHeadAcceptanceBytes || (row.revoked && row.envelope != nil) {
		return ledgerRow{}, ErrHeadAcceptance
	}
	row.checkpoint.Revision = uint64(revision)
	row.count = uint64(count)
	return row, nil
}

// Current reads the latest nonrevoked checkpoint for the exact original
// scope. It is a snapshot, not an authorization lease. The consumer must
// separately verify the signed statement and its lifetime at this checkpoint.
func (s *HeadAcceptanceLedger) Current(ctx context.Context, binding HeadAcceptanceBinding) (HeadAcceptanceCheckpoint, error) {
	if s == nil || s.pool == nil || ctx == nil {
		return HeadAcceptanceCheckpoint{}, ErrHeadAcceptance
	}
	scope, err := acceptanceLedgerScope(binding)
	if err != nil {
		return HeadAcceptanceCheckpoint{}, err
	}
	row, err := readAcceptanceLedger(ctx, s.pool, scope)
	if err != nil || row.revoked {
		return HeadAcceptanceCheckpoint{}, ErrHeadAcceptance
	}
	return row.checkpoint, nil
}

// Append checks the signed acceptance, then commits exactly the next
// revision. Initial enrollment requires the zero checkpoint and revision 1.
// Two writers racing on the same expected revision cannot both insert the
// unique next revision. Commit failure may be ambiguous: reconcile Current,
// never assume success or retry blindly. An ambiguous Append commit returns
// its candidate ticket with ErrHeadAcceptanceCommitUnknown, NOT a success.
// No untrusted caller may invoke this
// owner-only adapter or select its binding/keys/clock.
func (s *HeadAcceptanceLedger) Append(ctx context.Context, binding HeadAcceptanceBinding, raw []byte, expected HeadAcceptanceCheckpoint, now time.Time) (HeadAcceptanceCheckpoint, error) {
	if s == nil || s.pool == nil || ctx == nil {
		return HeadAcceptanceCheckpoint{}, ErrHeadAcceptance
	}
	scope, err := acceptanceLedgerScope(binding)
	if err != nil {
		return HeadAcceptanceCheckpoint{}, err
	}
	candidate, err := VerifyHeadAcceptance(raw, binding, s.acceptor, s.keys, now)
	if err != nil || candidate.Revision > math.MaxInt64 ||
		expected.Revision >= math.MaxInt64 || candidate.Revision != expected.Revision+1 {
		return HeadAcceptanceCheckpoint{}, ErrHeadAcceptance
	}
	operation, err := verifiedAcceptanceOperation(raw)
	if err != nil {
		return HeadAcceptanceCheckpoint{}, ErrHeadAcceptance
	}
	var operationID string
	if operation != nil {
		operationID = operation.ID
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return HeadAcceptanceCheckpoint{}, ErrHeadAcceptance
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	prior, err := readAcceptanceLedger(ctx, tx, scope)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		if expected != (HeadAcceptanceCheckpoint{}) {
			return HeadAcceptanceCheckpoint{}, ErrHeadAcceptance
		}
	case err != nil || prior.revoked || prior.checkpoint != expected:
		return HeadAcceptanceCheckpoint{}, ErrHeadAcceptance
	default:
		if binding.AgentDHead.InspectCount < prior.count ||
			(binding.AgentDHead.InspectCount == prior.count && binding.AgentDHead.Digest != prior.head) {
			return HeadAcceptanceCheckpoint{}, ErrHeadAcceptance
		}
	}
	if err := insertAcceptanceLedger(ctx, tx, scope, candidate, binding.AgentDHead.InspectCount, binding.AgentDHead.Digest, false, raw, operationID); err != nil {
		return HeadAcceptanceCheckpoint{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return candidate, errors.Join(ErrHeadAcceptance, ErrHeadAcceptanceCommitUnknown)
	}
	return candidate, nil
}

// Revoke appends a terminal tombstone under the exact expected checkpoint.
// It cannot erase history or resurrect an old original scope. Owner-side
// authorization and the reason/audit receipt belong to the future publisher.
func (s *HeadAcceptanceLedger) Revoke(ctx context.Context, binding HeadAcceptanceBinding, expected HeadAcceptanceCheckpoint) error {
	if s == nil || s.pool == nil || ctx == nil || expected.Revision == 0 || expected.Revision >= math.MaxInt64 {
		return ErrHeadAcceptance
	}
	scope, err := acceptanceLedgerScope(binding)
	if err != nil {
		return err
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return ErrHeadAcceptance
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	prior, err := readAcceptanceLedger(ctx, tx, scope)
	if err != nil || prior.revoked || prior.checkpoint != expected {
		return ErrHeadAcceptance
	}
	tombstone := prior.checkpoint
	tombstone.Revision++
	if err := insertAcceptanceLedger(ctx, tx, scope, tombstone, prior.count, prior.head, true, nil, ""); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return ErrHeadAcceptance
	}
	return nil
}

func insertAcceptanceLedger(ctx context.Context, tx pgx.Tx, scope string, checkpoint HeadAcceptanceCheckpoint, count uint64, head string, revoked bool, envelope []byte, operationID string) error {
	tag, err := tx.Exec(ctx, `INSERT INTO public.acp_g05_head_acceptance_ledger
		(scope_digest,revision,payload_digest,inspect_count,head_digest,revoked,envelope,operation_id)
		VALUES($1,$2,$3,$4,$5,$6,$7,NULLIF($8,'')) ON CONFLICT DO NOTHING`,
		scope, int64(checkpoint.Revision), checkpoint.PayloadDigest, int64(count), head, revoked, envelope, operationID)
	if err != nil || tag.RowsAffected() != 1 {
		return ErrHeadAcceptance
	}
	return nil
}
