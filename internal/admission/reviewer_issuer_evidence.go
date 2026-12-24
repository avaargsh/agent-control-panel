package admission

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"reflect"
	"time"

	runpg "github.com/avaargsh/agent-control-panel/internal/runintent/postgres"
	"github.com/jackc/pgx/v5"
)

// ReviewerActionEvidenceRequest is built by the service from authenticated
// issuer membership, not deserialized from a caller-supplied identity.
type ReviewerActionEvidenceRequest struct {
	RequestID       string
	Challenge       string
	IssuerPrincipal string
	Intent          ReviewerGrantIntent
}

type ReviewerActionEvidenceReceipt struct {
	Request      ReviewerActionEvidenceRequest
	SourceDigest string
	ExpiresAt    time.Time
}

// ReviewerActionEvidenceAuthority is a trusted host-injected resolver.
// The receipt is NOT a signature. The concrete authenticated Guard
// transport, source verification and revocation semantics remain required.
type ReviewerActionEvidenceAuthority func(context.Context, pgx.Tx, ReviewerActionEvidenceRequest) (ReviewerActionEvidenceReceipt, error)

// ReviewerIssuerEvidence is a transaction-local evidence candidate, not a
// durable credential, current authorization, Permit or transferable proof.
type ReviewerIssuerEvidence struct {
	issuerPrincipal string
	digest          string
	requestDigest   string
	requestID       string
	schema          string
	intent          ReviewerGrantIntent
	expiresAt       time.Time
	tx              pgx.Tx
}

// ReviewerAuditBinding separates the stable authenticated request identity
// from the particular successful authority verification attempt.
type ReviewerAuditBinding struct {
	IssuerPrincipal string
	RequestDigest   string
	AuthorityDigest string
}

// BindAuditInTransaction validates the exact in-process transaction, request,
// schema and intent before exposing the storage binding. This is not a
// commit receipt. It cannot authorize raw SQL or fence external revocation.
func (e *ReviewerIssuerEvidence) BindAuditInTransaction(ctx context.Context, tx pgx.Tx, schema, requestID string, requested ReviewerGrantIntent) (ReviewerAuditBinding, error) {
	if e == nil || ctx == nil || ctx.Err() != nil || reviewerIssuerNil(tx) ||
		reviewerIssuerNil(e.tx) || !reflect.TypeOf(tx).Comparable() ||
		!reflect.TypeOf(e.tx).Comparable() || tx != e.tx ||
		schema != e.schema || requestID != e.requestID ||
		normalizeReviewerGrantIntent(requested) != e.intent ||
		!e.expiresAt.After(time.Now()) || !reviewerActionHash.MatchString(e.digest) ||
		!reviewerActionHash.MatchString(e.requestDigest) {
		return ReviewerAuditBinding{}, ErrPolicyDenied
	}
	var usable bool
	if err := tx.QueryRow(ctx, "SELECT pg_catalog.current_setting('transaction_isolation')='serializable' AND pg_catalog.current_setting('transaction_read_only')='off' AND pg_catalog.clock_timestamp() < $1::timestamptz", e.expiresAt).Scan(&usable); err != nil || !usable || ctx.Err() != nil || !e.expiresAt.After(time.Now()) {
		return ReviewerAuditBinding{}, ErrPolicyUnavailable
	}
	return ReviewerAuditBinding{IssuerPrincipal: e.issuerPrincipal, RequestDigest: e.requestDigest, AuthorityDigest: e.digest}, nil
}

func (e *ReviewerIssuerEvidence) AuditBinding() (issuerPrincipal, authorityDigest string) {
	if e == nil {
		return "", ""
	}
	return e.issuerPrincipal, e.digest
}

// PreflightEvidenceInTransaction reuses the existing row-locking preflight.
// The observer sees successful membership resolution but evidence is only
// emitted after all issuer, recipient, action and expiry checks pass.
// A fresh challenge is used on each attempt; its evidence digest is not a
// stable idempotency key. No bearer token is included in the audit digest.
func (p *ReviewerIssuerPolicy) PreflightEvidenceInTransaction(ctx context.Context, tx pgx.Tx, schema, bearer, requestID string, requested ReviewerGrantIntent, authority ReviewerActionEvidenceAuthority) (*ReviewerIssuerEvidence, error) {
	if p == nil || ctx == nil || ctx.Err() != nil || authority == nil || !reviewerOperationID.MatchString(requestID) {
		return nil, ErrPolicyUnavailable
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, ErrPolicyUnavailable
	}
	var claims runpg.CatalogClaims
	var issuer runpg.ProjectMembershipSnapshot
	var receipt ReviewerActionEvidenceReceipt
	err := p.preflightInTransaction(ctx, tx, schema, bearer, requested, func(ctx context.Context, actual pgx.Tx, q ReviewerGrantIntent) error {
		req := ReviewerActionEvidenceRequest{
			RequestID: requestID, Challenge: hex.EncodeToString(nonce[:]),
			IssuerPrincipal: issuer.PrincipalID, Intent: q,
		}
		r, err := authority(ctx, actual, req)
		if err != nil {
			return err
		}
		r.Request.Intent = normalizeReviewerGrantIntent(r.Request.Intent)
		r.ExpiresAt = r.ExpiresAt.UTC()
		now := time.Now()
		if r.Request != req || !reviewerActionHash.MatchString(r.SourceDigest) ||
			!r.ExpiresAt.After(now) || r.ExpiresAt.After(now.Add(2*time.Minute)) {
			return ErrPolicyDenied
		}
		receipt = r
		return nil
	}, func(c runpg.CatalogClaims, current runpg.ProjectMembershipSnapshot) {
		claims, issuer = c, current
	})
	if err != nil {
		return nil, err
	}
	if ctx.Err() != nil || !receipt.ExpiresAt.After(time.Now()) || !claims.ExpiresAt.After(time.Now()) {
		return nil, ErrPolicyUnavailable
	}
	raw, err := json.Marshal(struct {
		Schema         string
		Issuer         string
		Subject        string
		ClientID       string
		IdentityExpiry time.Time
		PolicyExpiry   time.Time
		Role           string
		Receipt        ReviewerActionEvidenceReceipt
	}{schema, claims.Issuer, claims.Subject, claims.ClientID, claims.ExpiresAt.UTC(), p.expiresAt.UTC(), issuer.Role, receipt})
	if err != nil {
		return nil, ErrPolicyUnavailable
	}
	digest := sha256.Sum256(append([]byte("acp-reviewer-issuer-evidence-v1\x00"), raw...))
	// Exclude nonce, receipt expiry, token expiry and snapshot lifetime
	// from the stable request identity. Authenticate each attempt afresh;
	// never substitute this digest for authorization or trust a caller's
	// precomputed digest.
	intent := normalizeReviewerGrantIntent(requested)
	stable, err := json.Marshal(struct {
		Schema          string
		Issuer          string
		Subject         string
		ClientID        string
		IssuerPrincipal string
		RequestID       string
		Intent          ReviewerGrantIntent
	}{schema, claims.Issuer, claims.Subject, claims.ClientID, issuer.PrincipalID, requestID, intent})
	if err != nil {
		return nil, ErrPolicyUnavailable
	}
	requestDigest := sha256.Sum256(append([]byte("acp-reviewer-request-v1\x00"), stable...))
	// These independently owned credentials have different validity
	// windows. Guard cannot know the OAuth token or operator snapshot TTL.
	// Its validated receipt is usable only for the intersection; never
	// extend a short issuer token to the Guard observation's longer TTL.
	limit := receipt.ExpiresAt
	for _, deadline := range []time.Time{claims.ExpiresAt, p.expiresAt} {
		if deadline.Before(limit) {
			limit = deadline
		}
	}
	if intent.Command == "issue" && intent.ExpiresAt.Before(limit) {
		limit = intent.ExpiresAt
	}
	limit = limit.UTC().Truncate(time.Microsecond)
	if ctx.Err() != nil || !limit.After(time.Now()) {
		return nil, ErrPolicyUnavailable
	}
	return &ReviewerIssuerEvidence{
		issuerPrincipal: issuer.PrincipalID, digest: hex.EncodeToString(digest[:]),
		requestDigest: hex.EncodeToString(requestDigest[:]), requestID: requestID,
		schema: schema, intent: intent, expiresAt: limit, tx: tx,
	}, nil
}
