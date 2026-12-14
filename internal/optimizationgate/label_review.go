package optimizationgate

import (
	"crypto/ed25519"
	"encoding/base64"
	"time"
)

const (
	LabelReviewSchema             = "acp.discovery-label-review/v1"
	LabelReviewDomain             = LabelReviewSchema + "\x00"
	maxLabelReviewLifetimeSeconds = 15 * 60
)

// LabelReviewBinding pins the exact scope, actor and reviewed artifacts. The
// independently configured verifier must validate review completeness and
// current Owner identity before issuing its statement.
type LabelReviewBinding struct {
	TenantID           string `json:"tenant_id"`
	ProjectID          string `json:"project_id"`
	ReviewerID         string `json:"reviewer_id"`
	PolicyRevision     string `json:"policy_revision"`
	SourceHead         string `json:"source_head"`
	CandidatesDigest   string `json:"candidates_digest"`
	PacketDigest       string `json:"packet_digest"`
	DecisionsDigest    string `json:"decisions_digest"`
	ReviewStatusDigest string `json:"review_status_digest"`
	Nonce              string `json:"nonce"`
	ReviewedPairs      int64  `json:"reviewed_pairs"`
}

// LabelReviewPolicy comes from the trusted review-attempt authority, not the
// submitted evidence. Its key must be separately provisioned for label review;
// a publication, optimization-result, or runtime key is not such an authority.
type LabelReviewPolicy struct {
	Binding       LabelReviewBinding
	VerifierKeyID string
}

type LabelReviewStatement struct {
	Schema      string             `json:"schema"`
	Binding     LabelReviewBinding `json:"binding"`
	Disposition string             `json:"disposition"`
	IssuedAt    int64              `json:"issued_at"`
	ExpiresAt   int64              `json:"expires_at"`
}

// VerifyLabelReviewEvidence verifies an independent assertion, not a training
// grant. It does not issue signatures, check live roles, consume nonces, approve
// GPU usage or start work. The caller must independently pin the actual
// artifact digests, expected scope, verifier key, nonce and real clock; current
// authorization and durable replay protection remain separate requirements.
func VerifyLabelReviewEvidence(policy LabelReviewPolicy, wire []byte, verifierKeys map[string]ed25519.PublicKey, now time.Time) (LabelReviewStatement, error) {
	if !validLabelReviewPolicy(policy) || now.IsZero() || len(wire) == 0 || len(wire) > maxSignedReceiptBytes {
		return LabelReviewStatement{}, ErrInvalidContract
	}
	var envelope SignedReceipt
	if err := decodeCanonical(wire, &envelope); err != nil {
		return LabelReviewStatement{}, err
	}
	key, ok := verifierKeys[policy.VerifierKeyID]
	if !ok || envelope.KeyID != policy.VerifierKeyID || len(key) != ed25519.PublicKeySize {
		return LabelReviewStatement{}, ErrUntrustedReceipt
	}
	signature, err := base64.StdEncoding.Strict().DecodeString(envelope.Signature)
	if err != nil || len(signature) != ed25519.SignatureSize ||
		!ed25519.Verify(key, append([]byte(LabelReviewDomain), envelope.Payload...), signature) {
		return LabelReviewStatement{}, ErrUntrustedReceipt
	}
	var statement LabelReviewStatement
	if err := decodeCanonical(envelope.Payload, &statement); err != nil {
		return LabelReviewStatement{}, err
	}
	if statement.Schema != LabelReviewSchema || statement.Binding != policy.Binding ||
		statement.Disposition != "review_complete" || statement.IssuedAt <= 0 ||
		statement.ExpiresAt <= statement.IssuedAt ||
		statement.ExpiresAt-statement.IssuedAt > maxLabelReviewLifetimeSeconds ||
		now.Unix() < statement.IssuedAt || now.Unix() >= statement.ExpiresAt {
		return LabelReviewStatement{}, ErrUntrustedReceipt
	}
	return statement, nil
}

func validLabelReviewPolicy(policy LabelReviewPolicy) bool {
	b := policy.Binding
	return validVerifierRunID(policy.VerifierKeyID) && validVerifierRunID(b.TenantID) &&
		validVerifierRunID(b.ProjectID) && validVerifierRunID(b.ReviewerID) &&
		validVerifierRunID(b.PolicyRevision) && hexString(b.SourceHead, 40) &&
		digest(b.CandidatesDigest) && digest(b.PacketDigest) && digest(b.DecisionsDigest) &&
		digest(b.ReviewStatusDigest) && hexString(b.Nonce, 64) &&
		b.ReviewedPairs > 0 && b.ReviewedPairs <= 100000
}
