package postfault

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"reflect"
	"time"
)

const (
	HeadAcceptanceSchema   = "acp.g05-head-acceptance/v1"
	HeadAcceptanceDomain   = "acp.g05-head-acceptance/v1\x00"
	MaxHeadAcceptanceBytes = 8192
)

const HeadAcceptanceBindingVersion = "acp.postfault-expected/v2"

// HeadAcceptanceHead names the exact independently accepted Inspect head.
type HeadAcceptanceHead struct {
	InspectCount   uint64 `json:"inspect_count"`
	JournalVersion uint64 `json:"journal_version"`
	Digest         string `json:"digest"`
}

// HeadAcceptanceBinding is sourced from the original authority and fault
// injector, never from the submitted bundle or AgentD HTTP export.
type HeadAcceptanceBinding struct {
	Schema                 string              `json:"schema"`
	Subject                Subject             `json:"subject"`
	FaultID                string              `json:"fault_id"`
	FaultAt                time.Time           `json:"fault_at"`
	AgentDRef              *AgentDWaitRef      `json:"agentd_ref"`
	AgentDGuardOperationID string              `json:"agentd_guard_operation_id"`
	AgentDHead             *HeadAcceptanceHead `json:"agentd_trusted_head"`
}

// HeadAcceptanceEnvelope transports the original signed bytes without
// reserializing them before Ed25519 verification. It is NOT created or signed
// by the postfault CLI, AgentD HTTP export, or any model input.
type HeadAcceptanceEnvelope struct {
	PayloadB64   string `json:"payload_b64"`
	SignatureB64 string `json:"signature_b64"`
}

// HeadAcceptanceStatement describes what a separately authorized ACP/Guard-
// aware Head acceptance source attested, not what AgentD itself claims. A
// separate authenticated publisher and durable anti-rollback ledger do NOT
// exist in this Draft; the verifier refuses unsigned or altered claims but
// cannot establish that this is the latest acceptance revision.
type HeadAcceptanceStatement struct {
	Schema     string                `json:"schema"`
	Binding    HeadAcceptanceBinding `json:"binding"`
	Revision   uint64                `json:"revision"`
	AcceptedAt time.Time             `json:"accepted_at"`
	ExpiresAt  time.Time             `json:"expires_at"`
}

var ErrHeadAcceptance = errors.New("independent signed AgentD Head acceptance unavailable or untrusted")

// VerifyHeadAcceptance is an additional fail-closed preflight executed before
// contacting AgentD. The signed statement must cover the COMPLETE original
// same-Run/fault/Guard Operation/Permit/Attempt and exact Inspect Head.
//
// The independent public key is out-of-band operator configuration and MUST
// be different from each Runtime/Sandbox/AgentD/Guard source signing key.
// A valid signature alone is NOT proof of current monotonic Head freshness.
func VerifyHeadAcceptance(raw []byte, expected HeadAcceptanceBinding,
	acceptor ed25519.PublicKey, sourceKeys map[string]ed25519.PublicKey,
	now time.Time) (HeadAcceptanceCheckpoint, error) {
	if len(raw) == 0 || len(raw) > MaxHeadAcceptanceBytes ||
		len(acceptor) != ed25519.PublicKeySize ||
		len(sourceKeys["agentd"]) != ed25519.PublicKeySize ||
		now.IsZero() || expected.AgentDRef == nil || expected.AgentDHead == nil {
		return HeadAcceptanceCheckpoint{}, ErrHeadAcceptance
	}
	for _, key := range sourceKeys {
		if len(key) != ed25519.PublicKeySize || bytes.Equal(key, acceptor) {
			return HeadAcceptanceCheckpoint{}, ErrHeadAcceptance
		}
	}
	var envelope HeadAcceptanceEnvelope
	if !StrictDecode(bytes.TrimSpace(raw), &envelope) {
		return HeadAcceptanceCheckpoint{}, ErrHeadAcceptance
	}
	canonicalEnvelope, err := json.Marshal(envelope)
	if err != nil || !bytes.Equal(bytes.TrimSpace(raw), canonicalEnvelope) {
		return HeadAcceptanceCheckpoint{}, ErrHeadAcceptance
	}
	payload, err := base64.StdEncoding.Strict().DecodeString(envelope.PayloadB64)
	if err != nil || len(payload) == 0 || len(payload) > MaxHeadAcceptanceBytes {
		return HeadAcceptanceCheckpoint{}, ErrHeadAcceptance
	}
	signature, err := base64.StdEncoding.Strict().DecodeString(envelope.SignatureB64)
	if err != nil || len(signature) != ed25519.SignatureSize ||
		!ed25519.Verify(acceptor, append([]byte(HeadAcceptanceDomain), payload...), signature) {
		return HeadAcceptanceCheckpoint{}, ErrHeadAcceptance
	}
	var accepted HeadAcceptanceStatement
	if !StrictDecode(payload, &accepted) {
		return HeadAcceptanceCheckpoint{}, ErrHeadAcceptance
	}
	canonicalPayload, err := json.Marshal(accepted)
	if err != nil || !bytes.Equal(payload, canonicalPayload) ||
		accepted.Schema != HeadAcceptanceSchema ||
		accepted.Binding.Schema != HeadAcceptanceBindingVersion ||
		accepted.Revision == 0 || !reflect.DeepEqual(accepted.Binding, expected) ||
		expected.AgentDRef.TenantID != expected.Subject.TenantID ||
		expected.AgentDRef.RunID != expected.Subject.RunID ||
		expected.AgentDGuardOperationID != expected.Subject.GuardOperationID ||
		expected.AgentDHead.InspectCount == 0 ||
		expected.AgentDHead.JournalVersion != expected.AgentDHead.InspectCount ||
		accepted.AcceptedAt.IsZero() || accepted.ExpiresAt.IsZero() ||
		accepted.AcceptedAt.Before(expected.FaultAt) ||
		accepted.AcceptedAt.After(now) || !accepted.ExpiresAt.After(now) ||
		!accepted.ExpiresAt.After(accepted.AcceptedAt) ||
		accepted.ExpiresAt.Sub(accepted.AcceptedAt) > 24*time.Hour {
		return HeadAcceptanceCheckpoint{}, ErrHeadAcceptance
	}
	digest := sha256.Sum256(payload)
	return HeadAcceptanceCheckpoint{Revision: accepted.Revision, PayloadDigest: "sha256:" + hex.EncodeToString(digest[:])}, nil
}

// HeadAcceptanceCheckpoint binds a revision to the SHA-256 of the exact
// signed statement payload. It is NOT a trust anchor merely because it was
// returned by VerifyHeadAcceptance. A current checkpoint must be obtained
// from an independently authenticated, durable acceptance authority.
type HeadAcceptanceCheckpoint struct {
	Revision      uint64 `json:"revision"`
	PayloadDigest string `json:"payload_digest"`
}

// VerifyHeadAcceptanceAtCheckpoint accepts only the independently supplied
// exact current revision AND digest. Missing, older, newer or same-revision
// equivocation is rejected. It does not fetch or advance that checkpoint.
func VerifyHeadAcceptanceAtCheckpoint(raw []byte, expected HeadAcceptanceBinding,
	acceptor ed25519.PublicKey, sourceKeys map[string]ed25519.PublicKey,
	now time.Time, current HeadAcceptanceCheckpoint) error {
	if current.Revision == 0 || !validDigest(current.PayloadDigest) {
		return ErrHeadAcceptance
	}
	verified, err := VerifyHeadAcceptance(raw, expected, acceptor, sourceKeys, now)
	if err != nil || verified != current {
		return ErrHeadAcceptance
	}
	return nil
}
