package authorityhttp

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"slices"
	"time"
)

const maxDiscoveryPublicationBytes = 512 * 1024

// DiscoveryCandidate preserves the exact published capability identity. The
// description is a local search hint, not a contract or permission.
type DiscoveryCandidate struct {
	Capability  CapabilityRef `json:"capability"`
	Description string        `json:"description"`
}

// DiscoveryProjection is internal candidate evidence. Authority and snapshot
// fields are binding metadata, not model input. A consumer must separately
// recheck live authority before exposing candidates or requesting execution.
type DiscoveryProjection struct {
	SchemaVersion      string               `json:"schema_version"`
	EvidenceKind       string               `json:"evidence_kind"`
	Authority          Snapshot             `json:"authority"`
	CapabilitySnapshot SnapshotRef          `json:"capability_snapshot"`
	ContextSnapshot    SnapshotRef          `json:"context_snapshot"`
	ResourceRef        string               `json:"resource_ref"`
	Candidates         []DiscoveryCandidate `json:"candidates"`
}

// ProjectDiscoveryCandidates is a read-only projection of a signed snapshot.
// The pinned key, expected context and clock MUST come from independent
// trusted configuration/current admission, never a submitted publication.
// It does not query the live catalog, grant a Permit, or authorize execution.
func ProjectDiscoveryCandidates(signed SignedPublication, pinnedKey ed25519.PublicKey, expected DecisionContext, now time.Time) (DiscoveryProjection, error) {
	var empty DiscoveryProjection
	if now.IsZero() || len(pinnedKey) != ed25519.PublicKeySize ||
		len(signed.Payload) == 0 || len(signed.Payload) > maxDiscoveryPublicationBytes ||
		len(signed.Signature) != ed25519.SignatureSize || signed.KeyID != sha256Hex(pinnedKey) ||
		!ed25519.Verify(pinnedKey, signed.Payload, signed.Signature) {
		return empty, ErrPublicationDenied
	}
	var p Publication
	if err := json.Unmarshal(signed.Payload, &p); err != nil {
		return empty, ErrPublicationDenied
	}
	canonical, err := json.Marshal(p)
	if err != nil || !bytes.Equal(canonical, signed.Payload) ||
		p.SchemaVersion != publicationSchema || p.Context != expected ||
		p.Authority != expected.Authority || p.Capabilities == nil ||
		!publishedGuardBindingsIntact(p) {
		return empty, ErrPublicationDenied
	}
	a := p.Authority
	if a.SchemaVersion != "acp.run-authority.v1" ||
		!idPattern.MatchString(a.RunID) || !idPattern.MatchString(a.RunIntentID) ||
		!digestPattern.MatchString(a.ConfigDigest) || !digestPattern.MatchString(a.RequestDigest) ||
		a.ActorID != a.SubjectID {
		return empty, ErrPublicationDenied
	}
	for _, id := range []string{a.TenantID, a.ProjectID, a.AgentID, a.AgentReleaseID,
		a.SessionID, a.PrincipalID, a.SubjectID, a.ActorID, a.PolicyRevision} {
		if !publicationID.MatchString(id) {
			return empty, ErrPublicationDenied
		}
	}
	config, err := decodeRelease(p.CapabilityContent)
	if err != nil || validateRelease(config, a, now) != nil ||
		expected.Objective != "sre_incident_triage" ||
		!slices.Contains(config.Services, expected.Service) ||
		(expected.Signal != "latency" && expected.Signal != "errors" && expected.Signal != "saturation") {
		return empty, ErrPublicationDenied
	}
	if !discoverySnapshotMatches(p.CapabilitySnapshot, "cap", config.CatalogVersion, p.CapabilityContent, config, signed.KeyID, a.RunID) ||
		!discoverySnapshotMatches(p.ContextSnapshot, "ctx", "acp-context-v1", p.ContextContent, config, signed.KeyID, a.RunID) {
		return empty, ErrPublicationDenied
	}
	out := DiscoveryProjection{
		SchemaVersion: "acp.discovery-projection.v1", EvidenceKind: "signed_snapshot_candidates_only",
		Authority: a, CapabilitySnapshot: p.CapabilitySnapshot, ContextSnapshot: p.ContextSnapshot,
		ResourceRef: expected.Service, Candidates: make([]DiscoveryCandidate, 0, len(p.Capabilities)),
	}
	for _, ref := range p.Capabilities {
		var description string
		switch ref.ID {
		case "sre.changes.read":
			description = "read service changes"
		case "sre.logs.read":
			description = "read service logs"
		case "sre.metrics.read":
			description = "read service metrics"
		default:
			return empty, ErrPublicationDenied
		}
		out.Candidates = append(out.Candidates, DiscoveryCandidate{Capability: ref, Description: description})
	}
	return out, nil
}

func discoverySnapshotMatches(ref SnapshotRef, kind, version string, content []byte, config ReleaseConfig, keyID, runID string) bool {
	digest := sha256Hex(content)
	return ref.ID == kind+"-"+digest && ref.Version == version && ref.SHA256 == digest &&
		ref.Source == "agent-control-panel" && ref.AttestationRef == "acp:publication:"+keyID+":"+runID &&
		ref.TrustLevel == "attested" && ref.IssuedAt.Equal(config.IssuedAt) && ref.ExpiresAt.Equal(config.ExpiresAt)
}
