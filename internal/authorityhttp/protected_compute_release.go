package authorityhttp

import (
	"errors"
	"time"
)

// The candidate is deliberately not accepted by the SRE Publisher or mounted
// on a listener. An original admission and current catalog read are required
// before an observation can be used by a future Guard adapter.
const protectedComputeReleaseSchema = "acp.protected-compute-release.candidate.v1"

var ErrProtectedComputeDenied = errors.New("ACP protected compute candidate denied")

type protectedComputeRelease struct {
	SchemaVersion    string             `json:"schema_version"`
	TenantID         string             `json:"tenant_id"`
	ProjectID        string             `json:"project_id"`
	AgentID          string             `json:"agent_id"`
	AgentReleaseID   string             `json:"agent_release_id"`
	PolicyRevision   string             `json:"policy_revision"`
	IssuedAt         time.Time          `json:"issued_at"`
	ExpiresAt        time.Time          `json:"expires_at"`
	ApprovalRequired bool               `json:"approval_required"`
	Capability       CapabilityContract `json:"capability"`
	ToolBinding      ReleaseToolBinding `json:"tool_binding"`
}

type protectedComputeAdmissionIntent struct {
	Objective     string `json:"objective"`
	OperationKind string `json:"operation_kind"`
}

type protectedComputeSelector struct {
	RunID             string `json:"run_id"`
	AgentID           string `json:"agent_id"`
	ReleaseID         string `json:"agent_release_id"`
	SessionID         string `json:"session_id"`
	SubjectID         string `json:"subject_id"`
	PolicyRevision    string `json:"policy_revision"`
	CapabilityID      string `json:"capability_id"`
	Version           string `json:"capability_version"`
	ResourceRef       string `json:"resource_ref"`
	ToolBindingDigest string `json:"tool_binding_digest"`
	Audience          string `json:"audience"`
}

// Internal catalog observation only; never an approval, Permit or grant.
type protectedComputeObservation struct {
	Authority         Snapshot
	Selector          protectedComputeSelector
	ContractSHA256    string
	ReleaseValidUntil time.Time
}

// observeProtectedComputeCandidate reads the content-addressed release through
// the existing bounded file reader, not through a new publication service.
// The supplied Snapshot and input must originate from live ACP admission.
// No SandboxClaim-to-Run authority is implemented by this candidate.
func (p *Publisher) observeProtectedComputeCandidate(a Snapshot, originalInput []byte, q protectedComputeSelector, now time.Time) (protectedComputeObservation, error) {
	raw, err := p.readProtectedWorkspaceRelease(a.ConfigDigest)
	if err != nil {
		return protectedComputeObservation{}, err
	}
	return verifyProtectedComputeCandidate(a, originalInput, raw, q, now)
}

func verifyProtectedComputeCandidate(a Snapshot, originalInput, raw []byte, q protectedComputeSelector, now time.Time) (protectedComputeObservation, error) {
	deny := func() (protectedComputeObservation, error) {
		return protectedComputeObservation{}, ErrProtectedComputeDenied
	}
	if now.IsZero() || a.SchemaVersion != "acp.run-authority.v1" ||
		!idPattern.MatchString(a.RunID) || !idPattern.MatchString(a.RunIntentID) ||
		!digestPattern.MatchString(a.RequestDigest) || !digestPattern.MatchString(a.ConfigDigest) ||
		a.ConfigDigest != "sha256:"+sha256Hex(raw) || a.ActorID != a.SubjectID ||
		a.RunID != q.RunID || a.AgentID != q.AgentID || a.AgentReleaseID != q.ReleaseID ||
		a.SessionID != q.SessionID || a.SubjectID != q.SubjectID || a.PolicyRevision != q.PolicyRevision ||
		q.ResourceRef != "agent-runtime/run/"+a.RunID || q.Version != "1.0.0" ||
		q.Audience != "compute-control-panel" || !protectedWorkspaceDigest.MatchString(q.ToolBindingDigest) {
		return deny()
	}
	for _, id := range []string{a.TenantID, a.ProjectID, a.PrincipalID, a.AgentID,
		a.AgentReleaseID, a.SessionID, a.SubjectID, a.PolicyRevision} {
		if !publicationID.MatchString(id) {
			return deny()
		}
	}
	var intent protectedComputeAdmissionIntent
	if !decodeProtectedJSON(originalInput, 16384, &intent) || intent.Objective != "protected_compute" {
		return deny()
	}
	switch intent.OperationKind {
	case "CREATE":
		if q.CapabilityID != "compute.workload.create" {
			return deny()
		}
	case "DELETE":
		if q.CapabilityID != "compute.workload.delete" {
			return deny()
		}
	default:
		return deny()
	}
	var release protectedComputeRelease
	if !decodeProtectedJSON(raw, maxReleaseBytes, &release) ||
		release.SchemaVersion != protectedComputeReleaseSchema ||
		release.TenantID != a.TenantID || release.ProjectID != a.ProjectID ||
		release.AgentID != a.AgentID || release.AgentReleaseID != a.AgentReleaseID ||
		release.PolicyRevision != a.PolicyRevision || !release.ApprovalRequired ||
		release.IssuedAt.IsZero() || now.Before(release.IssuedAt) || !now.Before(release.ExpiresAt) ||
		!release.ExpiresAt.After(release.IssuedAt) ||
		release.ExpiresAt.Sub(release.IssuedAt) > protectedWorkspaceMaxLifetime {
		return deny()
	}
	c := release.Capability
	if c.ID != q.CapabilityID || c.Version != q.Version || c.EffectClass != "protected_write" ||
		c.Idempotency != "guard_permit_once" || !c.TenantScoped ||
		len(c.InputSchema) > 16384 || len(c.OutputSchema) > 16384 ||
		!canonicalObject(c.InputSchema) || !canonicalObject(c.OutputSchema) {
		return deny()
	}
	// Reuse the existing immutable tuple validation/digest calculation. This
	// temporary pair is not a v2 signed SRE publication or an authorization.
	pair := ReleaseConfig{
		SchemaVersion: "acp.release-publication.v2",
		Capabilities:  []CapabilityContract{c},
		ToolBindings:  []ReleaseToolBinding{release.ToolBinding},
	}
	digest, audience, err := releaseToolBinding(pair, c.ID, c.Version)
	if err != nil || digest != q.ToolBindingDigest || audience != q.Audience {
		return deny()
	}
	ref, err := capabilityReference(c)
	if err != nil {
		return deny()
	}
	return protectedComputeObservation{
		Authority: a, Selector: q, ContractSHA256: ref.ContractSHA256,
		ReleaseValidUntil: release.ExpiresAt,
	}, nil
}
