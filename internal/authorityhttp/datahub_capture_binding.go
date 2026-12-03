package authorityhttp

import (
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

var dataHubResourcePattern = regexp.MustCompile(`^datahub-source\.[0-9a-f]{64}$`)
var dataHubBindingPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

// Match Data Agent capture_scope and Guard metadata arguments exactly.
type dataHubCaptureArguments struct {
	DatasetURN       string `json:"dataset_urn"`
	SnapshotDigest   string `json:"snapshot_digest"`
	CandidateDigest  string `json:"candidate_digest"`
	EnrollmentDigest string `json:"enrollment_digest"`
}

type dataHubCaptureScope struct {
	ResourceRef string                  `json:"resource_ref"`
	Arguments   dataHubCaptureArguments `json:"arguments"`
}

func (s dataHubCaptureScope) valid() bool {
	a := s.Arguments
	return dataHubResourcePattern.MatchString(s.ResourceRef) &&
		digestPattern.MatchString(a.SnapshotDigest) && digestPattern.MatchString(a.CandidateDigest) &&
		digestPattern.MatchString(a.EnrollmentDigest) && len(a.DatasetURN) <= 2048 && utf8.ValidString(a.DatasetURN) && !strings.ContainsRune(a.DatasetURN, unicode.ReplacementChar) &&
		strings.HasPrefix(a.DatasetURN, "urn:li:dataset:(") && strings.HasSuffix(a.DatasetURN, ")") &&
		strings.IndexFunc(a.DatasetURN, func(r rune) bool { return !unicode.IsPrint(r) }) < 0
}

type dataHubCaptureIntent struct {
	Objective string              `json:"objective"`
	Scope     dataHubCaptureScope `json:"scope"`
}

type dataHubCaptureRelease struct {
	SchemaVersion     string              `json:"schema_version"`
	TenantID          string              `json:"tenant_id"`
	ProjectID         string              `json:"project_id"`
	AgentID           string              `json:"agent_id"`
	AgentReleaseID    string              `json:"agent_release_id"`
	PolicyRevision    string              `json:"policy_revision"`
	IssuedAt          time.Time           `json:"issued_at"`
	ExpiresAt         time.Time           `json:"expires_at"`
	Scope             dataHubCaptureScope `json:"scope"`
	Capability        CapabilityRef       `json:"capability"`
	ApprovalRequired  bool                `json:"approval_required"`
	ToolBindingDigest string              `json:"tool_binding_digest"`
	Audience          string              `json:"audience"`
}

// checkDataHubCandidateBinding is an unpublished consistency check, not an
// authority observation or grant. Snapshot and originalInput must come from
// the same trusted ACP query; expectedRun, scope and binding must be resolved
// independently from current authority. ref must come from the pinned schema
// constructor, never from the release. No live source or approval is checked
// here; exact dataset arguments are bound but live dataset authorization and
// execution fences remain separate gates.
func checkDataHubCandidateBinding(a Snapshot, originalInput, releaseBytes []byte, expectedRun string, scope dataHubCaptureScope, ref CapabilityRef, binding string, now time.Time) error {
	if now.IsZero() || a.SchemaVersion != "acp.run-authority.v1" ||
		!idPattern.MatchString(a.RunID) || a.RunID != expectedRun || !idPattern.MatchString(a.RunIntentID) ||
		!digestPattern.MatchString(a.RequestDigest) || a.ActorID != a.SubjectID ||
		!scope.valid() ||
		!dataHubBindingPattern.MatchString(binding) || len(releaseBytes) > maxReleaseBytes ||
		a.ConfigDigest != "sha256:"+sha256Hex(releaseBytes) {
		return ErrPublicationDenied
	}
	for _, id := range []string{a.TenantID, a.ProjectID, a.AgentID, a.AgentReleaseID, a.SessionID, a.PrincipalID, a.SubjectID, a.PolicyRevision} {
		if !publicationID.MatchString(id) {
			return ErrPublicationDenied
		}
	}
	if ref.ID != "data.metadata.lineage.capture" || ref.Version != "0.1.0" || ref.EffectClass != "protected_write" || ref.Idempotency != "guard_permit_once" || !ref.TenantScoped ||
		!dataHubBindingPattern.MatchString(ref.ContractSHA256) || ref.InputSchemaRef != "sha256:"+dataHubCaptureInputSHA256 || ref.OutputSchemaRef != "sha256:"+dataHubCaptureOutputSHA256 {
		return ErrPublicationDenied
	}
	var intent dataHubCaptureIntent
	if !decodeProtectedJSON(originalInput, 16384, &intent) || intent.Objective != "datahub_lineage_capture" || intent.Scope != scope {
		return ErrPublicationDenied
	}
	var r dataHubCaptureRelease
	if !decodeProtectedJSON(releaseBytes, maxReleaseBytes, &r) || r.SchemaVersion != "acp.protected-metadata-candidate.v1" ||
		r.TenantID != a.TenantID || r.ProjectID != a.ProjectID || r.AgentID != a.AgentID || r.AgentReleaseID != a.AgentReleaseID || r.PolicyRevision != a.PolicyRevision ||
		r.IssuedAt.IsZero() || now.Before(r.IssuedAt) || !now.Before(r.ExpiresAt) || !r.ExpiresAt.After(r.IssuedAt) || r.ExpiresAt.Sub(r.IssuedAt) > 15*time.Minute ||
		r.Scope != scope || r.Capability != ref || !r.ApprovalRequired || r.ToolBindingDigest != binding || r.Audience != "data-agent" {
		return ErrPublicationDenied
	}
	return nil
}
