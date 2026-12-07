package authorityhttp

import "time"

// protectedWorkspaceResolution is an internal, necessary-only catalog
// projection. It does not resolve the Runtime workload, Decision Step,
// approval, risk, or effect-time authorization and must not be a Permit.
type protectedWorkspaceResolution struct {
	Observation      GuardProtectedWorkspaceReceipt
	TenantID         string
	ProjectID        string
	PrincipalID      string
	OriginalActorID  string
	RunIntentID      string
	RequestDigest    string
	ReleaseExpiresAt time.Time
}

// resolveProtectedWorkspaceRelease accepts only the original accepted Run
// snapshot and exact input from GetGuardRunAuthority, and its pinned release
// bytes. The tenant, Run and workspace are selectors, not identity claims.
// Callers must obtain those sources independently; this function does not
// perform a live catalog read or establish a distributed authorization fence.
func resolveProtectedWorkspaceRelease(
	a Snapshot, originalInput, releaseBytes []byte, tenant, runID, workspaceID string, now time.Time,
) (protectedWorkspaceResolution, error) {
	var zero protectedWorkspaceResolution
	if a.TenantID != tenant || a.RunID != runID {
		return zero, ErrProtectedWorkspaceDenied
	}
	var release ProtectedWorkspaceRelease
	if !decodeProtectedJSON(releaseBytes, maxReleaseBytes, &release) {
		return zero, ErrProtectedWorkspaceDenied
	}

	// No caller-selected subject, policy, binding, audience or version.
	// Preserve the existing verifier as the single validation implementation.
	q := GuardProtectedWorkspaceRequest{
		SchemaVersion: GuardProtectedWorkspaceSchema, RunID: runID,
		AgentID: a.AgentID, AgentReleaseID: a.AgentReleaseID, SessionID: a.SessionID,
		SubjectID: a.SubjectID, PolicyRevision: a.PolicyRevision,
		CapabilityID: "workspace.write", CapabilityVersion: "1.0.0",
		WorkspaceID: workspaceID, ToolBindingDigest: release.Capability.ToolBindingDigest,
		Audience: release.Capability.Audience,
	}
	observation, err := VerifyProtectedWorkspaceRelease(a, originalInput, releaseBytes, q, now)
	if err != nil {
		return zero, err
	}
	return protectedWorkspaceResolution{
		Observation: observation, TenantID: a.TenantID, ProjectID: a.ProjectID,
		PrincipalID: a.PrincipalID, OriginalActorID: a.ActorID, RunIntentID: a.RunIntentID,
		RequestDigest: a.RequestDigest, ReleaseExpiresAt: release.ExpiresAt,
	}, nil
}
