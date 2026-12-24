package postgres

import (
	"bytes"
	"context"
	"encoding/json"

	"github.com/avaargsh/agent-control-panel/internal/researchlock"
	"github.com/avaargsh/agent-control-panel/internal/workspace"
)

// Includes the escaped 512-byte path and bounded identifiers and digests.
const maxContextArtifactRefWireBytes = 8192

func contextArtifactRef(tenantID, workspaceID, runIntentID string, revision int64, digest string, asset workspace.Asset) workspace.ContextArtifactRef {
	return workspace.ContextArtifactRef{
		Source: "workspace.artifact", TrustLevel: "untrusted", InstructionAuthority: "none",
		TenantID: tenantID, WorkspaceID: workspaceID, RunIntentID: runIntentID,
		ManifestRevision: revision, ManifestDigest: digest, Asset: asset,
	}
}

func matchesContextArtifactRefWire(ref workspace.ContextArtifactRef, wire []byte) bool {
	if len(wire) == 0 || len(wire) > maxContextArtifactRefWireBytes {
		return false
	}
	canonical, err := json.Marshal(ref)
	return err == nil && bytes.Equal(wire, canonical)
}

// ReadWorkspaceContextArtifactRef projects metadata without fetching the blob.
// The host supplies an independently authorized lock and expected path. The
// observation is scoped to this RunIntent and the observed manifest revision.
// It does not verify current blob availability or grant future access.
func (r *Repository) ReadWorkspaceContextArtifactRef(ctx context.Context, lock researchlock.Lock, logicalPath string) (workspace.ContextArtifactRef, error) {
	var zero workspace.ContextArtifactRef
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	state, assets, err := r.ReadWorkspaceSnapshot(ctx, lock)
	if err != nil {
		return zero, err
	}
	for _, asset := range assets {
		if asset.Path != logicalPath {
			continue
		}
		_, digest, err := workspace.CanonicalManifest(assets)
		if err != nil {
			return zero, err
		}
		if err := ctx.Err(); err != nil {
			return zero, err
		}
		return contextArtifactRef(state.TenantID, state.WorkspaceID, lock.RunIntentID, state.Revision, digest, asset), nil
	}
	return zero, ErrWorkspaceAssetNotFound
}

// ValidateWorkspaceContextArtifactRef reconstructs the expected reference from
// the current catalog. Never use wire fields as selectors. Exact Go JSON bytes
// reject extra fields, aliases and duplicate keys without parsing the input.
func (r *Repository) ValidateWorkspaceContextArtifactRef(ctx context.Context, lock researchlock.Lock, logicalPath string, wire []byte) (workspace.ContextArtifactRef, error) {
	var zero workspace.ContextArtifactRef
	if len(wire) == 0 || len(wire) > maxContextArtifactRefWireBytes {
		return zero, workspace.ErrInvalidContextData
	}
	ref, err := r.ReadWorkspaceContextArtifactRef(ctx, lock, logicalPath)
	if err != nil {
		return zero, err
	}
	if !matchesContextArtifactRefWire(ref, wire) {
		return zero, workspace.ErrInvalidContextData
	}
	return ref, nil
}
