package postgres

import (
	"context"

	"github.com/avaargsh/agent-control-panel/internal/researchlock"
	"github.com/avaargsh/agent-control-panel/internal/workspace"
)

// ReadWorkspaceContextData projects a file from a persisted, scoped Workspace
// manifest into data-only context. The host must authenticate and authorize
// the current principal and derive lock server-side. The second snapshot
// detects observed manifest drift across provider I/O; it is not a live
// revocation check, an atomic freshness fence or a Guard authorization.
func (r *Repository) ReadWorkspaceContextData(ctx context.Context, lock researchlock.Lock, logicalPath string, reader WorkspaceAssetReader) (workspace.ContextData, error) {
	return r.readWorkspaceContextData(ctx, lock, logicalPath, nil, reader)
}

// ReadWorkspaceContextDataFromArtifactRef consumes an internal canonical
// reference for an inline-sized file. Expected lock and path must come from
// the independently authorized host, not the wire. The reference is checked
// against the same manifest snapshot used to select the provider read.
// This does not grant dereference permission or guarantee live revocation.
func (r *Repository) ReadWorkspaceContextDataFromArtifactRef(ctx context.Context, lock researchlock.Lock, logicalPath string, wire []byte, reader WorkspaceAssetReader) (workspace.ContextData, error) {
	if len(wire) == 0 || len(wire) > maxContextArtifactRefWireBytes {
		return workspace.ContextData{}, workspace.ErrInvalidContextData
	}
	return r.readWorkspaceContextData(ctx, lock, logicalPath, wire, reader)
}

func (r *Repository) readWorkspaceContextData(ctx context.Context, lock researchlock.Lock, logicalPath string, wire []byte, reader WorkspaceAssetReader) (workspace.ContextData, error) {
	if reader == nil || logicalPath == "" {
		return workspace.ContextData{}, ErrWorkspaceUnverifiedAsset
	}
	if err := ctx.Err(); err != nil {
		return workspace.ContextData{}, err
	}
	state, assets, err := r.ReadWorkspaceSnapshot(ctx, lock)
	if err != nil {
		return workspace.ContextData{}, err
	}
	_, digest, err := workspace.CanonicalManifest(assets)
	if err != nil {
		return workspace.ContextData{}, err
	}
	for _, asset := range assets {
		if asset.Path != logicalPath {
			continue
		}
		if err := ctx.Err(); err != nil {
			return workspace.ContextData{}, err
		}
		if wire != nil {
			ref := contextArtifactRef(state.TenantID, state.WorkspaceID, lock.RunIntentID, state.Revision, digest, asset)
			if !matchesContextArtifactRefWire(ref, wire) {
				return workspace.ContextData{}, workspace.ErrInvalidContextData
			}
		}
		if asset.SizeBytes > workspace.MaxContextDataBytes {
			return workspace.ContextData{}, workspace.ErrInvalidContextData
		}
		raw, err := reader.ReadAsset(ctx, lock.TenantID, lock.WorkspaceID, asset)
		if err != nil {
			return workspace.ContextData{}, err
		}
		if err := ctx.Err(); err != nil {
			return workspace.ContextData{}, err
		}
		projected, err := workspace.ProjectContextData(lock.TenantID, lock.WorkspaceID, state.Revision, digest, assets, logicalPath, raw)
		if err != nil {
			return workspace.ContextData{}, err
		}
		current, currentAssets, err := r.ReadWorkspaceSnapshot(ctx, lock)
		if err != nil {
			return workspace.ContextData{}, err
		}
		_, currentDigest, err := workspace.CanonicalManifest(currentAssets)
		if err != nil {
			return workspace.ContextData{}, err
		}
		if current != state || currentDigest != digest {
			return workspace.ContextData{}, ErrWorkspaceRevisionConflict
		}
		if err := ctx.Err(); err != nil {
			return workspace.ContextData{}, err
		}
		return projected, nil
	}
	return workspace.ContextData{}, ErrWorkspaceAssetNotFound
}
