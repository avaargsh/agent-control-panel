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
