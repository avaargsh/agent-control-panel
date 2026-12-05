package postgres

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/avaargsh/agent-control-panel/internal/researchlock"
	"github.com/avaargsh/agent-control-panel/internal/workspace"
	"github.com/jackc/pgx/v5"
)

var ErrWorkspaceEvidenceBinding = errors.New("workspace evidence revision or asset binding mismatch")

// ReadVerifiedWorkspaceAssetAtRevision resolves an exact immutable staged
// commit receipt and asset. It never reads the latest Workspace revision,
// even when the requested revision or bytes are unavailable.
//
// The caller must derive lock from independently authenticated ACP authority
// and persist the receipt and asset alongside its task context. A receipt is
// neither a bearer credential nor Runtime admission, an answer release, or a
// Guard permit. This method does not expose an HTTP endpoint.
func (r *Repository) ReadVerifiedWorkspaceAssetAtRevision(
	ctx context.Context, lock researchlock.Lock, receipt WorkspaceCommitReceipt, asset workspace.Asset, reader WorkspaceAssetReader,
) ([]byte, error) {
	if r == nil || r.pool == nil || lock.Validate() != nil {
		return nil, ErrWorkspaceScope
	}
	if reader == nil {
		return nil, ErrWorkspaceUnverifiedAsset
	}
	if receipt.TenantID != lock.TenantID || receipt.WorkspaceID != lock.WorkspaceID ||
		receipt.OwnerPrincipalID != lock.PrincipalID || receipt.RunIntentID != lock.RunIntentID ||
		receipt.SessionID != lock.SessionID || receipt.ArtifactDigest != lock.ArtifactDigest {
		return nil, ErrWorkspaceScope
	}
	if receipt.Revision <= 0 || receipt.PreviousRevision != receipt.Revision-1 ||
		!workspace.ValidID(receipt.CommitID) || !workspace.ValidDigest(receipt.ManifestDigest) {
		return nil, ErrWorkspaceEvidenceBinding
	}
	if _, _, err := workspace.CanonicalManifest([]workspace.Asset{asset}); err != nil {
		return nil, ErrWorkspaceEvidenceBinding
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return nil, fmt.Errorf("begin pinned Workspace evidence read: %w", err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	if err := workspaceTransaction(ctx, tx, lock); err != nil {
		return nil, err
	}

	// Match the receipt source, not just tenant/owner scope: another valid
	// RunIntent may share the same Workspace but cannot adopt this receipt.
	var raw string
	err = tx.QueryRow(ctx, `
		SELECT manifest::text FROM workspace_manifest_commits
		WHERE tenant_id=$1 AND workspace_id=$2 AND owner_principal_id=$3
		  AND manifest_revision=$4 AND previous_revision=$5
		  AND source_run_intent_id=$6::uuid AND session_id=$7 AND das_digest=$8
		  AND manifest_digest=$9 AND commit_id=$10
	`, lock.TenantID, lock.WorkspaceID, lock.PrincipalID, receipt.Revision, receipt.PreviousRevision,
		lock.RunIntentID, lock.SessionID, lock.ArtifactDigest, receipt.ManifestDigest, receipt.CommitID).Scan(&raw)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrWorkspaceEvidenceBinding
	}
	if err != nil {
		return nil, fmt.Errorf("read pinned Workspace manifest: %w", err)
	}
	var assets []workspace.Asset
	if err := json.Unmarshal([]byte(raw), &assets); err != nil {
		return nil, ErrCorruptRecord
	}
	_, digest, err := workspace.CanonicalManifest(assets)
	if err != nil || digest != receipt.ManifestDigest {
		return nil, ErrCorruptRecord
	}
	found := false
	for _, committed := range assets {
		if committed == asset {
			found = true
			break
		}
	}
	if !found {
		return nil, ErrWorkspaceEvidenceBinding
	}
	// A legacy metadata-only commit may name an object without a durable
	// staged retention reference. Such a commit is not a pinned evidence read.
	if err := checkCommittedBlobRefs(ctx, tx, lock, receipt.Revision, []workspace.Asset{asset}); err != nil {
		return nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, fmt.Errorf("commit pinned Workspace evidence read: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	// The committed metadata and retention reference are immutable. Release
	// the database connection before object I/O and independently recheck
	// the returned bytes even if the trusted adapter already verified them.
	data, err := reader.ReadAsset(ctx, lock.TenantID, lock.WorkspaceID, asset)
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	sum := sha256.Sum256(data)
	if int64(len(data)) != asset.SizeBytes || "sha256:"+hex.EncodeToString(sum[:]) != asset.Digest {
		return nil, ErrWorkspaceUnverifiedAsset
	}
	return data, nil
}

// ReadAuthorizedWorkspaceEvidence is a server-side, same-Run evidence read.
// The caller must authenticate its service identity, enforce Runtime lifecycle
// safety and select the receipt/asset from trusted persisted task context.
// A receipt or a live catalog observation alone is not a read credential.
// loadEntitlement must query the authoritative DAS entitlement store on every
// invocation (never a cached launch grant or caller claim). No HTTP route,
// Runtime admission, protected-effect permission or cross-Run grant is added.
//
// Recheck both DAS entitlement and ACP catalog after object I/O before
// returning bytes. These are current observations, not a distributed atomic
// revocation fence; a later consumer must independently enforce its policy.
func (r *Repository) ReadAuthorizedWorkspaceEvidence(
	ctx context.Context, ref ExecutionAuthorityRef, receipt WorkspaceCommitReceipt, asset workspace.Asset,
	reader WorkspaceAssetReader, loadEntitlement func(context.Context, researchlock.Lock) (researchlock.Entitlement, error),
) ([]byte, error) {
	if loadEntitlement == nil {
		return nil, ErrCatalogUnavailable
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	current, err := r.GetExecutionAuthority(ctx, ref)
	if err != nil {
		return nil, err
	}
	lock, err := r.GetCapabilityLock(ctx, ref.TenantID, ref.RunIntentID)
	if err != nil {
		return nil, err
	}
	if current.Ref != ref || lock.TenantID != ref.TenantID || lock.RunIntentID != ref.RunIntentID ||
		lock.PrincipalID != current.PrincipalID || lock.AgentReleaseID != current.ReleaseID ||
		lock.SessionID != current.SessionID {
		return nil, ErrWorkspaceScope
	}
	checkEntitlement := func() error {
		grant, err := loadEntitlement(ctx, lock)
		if err != nil {
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		now := time.Now()
		if grant.TenantID != lock.TenantID || grant.PrincipalID != lock.PrincipalID ||
			grant.PackageID != lock.PackageID || grant.SubscriptionID != lock.SubscriptionID ||
			grant.PolicyRevision != lock.PolicyRevision || grant.Revoked ||
			grant.ValidFrom.IsZero() || grant.ValidUntil.IsZero() ||
			now.Before(grant.ValidFrom) || !now.Before(grant.ValidUntil) {
			return researchlock.ErrUnauthorized
		}
		return nil
	}
	if err := checkEntitlement(); err != nil {
		return nil, err
	}
	data, err := r.ReadVerifiedWorkspaceAssetAtRevision(ctx, lock, receipt, asset, reader)
	if err != nil {
		return nil, err
	}
	if err := checkEntitlement(); err != nil {
		return nil, err
	}
	final, err := r.GetExecutionAuthority(ctx, ref)
	if err != nil {
		return nil, err
	}
	if final != current {
		return nil, ErrCatalogDenied
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return data, nil
}
