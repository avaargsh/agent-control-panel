package postgres

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"testing"

	"github.com/avaargsh/agent-control-panel/internal/researchlock"
	"github.com/avaargsh/agent-control-panel/internal/workspace"
)

// This adapter is deliberately a test double for the repository boundary:
// it records the exact request and can return corrupt bytes. Separate
// real-MinIO tests exercise actual provider byte verification.
type pinnedEvidenceReader struct {
	data      []byte
	err       error
	cancel    context.CancelFunc
	calls     int
	tenant    string
	workspace string
	asset     workspace.Asset
}

func (r *pinnedEvidenceReader) ReadAsset(_ context.Context, tenant, workspaceID string, asset workspace.Asset) ([]byte, error) {
	r.calls++
	r.tenant, r.workspace, r.asset = tenant, workspaceID, asset
	if r.cancel != nil {
		r.cancel()
	}
	return r.data, r.err
}

func pinnedEvidenceAsset(path string, data []byte) workspace.Asset {
	sum := sha256.Sum256(data)
	return workspace.Asset{Path: path, Digest: "sha256:" + hex.EncodeToString(sum[:]), SizeBytes: int64(len(data))}
}

func TestWorkspacePinnedEvidenceRead(t *testing.T) {
	repo, pool := testRepository(t)
	ctx := context.Background()
	lock := workspacePinnedFixture(t, repo, 98610)
	other := workspacePinnedFixture(t, repo, 98611)
	if lock.RunIntentID == other.RunIntentID || lock.WorkspaceID != other.WorkspaceID || lock.PrincipalID != other.PrincipalID {
		t.Fatal("test requires distinct valid RunIntents sharing the same Workspace")
	}
	if _, _, err := repo.OpenWorkspace(ctx, lock); err != nil {
		t.Fatal(err)
	}
	path := "incidents/checkout/rca.json"
	oldBytes := []byte("first synthetic evidence")
	newBytes := []byte("second synthetic evidence")
	old := pinnedEvidenceAsset(path, oldBytes)
	current := pinnedEvidenceAsset(path, newBytes)
	stageCommit := func(scope researchlock.Lock, commit string, revision int64, asset workspace.Asset) WorkspaceCommitReceipt {
		t.Helper()
		if _, _, err := repo.StageWorkspaceAsset(ctx, scope, commit+"-stage", asset, 300, approveAssets{}); err != nil {
			t.Fatal(err)
		}
		receipt, err := repo.CommitStagedWorkspace(ctx, scope, WorkspaceCommitInput{
			CommitID: commit, ExpectedRevision: revision, Assets: []workspace.Asset{asset},
		}, approveAssets{})
		if err != nil {
			t.Fatal(err)
		}
		return receipt
	}
	first := stageCommit(lock, "evidence-first", 0, old)
	second := stageCommit(other, "evidence-second", 1, current)
	// Legacy commit deliberately has no retained staged reference.
	legacy := pinnedEvidenceAsset("incidents/legacy.json", []byte("legacy"))
	legacyReceipt, err := repo.CommitWorkspace(ctx, lock, WorkspaceCommitInput{
		CommitID: "evidence-legacy", ExpectedRevision: 2, Assets: []workspace.Asset{legacy},
	}, approveAssets{})
	if err != nil {
		t.Fatal(err)
	}

	fresh := New(pool)
	t.Run("historical_revision", func(t *testing.T) {
		state, assets, err := fresh.ReadWorkspaceSnapshot(ctx, lock)
		if err != nil || state.Revision != 3 || len(assets) != 1 || assets[0] != legacy {
			t.Fatalf("latest snapshot fixture mismatch: %+v %+v %v", state, assets, err)
		}
		reader := &pinnedEvidenceReader{data: oldBytes}
		got, err := fresh.ReadVerifiedWorkspaceAssetAtRevision(ctx, lock, first, old, reader)
		if err != nil || !bytes.Equal(got, oldBytes) || reader.calls != 1 ||
			reader.tenant != lock.TenantID || reader.workspace != lock.WorkspaceID || reader.asset != old {
			t.Fatalf("historical read selected different bytes or scope: calls=%d %v", reader.calls, err)
		}
		reader = &pinnedEvidenceReader{data: newBytes}
		got, err = fresh.ReadVerifiedWorkspaceAssetAtRevision(ctx, other, second, current, reader)
		if err != nil || !bytes.Equal(got, newBytes) || reader.calls != 1 || reader.asset != current {
			t.Fatalf("second RunIntent cannot resolve its own receipt: %v", err)
		}
	})
	type denial struct {
		name   string
		scope  researchlock.Lock
		pin    WorkspaceCommitReceipt
		asset  workspace.Asset
		expect error
	}
	denials := []denial{
		{"other_valid_run", other, first, old, ErrWorkspaceScope},
		{"legacy_unretained", lock, legacyReceipt, legacy, ErrBlobStageMissing},
		{"replacement_asset", lock, first, current, ErrWorkspaceEvidenceBinding},
	}
	changed := func(name string, change func(*WorkspaceCommitReceipt), expect error) {
		pin := first
		change(&pin)
		denials = append(denials, denial{name, lock, pin, old, expect})
	}
	changed("zero_revision", func(p *WorkspaceCommitReceipt) { p.Revision = 0 }, ErrWorkspaceEvidenceBinding)
	changed("missing_revision", func(p *WorkspaceCommitReceipt) { p.Revision, p.PreviousRevision = 99, 98 }, ErrWorkspaceEvidenceBinding)
	changed("wrong_previous", func(p *WorkspaceCommitReceipt) { p.PreviousRevision = 1 }, ErrWorkspaceEvidenceBinding)
	changed("wrong_commit", func(p *WorkspaceCommitReceipt) { p.CommitID = "forged" }, ErrWorkspaceEvidenceBinding)
	changed("wrong_manifest", func(p *WorkspaceCommitReceipt) { p.ManifestDigest = second.ManifestDigest }, ErrWorkspaceEvidenceBinding)
	changed("wrong_tenant", func(p *WorkspaceCommitReceipt) { p.TenantID = "tenant-foreign" }, ErrWorkspaceScope)
	changed("wrong_workspace", func(p *WorkspaceCommitReceipt) { p.WorkspaceID = "workspace-foreign" }, ErrWorkspaceScope)
	changed("wrong_principal", func(p *WorkspaceCommitReceipt) { p.OwnerPrincipalID = "principal-foreign" }, ErrWorkspaceScope)
	changed("wrong_session", func(p *WorkspaceCommitReceipt) { p.SessionID = "session-foreign" }, ErrWorkspaceScope)
	changed("wrong_das_digest", func(p *WorkspaceCommitReceipt) { p.ArtifactDigest = "sha256:" + strings.Repeat("b", 64) }, ErrWorkspaceScope)
	changed("wrong_run", func(p *WorkspaceCommitReceipt) { p.RunIntentID = other.RunIntentID }, ErrWorkspaceScope)
	forged := first
	forged.RunIntentID = other.RunIntentID
	denials = append(denials, denial{"forged_receipt_same_owner", other, forged, old, ErrWorkspaceEvidenceBinding})
	forgedScope, forgedPin := lock, first
	forgedScope.SessionID, forgedPin.SessionID = "forged-session", "forged-session"
	denials = append(denials, denial{"unpersisted_lock", forgedScope, forgedPin, old, ErrWorkspaceScope})
	changedSize := old
	changedSize.SizeBytes++
	denials = append(denials, denial{"changed_size", lock, first, changedSize, ErrWorkspaceEvidenceBinding})
	changedPath := old
	changedPath.Path = "incidents/not-committed.json"
	denials = append(denials, denial{"wrong_path", lock, first, changedPath, ErrWorkspaceEvidenceBinding})
	for _, tc := range denials {
		t.Run(tc.name, func(t *testing.T) {
			reader := &pinnedEvidenceReader{data: oldBytes}
			got, err := fresh.ReadVerifiedWorkspaceAssetAtRevision(ctx, tc.scope, tc.pin, tc.asset, reader)
			if !errors.Is(err, tc.expect) || got != nil || reader.calls != 0 {
				t.Fatalf("invalid pin accessed provider or released bytes: calls=%d %v", reader.calls, err)
			}
		})
	}

	t.Run("corrupted_bytes", func(t *testing.T) {
		tampered := bytes.Clone(oldBytes)
		tampered[0] ^= 1
		reader := &pinnedEvidenceReader{data: tampered}
		got, err := fresh.ReadVerifiedWorkspaceAssetAtRevision(ctx, lock, first, old, reader)
		if !errors.Is(err, ErrWorkspaceUnverifiedAsset) || got != nil || reader.calls != 1 {
			t.Fatalf("bad provider content was released: %v", err)
		}
	})
	t.Run("missing_bytes", func(t *testing.T) {
		unavailable := errors.New("historical object unavailable")
		reader := &pinnedEvidenceReader{err: unavailable}
		got, err := fresh.ReadVerifiedWorkspaceAssetAtRevision(ctx, lock, first, old, reader)
		if !errors.Is(err, unavailable) || got != nil || reader.calls != 1 || reader.asset != old {
			t.Fatalf("unavailable pinned object fell back to another revision: %v", err)
		}
	})
	t.Run("cancellation", func(t *testing.T) {
		cancelled, cancel := context.WithCancel(ctx)
		defer cancel()
		reader := &pinnedEvidenceReader{data: oldBytes, cancel: cancel}
		got, err := fresh.ReadVerifiedWorkspaceAssetAtRevision(cancelled, lock, first, old, reader)
		if !errors.Is(err, context.Canceled) || got != nil || reader.calls != 1 {
			t.Fatalf("cancelled read released provider bytes: %v", err)
		}
		reader = &pinnedEvidenceReader{data: oldBytes}
		got, err = fresh.ReadVerifiedWorkspaceAssetAtRevision(cancelled, lock, first, old, reader)
		if !errors.Is(err, context.Canceled) || got != nil || reader.calls != 0 {
			t.Fatalf("pre-cancelled read called provider: %v", err)
		}
	})
	var currentRevision, commits, refs int
	if err := pool.QueryRow(ctx, `
		SELECT (SELECT manifest_revision FROM research_workspaces),
		       (SELECT count(*) FROM workspace_manifest_commits),
		       (SELECT count(*) FROM workspace_blob_commit_refs)
	`).Scan(&currentRevision, &commits, &refs); err != nil || currentRevision != 3 || commits != 3 || refs != 2 {
		t.Fatalf("pinned reads modified durable state: %d/%d/%d %v", currentRevision, commits, refs, err)
	}
	t.Logf("WORKSPACE_PINNED_EVIDENCE_PASS: historical=2 denied_before_provider=%d corrupt_missing_cancelled=denied; no mutation", len(denials))
}
