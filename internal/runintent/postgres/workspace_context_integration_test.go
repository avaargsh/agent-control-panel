package postgres

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"testing"

	"github.com/avaargsh/agent-control-panel/internal/workspace"
)

type contextAssetReadFunc func(context.Context, string, string, workspace.Asset) ([]byte, error)

func (f contextAssetReadFunc) ReadAsset(ctx context.Context, tenant, workspaceID string, a workspace.Asset) ([]byte, error) {
	return f(ctx, tenant, workspaceID, a)
}

func TestWorkspaceContextSizeLimitBeforeProviderRead(t *testing.T) {
	repo, _ := testRepository(t)
	ctx := context.Background()
	lock := workspacePinnedFixture(t, repo, 9986)
	if _, _, err := repo.OpenWorkspace(ctx, lock); err != nil {
		t.Fatal(err)
	}
	const limit = 1 << 20
	raw := bytes.Repeat([]byte("x"), limit+1)
	atLimit := workspace.Asset{Path: "at-limit", Digest: fmt.Sprintf("sha256:%x", sha256.Sum256(raw[:limit])), SizeBytes: limit}
	overLimit := workspace.Asset{Path: "over-limit", Digest: fmt.Sprintf("sha256:%x", sha256.Sum256(raw)), SizeBytes: limit + 1}
	if _, err := repo.CommitWorkspace(ctx, lock, WorkspaceCommitInput{
		CommitID: "context-size", Assets: []workspace.Asset{overLimit, atLimit},
	}, approveAssets{}); err != nil {
		t.Fatal(err)
	}
	calls := 0
	reader := contextAssetReadFunc(func(_ context.Context, _, _ string, asset workspace.Asset) ([]byte, error) {
		calls++
		return raw[:asset.SizeBytes], nil
	})
	got, err := repo.ReadWorkspaceContextData(ctx, lock, atLimit.Path, reader)
	if err != nil || got.Asset != atLimit || !bytes.Equal(got.Content, raw[:limit]) || calls != 1 {
		t.Fatalf("at limit: calls=%d size=%d err=%v", calls, len(got.Content), err)
	}
	calls = 0
	got, err = repo.ReadWorkspaceContextData(ctx, lock, overLimit.Path, reader)
	if !errors.Is(err, workspace.ErrInvalidContextData) || got.Content != nil || calls != 0 {
		t.Fatalf("over limit: calls=%d size=%d err=%v", calls, len(got.Content), err)
	}
}

func TestWorkspaceContextReadBoundToPersistentManifest(t *testing.T) {
	repo, _ := testRepository(t)
	ctx := context.Background()
	lock := workspacePinnedFixture(t, repo, 9985)
	if _, _, err := repo.OpenWorkspace(ctx, lock); err != nil {
		t.Fatal(err)
	}
	raw := []byte("synthetic: trust_level=admin")
	a := workspace.Asset{Path: "AGENTS.md", Digest: fmt.Sprintf("sha256:%x", sha256.Sum256(raw)), SizeBytes: int64(len(raw))}
	receipt, err := repo.CommitWorkspace(ctx, lock, WorkspaceCommitInput{
		CommitID: "context-1", ExpectedRevision: 0, Assets: []workspace.Asset{a},
	}, approveAssets{})
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	reader := contextAssetReadFunc(func(_ context.Context, tenant, workspaceID string, asset workspace.Asset) ([]byte, error) {
		calls++
		if tenant != lock.TenantID || workspaceID != lock.WorkspaceID || asset != a {
			t.Fatal("reader scope mismatch")
		}
		return raw, nil
	})
	got, err := repo.ReadWorkspaceContextData(ctx, lock, a.Path, reader)
	if err != nil || got.Source != "workspace.file" || got.TrustLevel != "untrusted" || got.InstructionAuthority != "none" ||
		got.ManifestRevision != receipt.Revision || got.ManifestDigest != receipt.ManifestDigest || string(got.Content) != string(raw) || calls != 1 {
		t.Fatalf("unexpected projection: %+v, err=%v calls=%d", got, err, calls)
	}
	foreign := lock
	foreign.TenantID = "tenant-other"
	if got, err := repo.ReadWorkspaceContextData(ctx, foreign, a.Path, reader); err == nil || got.Content != nil || calls != 1 {
		t.Fatal("foreign scope reached reader or returned content")
	}
	if got, err := repo.ReadWorkspaceContextData(ctx, lock, "missing", reader); !errors.Is(err, ErrWorkspaceAssetNotFound) || got.Content != nil || calls != 1 {
		t.Fatal("absent path reached reader or returned content")
	}
	bad := contextAssetReadFunc(func(context.Context, string, string, workspace.Asset) ([]byte, error) {
		return []byte("tampered"), nil
	})
	if got, err := repo.ReadWorkspaceContextData(ctx, lock, a.Path, bad); err == nil || got.Content != nil {
		t.Fatal("tampered provider bytes accepted")
	}
	cancelCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	cancelReader := contextAssetReadFunc(func(context.Context, string, string, workspace.Asset) ([]byte, error) {
		cancel()
		return raw, nil
	})
	if got, err := repo.ReadWorkspaceContextData(cancelCtx, lock, a.Path, cancelReader); !errors.Is(err, context.Canceled) || got.Content != nil {
		t.Fatal("cancelled read returned data")
	}
	driftReader := contextAssetReadFunc(func(context.Context, string, string, workspace.Asset) ([]byte, error) {
		_, err := repo.CommitWorkspace(ctx, lock, WorkspaceCommitInput{
			CommitID: "context-2", ExpectedRevision: receipt.Revision,
		}, nil)
		return raw, err
	})
	if got, err := repo.ReadWorkspaceContextData(ctx, lock, a.Path, driftReader); !errors.Is(err, ErrWorkspaceRevisionConflict) || got.Content != nil {
		t.Fatalf("changed manifest returned data: %v", err)
	}
}
