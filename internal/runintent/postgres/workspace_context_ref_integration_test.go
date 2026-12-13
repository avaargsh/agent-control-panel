package postgres

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/avaargsh/agent-control-panel/internal/workspace"
)

func TestWorkspaceContextArtifactRef(t *testing.T) {
	repo, pool := testRepository(t)
	ctx := context.Background()
	lock := workspacePinnedFixture(t, repo, 9987)
	if _, _, err := repo.OpenWorkspace(ctx, lock); err != nil {
		t.Fatal(err)
	}
	large := workspace.Asset{Path: "AGENTS.md", Digest: "sha256:" + strings.Repeat("b", 64), SizeBytes: 1<<20 + 1}
	other := workspace.Asset{Path: "private.txt", Digest: "sha256:" + strings.Repeat("c", 64), SizeBytes: 42}
	input := WorkspaceCommitInput{CommitID: "ref-v1", Assets: []workspace.Asset{large, other}}
	receipt, err := repo.CommitWorkspace(ctx, lock, input, approveAssets{})
	if err != nil {
		t.Fatal(err)
	}
	ref, err := repo.ReadWorkspaceContextArtifactRef(ctx, lock, large.Path)
	if err != nil || ref.Asset != large || ref.RunIntentID != lock.RunIntentID || ref.WorkspaceID != lock.WorkspaceID ||
		ref.TenantID != lock.TenantID || ref.ManifestDigest != receipt.ManifestDigest || ref.ManifestRevision != receipt.Revision ||
		ref.Source != "workspace.artifact" || ref.TrustLevel != "untrusted" || ref.InstructionAuthority != "none" {
		t.Fatalf("invalid artifact metadata: %+v %v", ref, err)
	}
	wire, err := json.Marshal(ref)
	if err != nil || len(wire) > 8192 {
		t.Fatalf("invalid wire size=%d err=%v", len(wire), err)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(wire, &fields); err != nil || len(fields) != 9 || fields["content"] != nil ||
		bytes.Contains(wire, []byte(other.Path)) || bytes.Contains(wire, []byte(other.Digest)) {
		t.Fatal("reference disclosed extra data")
	}
	fresh := New(pool)
	if got, err := fresh.ValidateWorkspaceContextArtifactRef(ctx, lock, large.Path, wire); err != nil || got != ref {
		t.Fatalf("fresh validation: %v", err)
	}
	for name, bad := range map[string][]byte{
		"empty":     nil,
		"oversize":  bytes.Repeat([]byte("x"), 8193),
		"authority": bytes.Replace(wire, []byte(`"none"`), []byte(`"admin"`), 1),
		"duplicate": append([]byte(`{"source":"workspace.artifact",`), wire[1:]...),
		"content":   append([]byte(`{"content":null,`), wire[1:]...),
		"digest":    bytes.Replace(wire, []byte(large.Digest), []byte(other.Digest), 1),
	} {
		t.Run(name, func(t *testing.T) {
			got, err := fresh.ValidateWorkspaceContextArtifactRef(ctx, lock, large.Path, bad)
			if !errors.Is(err, workspace.ErrInvalidContextData) || got.Asset.Path != "" {
				t.Fatalf("invalid reference released metadata: %+v %v", got, err)
			}
		})
	}
	foreign := lock
	foreign.TenantID = "tenant-other"
	if _, err := fresh.ValidateWorkspaceContextArtifactRef(ctx, foreign, large.Path, wire); !errors.Is(err, ErrWorkspaceScope) {
		t.Fatalf("foreign tenant: %v", err)
	}
	second := workspacePinnedFixture(t, repo, 9988)
	if _, err := fresh.ValidateWorkspaceContextArtifactRef(ctx, second, large.Path, wire); !errors.Is(err, workspace.ErrInvalidContextData) {
		t.Fatalf("different admitted intent: %v", err)
	}
	if _, err := fresh.ValidateWorkspaceContextArtifactRef(ctx, lock, other.Path, wire); !errors.Is(err, workspace.ErrInvalidContextData) {
		t.Fatalf("wrong expected path: %v", err)
	}
	if _, err := fresh.ReadWorkspaceContextArtifactRef(ctx, lock, "missing"); !errors.Is(err, ErrWorkspaceAssetNotFound) {
		t.Fatalf("missing path: %v", err)
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := fresh.ValidateWorkspaceContextArtifactRef(cancelled, lock, large.Path, wire); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled: %v", err)
	}
	// Same bytes and manifest digest, different revision.
	input.CommitID, input.ExpectedRevision = "ref-v2", receipt.Revision
	if _, err := repo.CommitWorkspace(ctx, lock, input, approveAssets{}); err != nil {
		t.Fatal(err)
	}
	if _, err := fresh.ValidateWorkspaceContextArtifactRef(ctx, lock, large.Path, wire); !errors.Is(err, workspace.ErrInvalidContextData) {
		t.Fatalf("stale reference: %v", err)
	}
}
