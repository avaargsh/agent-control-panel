package postgres

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"testing"

	"github.com/avaargsh/agent-control-panel/internal/workspace"
	"github.com/avaargsh/agent-control-panel/internal/workspace/s3blob"
)

// TestWorkspaceRealMinIOHistoricalRetainedBytesPG proves, against actual
// PostgreSQL16 and a disposable real MinIO endpoint, that replacing a logical
// manifest path and then removing it from the latest revision does NOT make
// historically committed digest keys eligible for database GC. It verifies
// historical bytes via a distinct reader-only service principal.
//
// This is NOT server-enforced WORM: the SHA-pinned historical MinIO fixture
// still permits a scoped writer to overwrite keys via unconditional PUT.
// No product or test DELETE request is issued for retained objects.
func TestWorkspaceRealMinIOHistoricalRetainedBytesPG(t *testing.T) {
	endpoint := os.Getenv("S3BLOB_MINIO_TEST_ENDPOINT")
	if endpoint == "" || os.Getenv("PGTEST_DSN") == "" {
		t.Skip("requires real IAM-provisioned MinIO and PostgreSQL16")
	}
	role := func(name string) (string, string) {
		access := os.Getenv("S3BLOB_IAM_" + name + "_ACCESS_KEY")
		secret := os.Getenv("S3BLOB_IAM_" + name + "_SECRET_KEY")
		if access == "" || secret == "" {
			t.Fatalf("missing separate non-admin %s identity", name)
		}
		return access, secret
	}
	makeStore := func(name string) *s3blob.Store {
		access, secret := role(name)
		store, err := s3blob.New(s3blob.Config{
			Endpoint:          endpoint,
			Bucket:            "research-artifacts",
			Region:            "us-east-1",
			AccessKey:         access,
			SecretKey:         secret,
			AllowHTTPForTests: true,
		})
		if err != nil {
			t.Fatalf("construct real MinIO %s role: %v", name, err)
		}
		return store
	}
	split, err := s3blob.NewSplitRoleStore(makeStore("WRITER"), makeStore("READER"))
	if err != nil {
		t.Fatal(err)
	}

	repo, pool := testRepository(t)
	ctx := context.Background()
	lock := workspacePinnedFixture(t, repo, 98602)
	if _, _, err := repo.OpenWorkspace(ctx, lock); err != nil {
		t.Fatalf("open pinned Workspace: %v", err)
	}

	const logicalPath = "reports/historical-minio.md"
	var historical [2]workspace.Asset
	var originals [2][]byte
	var receipts [2]WorkspaceCommitReceipt
	var inputs [2]WorkspaceCommitInput
	var firstContextWire []byte
	var firstRefWire, latestRefWire []byte
	refReads := 0
	refReader := contextAssetReadFunc(func(ctx context.Context, tenant, id string, asset workspace.Asset) ([]byte, error) {
		refReads++
		return split.ReadAsset(ctx, tenant, id, asset)
	})
	for idx := 0; idx < 2; idx++ {
		payload := []byte([]string{
			"P0-2B6 v1 immutable historical report on real MinIO and PostgreSQL16",
			"P0-2B6 v2 replacement report on real MinIO and PostgreSQL16",
		}[idx])
		sum := sha256.Sum256(payload)
		asset := workspace.Asset{
			Path:      logicalPath,
			Digest:    "sha256:" + hex.EncodeToString(sum[:]),
			SizeBytes: int64(len(payload)),
		}
		intent := WorkspaceUploadInput{
			IntentID:     []string{"history-upload-v1", "history-upload-v2"}[idx],
			Asset:        asset,
			LeaseSeconds: 300,
		}
		stage, err := repo.UploadWorkspaceObject(ctx, lock, intent, bytes.NewReader(payload), split)
		if err != nil || stage.Asset != asset {
			t.Fatalf("real scoped upload revision %d: stage=%+v err=%v", idx+1, stage, err)
		}
		input := WorkspaceCommitInput{
			CommitID:         []string{"history-commit-v1", "history-commit-v2"}[idx],
			ExpectedRevision: int64(idx),
			Assets:           []workspace.Asset{asset},
		}
		receipt, err := New(pool).CommitStagedWorkspace(ctx, lock, input, split)
		if err != nil || receipt.Revision != int64(idx+1) {
			t.Fatalf("real verified Manifest CAS revision %d: receipt=%+v err=%v", idx+1, receipt, err)
		}
		originals[idx], historical[idx], receipts[idx], inputs[idx] = payload, asset, receipt, input
		current, err := New(pool).ReadVerifiedWorkspaceAsset(ctx, lock, logicalPath, split)
		if err != nil || !bytes.Equal(current, payload) {
			t.Fatalf("fresh reader cannot verify current revision %d: err=%v", idx+1, err)
		}
		projected, err := New(pool).ReadWorkspaceContextData(ctx, lock, logicalPath, split)
		if err != nil || projected.TenantID != lock.TenantID || projected.WorkspaceID != lock.WorkspaceID ||
			projected.ManifestRevision != receipt.Revision || projected.ManifestDigest != receipt.ManifestDigest ||
			projected.Asset != asset || !bytes.Equal(projected.Content, payload) ||
			projected.Source != "workspace.file" || projected.TrustLevel != "untrusted" || projected.InstructionAuthority != "none" {
			t.Fatalf("real MinIO Context projection revision %d failed: %v", idx+1, err)
		}
		wire, err := json.Marshal(projected)
		if err != nil {
			t.Fatal(err)
		}
		decoded, err := workspace.DecodeContextData(wire, lock.TenantID, lock.WorkspaceID, receipt.Revision, receipt.ManifestDigest, input.Assets, logicalPath)
		if err != nil || !bytes.Equal(decoded.Content, payload) || decoded.InstructionAuthority != "none" {
			t.Fatalf("real Context decode revision %d failed: %v", idx+1, err)
		}
		if idx == 0 {
			firstContextWire = wire
		} else {
			if stale, err := workspace.DecodeContextData(firstContextWire, lock.TenantID, lock.WorkspaceID, receipt.Revision, receipt.ManifestDigest, input.Assets, logicalPath); err == nil || stale.Content != nil {
				t.Fatal("stale Context replay accepted against newer real Manifest")
			}
		}
		foreign := lock
		foreign.TenantID = "tenant-other"
		if denied, err := New(pool).ReadWorkspaceContextData(ctx, foreign, logicalPath, split); err == nil || denied.Content != nil {
			t.Fatal("foreign tenant Context read accepted")
		}
		ref, err := New(pool).ReadWorkspaceContextArtifactRef(ctx, lock, logicalPath)
		if err != nil {
			t.Fatal(err)
		}
		latestRefWire, err = json.Marshal(ref)
		if err != nil {
			t.Fatal(err)
		}
		bound, err := New(pool).ReadWorkspaceContextDataFromArtifactRef(ctx, lock, logicalPath, latestRefWire, refReader)
		if err != nil || refReads != idx+1 || bound.Asset != asset || bound.ManifestRevision != receipt.Revision ||
			bound.ManifestDigest != receipt.ManifestDigest || !bytes.Equal(bound.Content, payload) ||
			bound.TrustLevel != "untrusted" || bound.InstructionAuthority != "none" {
			t.Fatalf("reference-bound real read revision %d: calls=%d err=%v", idx+1, refReads, err)
		}
		if idx == 0 {
			firstRefWire = latestRefWire
		} else {
			denied, err := New(pool).ReadWorkspaceContextDataFromArtifactRef(ctx, lock, logicalPath, firstRefWire, refReader)
			if !errors.Is(err, workspace.ErrInvalidContextData) || denied.Content != nil || refReads != idx+1 {
				t.Fatalf("stale reference reached real reader: calls=%d err=%v", refReads, err)
			}
		}
		forged := bytes.Replace(latestRefWire, []byte(`"none"`), []byte(`"admin"`), 1)
		if denied, err := New(pool).ReadWorkspaceContextDataFromArtifactRef(ctx, lock, logicalPath, forged, refReader); !errors.Is(err, workspace.ErrInvalidContextData) || denied.Content != nil || refReads != idx+1 {
			t.Fatalf("forged reference reached real reader: calls=%d err=%v", refReads, err)
		}
		if denied, err := New(pool).ReadWorkspaceContextDataFromArtifactRef(ctx, foreign, logicalPath, latestRefWire, refReader); !errors.Is(err, ErrWorkspaceScope) || denied.Content != nil || refReads != idx+1 {
			t.Fatalf("foreign reference reached real reader: calls=%d err=%v", refReads, err)
		}
	}
	if historical[0].Digest == historical[1].Digest {
		t.Fatal("distinct historical revisions must not alias the same digest key")
	}

	// A resumed task pinned to revision 1 must still obtain v1 bytes, not v2.
	previous, err := New(pool).ReadVerifiedWorkspaceAssetAtRevision(ctx, lock, receipts[0], historical[0], split)
	if err != nil || !bytes.Equal(previous, originals[0]) {
		t.Fatalf("revision 1 drifted to the replacement asset: %v", err)
	}
	if _, err := New(pool).ReadVerifiedWorkspaceAssetAtRevision(ctx, lock, receipts[0], historical[1], split); !errors.Is(err, ErrWorkspaceEvidenceBinding) {
		t.Fatalf("revision 1 accepted the replacement asset: %v", err)
	}

	// A third metadata-only revision removes the path from the current
	// manifest. Historical v1/v2 refs and bytes must still survive.
	empty := WorkspaceCommitInput{
		CommitID:         "history-commit-empty",
		ExpectedRevision: 2,
		Assets:           nil,
	}
	third, err := New(pool).CommitStagedWorkspace(ctx, lock, empty, nil)
	if err != nil || third.Revision != 3 {
		t.Fatalf("empty revision after two verified real-byte commits: %+v err=%v", third, err)
	}
	freshRepo := New(pool)
	snapshot, currentAssets, err := freshRepo.ReadWorkspaceSnapshot(ctx, lock)
	if err != nil || snapshot.Revision != 3 || len(currentAssets) != 0 {
		t.Fatalf("latest snapshot was not empty revision 3: state=%+v assets=%+v err=%v", snapshot, currentAssets, err)
	}
	if _, err := freshRepo.ReadVerifiedWorkspaceAsset(ctx, lock, logicalPath, split); !errors.Is(err, ErrWorkspaceAssetNotFound) {
		t.Fatalf("old path incorrectly exposed as current after empty revision: %v", err)
	}
	if denied, err := freshRepo.ReadWorkspaceContextData(ctx, lock, logicalPath, split); !errors.Is(err, ErrWorkspaceAssetNotFound) || denied.Content != nil {
		t.Fatalf("removed path Context read accepted: %v", err)
	}
	if denied, err := freshRepo.ReadWorkspaceContextDataFromArtifactRef(ctx, lock, logicalPath, latestRefWire, refReader); !errors.Is(err, ErrWorkspaceAssetNotFound) || denied.Content != nil || refReads != 2 {
		t.Fatalf("removed reference reached real reader: calls=%d err=%v", refReads, err)
	}
	for idx, asset := range historical {
		oldBytes, err := freshRepo.ReadVerifiedWorkspaceAssetAtRevision(ctx, lock, receipts[idx], asset, split)
		if err != nil || !bytes.Equal(oldBytes, originals[idx]) {
			t.Fatalf("historical revision %d is missing or corrupted: %v", idx+1, err)
		}
		if replay, err := freshRepo.CommitStagedWorkspace(ctx, lock, inputs[idx], nil); err != nil || replay != receipts[idx] {
			t.Fatalf("immutable older revision %d receipt cannot be replayed after newer CAS: %+v err=%v", idx+1, replay, err)
		}
		if _, err := freshRepo.ClaimWorkspaceBlob(ctx, lock, asset.Digest, "history-gc-probe", 30); !errors.Is(err, ErrGCNotEligible) {
			t.Fatalf("historical revision %d digest became eligible for PG GC: %v", idx+1, err)
		}
	}
	if replay, err := freshRepo.CommitStagedWorkspace(ctx, lock, empty, nil); err != nil || replay != third {
		t.Fatalf("empty latest receipt replay changed revision 3: %+v err=%v", replay, err)
	}

	var stages, refs, commits, retained, claims int
	if err := pool.QueryRow(ctx, "SELECT count(*) FROM workspace_blob_stages").Scan(&stages); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx, "SELECT count(*) FROM workspace_blob_commit_refs").Scan(&refs); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx, "SELECT count(*) FROM workspace_manifest_commits").Scan(&commits); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx, "SELECT count(*) FROM workspace_gc_observations WHERE disposition='RETAINED'").Scan(&retained); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx, "SELECT count(*) FROM workspace_gc_claims").Scan(&claims); err != nil {
		t.Fatal(err)
	}
	if stages != 2 || refs != 2 || commits != 3 || retained != 2 || claims != 0 {
		t.Fatalf("historical retention ledger unexpected: stages=%d refs=%d commits=%d retained=%d claims=%d",
			stages, refs, commits, retained, claims)
	}
	for idx, asset := range historical {
		var matched int
		err := pool.QueryRow(ctx, `
			SELECT count(*) FROM workspace_blob_commit_refs
			WHERE tenant_id=$1 AND workspace_id=$2 AND owner_principal_id=$3
			  AND manifest_revision=$4 AND asset_path=$5 AND artifact_digest=$6 AND size_bytes=$7
		`, lock.TenantID, lock.WorkspaceID, lock.PrincipalID, int64(idx+1),
			asset.Path, asset.Digest, asset.SizeBytes).Scan(&matched)
		if err != nil || matched != 1 {
			t.Fatalf("historical revision %d lost its exact immutable reference: count=%d err=%v", idx+1, matched, err)
		}
	}
	verifyMinIOContextBoundary(t, split)
	t.Log("REAL MINIO REFERENCE CONSUMPTION PASS: v1/v2 and 1 MiB verified; stale, forged, foreign, removed and oversized references denied before blob read")
	t.Log("REAL MINIO CONTEXT PASS: v1/v2 data-only projection and decode; stale replay, foreign scope and removed path denied")
	t.Log("REAL MINIO PINNED REVISION PASS: v1 bytes under v2 replacement and both receipts under v3 empty manifest; wrong asset denied")
	t.Log("REAL MINIO HISTORICAL RETENTION PASS: separate IAM reader verified v1/v2 bytes after v3 empty CAS; immutable revisions and refs retained; both GC claims DENIED; no S3 DELETE")
}

// Use a separate schema so the historical retention ledger above stays exact.
func verifyMinIOContextBoundary(t *testing.T, split *s3blob.SplitRoleStore) {
	t.Helper()
	ctx := context.Background()
	repo, pool := testRepository(t)
	lock := workspacePinnedFixture(t, repo, 98603)
	if _, _, err := repo.OpenWorkspace(ctx, lock); err != nil {
		t.Fatal(err)
	}
	const limit = 1 << 20
	payload := bytes.Repeat([]byte("m"), limit+1)
	var assets []workspace.Asset
	for i, name := range []string{"inline-limit", "inline-over"} {
		data := payload[:limit+i]
		sum := sha256.Sum256(data)
		asset := workspace.Asset{Path: name, Digest: "sha256:" + hex.EncodeToString(sum[:]), SizeBytes: int64(len(data))}
		intent := WorkspaceUploadInput{IntentID: name, Asset: asset, LeaseSeconds: 300}
		if _, err := repo.UploadWorkspaceObject(ctx, lock, intent, bytes.NewReader(data), split); err != nil {
			t.Fatalf("stage %s: %v", name, err)
		}
		assets = append(assets, asset)
	}
	receipt, err := repo.CommitStagedWorkspace(ctx, lock, WorkspaceCommitInput{CommitID: "inline-boundary", Assets: assets}, split)
	if err != nil {
		t.Fatal(err)
	}
	// Both objects must be readable. Count only calls from the context API.
	fresh := New(pool)
	raw, err := fresh.ReadVerifiedWorkspaceAsset(ctx, lock, assets[1].Path, split)
	if err != nil || !bytes.Equal(raw, payload) {
		t.Fatalf("oversized artifact unavailable through verified read: %v", err)
	}
	calls := 0
	reader := contextAssetReadFunc(func(ctx context.Context, tenant, id string, asset workspace.Asset) ([]byte, error) {
		calls++
		return split.ReadAsset(ctx, tenant, id, asset)
	})
	got, err := fresh.ReadWorkspaceContextData(ctx, lock, assets[0].Path, reader)
	if err != nil || calls != 1 || !bytes.Equal(got.Content, payload[:limit]) {
		t.Fatalf("at limit: calls=%d size=%d err=%v", calls, len(got.Content), err)
	}
	wire, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := workspace.DecodeContextData(wire, lock.TenantID, lock.WorkspaceID, receipt.Revision, receipt.ManifestDigest, assets, assets[0].Path)
	if err != nil || !bytes.Equal(decoded.Content, payload[:limit]) || decoded.InstructionAuthority != "none" {
		t.Fatalf("at-limit context round trip failed: %v", err)
	}
	calls = 0
	denied, err := fresh.ReadWorkspaceContextData(ctx, lock, assets[1].Path, reader)
	if !errors.Is(err, workspace.ErrInvalidContextData) || calls != 0 || denied.Content != nil {
		t.Fatalf("over limit: calls=%d size=%d err=%v", calls, len(denied.Content), err)
	}
	t.Log("REAL MINIO INLINE BOUNDARY PASS: 1 MiB round trip, 1 MiB + 1 artifact readable, zero oversized context reads")

	ref, err := fresh.ReadWorkspaceContextArtifactRef(ctx, lock, assets[1].Path)
	if err != nil || ref.Asset != assets[1] || ref.ManifestDigest != receipt.ManifestDigest ||
		ref.RunIntentID != lock.RunIntentID || ref.TrustLevel != "untrusted" || ref.InstructionAuthority != "none" {
		t.Fatalf("oversized artifact reference: %v", err)
	}
	refWire, err := json.Marshal(ref)
	if err != nil || len(refWire) > 8192 || bytes.Contains(refWire, []byte(assets[0].Path)) {
		t.Fatalf("unexpected reference projection: size=%d err=%v", len(refWire), err)
	}
	if checked, err := New(pool).ValidateWorkspaceContextArtifactRef(ctx, lock, assets[1].Path, refWire); err != nil || checked != ref {
		t.Fatalf("validate real artifact reference: %v", err)
	}
	if denied, err := fresh.ReadWorkspaceContextDataFromArtifactRef(ctx, lock, assets[1].Path, refWire, reader); !errors.Is(err, workspace.ErrInvalidContextData) || denied.Content != nil || calls != 0 {
		t.Fatalf("oversized reference reached real reader: calls=%d err=%v", calls, err)
	}
	inlineRef, err := fresh.ReadWorkspaceContextArtifactRef(ctx, lock, assets[0].Path)
	if err != nil {
		t.Fatal(err)
	}
	inlineWire, err := json.Marshal(inlineRef)
	if err != nil {
		t.Fatal(err)
	}
	bound, err := fresh.ReadWorkspaceContextDataFromArtifactRef(ctx, lock, assets[0].Path, inlineWire, reader)
	if err != nil || calls != 1 || !bytes.Equal(bound.Content, payload[:limit]) ||
		bound.ManifestRevision != receipt.Revision || bound.ManifestDigest != receipt.ManifestDigest ||
		bound.TrustLevel != "untrusted" || bound.InstructionAuthority != "none" {
		t.Fatalf("reference at inline limit: calls=%d err=%v", calls, err)
	}
	remove := WorkspaceCommitInput{CommitID: "inline-remove", ExpectedRevision: receipt.Revision}
	if _, err := repo.CommitStagedWorkspace(ctx, lock, remove, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := fresh.ValidateWorkspaceContextArtifactRef(ctx, lock, assets[1].Path, refWire); !errors.Is(err, ErrWorkspaceAssetNotFound) {
		t.Fatalf("removed artifact reference: %v", err)
	}
	t.Logf("REAL MINIO ARTIFACT REF PASS: bytes=%d wire_sha256=%x removed path denied", len(refWire), sha256.Sum256(refWire))
}
