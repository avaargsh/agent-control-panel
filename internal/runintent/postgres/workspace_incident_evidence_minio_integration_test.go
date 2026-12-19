package postgres

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/avaargsh/agent-control-panel/internal/runintent"
	"github.com/avaargsh/agent-control-panel/internal/workspace"
	"github.com/avaargsh/agent-control-panel/internal/workspace/s3blob"
)

// Drop the first successful response from the actual split-role MinIO adapter.
// This injects ACK loss, not success: the real writer PUT and reader GET must
// have completed before the caller observes UNKNOWN.
type incidentEvidenceDropACK struct {
	WorkspaceObjectUploader
	puts                  int
	actualUploadSucceeded bool
}

func (f *incidentEvidenceDropACK) Upload(ctx context.Context, tenant, workspaceID, path string, contents io.Reader) (workspace.Asset, error) {
	f.puts++
	if _, err := f.WorkspaceObjectUploader.Upload(ctx, tenant, workspaceID, path, contents); err != nil {
		return workspace.Asset{}, err
	}
	f.actualUploadSucceeded = true
	return workspace.Asset{}, errors.New("injected loss of successful incident evidence upload ACK")
}

// TestWorkspaceIncidentEvidenceRealMinIOPG joins the frozen cross-repository
// synthetic artifacts to the existing ACP stage/manifest/retention path.
// A separately persisted test capability lock, not the candidate target,
// controls the scope. Real fixture bytes are not real production evidence;
// the test does not grant Runtime admission, release an answer or mint a permit.
func TestWorkspaceIncidentEvidenceRealMinIOPG(t *testing.T) {
	endpoint := os.Getenv("S3BLOB_MINIO_TEST_ENDPOINT")
	if endpoint == "" {
		t.Skip("requires the real scoped MinIO integration workflow")
	}
	if os.Getenv("PGTEST_DSN") == "" {
		t.Fatal("MinIO gate requires actual PostgreSQL")
	}
	makeStore := func(role string) *s3blob.Store {
		t.Helper()
		access := os.Getenv("S3BLOB_IAM_" + role + "_ACCESS_KEY")
		secret := os.Getenv("S3BLOB_IAM_" + role + "_SECRET_KEY")
		if access == "" || secret == "" {
			t.Fatalf("missing independently provisioned %s identity", role)
		}
		store, err := s3blob.New(s3blob.Config{
			Endpoint: endpoint, Bucket: "research-artifacts", Region: "us-east-1",
			AccessKey: access, SecretKey: secret, AllowHTTPForTests: true,
		})
		if err != nil {
			t.Fatal(err)
		}
		return store
	}
	writer, reader := makeStore("WRITER"), makeStore("READER")
	split, err := s3blob.NewSplitRoleStore(writer, reader)
	if err != nil {
		t.Fatal(err)
	}

	root := filepath.Join("..", "..", "..", "tests", "fixtures", "incident_evidence")
	raw, err := os.ReadFile(filepath.Join(root, "candidates.synthetic.json"))
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(raw)
	if hex.EncodeToString(sum[:]) != "fe70f676898eba909e51a068faa97b9586cf27f49677723f8f2bdb3b8e2e3fa8" {
		t.Fatal("frozen ACP candidate changed")
	}
	var candidate struct {
		Status              string            `json:"status"`
		DataOrigin          string            `json:"data_origin"`
		IncidentID          string            `json:"incident_id"`
		Assets              []workspace.Asset `json:"asset_candidates"`
		WorkspaceCommitted  bool              `json:"workspace_committed"`
		RunIntentVerified   bool              `json:"run_intent_verified"`
		ExecutionAuthorized bool              `json:"execution_authorized"`
		SourceAuthenticated bool              `json:"source_authenticated"`
		AnswerReleasable    bool              `json:"answer_releasable"`
		Target              struct {
			TenantID    string `json:"tenant_id"`
			WorkspaceID string `json:"workspace_id"`
			RunIntentID string `json:"run_intent_id"`
			SessionID   string `json:"session_id"`
		} `json:"target"`
	}
	if err := json.Unmarshal(raw, &candidate); err != nil {
		t.Fatal(err)
	}
	if candidate.Status != "UNVERIFIED_ASSET_CANDIDATES_ONLY" || candidate.DataOrigin != "SYNTHETIC" ||
		len(candidate.Assets) != 3 || candidate.WorkspaceCommitted || candidate.RunIntentVerified ||
		candidate.ExecutionAuthorized || candidate.SourceAuthenticated || candidate.AnswerReleasable {
		t.Fatal("candidate is not the expected unverified synthetic input")
	}

	// Compute each asset from the original producer output, not from the
	// candidate's digest claims or a re-serialized representation.
	originals := map[workspace.Asset][]byte{}
	for _, source := range []struct{ file, kind string }{
		{"comparison.synthetic.json", "data-comparison"},
		{"sre_rca.synthetic.json", "sre-rca"},
		{"usage.synthetic.json", "usage-export"},
	} {
		payload, err := os.ReadFile(filepath.Join(root, source.file))
		if err != nil {
			t.Fatal(err)
		}
		hash := sha256.Sum256(payload)
		pin := hex.EncodeToString(hash[:])
		asset := workspace.Asset{
			Path:      "incidents/" + candidate.IncidentID + "/" + source.kind + "-" + pin + ".json",
			Digest:    "sha256:" + pin,
			SizeBytes: int64(len(payload)),
		}
		originals[asset] = payload
	}
	for _, asset := range candidate.Assets {
		if _, ok := originals[asset]; !ok {
			t.Fatal("candidate reference does not match original producer bytes")
		}
	}
	_, digest, err := workspace.CanonicalManifest(candidate.Assets)
	if err != nil || digest != "sha256:115971ebdd21ff9672544da54d77b7e5bed74ca9d869467926a6992a1bff53f3" {
		t.Fatalf("native manifest digest does not match the frozen evidence: %s %v", digest, err)
	}

	repo, pool := testRepository(t)
	ctx := context.Background()
	lock := workspacePinnedFixture(t, repo, 98603)
	if _, _, err := repo.OpenWorkspace(ctx, lock); err != nil {
		t.Fatal(err)
	}
	persisted, err := repo.GetCapabilityLock(ctx, lock.TenantID, lock.RunIntentID)
	if err != nil || persisted != lock {
		t.Fatalf("missing independent test capability binding: %v", err)
	}
	// The candidate's claimed target must not provide a new capability.
	foreign := lock
	foreign.TenantID = candidate.Target.TenantID
	foreign.WorkspaceID = candidate.Target.WorkspaceID
	foreign.RunIntentID = candidate.Target.RunIntentID
	foreign.SessionID = candidate.Target.SessionID
	if foreign == lock {
		t.Fatal("test must use an independently persisted scope")
	}
	if _, _, err := repo.OpenWorkspace(ctx, foreign); !errors.Is(err, ErrWorkspaceScope) {
		t.Fatalf("candidate target became an authoritative workspace: %v", err)
	}

	input := WorkspaceCommitInput{CommitID: "incident-evidence-v1", ExpectedRevision: 0, Assets: candidate.Assets}
	if _, err := repo.CommitStagedWorkspace(ctx, lock, input, nil); !errors.Is(err, ErrWorkspaceUnverifiedAsset) {
		t.Fatalf("unverified candidate manifest committed: %v", err)
	}
	first := candidate.Assets[0]
	tampered := bytes.Clone(originals[first])
	tampered[0] ^= 1
	if _, err := repo.UploadWorkspaceObject(ctx, lock, WorkspaceUploadInput{
		IntentID: "incident-tampered", Asset: first, LeaseSeconds: 300,
	}, bytes.NewReader(tampered), split); !errors.Is(err, ErrUploadPayloadMismatch) {
		t.Fatalf("altered producer bytes were accepted: %v", err)
	}

	// Real MinIO PUT is committed before we lose the ACK. Before explicit
	// reconciliation, even though those bytes exist, no Stage is allowed.
	lost := &incidentEvidenceDropACK{WorkspaceObjectUploader: split}
	upload := WorkspaceUploadInput{IntentID: "incident-upload-0", Asset: first, LeaseSeconds: 300}
	if _, err := repo.UploadWorkspaceObject(ctx, lock, upload, bytes.NewReader(originals[first]), lost); !errors.Is(err, ErrUploadOutcomeUnknown) || lost.puts != 1 || !lost.actualUploadSucceeded {
		t.Fatalf("lost real PUT ACK did not remain UNKNOWN: puts=%d err=%v", lost.puts, err)
	}
	var unknown, stages int
	if err := pool.QueryRow(ctx, "SELECT count(*) FROM workspace_upload_observations WHERE disposition='UNKNOWN'").Scan(&unknown); err != nil || unknown != 1 {
		t.Fatalf("missing UNKNOWN observation: %d %v", unknown, err)
	}
	if err := pool.QueryRow(ctx, "SELECT count(*) FROM workspace_blob_stages").Scan(&stages); err != nil || stages != 0 {
		t.Fatalf("premature stage: %d %v", stages, err)
	}
	fresh := New(pool)
	stage, err := fresh.ReconcileWorkspaceUpload(ctx, lock, upload.IntentID, reader)
	if err != nil || stage.Asset != first {
		t.Fatalf("independent reader could not reconcile actual bytes: %+v %v", stage, err)
	}
	if replay, err := fresh.UploadWorkspaceObject(ctx, lock, upload, bytes.NewReader(originals[first]), lost); err != nil || replay != stage || lost.puts != 1 {
		t.Fatalf("upload replay changed stage or repeated PUT: puts=%d err=%v", lost.puts, err)
	}

	// Partial evidence cannot publish a full manifest, even with the real
	// verifier. The failed CAS must leave revision zero.
	if _, err := fresh.CommitStagedWorkspace(ctx, lock, input, reader); !errors.Is(err, ErrWorkspaceUnverifiedAsset) {
		t.Fatalf("incomplete evidence did not fail byte verification: %v", err)
	}
	if state, assets, err := fresh.ReadWorkspaceSnapshot(ctx, lock); err != nil || state.Revision != 0 || len(assets) != 0 {
		t.Fatalf("incomplete evidence changed visible manifest: %+v %v", state, err)
	}
	for n, asset := range candidate.Assets[1:] {
		stage, err := fresh.UploadWorkspaceObject(ctx, lock, WorkspaceUploadInput{
			IntentID: fmt.Sprintf("incident-upload-%d", n+1), Asset: asset, LeaseSeconds: 300,
		}, bytes.NewReader(originals[asset]), split)
		if err != nil || stage.Asset != asset {
			t.Fatalf("real incident asset upload: %+v %v", stage, err)
		}
	}

	receipt, err := fresh.CommitStagedWorkspace(ctx, lock, input, reader)
	if err != nil || receipt.Revision != 1 || receipt.PreviousRevision != 0 || receipt.ManifestDigest != digest ||
		receipt.TenantID != lock.TenantID || receipt.WorkspaceID != lock.WorkspaceID ||
		receipt.OwnerPrincipalID != lock.PrincipalID || receipt.RunIntentID != lock.RunIntentID ||
		receipt.SessionID != lock.SessionID || receipt.ArtifactDigest != lock.ArtifactDigest {
		t.Fatalf("manifest not bound to persisted test RunIntent: %+v %v", receipt, err)
	}
	// New repository + independent read-only provider identity. Content
	// must still verify byte-for-byte against the original CLI outputs.
	reopened := New(pool)
	state, assets, err := reopened.ReadWorkspaceSnapshot(ctx, lock)
	if err != nil || state.Revision != 1 || len(assets) != 3 {
		t.Fatalf("fresh snapshot: %+v %v", state, err)
	}
	_, reopenedDigest, err := workspace.CanonicalManifest(assets)
	if err != nil || reopenedDigest != digest {
		t.Fatal("reopened asset manifest digest changed")
	}
	for _, asset := range assets {
		want, ok := originals[asset]
		got, err := reopened.ReadVerifiedWorkspaceAsset(ctx, lock, asset.Path, reader)
		if err != nil || !ok || !bytes.Equal(got, want) {
			t.Fatalf("reopened verified producer bytes mismatch: %s %v", asset.Path, err)
		}
	}
	if _, err := reopened.ReadVerifiedWorkspaceAsset(ctx, foreign, first.Path, reader); !errors.Is(err, ErrWorkspaceScope) {
		t.Fatalf("claimed target could read committed test assets: %v", err)
	}
	if replay, err := reopened.CommitStagedWorkspace(ctx, lock, input, nil); err != nil || replay != receipt {
		t.Fatalf("commit ACK replay changed immutable receipt: %+v %v", replay, err)
	}
	changed := input
	changed.Assets = candidate.Assets[:2]
	if _, err := reopened.CommitStagedWorkspace(ctx, lock, changed, nil); !errors.Is(err, ErrWorkspaceReplayConflict) {
		t.Fatalf("changed manifest reused committed id: %v", err)
	}
	if _, err := reopened.CommitStagedWorkspace(ctx, lock, WorkspaceCommitInput{
		CommitID: "incident-stale-cas", ExpectedRevision: 0, Assets: candidate.Assets,
	}, reader); !errors.Is(err, ErrWorkspaceRevisionConflict) {
		t.Fatalf("stale revision advanced manifest: %v", err)
	}

	var uploads, refs, commits int
	if err := pool.QueryRow(ctx, `
		SELECT (SELECT count(*) FROM workspace_upload_intents),
		       (SELECT count(*) FROM workspace_blob_stages),
		       (SELECT count(*) FROM workspace_blob_commit_refs),
		       (SELECT count(*) FROM workspace_manifest_commits)
	`).Scan(&uploads, &stages, &refs, &commits); err != nil || uploads != 3 || stages != 3 || refs != 3 || commits != 1 {
		t.Fatalf("unexpected durable evidence cardinality: %d/%d/%d/%d %v", uploads, stages, refs, commits, err)
	}
	for _, asset := range assets {
		var exactRefs int
		err := pool.QueryRow(ctx, `
			SELECT count(*) FROM workspace_blob_commit_refs
			WHERE tenant_id=$1 AND workspace_id=$2 AND owner_principal_id=$3
			  AND manifest_revision=$4 AND asset_path=$5 AND artifact_digest=$6 AND size_bytes=$7
		`, lock.TenantID, lock.WorkspaceID, lock.PrincipalID, receipt.Revision,
			asset.Path, asset.Digest, asset.SizeBytes).Scan(&exactRefs)
		if err != nil || exactRefs != 1 {
			t.Fatalf("missing exact retention reference: %s count=%d err=%v", asset.Path, exactRefs, err)
		}
	}
	parent, err := reopened.Get(ctx, lock.TenantID, lock.RunIntentID)
	if err != nil || parent.Status != runintent.Pending || countOutbox(t, pool, lock.RunIntentID) != 1 {
		t.Fatalf("evidence persistence changed the synthetic RunIntent lifecycle: %+v %v", parent, err)
	}
	t.Logf("INCIDENT_EVIDENCE_REAL_MINIO_PG_PASS: assets=3 stages=3 retained_refs=3 commits=1 revision=1 lost_ack_puts=1 manifest=%s; synthetic test lock only; no Runtime admission", digest)

	// A later revision removes the incident assets from the latest
	// manifest. A resumed task still uses the immutable revision-1 receipt.
	empty, err := reopened.CommitStagedWorkspace(ctx, lock, WorkspaceCommitInput{
		CommitID: "incident-evidence-v2-empty", ExpectedRevision: 1,
	}, nil)
	if err != nil || empty.Revision != 2 {
		t.Fatalf("advance latest Workspace after evidence commit: %+v %v", empty, err)
	}
	resumed := New(pool)
	for _, asset := range assets {
		if _, err := resumed.ReadVerifiedWorkspaceAsset(ctx, lock, asset.Path, reader); !errors.Is(err, ErrWorkspaceAssetNotFound) {
			t.Fatalf("latest revision still exposed old evidence: %v", err)
		}
		got, err := resumed.ReadVerifiedWorkspaceAssetAtRevision(ctx, lock, receipt, asset, reader)
		if err != nil || !bytes.Equal(got, originals[asset]) {
			t.Fatalf("resumed pinned read lost original evidence %s: %v", asset.Path, err)
		}
	}
	t.Log("INCIDENT_PINNED_RESUME_PASS: pinned_revision=1 latest_revision=2 verified_original_assets=3; no latest fallback")
}
