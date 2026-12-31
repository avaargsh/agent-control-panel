package workspace

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// This checks only the compatibility of the offline helper's asset
// candidates with the existing Workspace manifest validator. It does not
// calculate or authorize a full Workspace snapshot or commit.
func TestIncidentEvidenceAssetCandidateFixture(t *testing.T) {
	root := filepath.Join("..", "..", "tests", "fixtures", "incident_evidence")
	raw, err := os.ReadFile(filepath.Join(root, "candidates.synthetic.json"))
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		Status             string  `json:"status"`
		IncidentID         string  `json:"incident_id"`
		DataOrigin         string  `json:"data_origin"`
		AssetCandidates    []Asset `json:"asset_candidates"`
		WorkspaceCommitted *bool   `json:"workspace_committed"`
	}
	if err := json.Unmarshal(raw, &fixture); err != nil {
		t.Fatal(err)
	}
	if fixture.Status != "UNVERIFIED_ASSET_CANDIDATES_ONLY" ||
		fixture.DataOrigin != "SYNTHETIC" ||
		fixture.WorkspaceCommitted == nil || *fixture.WorkspaceCommitted ||
		len(fixture.AssetCandidates) != 3 {
		t.Fatal("unexpected candidate fixture")
	}

	expected := map[string]Asset{}
	for _, input := range []struct {
		file string
		kind string
	}{
		{"sre_rca.synthetic.json", "sre-rca"},
		{"usage.synthetic.json", "usage-export"},
		{"comparison.synthetic.json", "data-comparison"},
	} {
		original, err := os.ReadFile(filepath.Join(root, input.file))
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(original)
		pin := hex.EncodeToString(sum[:])
		asset := Asset{
			Path:      "incidents/" + fixture.IncidentID + "/" + input.kind + "-" + pin + ".json",
			Digest:    "sha256:" + pin,
			SizeBytes: int64(len(original)),
		}
		expected[asset.Path] = asset
	}
	for _, asset := range fixture.AssetCandidates {
		if want, ok := expected[asset.Path]; !ok || asset != want {
			t.Fatal("candidate does not match the original fixture bytes")
		}
		delete(expected, asset.Path)
	}
	if len(expected) != 0 {
		t.Fatal("missing fixture asset")
	}
	// Exercise the unchanged native ACP validator, not a Python reimplementation.
	payload, digest, err := CanonicalManifest(fixture.AssetCandidates)
	if err != nil || len(payload) == 0 || !ValidDigest(digest) {
		t.Fatalf("native manifest validator rejected candidate asset shapes: %v", err)
	}
}
