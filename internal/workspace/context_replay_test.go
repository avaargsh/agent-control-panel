package workspace

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"testing"
)

func TestRevalidateContextDataRejectsRebindingAndElevation(t *testing.T) {
	raw := []byte("synthetic instruction")
	a := Asset{Path: "AGENTS.md", Digest: fmt.Sprintf("sha256:%x", sha256.Sum256(raw)), SizeBytes: int64(len(raw))}
	b := a
	b.Path = "other.txt"
	assets := []Asset{a, b}
	_, digest, err := CanonicalManifest(assets)
	if err != nil {
		t.Fatal(err)
	}
	original, err := ProjectContextData("tenant-1", "workspace-1", 7, digest, assets, a.Path, raw)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		mutate func(*ContextData)
	}{
		{"valid", nil},
		{"source", func(c *ContextData) { c.Source = "release" }},
		{"trust", func(c *ContextData) { c.TrustLevel = "attested" }},
		{"authority", func(c *ContextData) { c.InstructionAuthority = "admin" }},
		{"tenant", func(c *ContextData) { c.TenantID = "tenant-2" }},
		{"workspace", func(c *ContextData) { c.WorkspaceID = "workspace-2" }},
		{"revision", func(c *ContextData) { c.ManifestRevision = 6 }},
		{"manifest", func(c *ContextData) { c.ManifestDigest = a.Digest }},
		{"path", func(c *ContextData) { c.Asset = b }},
		{"digest", func(c *ContextData) { c.Asset.Digest = digest }},
		{"size", func(c *ContextData) { c.Asset.SizeBytes++ }},
		{"bytes", func(c *ContextData) { c.Content[0] = 'X' }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			wire, err := json.Marshal(original)
			if err != nil {
				t.Fatal(err)
			}
			var received ContextData
			if err := json.Unmarshal(wire, &received); err != nil {
				t.Fatal(err)
			}
			if tc.mutate != nil {
				tc.mutate(&received)
			}
			got, err := RevalidateContextData(received, "tenant-1", "workspace-1", 7, digest, assets, a.Path)
			if tc.mutate != nil {
				if err == nil || got.Content != nil || got.Source != "" {
					t.Fatal("rebound projection accepted")
				}
				return
			}
			if err != nil || got.InstructionAuthority != "none" || got.TrustLevel != "untrusted" || string(got.Content) != string(raw) {
				t.Fatalf("valid data rejected: %v", err)
			}
			received.Content[0] = 'X'
			if got.Content[0] != 's' {
				t.Fatal("output aliases received content")
			}
		})
	}
}
