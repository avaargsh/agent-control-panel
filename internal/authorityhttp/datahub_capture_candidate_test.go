package authorityhttp

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// This is a negative publication regression, not a new capability
// allowlist. The capture persists evidence and must not be relabeled
// safe/read_only to pass the existing SRE-only gate.
func TestDataHubCaptureCandidateRemainsUnpublished(t *testing.T) {
	readSchema := func(kind string) json.RawMessage {
		t.Helper()
		raw, err := os.ReadFile(filepath.Join("..", "..", "contracts", "datahub", "v0.1", "lineage-capture."+kind+".schema.json"))
		if err != nil || !canonicalObject(raw) {
			t.Fatalf("invalid candidate %s schema: %v", kind, err)
		}
		return raw
	}
	now := time.Now().UTC()
	a := Snapshot{
		TenantID: "tenant-1", ProjectID: "project-1", AgentID: "agent-1",
		AgentReleaseID: "release-1", PolicyRevision: "policy-1",
	}
	resource := "datahub-source." + strings.Repeat("a", 64)
	c := ReleaseConfig{
		SchemaVersion: "acp.release-publication.v1",
		TenantID:      a.TenantID, ProjectID: a.ProjectID, AgentID: a.AgentID,
		AgentReleaseID: a.AgentReleaseID, PolicyRevision: a.PolicyRevision,
		CatalogVersion: "1.0.0", IssuedAt: now.Add(-time.Minute), ExpiresAt: now.Add(time.Hour),
		Services: []string{resource},
		Capabilities: []CapabilityContract{{
			ID: "data.metadata.lineage.capture", Version: "0.1.0",
			InputSchema: readSchema("input"), OutputSchema: readSchema("output"),
			EffectClass: "read_only", Idempotency: "safe", TenantScoped: true,
		}},
	}
	if !publicationID.MatchString(resource) {
		t.Fatal("candidate resource no longer matches ACP selector syntax")
	}
	if err := validateRelease(c, a, now); !errors.Is(err, ErrPublicationDenied) {
		t.Fatalf("candidate capture was accidentally publishable: %v", err)
	}
	c.Capabilities[0].ID = "sre.metrics.read"
	if err := validateRelease(c, a, now); err != nil {
		t.Fatalf("SRE control case must remain valid: %v", err)
	}
	raw, err := json.Marshal(map[string]string{
		"objective": "datahub_lineage_capture", "service": resource, "signal": "latency",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := decodeContext(a, raw); !errors.Is(err, ErrPublicationDenied) {
		t.Fatalf("metadata context unexpectedly accepted by SRE decoder: %v", err)
	}
}
