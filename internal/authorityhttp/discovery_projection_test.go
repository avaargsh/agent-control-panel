package authorityhttp

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func discoveryPublicationFixture(t *testing.T) (SignedPublication, DecisionContext, ed25519.PrivateKey, time.Time) {
	t.Helper()
	now := time.Unix(1800000000, 0).UTC()
	config := ReleaseConfig{
		SchemaVersion: "acp.release-publication.v1", TenantID: "tenant-1", ProjectID: "project-1",
		AgentID: "agent-1", AgentReleaseID: "release-1", PolicyRevision: "policy-1",
		CatalogVersion: "1.0.0", IssuedAt: now.Add(-time.Minute), ExpiresAt: now.Add(time.Hour),
		Services: []string{"payments"},
		Capabilities: []CapabilityContract{
			{ID: "sre.logs.read", Version: "1.0.0", InputSchema: json.RawMessage("{}"), OutputSchema: json.RawMessage("{}"), EffectClass: "read_only", Idempotency: "safe", TenantScoped: true},
			{ID: "sre.metrics.read", Version: "1.0.0", InputSchema: json.RawMessage("{}"), OutputSchema: json.RawMessage("{}"), EffectClass: "read_only", Idempotency: "safe", TenantScoped: true},
		},
	}
	raw, err := json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256Hex(raw)
	a := Snapshot{SchemaVersion: "acp.run-authority.v1", TenantID: config.TenantID, ProjectID: config.ProjectID,
		RunIntentID: "11111111-1111-4111-8111-111111111111", RunID: "22222222-2222-4222-8222-222222222222",
		RequestDigest: "sha256:" + digest, ConfigDigest: "sha256:" + digest,
		AgentID: config.AgentID, AgentReleaseID: config.AgentReleaseID, SessionID: "session-1",
		PrincipalID: "principal-1", SubjectID: "subject-1", ActorID: "subject-1", PolicyRevision: config.PolicyRevision}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, digest+".json"), raw, 0600); err != nil {
		t.Fatal(err)
	}
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{71}, ed25519.SeedSize))
	publisher, err := NewPublisher(dir, key)
	if err != nil {
		t.Fatal(err)
	}
	defer publisher.Close()
	ctx := DecisionContext{Authority: a, Objective: "sre_incident_triage", Service: "payments", Signal: "latency"}
	input := []byte("{\"objective\":\"sre_incident_triage\",\"service\":\"payments\",\"signal\":\"latency\"}")
	signed, err := publisher.Publish(a, input, now)
	if err != nil {
		t.Fatal(err)
	}
	return signed, ctx, key, now
}

func TestDiscoveryProjectionPreservesExactCapabilityReferences(t *testing.T) {
	signed, expected, key, now := discoveryPublicationFixture(t)
	got, err := ProjectDiscoveryCandidates(signed, key.Public().(ed25519.PublicKey), expected, now)
	if err != nil {
		t.Fatal(err)
	}
	var pub Publication
	if err := json.Unmarshal(signed.Payload, &pub); err != nil {
		t.Fatal(err)
	}
	if got.SchemaVersion != "acp.discovery-projection.v1" || got.Authority != expected.Authority ||
		got.CapabilitySnapshot != pub.CapabilitySnapshot || got.ResourceRef != expected.Service ||
		got.EvidenceKind != "signed_snapshot_candidates_only" || len(got.Candidates) != 2 ||
		got.Candidates[0].Capability != pub.Capabilities[0] || got.Candidates[1].Capability != pub.Capabilities[1] ||
		got.Candidates[0].Description == "" {
		t.Fatalf("unexpected projection: %+v", got)
	}
	// Returned candidates do not contain raw release schema bytes or credentials.
	raw, _ := json.Marshal(got)
	if bytes.Contains(raw, []byte("capability_content")) || bytes.Contains(raw, []byte("input_schema\":")) {
		t.Fatal("unexpected raw content")
	}
}

func TestDiscoveryProjectionRejectsWrongTrustScopeAndTime(t *testing.T) {
	signed, expected, key, now := discoveryPublicationFixture(t)
	pub := key.Public().(ed25519.PublicKey)
	for name, mutate := range map[string]func(*DecisionContext){
		"tenant":   func(c *DecisionContext) { c.Authority.TenantID = "other" },
		"release":  func(c *DecisionContext) { c.Authority.AgentReleaseID = "other" },
		"policy":   func(c *DecisionContext) { c.Authority.PolicyRevision = "other" },
		"session":  func(c *DecisionContext) { c.Authority.SessionID = "other" },
		"resource": func(c *DecisionContext) { c.Service = "other" },
		"signal":   func(c *DecisionContext) { c.Signal = "errors" },
	} {
		t.Run(name, func(t *testing.T) {
			changed := expected
			mutate(&changed)
			if _, err := ProjectDiscoveryCandidates(signed, pub, changed, now); err == nil {
				t.Fatal("mismatched scope accepted")
			}
		})
	}
	for _, at := range []time.Time{time.Time{}, now.Add(-time.Hour), now.Add(time.Hour)} {
		if _, err := ProjectDiscoveryCandidates(signed, pub, expected, at); err == nil {
			t.Fatal("invalid time accepted")
		}
	}
	other := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{72}, ed25519.SeedSize)).Public().(ed25519.PublicKey)
	if _, err := ProjectDiscoveryCandidates(signed, other, expected, now); err == nil {
		t.Fatal("wrong key accepted")
	}
	tampered := signed
	tampered.Payload = append(bytes.Clone(signed.Payload), ' ')
	if _, err := ProjectDiscoveryCandidates(tampered, pub, expected, now); err == nil {
		t.Fatal("invalid signature accepted")
	}
}

func TestDiscoveryProjectionRejectsResignedInconsistentPublication(t *testing.T) {
	signed, expected, key, now := discoveryPublicationFixture(t)
	for name, mutate := range map[string]func(*Publication){
		"forged contract": func(p *Publication) { p.Capabilities[0].ContractSHA256 = sha256Hex([]byte("other")) },
		"forged effect":   func(p *Publication) { p.Capabilities[0].EffectClass = "write" },
		"missing ref":     func(p *Publication) { p.Capabilities = p.Capabilities[:1] },
		"snapshot source": func(p *Publication) { p.CapabilitySnapshot.Source = "other" },
		"snapshot expiry": func(p *Publication) { p.CapabilitySnapshot.ExpiresAt = now.Add(2 * time.Hour) },
		"context digest":  func(p *Publication) { p.ContextSnapshot.SHA256 = sha256Hex([]byte("other")) },
		"context bytes":   func(p *Publication) { p.ContextContent = []byte("{}") },
	} {
		t.Run(name, func(t *testing.T) {
			var pub Publication
			if err := json.Unmarshal(signed.Payload, &pub); err != nil {
				t.Fatal(err)
			}
			mutate(&pub)
			raw, err := json.Marshal(pub)
			if err != nil {
				t.Fatal(err)
			}
			bad := SignedPublication{KeyID: signed.KeyID, Payload: raw, Signature: ed25519.Sign(key, raw)}
			if _, err := ProjectDiscoveryCandidates(bad, key.Public().(ed25519.PublicKey), expected, now); err == nil {
				t.Fatal("inconsistent signed publication accepted")
			}
		})
	}
}
