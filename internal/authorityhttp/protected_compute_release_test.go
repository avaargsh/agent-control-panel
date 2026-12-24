package authorityhttp

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func computeReleaseFixture(t *testing.T, kind string, now time.Time) (Snapshot, []byte, protectedComputeRelease, protectedComputeSelector) {
	t.Helper()
	a, _, _, _ := protectedFixture(t, now)
	id := "compute.workload.create"
	if kind == "DELETE" {
		id = "compute.workload.delete"
	}
	release := protectedComputeRelease{
		SchemaVersion: protectedComputeReleaseSchema, TenantID: a.TenantID, ProjectID: a.ProjectID,
		AgentID: a.AgentID, AgentReleaseID: a.AgentReleaseID, PolicyRevision: a.PolicyRevision,
		IssuedAt: now.Add(-time.Minute), ExpiresAt: now.Add(5 * time.Minute), ApprovalRequired: true,
		Capabilities: []CapabilityContract{{ID: id, Version: "1.0.0", EffectClass: "protected_write",
			Idempotency: "guard_permit_once", TenantScoped: true,
			InputSchema: json.RawMessage(`{"type":"object"}`), OutputSchema: json.RawMessage(`{"type":"object"}`)}},
		ToolBindings: []ReleaseToolBinding{{SchemaVersion: "acp.tool-binding.v1", CapabilityID: id, CapabilityVersion: "1.0.0",
			ToolID: "ccp", ToolVersion: "1.0.0", Audience: "compute-control-panel"}},
	}
	input, err := json.Marshal(protectedComputeAdmissionIntent{Objective: "protected_compute", OperationKinds: []string{kind}})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(release)
	if err != nil {
		t.Fatal(err)
	}
	a.ConfigDigest = "sha256:" + sha256Hex(raw)
	tuple, err := json.Marshal(release.ToolBindings[0])
	if err != nil {
		t.Fatal(err)
	}
	q := protectedComputeSelector{
		RunID: a.RunID, AgentID: a.AgentID, ReleaseID: a.AgentReleaseID, SessionID: a.SessionID,
		SubjectID: a.SubjectID, PolicyRevision: a.PolicyRevision, CapabilityID: id, Version: "1.0.0",
		ResourceRef: "agent-runtime/run/" + a.RunID, ToolBindingDigest: sha256Hex(tuple), Audience: "compute-control-panel",
	}
	return a, input, release, q
}

func TestProtectedComputeCandidateReadsPinnedReleaseWithoutChangingSRE(t *testing.T) {
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	for _, kind := range []string{"CREATE", "DELETE"} {
		t.Run(kind, func(t *testing.T) {
			a, input, release, q := computeReleaseFixture(t, kind, now)
			raw, err := json.Marshal(release)
			if err != nil {
				t.Fatal(err)
			}
			_, key, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			dir := t.TempDir()
			file := filepath.Join(dir, sha256Hex(raw)+".json")
			if err := os.WriteFile(file, raw, 0600); err != nil {
				t.Fatal(err)
			}
			p, err := NewPublisher(dir, key)
			if err != nil {
				t.Fatal(err)
			}
			defer p.Close()
			got, err := p.observeProtectedComputeCandidate(a, input, q, now)
			ref, refErr := capabilityReference(release.Capabilities[0])
			if err != nil || refErr != nil || got.Authority != a || got.Selector != q ||
				got.ContractSHA256 != ref.ContractSHA256 || !got.ReleaseValidUntil.Equal(release.ExpiresAt) {
				t.Fatalf("candidate rejected or unbound: %v %v", err, refErr)
			}
			if _, err := p.Publish(a, input, now); err == nil {
				t.Fatal("protected compute release entered read-only SRE publisher")
			}
			if err := os.WriteFile(file, append(raw, '\n'), 0600); err != nil {
				t.Fatal(err)
			}
			if obs, err := p.observeProtectedComputeCandidate(a, input, q, now); err == nil || obs != (protectedComputeObservation{}) {
				t.Fatal("tampered content-addressed release observed")
			}
		})
	}
}

func TestProtectedComputeCandidateRejectsReleaseAndSelectorDrift(t *testing.T) {
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name string
		edit func(*Snapshot, *[]byte, *protectedComputeRelease, *protectedComputeSelector)
	}{
		{"wrong tenant", func(a *Snapshot, _ *[]byte, _ *protectedComputeRelease, _ *protectedComputeSelector) {
			a.TenantID = "other"
		}},
		{"wrong project", func(a *Snapshot, _ *[]byte, _ *protectedComputeRelease, _ *protectedComputeSelector) {
			a.ProjectID = "other"
		}},
		{"wrong subject", func(_ *Snapshot, _ *[]byte, _ *protectedComputeRelease, q *protectedComputeSelector) {
			q.SubjectID = "other"
		}},
		{"wrong release", func(_ *Snapshot, _ *[]byte, _ *protectedComputeRelease, q *protectedComputeSelector) {
			q.ReleaseID = "other"
		}},
		{"wrong policy", func(_ *Snapshot, _ *[]byte, _ *protectedComputeRelease, q *protectedComputeSelector) {
			q.PolicyRevision = "other"
		}},
		{"wrong owner", func(_ *Snapshot, _ *[]byte, _ *protectedComputeRelease, q *protectedComputeSelector) {
			q.ResourceRef = "sandbox-provider/sandbox-claim/other"
		}},
		{"wrong kind", func(_ *Snapshot, input *[]byte, _ *protectedComputeRelease, _ *protectedComputeSelector) {
			*input = []byte(`{"objective":"protected_compute","operation_kinds":["DELETE"]}`)
		}},
		{"wrong audience", func(_ *Snapshot, _ *[]byte, _ *protectedComputeRelease, q *protectedComputeSelector) {
			q.Audience = "other"
		}},
		{"wrong tuple", func(_ *Snapshot, _ *[]byte, _ *protectedComputeRelease, q *protectedComputeSelector) {
			q.ToolBindingDigest = sha256Hex([]byte("other"))
		}},
		{"no approval", func(_ *Snapshot, _ *[]byte, r *protectedComputeRelease, _ *protectedComputeSelector) {
			r.ApprovalRequired = false
		}},
		{"read only", func(_ *Snapshot, _ *[]byte, r *protectedComputeRelease, _ *protectedComputeSelector) {
			r.Capabilities[0].EffectClass = "read_only"
		}},
		{"unsafe retry", func(_ *Snapshot, _ *[]byte, r *protectedComputeRelease, _ *protectedComputeSelector) {
			r.Capabilities[0].Idempotency = "safe"
		}},
		{"expired", func(_ *Snapshot, _ *[]byte, r *protectedComputeRelease, _ *protectedComputeSelector) {
			r.ExpiresAt = now
		}},
		{"overlong lifetime", func(_ *Snapshot, _ *[]byte, r *protectedComputeRelease, _ *protectedComputeSelector) {
			r.ExpiresAt = now.Add(time.Hour)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, input, release, q := computeReleaseFixture(t, "CREATE", now)
			tc.edit(&a, &input, &release, &q)
			raw, err := json.Marshal(release)
			if err != nil {
				t.Fatal(err)
			}
			a.ConfigDigest = "sha256:" + sha256Hex(raw)
			if got, err := verifyProtectedComputeCandidate(a, input, raw, q, now); err == nil || got != (protectedComputeObservation{}) {
				t.Fatal("invalid compute release observed")
			}
		})
	}
}

// Reuses the exact operation-specific tuple/digest; the original Run declares
// its bounded lifecycle once, while CREATE and DELETE remain separate actions.
func computeLifecycleFixture(t *testing.T, now time.Time) (Snapshot, []byte, protectedComputeRelease, protectedComputeSelector, protectedComputeSelector) {
	t.Helper()
	a, _, release, create := computeReleaseFixture(t, "CREATE", now)
	_, _, deletion, remove := computeReleaseFixture(t, "DELETE", now)
	release.Capabilities = append(release.Capabilities, deletion.Capabilities[0])
	release.ToolBindings = append(release.ToolBindings, deletion.ToolBindings[0])
	input, err := json.Marshal(protectedComputeAdmissionIntent{Objective: "protected_compute", OperationKinds: []string{"CREATE", "DELETE"}})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(release)
	if err != nil {
		t.Fatal(err)
	}
	a.ConfigDigest = "sha256:" + sha256Hex(raw)
	return a, input, release, create, remove
}

func TestProtectedComputeSameRunLifecycleExplicitScope(t *testing.T) {
	now := time.Date(2026, 12, 23, 0, 0, 0, 0, time.UTC)
	a, input, release, create, remove := computeLifecycleFixture(t, now)
	raw, err := json.Marshal(release)
	if err != nil {
		t.Fatal(err)
	}
	created, err := verifyProtectedComputeCandidate(a, input, raw, create, now)
	if err != nil {
		t.Fatal(err)
	}
	deleted, err := verifyProtectedComputeCandidate(a, input, raw, remove, now)
	if err != nil || created.Authority != deleted.Authority || created.ContractSHA256 == deleted.ContractSHA256 || created.Selector.ToolBindingDigest == deleted.Selector.ToolBindingDigest {
		t.Fatalf("lifecycle authority not independently scoped: %v", err)
	}
	for _, tc := range []struct {
		name, input string
		selector    protectedComputeSelector
	}{
		{"single CREATE cannot delete", `{"objective":"protected_compute","operation_kinds":["CREATE"]}`, remove},
		{"single DELETE cannot create", `{"objective":"protected_compute","operation_kinds":["DELETE"]}`, create},
		{"legacy singular rejected", `{"objective":"protected_compute","operation_kind":"CREATE"}`, create},
		{"empty rejected", `{"objective":"protected_compute","operation_kinds":[]}`, create},
		{"duplicate rejected", `{"objective":"protected_compute","operation_kinds":["CREATE","CREATE"]}`, create},
		{"unknown rejected", `{"objective":"protected_compute","operation_kinds":["CREATE","UPDATE"]}`, create},
		{"unordered rejected", `{"objective":"protected_compute","operation_kinds":["DELETE","CREATE"]}`, create},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got, err := verifyProtectedComputeCandidate(a, []byte(tc.input), raw, tc.selector, now); err == nil || got != (protectedComputeObservation{}) {
				t.Fatal("unrequested operation observed")
			}
		})
	}
	forged := remove
	forged.ToolBindingDigest = create.ToolBindingDigest
	if _, err := verifyProtectedComputeCandidate(a, input, raw, forged, now); err == nil {
		t.Fatal("CREATE tuple accepted for DELETE")
	}
	for _, tc := range []struct {
		name string
		edit func(*protectedComputeRelease)
	}{
		{"release omits DELETE", func(r *protectedComputeRelease) {
			r.Capabilities = r.Capabilities[:1]
			r.ToolBindings = r.ToolBindings[:1]
		}},
		{"second capability unsafe", func(r *protectedComputeRelease) { r.Capabilities[1].Idempotency = "safe" }},
		{"second wrong audience", func(r *protectedComputeRelease) { r.ToolBindings[1].Audience = "other" }},
		{"duplicate tuple", func(r *protectedComputeRelease) { r.ToolBindings[1] = r.ToolBindings[0] }},
		{"duplicate capability", func(r *protectedComputeRelease) {
			r.Capabilities[1] = r.Capabilities[0]
			r.ToolBindings[1] = r.ToolBindings[0]
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			modified := release
			modified.Capabilities = append([]CapabilityContract(nil), release.Capabilities...)
			modified.ToolBindings = append([]ReleaseToolBinding(nil), release.ToolBindings...)
			tc.edit(&modified)
			wire, err := json.Marshal(modified)
			if err != nil {
				t.Fatal(err)
			}
			bound := a
			bound.ConfigDigest = "sha256:" + sha256Hex(wire)
			if got, err := verifyProtectedComputeCandidate(bound, input, wire, create, now); err == nil || got != (protectedComputeObservation{}) {
				t.Fatal("invalid lifecycle profile observed")
			}
		})
	}
}
