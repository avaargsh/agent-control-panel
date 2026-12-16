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
		Capability: CapabilityContract{ID: id, Version: "1.0.0", EffectClass: "protected_write",
			Idempotency: "guard_permit_once", TenantScoped: true,
			InputSchema: json.RawMessage(`{"type":"object"}`), OutputSchema: json.RawMessage(`{"type":"object"}`)},
		ToolBinding: ReleaseToolBinding{SchemaVersion: "acp.tool-binding.v1", CapabilityID: id, CapabilityVersion: "1.0.0",
			ToolID: "ccp", ToolVersion: "1.0.0", Audience: "compute-control-panel"},
	}
	input, err := json.Marshal(protectedComputeAdmissionIntent{Objective: "protected_compute", OperationKind: kind})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(release)
	if err != nil {
		t.Fatal(err)
	}
	a.ConfigDigest = "sha256:" + sha256Hex(raw)
	tuple, err := json.Marshal(release.ToolBinding)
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
			ref, refErr := capabilityReference(release.Capability)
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
			*input = []byte(`{"objective":"protected_compute","operation_kind":"DELETE"}`)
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
			r.Capability.EffectClass = "read_only"
		}},
		{"unsafe retry", func(_ *Snapshot, _ *[]byte, r *protectedComputeRelease, _ *protectedComputeSelector) {
			r.Capability.Idempotency = "safe"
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
