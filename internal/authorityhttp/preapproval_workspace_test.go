package authorityhttp

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestPreApprovalWorkspaceProjectionDerivesOwnedFields(t *testing.T) {
	now := time.Date(2026, 12, 7, 3, 0, 0, 0, time.UTC)
	a, input, raw, q := protectedFixture(t, now)
	got, err := resolveProtectedWorkspaceRelease(a, input, raw, a.TenantID, a.RunID, q.WorkspaceID, now)
	if err != nil {
		t.Fatal(err)
	}
	expected, err := VerifyProtectedWorkspaceRelease(a, input, raw, q, now)
	if err != nil {
		t.Fatal(err)
	}
	if got.Observation != expected || got.TenantID != a.TenantID ||
		got.ProjectID != a.ProjectID || got.PrincipalID != a.PrincipalID ||
		got.OriginalActorID != a.ActorID || got.RunIntentID != a.RunIntentID ||
		got.RequestDigest != a.RequestDigest || !got.ReleaseExpiresAt.Equal(now.Add(5*time.Minute)) {
		t.Fatalf("projection not bound to authoritative inputs: %+v", got)
	}
}

func TestPreApprovalWorkspaceProjectionRejectsUnboundSources(t *testing.T) {
	now := time.Date(2026, 12, 7, 3, 0, 0, 0, time.UTC)
	for _, name := range []string{
		"tenant", "run", "workspace", "original_input", "missing_principal",
		"actor", "digest", "tampered_bytes", "noncanonical_release", "expired",
		"future", "long_ttl", "version", "capability", "effect", "approval",
		"scope", "idempotency", "binding", "audience", "project", "policy",
	} {
		t.Run(name, func(t *testing.T) {
			a, input, raw, q := protectedFixture(t, now)
			tenant, run, workspace := a.TenantID, a.RunID, q.WorkspaceID
			var release ProtectedWorkspaceRelease
			if err := json.Unmarshal(raw, &release); err != nil {
				t.Fatal(err)
			}
			reencode := true
			switch name {
			case "tenant":
				tenant = "tenant-2"
			case "run":
				run = "33333333-3333-4333-8333-333333333333"
			case "workspace":
				workspace = "workspace-2"
			case "original_input":
				input = []byte(`{"objective":"workspace_write","workspace_id":"workspace-2"}`)
			case "missing_principal":
				a.PrincipalID = ""
			case "actor":
				a.ActorID = "different-actor"
			case "digest":
				a.ConfigDigest = "sha256:" + strings.Repeat("c", 64)
				reencode = false
			case "tampered_bytes":
				raw = append(raw, ' ')
				reencode = false
			case "noncanonical_release":
				raw = append(raw, ' ')
				a.ConfigDigest = "sha256:" + sha256Hex(raw)
				reencode = false
			case "expired":
				release.ExpiresAt = now
			case "future":
				release.IssuedAt = now.Add(time.Minute)
			case "long_ttl":
				release.ExpiresAt = now.Add(time.Hour)
			case "version":
				release.Capability.Version = "2.0.0"
			case "capability":
				release.Capability.ID = "sre.metrics.read"
			case "effect":
				release.Capability.EffectClass = "read_only"
			case "approval":
				release.Capability.ApprovalRequired = false
			case "scope":
				release.Capability.TenantScoped = false
			case "idempotency":
				release.Capability.Idempotency = "unsafe"
			case "binding":
				release.Capability.ToolBindingDigest = "invalid"
			case "audience":
				release.Capability.Audience = "*"
			case "project":
				release.ProjectID = "project-2"
			case "policy":
				release.PolicyRevision = "policy-2"
			}
			if reencode {
				var err error
				raw, err = json.Marshal(release)
				if err != nil {
					t.Fatal(err)
				}
				a.ConfigDigest = "sha256:" + sha256Hex(raw)
			}
			got, err := resolveProtectedWorkspaceRelease(a, input, raw, tenant, run, workspace, now)
			if !errors.Is(err, ErrProtectedWorkspaceDenied) || got != (protectedWorkspaceResolution{}) {
				t.Fatalf("invalid projection returned %+v, %v", got, err)
			}
		})
	}
}
