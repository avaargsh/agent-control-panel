package admission

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestFailureEvidenceGrantBinding(t *testing.T) {
	now := time.Unix(1800000000, 0).UTC()
	uuid := "11111111-1111-4111-8111-111111111111"
	digest := "sha256:" + strings.Repeat("a", 64)
	ref := FailureEvidenceRef{TenantID: "tenant-a", ProjectID: "project-a", SubjectID: "subject-a", RunIntentID: uuid, RequestDigest: digest, RunID: uuid, AttemptID: uuid, TurnID: uuid, EventID: "event-a"}
	id := FailureDelegationIdentity{Issuer: "https://issuer.example.test", Subject: "alice", ClientID: "evidence-client", ActorURI: "spiffe://example.test/data-agent", ExpiresAt: now.Add(time.Minute)}
	decision := FailureEvidenceDecision{Reference: ref, Identity: id, PrincipalID: "principal-a", RevisionDigest: digest, ExpiresAt: now.Add(2 * time.Minute)}
	for _, tc := range []struct {
		name   string
		mutate func(*FailureEvidenceDecision)
		want   bool
	}{
		{"exact", func(*FailureEvidenceDecision) {}, true},
		{"tenant", func(d *FailureEvidenceDecision) { d.Reference.TenantID = "other" }, false},
		{"project", func(d *FailureEvidenceDecision) { d.Reference.ProjectID = "other" }, false},
		{"subject", func(d *FailureEvidenceDecision) { d.Reference.SubjectID = "other" }, false},
		{"intent", func(d *FailureEvidenceDecision) { d.Reference.RunIntentID = "other" }, false},
		{"request", func(d *FailureEvidenceDecision) { d.Reference.RequestDigest = "other" }, false},
		{"run", func(d *FailureEvidenceDecision) { d.Reference.RunID = "other" }, false},
		{"attempt", func(d *FailureEvidenceDecision) { d.Reference.AttemptID = "other" }, false},
		{"turn", func(d *FailureEvidenceDecision) { d.Reference.TurnID = "other" }, false},
		{"event", func(d *FailureEvidenceDecision) { d.Reference.EventID = "other" }, false},
		{"external-subject", func(d *FailureEvidenceDecision) { d.Identity.Subject = "bob" }, false},
		{"issuer", func(d *FailureEvidenceDecision) { d.Identity.Issuer = "https://other.test" }, false},
		{"actor", func(d *FailureEvidenceDecision) { d.Identity.ActorURI = "spiffe://example.test/other" }, false},
		{"client", func(d *FailureEvidenceDecision) { d.Identity.ClientID = "other" }, false},
		{"identity-expiry", func(d *FailureEvidenceDecision) { d.Identity.ExpiresAt = now.Add(time.Hour) }, false},
		{"empty-principal", func(d *FailureEvidenceDecision) { d.PrincipalID = "" }, false},
		{"bad-revision", func(d *FailureEvidenceDecision) { d.RevisionDigest = "invalid" }, false},
		{"expired-decision", func(d *FailureEvidenceDecision) { d.ExpiresAt = now }, false},
		{"shorter-policy-expiry", func(d *FailureEvidenceDecision) { d.ExpiresAt = now.Add(time.Second) }, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := decision
			tc.mutate(&d)
			got, err := composeFailureEvidenceGrant(ref, id, d, now)
			if !tc.want {
				if !errors.Is(err, ErrFailureGrantDenied) || got != (FailureEvidenceGrant{}) {
					t.Fatalf("invalid decision accepted: %+v %v", got, err)
				}
				return
			}
			wantExpiry := id.ExpiresAt
			if d.ExpiresAt.Before(wantExpiry) {
				wantExpiry = d.ExpiresAt
			}
			if err != nil || got.Reference != ref || got.RevisionDigest != digest || !got.ExpiresAt.Equal(wantExpiry) {
				t.Fatalf("grant=%+v err=%v", got, err)
			}
		})
	}
	t.Run("expired-identity", func(t *testing.T) {
		if got, err := composeFailureEvidenceGrant(ref, id, decision, id.ExpiresAt); !errors.Is(err, ErrFailureGrantDenied) || got != (FailureEvidenceGrant{}) {
			t.Fatal("expired identity accepted")
		}
	})
	t.Run("missing-authority", func(t *testing.T) {
		if _, err := NewFailureEvidenceGrantResolver(nil, nil); !errors.Is(err, ErrFailureGrantUnavailable) {
			t.Fatal("missing authority accepted")
		}
	})
	t.Run("nil-resolver", func(t *testing.T) {
		var r *FailureEvidenceGrantResolver
		if _, err := r.Resolve(context.Background(), "credential", id.ActorURI, ref); !errors.Is(err, ErrFailureGrantUnavailable) {
			t.Fatal("nil resolver accepted")
		}
	})
}
