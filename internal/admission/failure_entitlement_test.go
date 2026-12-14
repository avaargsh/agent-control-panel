package admission

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestFailureEvidenceEntitlementPolicy(t *testing.T) {
	u := "11111111-1111-4111-8111-111111111111"
	digest := func(s string) string { return "sha256:" + strings.Repeat(s, 64) }
	ref := FailureEvidenceRef{TenantID: "tenant-a", ProjectID: "project-a", SubjectID: "subject-a", RunIntentID: u, RequestDigest: digest("a"), RunID: u, AttemptID: u, TurnID: u, EventID: "event-a"}
	now := time.Now().UTC()
	id := FailureDelegationIdentity{Issuer: "https://issuer.example.test", Subject: "alice", ClientID: "evidence-client", ActorURI: "spiffe://example.test/data-agent", ExpiresAt: now.Add(time.Minute)}
	ent := FailureEvidenceEntitlement{Identity: id, TenantID: ref.TenantID, ProjectID: ref.ProjectID, SubjectID: ref.SubjectID, PrincipalID: "principal-a", Permission: "failure-evidence:read", RevisionDigest: digest("b"), ExpiresAt: now.Add(30 * time.Second)}
	event := FailureEvidenceEventScope{Reference: ref, PrincipalID: ent.PrincipalID, RevisionDigest: digest("c"), ExpiresAt: now.Add(20 * time.Second)}
	for _, tc := range []struct {
		name                 string
		editEnt              func(*FailureEvidenceEntitlement, int) error
		editEvent            func(*FailureEvidenceEventScope) error
		want                 error
		entCalls, eventCalls int
	}{
		{"exact", nil, nil, nil, 2, 1},
		{"runner", func(e *FailureEvidenceEntitlement, _ int) error { e.Permission = "RUNNER"; return nil }, nil, ErrFailureGrantDenied, 1, 0},
		{"viewer", func(e *FailureEvidenceEntitlement, _ int) error { e.Permission = "VIEWER"; return nil }, nil, ErrFailureGrantDenied, 1, 0},
		{"tenant", func(e *FailureEvidenceEntitlement, _ int) error { e.TenantID = "other"; return nil }, nil, ErrFailureGrantDenied, 1, 0},
		{"project", func(e *FailureEvidenceEntitlement, _ int) error { e.ProjectID = "other"; return nil }, nil, ErrFailureGrantDenied, 1, 0},
		{"subject", func(e *FailureEvidenceEntitlement, _ int) error { e.SubjectID = "other"; return nil }, nil, ErrFailureGrantDenied, 1, 0},
		{"identity", func(e *FailureEvidenceEntitlement, _ int) error { e.Identity.Subject = "bob"; return nil }, nil, ErrFailureGrantDenied, 1, 0},
		{"missing-principal", func(e *FailureEvidenceEntitlement, _ int) error { e.PrincipalID = ""; return nil }, nil, ErrFailureGrantDenied, 1, 0},
		{"expired", func(e *FailureEvidenceEntitlement, _ int) error { e.ExpiresAt = now.Add(-time.Second); return nil }, nil, ErrFailureGrantDenied, 1, 0},
		{"invalid-revision", func(e *FailureEvidenceEntitlement, _ int) error { e.RevisionDigest = "bad"; return nil }, nil, ErrFailureGrantDenied, 1, 0},
		{"missing-entitlement", func(*FailureEvidenceEntitlement, int) error { return ErrFailureGrantDenied }, nil, ErrFailureGrantDenied, 1, 0},
		{"catalog-down", func(*FailureEvidenceEntitlement, int) error { return errors.New("private") }, nil, ErrFailureGrantUnavailable, 1, 0},
		{"event-substitution", nil, func(e *FailureEvidenceEventScope) error { e.Reference.EventID = "other"; return nil }, ErrFailureGrantDenied, 1, 1},
		{"event-owner", nil, func(e *FailureEvidenceEventScope) error { e.PrincipalID = "other"; return nil }, ErrFailureGrantDenied, 1, 1},
		{"event-revision", nil, func(e *FailureEvidenceEventScope) error { e.RevisionDigest = "bad"; return nil }, ErrFailureGrantDenied, 1, 1},
		{"event-expired", nil, func(e *FailureEvidenceEventScope) error { e.ExpiresAt = now; return nil }, ErrFailureGrantDenied, 1, 1},
		{"event-denied", nil, func(*FailureEvidenceEventScope) error { return ErrFailureGrantDenied }, ErrFailureGrantDenied, 1, 1},
		{"event-down", nil, func(*FailureEvidenceEventScope) error { return errors.New("private") }, ErrFailureGrantUnavailable, 1, 1},
		{"revoked-after-event", func(_ *FailureEvidenceEntitlement, n int) error {
			if n == 2 {
				return ErrFailureGrantDenied
			}
			return nil
		}, nil, ErrFailureGrantDenied, 2, 1},
		{"revision-changed", func(e *FailureEvidenceEntitlement, n int) error {
			if n == 2 {
				e.RevisionDigest = digest("d")
			}
			return nil
		}, nil, ErrFailureGrantDenied, 2, 1},
		{"principal-changed", func(e *FailureEvidenceEntitlement, n int) error {
			if n == 2 {
				e.PrincipalID = "other"
			}
			return nil
		}, nil, ErrFailureGrantDenied, 2, 1},
		{"postflight-down", func(_ *FailureEvidenceEntitlement, n int) error {
			if n == 2 {
				return errors.New("private")
			}
			return nil
		}, nil, ErrFailureGrantUnavailable, 2, 1},
		{"shorter-postflight", func(e *FailureEvidenceEntitlement, n int) error {
			if n == 2 {
				e.ExpiresAt = now.Add(10 * time.Second)
			}
			return nil
		}, nil, nil, 2, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			entCalls, eventCalls := 0, 0
			p, err := NewFailureEvidenceEntitlementPolicy(func(_ context.Context, got FailureDelegationIdentity, tenant, project string) (FailureEvidenceEntitlement, error) {
				entCalls++
				if got != id || tenant != ref.TenantID || project != ref.ProjectID {
					t.Fatal("incorrect entitlement input")
				}
				e := ent
				if tc.editEnt != nil {
					err := tc.editEnt(&e, entCalls)
					return e, err
				}
				return e, nil
			}, func(_ context.Context, got FailureEvidenceRef, principal string) (FailureEvidenceEventScope, error) {
				eventCalls++
				if got != ref || principal != ent.PrincipalID {
					t.Fatal("incorrect event input")
				}
				e := event
				if tc.editEvent != nil {
					err := tc.editEvent(&e)
					return e, err
				}
				return e, nil
			})
			if err != nil {
				t.Fatal(err)
			}
			got, err := p(context.Background(), id, ref)
			if !errors.Is(err, tc.want) || entCalls != tc.entCalls || eventCalls != tc.eventCalls {
				t.Fatalf("err=%v calls=%d/%d", err, entCalls, eventCalls)
			}
			if tc.want != nil {
				if got != (FailureEvidenceDecision{}) {
					t.Fatal("decision returned after denial")
				}
				return
			}
			exp := event.ExpiresAt
			if tc.name == "shorter-postflight" {
				exp = now.Add(10 * time.Second)
			}
			if got.Reference != ref || got.Identity != id || got.PrincipalID != ent.PrincipalID || !got.ExpiresAt.Equal(exp) || !failureGrantDigest.MatchString(got.RevisionDigest) || got.RevisionDigest == ent.RevisionDigest || got.RevisionDigest == event.RevisionDigest {
				t.Fatalf("unexpected decision %+v", got)
			}
		})
	}
	t.Run("missing-providers", func(t *testing.T) {
		if _, err := NewFailureEvidenceEntitlementPolicy(nil, nil); !errors.Is(err, ErrFailureGrantUnavailable) {
			t.Fatal("missing providers accepted")
		}
	})
}
