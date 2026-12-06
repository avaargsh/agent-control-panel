package admission

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	runpg "github.com/avaargsh/agent-control-panel/internal/runintent/postgres"
)

type issuerAuthFixture struct {
	id    Identity
	err   error
	calls int
}

func (f *issuerAuthFixture) Authenticate(context.Context, string) (Identity, error) {
	f.calls++
	return f.id, f.err
}

type issuerMembershipFixture struct {
	snapshot runpg.ProjectMembershipSnapshot
	err      error
	calls    int
}

func (f *issuerMembershipFixture) ResolveProjectMembership(context.Context, string, string, runpg.CatalogClaims) (runpg.ProjectMembershipSnapshot, error) {
	f.calls++
	return f.snapshot, f.err
}

func TestReviewerIssuerExactAuthority(t *testing.T) {
	now := time.Now().UTC()
	intent := ReviewerGrantIntent{
		TenantID: "tenant-a", ProjectID: "project-a", PrincipalID: "reviewer-a",
		ClientID: "review-client", OperationID: "11111111-1111-4111-8111-111111111111",
		ActionHash: strings.Repeat("a", 64), Permission: "approval.decide",
		PolicyRevision: "policy-1", Command: "issue", ExpiresAt: now.Add(5 * time.Minute),
	}
	id := Identity{Issuer: "https://identity.example", Subject: "issuer-subject", ClientID: "issuer-client", Scope: ReviewerGrantManageScope, ExpiresAt: now.Add(10 * time.Minute)}
	entry := ReviewerIssuerEntry{Issuer: id.Issuer, Subject: id.Subject, ClientID: id.ClientID, PrincipalID: "issuer-a", Intent: intent}
	for _, tc := range []struct {
		name   string
		mutate func(*ReviewerGrantIntent, *issuerAuthFixture, *issuerMembershipFixture)
		want   error
	}{
		{"exact issue", func(*ReviewerGrantIntent, *issuerAuthFixture, *issuerMembershipFixture) {}, nil},
		{"unauthenticated", func(_ *ReviewerGrantIntent, a *issuerAuthFixture, _ *issuerMembershipFixture) {
			a.err = ErrUnauthenticated
		}, ErrUnauthenticated},
		{"wrong scope", func(_ *ReviewerGrantIntent, a *issuerAuthFixture, _ *issuerMembershipFixture) {
			a.id.Scope = RunIntentCreateScope
		}, ErrPolicyDenied},
		{"scope substring", func(_ *ReviewerGrantIntent, a *issuerAuthFixture, _ *issuerMembershipFixture) {
			a.id.Scope = ReviewerGrantManageScope + ":extra"
		}, ErrPolicyDenied},
		{"other tenant", func(q *ReviewerGrantIntent, _ *issuerAuthFixture, _ *issuerMembershipFixture) {
			q.TenantID = "tenant-b"
		}, ErrPolicyDenied},
		{"other reviewer", func(q *ReviewerGrantIntent, _ *issuerAuthFixture, _ *issuerMembershipFixture) {
			q.PrincipalID = "reviewer-b"
		}, ErrPolicyDenied},
		{"other client", func(q *ReviewerGrantIntent, _ *issuerAuthFixture, _ *issuerMembershipFixture) { q.ClientID = "other" }, ErrPolicyDenied},
		{"other action", func(q *ReviewerGrantIntent, _ *issuerAuthFixture, _ *issuerMembershipFixture) {
			q.ActionHash = strings.Repeat("b", 64)
		}, ErrPolicyDenied},
		{"other permission", func(q *ReviewerGrantIntent, _ *issuerAuthFixture, _ *issuerMembershipFixture) {
			q.Permission = "approval.revoke"
		}, ErrPolicyDenied},
		{"other command", func(q *ReviewerGrantIntent, _ *issuerAuthFixture, _ *issuerMembershipFixture) {
			q.Command = "revoke"
			q.ExpiresAt = time.Time{}
		}, ErrPolicyDenied},
		{"longer lifetime", func(q *ReviewerGrantIntent, _ *issuerAuthFixture, _ *issuerMembershipFixture) {
			q.ExpiresAt = q.ExpiresAt.Add(time.Minute)
		}, ErrPolicyDenied},
		{"expired identity", func(_ *ReviewerGrantIntent, a *issuerAuthFixture, _ *issuerMembershipFixture) {
			a.id.ExpiresAt = now.Add(-time.Minute)
		}, ErrUnauthenticated},
		{"changed policy", func(_ *ReviewerGrantIntent, _ *issuerAuthFixture, m *issuerMembershipFixture) {
			m.snapshot.PolicyRevision = "policy-2"
		}, ErrPolicyDenied},
		{"issuer principal drift", func(_ *ReviewerGrantIntent, _ *issuerAuthFixture, m *issuerMembershipFixture) {
			m.snapshot.PrincipalID = "reviewer-a"
		}, ErrPolicyDenied},
		{"membership revoked", func(_ *ReviewerGrantIntent, _ *issuerAuthFixture, m *issuerMembershipFixture) {
			m.err = runpg.ErrCatalogDenied
		}, ErrPolicyDenied},
		{"catalog outage", func(_ *ReviewerGrantIntent, _ *issuerAuthFixture, m *issuerMembershipFixture) {
			m.err = runpg.ErrCatalogUnavailable
		}, ErrPolicyUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := &issuerAuthFixture{id: id}
			m := &issuerMembershipFixture{snapshot: runpg.ProjectMembershipSnapshot{TenantID: intent.TenantID, ProjectID: intent.ProjectID, PrincipalID: entry.PrincipalID, PolicyRevision: intent.PolicyRevision, Role: "RUNNER"}}
			p, err := NewReviewerIssuerPolicy(a, m, now.Add(20*time.Minute), []ReviewerIssuerEntry{entry})
			if err != nil {
				t.Fatal(err)
			}
			q := intent
			tc.mutate(&q, a, m)
			if err := p.Authorize(context.Background(), "opaque-test-token", q); !errors.Is(err, tc.want) {
				t.Fatalf("got %v want %v", err, tc.want)
			}
			if a.calls != 1 {
				t.Fatalf("authentication count=%d", a.calls)
			}
		})
	}
	// No project role alone and no ability to grant oneself authority.
	a := &issuerAuthFixture{id: id}
	m := &issuerMembershipFixture{}
	self := entry
	self.Intent.PrincipalID = entry.PrincipalID
	if _, err := NewReviewerIssuerPolicy(a, m, now.Add(time.Minute), []ReviewerIssuerEntry{self}); err == nil {
		t.Fatal("self-grant configuration accepted")
	}
	if _, err := NewReviewerIssuerPolicy(a, m, now.Add(time.Minute), []ReviewerIssuerEntry{entry, entry}); err == nil {
		t.Fatal("duplicate issuer entry accepted")
	}
	p, err := NewReviewerIssuerPolicy(a, m, now.Add(time.Minute), nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Authorize(context.Background(), "opaque-test-token", intent); !errors.Is(err, ErrPolicyDenied) {
		t.Fatal("empty policy authorized a grant")
	}
}

func TestReviewerIssuerRevokeAndReplay(t *testing.T) {
	now := time.Now().UTC()
	q := ReviewerGrantIntent{
		TenantID: "tenant-a", ProjectID: "project-a", PrincipalID: "reviewer-a",
		ClientID: "review-client", OperationID: "11111111-1111-4111-8111-111111111111",
		ActionHash: strings.Repeat("a", 64), Permission: "approval.decide",
		PolicyRevision: "policy-1", Command: "revoke",
	}
	id := Identity{
		Issuer: "https://identity.example", Subject: "issuer-subject",
		ClientID: "issuer-client", Scope: ReviewerGrantManageScope, ExpiresAt: now.Add(10 * time.Minute),
	}
	a := &issuerAuthFixture{id: id}
	m := &issuerMembershipFixture{snapshot: runpg.ProjectMembershipSnapshot{
		TenantID: q.TenantID, ProjectID: q.ProjectID, PrincipalID: "issuer-a",
		PolicyRevision: q.PolicyRevision, Role: "VIEWER",
	}}
	entries := []ReviewerIssuerEntry{{
		Issuer: id.Issuer, Subject: id.Subject, ClientID: id.ClientID, PrincipalID: "issuer-a", Intent: q,
	}}
	p, err := NewReviewerIssuerPolicy(a, m, now.Add(20*time.Minute), entries)
	if err != nil {
		t.Fatal(err)
	}
	// Caller-side mutation of the supplied configuration must not expand
	// the copied policy. The same operation must reauthenticate on replay.
	entries[0].Intent.ActionHash = strings.Repeat("b", 64)
	if err := p.Authorize(context.Background(), "token", q); err != nil {
		t.Fatalf("exact revocation rejected: %v", err)
	}
	changed := q
	changed.ActionHash = entries[0].Intent.ActionHash
	if err := p.Authorize(context.Background(), "token", changed); !errors.Is(err, ErrPolicyDenied) {
		t.Fatalf("mutated policy expanded authorization: %v", err)
	}
	changed = q
	changed.ExpiresAt = now.Add(time.Minute)
	if err := p.Authorize(context.Background(), "token", changed); !errors.Is(err, ErrPolicyDenied) {
		t.Fatalf("revocation with expiry accepted: %v", err)
	}
	m.err = runpg.ErrCatalogDenied
	if err := p.Authorize(context.Background(), "token", q); !errors.Is(err, ErrPolicyDenied) {
		t.Fatalf("revocation replay reused prior authorization: %v", err)
	}
	if a.calls != 4 || m.calls != 2 {
		t.Fatalf("unexpected authority calls: identity=%d membership=%d", a.calls, m.calls)
	}
}
