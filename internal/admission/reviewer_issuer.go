package admission

import (
	"context"
	"errors"
	"reflect"
	"regexp"
	"strings"
	"time"

	runpg "github.com/avaargsh/agent-control-panel/internal/runintent/postgres"
)

const ReviewerGrantManageScope = "acp:reviewer-grant:manage"

var (
	reviewerOperationID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	reviewerActionHash  = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// ReviewerGrantIntent is an untrusted selector, not an authorization or
// approval. Only exact issue/revoke entries can match a trusted snapshot.
type ReviewerGrantIntent struct {
	TenantID       string
	ProjectID      string
	PrincipalID    string
	ClientID       string
	OperationID    string
	ActionHash     string
	Permission     string
	PolicyRevision string
	Command        string
	ExpiresAt      time.Time
}

// ReviewerIssuerEntry is operator-owned policy, never accepted from a
// caller. PrincipalID identifies the issuer, not the proposed reviewer.
type ReviewerIssuerEntry struct {
	Issuer      string
	Subject     string
	ClientID    string
	PrincipalID string
	Intent      ReviewerGrantIntent
}

type reviewerIssuerAuthenticator interface {
	Authenticate(context.Context, string) (Identity, error)
}

type reviewerIssuerMembership interface {
	ResolveProjectMembership(context.Context, string, string, runpg.CatalogClaims) (runpg.ProjectMembershipSnapshot, error)
}

type reviewerIssuerKey struct {
	issuer, subject, client string
	intent                  ReviewerGrantIntent
}

// ReviewerIssuerPolicy is a point-in-time authorization candidate. It
// performs no database writes. A future writer must independently bind the
// recipient, trusted action and policy to its transaction, revalidate issuer
// authority at the write boundary, and persist authenticated audit evidence.
type ReviewerIssuerPolicy struct {
	auth       reviewerIssuerAuthenticator
	membership reviewerIssuerMembership
	expiresAt  time.Time
	entries    map[reviewerIssuerKey]string
}

func reviewerIssuerNil(v any) bool {
	if v == nil {
		return true
	}
	r := reflect.ValueOf(v)
	switch r.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return r.IsNil()
	}
	return false
}

func normalizeReviewerGrantIntent(q ReviewerGrantIntent) ReviewerGrantIntent {
	q.ExpiresAt = q.ExpiresAt.UTC()
	return q
}

func validReviewerGrantIntent(q ReviewerGrantIntent, now, limit time.Time) bool {
	if !validPolicyID(q.TenantID) || !validPolicyID(q.ProjectID) || !validPolicyID(q.PrincipalID) ||
		!validPolicyID(q.ClientID) || !validPolicyID(q.PolicyRevision) ||
		!reviewerOperationID.MatchString(q.OperationID) || !reviewerActionHash.MatchString(q.ActionHash) {
		return false
	}
	if q.Permission != "approval.query" && q.Permission != "approval.decide" && q.Permission != "approval.revoke" {
		return false
	}
	switch q.Command {
	case "issue":
		return q.ExpiresAt.After(now) && !q.ExpiresAt.After(limit)
	case "revoke":
		return q.ExpiresAt.IsZero()
	default:
		return false
	}
}

// NewReviewerIssuerPolicy copies an explicit bounded-lifetime allowlist.
// It never upgrades RUNNER/VIEWER membership into a management privilege.
func NewReviewerIssuerPolicy(auth reviewerIssuerAuthenticator, membership reviewerIssuerMembership, expiresAt time.Time, entries []ReviewerIssuerEntry) (*ReviewerIssuerPolicy, error) {
	now := time.Now()
	if reviewerIssuerNil(auth) || reviewerIssuerNil(membership) || !expiresAt.After(now) ||
		expiresAt.Sub(now) > MaxPolicySnapshotLifetime || len(entries) > 10000 {
		return nil, ErrPolicyConfig
	}
	p := &ReviewerIssuerPolicy{
		auth: auth, membership: membership, expiresAt: expiresAt,
		entries: make(map[reviewerIssuerKey]string, len(entries)),
	}
	for _, e := range entries {
		q := normalizeReviewerGrantIntent(e.Intent)
		if !validHTTPS(e.Issuer) || !validIdentityValue(e.Subject) || !validIdentityValue(e.ClientID) ||
			!validPolicyID(e.PrincipalID) || e.PrincipalID == q.PrincipalID ||
			!validReviewerGrantIntent(q, now, expiresAt) {
			return nil, ErrPolicyConfig
		}
		key := reviewerIssuerKey{e.Issuer, e.Subject, e.ClientID, q}
		if _, exists := p.entries[key]; exists {
			return nil, ErrPolicyConfig
		}
		p.entries[key] = e.PrincipalID
	}
	return p, nil
}

func hasReviewerGrantManageScope(scope string) bool {
	if !validOAuthScope(scope) {
		return false
	}
	for _, token := range strings.Split(scope, " ") {
		if token == ReviewerGrantManageScope {
			return true
		}
	}
	return false
}

// Authorize authenticates each request, including retries. The result is
// not a durable credential, grant, Permit, or permission to bypass Guard.
func (p *ReviewerIssuerPolicy) Authorize(ctx context.Context, bearer string, requested ReviewerGrantIntent) error {
	if p == nil || reviewerIssuerNil(p.membership) {
		return ErrPolicyUnavailable
	}
	return p.authorizeWithMembership(ctx, bearer, requested, p.membership.ResolveProjectMembership)
}

type reviewerMembershipResolver func(context.Context, string, string, runpg.CatalogClaims) (runpg.ProjectMembershipSnapshot, error)

func (p *ReviewerIssuerPolicy) authorizeWithMembership(ctx context.Context, bearer string, requested ReviewerGrantIntent, resolve reviewerMembershipResolver) error {
	if p == nil || resolve == nil || reviewerIssuerNil(p.auth) || ctx == nil || ctx.Err() != nil || !p.expiresAt.After(time.Now()) {
		return ErrPolicyUnavailable
	}
	id, err := p.auth.Authenticate(ctx, bearer)
	if errors.Is(err, ErrUnauthenticated) {
		return ErrUnauthenticated
	}
	if err != nil || ctx.Err() != nil {
		return ErrPolicyUnavailable
	}
	now := time.Now()
	if !id.ExpiresAt.After(now) {
		return ErrUnauthenticated
	}
	if !hasReviewerGrantManageScope(id.Scope) || !validHTTPS(id.Issuer) ||
		!validIdentityValue(id.Subject) || !validIdentityValue(id.ClientID) {
		return ErrPolicyDenied
	}
	q := normalizeReviewerGrantIntent(requested)
	if !validReviewerGrantIntent(q, now, p.expiresAt) {
		return ErrPolicyDenied
	}
	issuer, ok := p.entries[reviewerIssuerKey{id.Issuer, id.Subject, id.ClientID, q}]
	if !ok || issuer == q.PrincipalID {
		return ErrPolicyDenied
	}
	current, err := resolve(ctx, q.TenantID, q.ProjectID, runpg.CatalogClaims{
		Issuer: id.Issuer, Subject: id.Subject, ClientID: id.ClientID, ExpiresAt: id.ExpiresAt,
	})
	if errors.Is(err, runpg.ErrCatalogDenied) {
		return ErrPolicyDenied
	}
	if err != nil || ctx.Err() != nil {
		return ErrPolicyUnavailable
	}
	if current.TenantID != q.TenantID || current.ProjectID != q.ProjectID ||
		current.PrincipalID != issuer || current.PolicyRevision != q.PolicyRevision ||
		(current.Role != "RUNNER" && current.Role != "VIEWER") {
		return ErrPolicyDenied
	}
	now = time.Now()
	if !id.ExpiresAt.After(now) {
		return ErrUnauthenticated
	}
	if !p.expiresAt.After(now) || !validReviewerGrantIntent(q, now, p.expiresAt) {
		return ErrPolicyUnavailable
	}
	return nil
}
