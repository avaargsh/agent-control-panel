package admission

import (
	"context"
	"errors"
	"strings"
	"time"

	runpg "github.com/avaargsh/agent-control-panel/internal/runintent/postgres"
)

// TraceReadScope is a proposed separate OAuth scope for the internal
// trace-read preflight. No existing admission scope implies trace access.
// This candidate is not wired to a public endpoint or a backend reader.
const TraceReadScope = "acp:trace:read"

type traceReadCatalog interface {
	ResolveTraceReadCandidate(context.Context, string, string, runpg.CatalogClaims) (runpg.TraceReadCandidate, error)
}

// CheckTraceReadPreflight checks current project membership of an already
// authenticated identity. Its result is NOT a trace-read grant, service
// credential, signed evidence reference or reusable authorization decision.
// A caller must obtain fresh authenticated identity, independently bind the
// requested trace reference, and enforce read authorization at query time.
func CheckTraceReadPreflight(ctx context.Context, catalog traceReadCatalog, id Identity, tenant, project string) (runpg.TraceReadCandidate, error) {
	var empty runpg.TraceReadCandidate
	if err := ctx.Err(); err != nil {
		return empty, err
	}
	if !issueGoalDependencyConfigured(catalog) {
		return empty, ErrPolicyUnavailable
	}
	if !id.ExpiresAt.After(time.Now()) || !validHTTPS(id.Issuer) ||
		!validIdentityValue(id.Subject) || !validIdentityValue(id.ClientID) {
		return empty, ErrUnauthenticated
	}
	if !validPolicyID(tenant) || !validPolicyID(project) || !validOAuthScope(id.Scope) {
		return empty, ErrPolicyDenied
	}
	hasScope := false
	for _, scope := range strings.Split(id.Scope, " ") {
		if scope == TraceReadScope {
			hasScope = true
		}
	}
	if !hasScope {
		return empty, ErrPolicyDenied
	}
	got, err := catalog.ResolveTraceReadCandidate(ctx, tenant, project, runpg.CatalogClaims{
		Issuer: id.Issuer, Subject: id.Subject, ClientID: id.ClientID, ExpiresAt: id.ExpiresAt,
	})
	if errors.Is(err, runpg.ErrCatalogDenied) {
		return empty, ErrPolicyDenied
	}
	if err != nil {
		return empty, ErrPolicyUnavailable
	}
	if err := ctx.Err(); err != nil {
		return empty, err
	}
	if !id.ExpiresAt.After(time.Now()) {
		return empty, ErrUnauthenticated
	}
	if got.TenantID != tenant || got.ProjectID != project ||
		!validPolicyID(got.PrincipalID) || !validPolicyID(got.PolicyRevision) {
		return empty, ErrPolicyUnavailable
	}
	return got, nil
}
