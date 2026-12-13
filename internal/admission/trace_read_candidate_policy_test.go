package admission

import (
	"context"
	"errors"
	"strings"
	"time"

	runpg "github.com/avaargsh/agent-control-panel/internal/runintent/postgres"
)

// Candidate policy intentionally compiled only in tests. The role and
// scope mapping is not ratified and cannot grant access in a normal binary.
const traceReadScopeCandidate = "acp:trace:read"

type traceReadCatalog interface {
	ResolveProjectMembership(context.Context, string, string, runpg.CatalogClaims) (runpg.ProjectMembershipSnapshot, error)
}

// checkTraceReadPreflightCandidate checks current project membership of an already
// authenticated identity. Its result is NOT a trace-read grant, service
// credential, signed evidence reference or reusable authorization decision.
// A caller must obtain fresh authenticated identity, independently bind the
// requested trace reference, and enforce read authorization at query time.
func checkTraceReadPreflightCandidate(ctx context.Context, catalog traceReadCatalog, id Identity, tenant, project string) (runpg.ProjectMembershipSnapshot, error) {
	var empty runpg.ProjectMembershipSnapshot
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
		if scope == traceReadScopeCandidate {
			hasScope = true
		}
	}
	if !hasScope {
		return empty, ErrPolicyDenied
	}
	got, err := catalog.ResolveProjectMembership(ctx, tenant, project, runpg.CatalogClaims{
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
	// This proposed mapping is an experiment only. Membership is a fact,
	// not implicit permission; do not copy this rule into a serving path.
	if got.Role != "VIEWER" {
		return empty, ErrPolicyDenied
	}
	return got, nil
}
