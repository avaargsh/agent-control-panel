package admission

import (
	"context"
	"errors"
	"testing"
	"time"

	runpg "github.com/avaargsh/agent-control-panel/internal/runintent/postgres"
)

type traceReadCatalogFunc func(context.Context, string, string, runpg.CatalogClaims) (runpg.TraceReadCandidate, error)

func (f traceReadCatalogFunc) ResolveTraceReadCandidate(ctx context.Context, tenant, project string, claims runpg.CatalogClaims) (runpg.TraceReadCandidate, error) {
	return f(ctx, tenant, project, claims)
}

func TestTraceReadPreflightBoundary(t *testing.T) {
	id := Identity{Issuer: "https://issuer.example.test", Subject: "alice", ClientID: "trace-client", Scope: TraceReadScope, ExpiresAt: time.Now().Add(time.Hour)}
	valid := runpg.TraceReadCandidate{TenantID: "tenant-a", ProjectID: "project-a", PrincipalID: "principal-a", PolicyRevision: "rev-1"}
	for _, tc := range []struct {
		name   string
		mutate func(*Identity)
		tenant string
		want   error
	}{
		{"invalid issuer", func(i *Identity) { i.Issuer = "http://issuer.example.test" }, "tenant-a", ErrUnauthenticated},
		{"missing client", func(i *Identity) { i.ClientID = "" }, "tenant-a", ErrUnauthenticated},
		{"expired identity", func(i *Identity) { i.ExpiresAt = time.Now().Add(-time.Second) }, "tenant-a", ErrUnauthenticated},
		{"execution scope only", func(i *Identity) { i.Scope = RunIntentCreateScope }, "tenant-a", ErrPolicyDenied},
		{"prefix only", func(i *Identity) { i.Scope = TraceReadScope + ":admin" }, "tenant-a", ErrPolicyDenied},
		{"malformed scope", func(i *Identity) { i.Scope = TraceReadScope + "  other" }, "tenant-a", ErrPolicyDenied},
		{"wildcard tenant", func(*Identity) {}, "*", ErrPolicyDenied},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bad := id
			tc.mutate(&bad)
			catalog := traceReadCatalogFunc(func(context.Context, string, string, runpg.CatalogClaims) (runpg.TraceReadCandidate, error) {
				t.Fatal("invalid request reached catalog")
				return valid, nil
			})
			got, err := CheckTraceReadPreflight(t.Context(), catalog, bad, tc.tenant, "project-a")
			if !errors.Is(err, tc.want) || got != (runpg.TraceReadCandidate{}) {
				t.Fatalf("unexpected invalid-request result: %+v %v", got, err)
			}
		})
	}
	var absent traceReadCatalogFunc
	for _, catalog := range []traceReadCatalog{nil, absent} {
		got, err := CheckTraceReadPreflight(t.Context(), catalog, id, "tenant-a", "project-a")
		if !errors.Is(err, ErrPolicyUnavailable) || got != (runpg.TraceReadCandidate{}) {
			t.Fatal("missing catalog did not fail closed")
		}
	}

	for _, tc := range []struct {
		name   string
		mutate func(*runpg.TraceReadCandidate)
		err    error
		want   error
	}{
		{"foreign tenant", func(c *runpg.TraceReadCandidate) { c.TenantID = "tenant-b" }, nil, ErrPolicyUnavailable},
		{"foreign project", func(c *runpg.TraceReadCandidate) { c.ProjectID = "project-b" }, nil, ErrPolicyUnavailable},
		{"missing principal", func(c *runpg.TraceReadCandidate) { c.PrincipalID = "" }, nil, ErrPolicyUnavailable},
		{"missing revision", func(c *runpg.TraceReadCandidate) { c.PolicyRevision = "" }, nil, ErrPolicyUnavailable},
		{"denied with partial candidate", func(*runpg.TraceReadCandidate) {}, runpg.ErrCatalogDenied, ErrPolicyDenied},
		{"untrusted database error", func(*runpg.TraceReadCandidate) {}, errors.New("private-catalog-error"), ErrPolicyUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			candidate := valid
			tc.mutate(&candidate)
			catalog := traceReadCatalogFunc(func(context.Context, string, string, runpg.CatalogClaims) (runpg.TraceReadCandidate, error) {
				return candidate, tc.err
			})
			got, err := CheckTraceReadPreflight(t.Context(), catalog, id, "tenant-a", "project-a")
			if !errors.Is(err, tc.want) || got != (runpg.TraceReadCandidate{}) || err.Error() != tc.want.Error() {
				t.Fatalf("untrusted candidate or raw failure escaped: %+v %v", got, err)
			}
		})
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	catalog := traceReadCatalogFunc(func(_ context.Context, tenant, project string, claims runpg.CatalogClaims) (runpg.TraceReadCandidate, error) {
		if tenant != valid.TenantID || project != valid.ProjectID || claims.Issuer != id.Issuer || claims.Subject != id.Subject ||
			claims.ClientID != id.ClientID || !claims.ExpiresAt.Equal(id.ExpiresAt) {
			t.Fatal("catalog identity changed")
		}
		cancel()
		return valid, nil
	})
	got, err := CheckTraceReadPreflight(ctx, catalog, id, "tenant-a", "project-a")
	if !errors.Is(err, context.Canceled) || got != (runpg.TraceReadCandidate{}) {
		t.Fatal("successful catalog read escaped canceled request")
	}
}
