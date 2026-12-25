package admission

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/avaargsh/agent-control-panel/internal/runintent"
)

const testIssuer = "https://identity.example.test/realms/acp"
const testAudience = "acp-control-plane"

func validIntrospection() string {
	return fmt.Sprintf(`{"active":true,"iss":%q,"aud":[%q],"sub":"alice","exp":%d,"token_type":"Bearer"}`, testIssuer, testAudience, time.Now().Add(time.Hour).Unix())
}

func introspectionFixture(t *testing.T, response string) *Introspector {
	t.Helper()
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/introspect" {
			t.Error("unexpected introspection request")
		}
		id, secret, ok := r.BasicAuth()
		if !ok || id != "acp-client" || secret != "fixture-secret" {
			t.Error("missing authenticated introspection client")
		}
		if err := r.ParseForm(); err != nil || r.PostForm.Get("token") != "opaque-test-token" || r.PostForm.Get("token_type_hint") != "access_token" {
			t.Error("invalid introspection form")
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(response))
	}))
	t.Cleanup(server.Close)
	auth, err := NewIntrospector(IntrospectionConfig{
		Endpoint: server.URL + "/introspect", Issuer: testIssuer, Audience: testAudience,
		ClientID: "acp-client", ClientSecret: "fixture-secret", HTTPClient: server.Client(),
	})
	if err != nil {
		t.Fatal(err)
	}
	return auth
}

func TestIntrospectionRequiresActiveBoundUnexpiredPrincipal(t *testing.T) {
	future := time.Now().Add(time.Hour).Unix()
	past := time.Now().Add(-time.Hour).Unix()
	for _, tc := range []struct {
		name string
		body string
		ok   bool
	}{
		{"valid", validIntrospection(), true},
		{"inactive", `{"active":false}`, false},
		{"wrong issuer", fmt.Sprintf(`{"active":true,"iss":"https://foreign.test","aud":%q,"sub":"alice","exp":%d,"token_type":"Bearer"}`, testAudience, future), false},
		{"wrong audience", fmt.Sprintf(`{"active":true,"iss":%q,"aud":"other","sub":"alice","exp":%d,"token_type":"Bearer"}`, testIssuer, future), false},
		{"expired", fmt.Sprintf(`{"active":true,"iss":%q,"aud":%q,"sub":"alice","exp":%d,"token_type":"Bearer"}`, testIssuer, testAudience, past), false},
		{"missing expiry", fmt.Sprintf(`{"active":true,"iss":%q,"aud":%q,"sub":"alice","token_type":"Bearer"}`, testIssuer, testAudience), false},
		{"future nbf", fmt.Sprintf(`{"active":true,"iss":%q,"aud":%q,"sub":"alice","exp":%d,"nbf":%d,"token_type":"Bearer"}`, testIssuer, testAudience, future, future), false},
		{"duplicate active", fmt.Sprintf(`{"active":false,"active":true,"iss":%q,"aud":%q,"sub":"alice","exp":%d,"token_type":"Bearer"}`, testIssuer, testAudience, future), false},
		{"missing subject", fmt.Sprintf(`{"active":true,"iss":%q,"aud":%q,"exp":%d,"token_type":"Bearer"}`, testIssuer, testAudience, future), false},
		{"string audience", fmt.Sprintf(`{"active":true,"iss":%q,"aud":%q,"sub":"alice","exp":%d,"token_type":"Bearer"}`, testIssuer, testAudience, future), true},
		{"refresh token", fmt.Sprintf(`{"active":true,"iss":%q,"aud":%q,"sub":"alice","exp":%d,"token_type":"refresh_token"}`, testIssuer, testAudience, future), false},
		{"missing token type", fmt.Sprintf(`{"active":true,"iss":%q,"aud":%q,"sub":"alice","exp":%d}`, testIssuer, testAudience, future), false},
		{"trailing content", validIntrospection() + " {}", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			auth := introspectionFixture(t, tc.body)
			id, err := auth.Authenticate(context.Background(), "opaque-test-token")
			if tc.ok {
				if err != nil || id.Subject != "alice" || id.Issuer != testIssuer || !id.ExpiresAt.After(time.Now()) {
					t.Fatalf("expected verified identity, got %+v / %v", id, err)
				}
			} else if !errors.Is(err, ErrUnauthenticated) || id != (Identity{}) {
				t.Fatalf("invalid token accepted: %+v / %v", id, err)
			}
		})
	}
}

func TestIntrospectionDoesNotFollowRedirect(t *testing.T) {
	var called atomic.Bool
	target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called.Store(true)
		w.WriteHeader(http.StatusOK)
	}))
	defer target.Close()
	source := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusTemporaryRedirect)
	}))
	defer source.Close()
	auth, err := NewIntrospector(IntrospectionConfig{
		Endpoint: source.URL, Issuer: testIssuer, Audience: testAudience,
		ClientID: "acp-client", ClientSecret: "fixture-secret", HTTPClient: source.Client(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := auth.Authenticate(context.Background(), "opaque-test-token"); !errors.Is(err, ErrIdentityUnavailable) || called.Load() {
		t.Fatalf("redirect followed or not rejected: called=%v err=%v", called.Load(), err)
	}
}

func TestIntrospectionRejectsPlaintextEndpoint(t *testing.T) {
	_, err := NewIntrospector(IntrospectionConfig{
		Endpoint: "http://localhost/introspect", Issuer: testIssuer, Audience: testAudience,
		ClientID: "acp-client", ClientSecret: "fixture-secret",
	})
	if err == nil {
		t.Fatal("plaintext introspection endpoint accepted")
	}
}

type testPolicy func(context.Context, Identity, Request) (Grant, error)

func (f testPolicy) Authorize(ctx context.Context, id Identity, req Request) (Grant, error) {
	return f(ctx, id, req)
}

func TestBearerResolverAuthenticatesBeforePolicyAndUsesVerifiedSubject(t *testing.T) {
	req := Request{Target: Target{TenantID: "tenant-a", ProjectID: "project-a", AgentID: "agent-a", ReleaseID: "release-a", SessionID: "session-a"}, IdempotencyKey: "key-a", RequestDigest: "sha256:" + fmt.Sprintf("%064d", 1)}
	policyCalls := 0
	policy := testPolicy(func(_ context.Context, id Identity, got Request) (Grant, error) {
		policyCalls++
		if id.Subject != "alice" || id.Issuer != testIssuer || got != req {
			t.Fatal("policy did not receive verified principal and original request")
		}
		return Grant{Target: req.Target, RequestDigest: req.RequestDigest, PrincipalID: "internal-alice", Snapshot: runintent.PrincipalSnapshot{SubjectID: "internal-alice"}}, nil
	})
	resolver := NewBearerResolver(introspectionFixture(t, `{"active":false}`), policy, "opaque-test-token")
	if _, err := resolver.Resolve(context.Background(), req); !errors.Is(err, ErrUnauthenticated) || policyCalls != 0 {
		t.Fatalf("unauthenticated policy call: %d, %v", policyCalls, err)
	}
	resolver = NewBearerResolver(introspectionFixture(t, validIntrospection()), policy, "opaque-test-token")
	grant, err := resolver.Resolve(context.Background(), req)
	if err != nil || grant.PrincipalID != "internal-alice" || policyCalls != 1 {
		t.Fatalf("authenticated grant: %+v / %v / %d", grant, err, policyCalls)
	}
}

func TestIntrospectionDirectClientScopeAndDelegation(t *testing.T) {
	base := strings.TrimSuffix(validIntrospection(), "}")
	for _, tc := range []struct {
		name   string
		claims string
		ok     bool
	}{
		{"direct", `,"client_id":"approved-client","scope":"openid acp:run-intent:create"}`, true},
		{"actor", `,"act":{"sub":"delegate"}}`, false},
		{"may act", `,"may_act":{"sub":"delegate"}}`, false},
		{"proof of possession", `,"cnf":{"jkt":"key"}}`, false},
		{"malformed client", `,"client_id":12}`, false},
		{"malformed scope", `,"scope":"read\tacp:run-intent:create"}`, false},
		{"duplicate scope", `,"scope":"read","scope":"acp:run-intent:create"}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := introspectionFixture(t, base+tc.claims)
			id, err := a.Authenticate(context.Background(), "opaque-test-token")
			if tc.ok {
				if err != nil || id.ClientID != "approved-client" || !hasCreateScope(id.Scope) {
					t.Fatalf("verified scope/client missing: %v", err)
				}
			} else if !errors.Is(err, ErrUnauthenticated) || id != (Identity{}) {
				t.Fatalf("unsupported claims accepted: %v", err)
			}
		})
	}
}

func TestIntrospectionAudienceRepresentation(t *testing.T) {
	for _, tc := range []struct {
		name, audience string
		allowed        bool
	}{
		{"canonical", fmt.Sprintf("[%q]", testAudience), true},
		{"canonical_multi", fmt.Sprintf("[%q,\"secondary\"]", testAudience), true},
		{"null_after_expected", fmt.Sprintf("[%q,null]", testAudience), false},
		{"null_before_expected", fmt.Sprintf("[null,%q]", testAudience), false},
		{"empty_after_expected", fmt.Sprintf("[%q,\"\"]", testAudience), false},
		{"wrong_type_after_expected", fmt.Sprintf("[%q,12]", testAudience), false},
		{"unmatched", "[\"other\"]", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := fmt.Sprintf(`{"active":true,"iss":%q,"aud":%s,"sub":"alice","exp":%d,"token_type":"Bearer"}`, testIssuer, tc.audience, time.Now().Add(time.Hour).Unix())
			got, err := introspectionFixture(t, body).Authenticate(context.Background(), "opaque-test-token")
			if tc.allowed {
				if err != nil || got.Subject != "alice" {
					t.Fatalf("valid audience refused: %v", err)
				}
			} else if !errors.Is(err, ErrUnauthenticated) || got != (Identity{}) {
				t.Fatalf("malformed audience accepted as identity: %v", err)
			}
		})
	}
}
