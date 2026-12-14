package admission

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestFailureDelegationFreshHTTPS(t *testing.T) {
	issuer := "https://issuer.example.test/realms/acp"
	peer := "spiffe://example.test/data-agent"
	profile := FailureDelegationProfile{Audience: "acp-failure-evidence", ActorClientID: "data-agent-evidence", ActorURI: peer}
	var calls atomic.Int32
	var revoked atomic.Bool
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		user, secret, ok := r.BasicAuth()
		if r.TLS == nil || r.Method != http.MethodPost || r.URL.Path != "/introspect" || !ok || user != "fixture-introspector" || secret != "fixture-secret" || r.ParseForm() != nil || r.PostForm.Get("token") != "fixture-delegation" || r.PostForm.Get("token_type_hint") != "access_token" {
			t.Error("unexpected introspection request")
			w.WriteHeader(400)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"active": !revoked.Load(), "iss": issuer, "aud": profile.Audience, "sub": "alice", "client_id": profile.ActorClientID, "scope": failureEvidenceScope, "token_type": "Bearer", "exp": time.Now().Add(time.Minute).Unix(), "act": map[string]string{"iss": issuer, "sub": peer}})
	}))
	defer server.Close()
	cfg := IntrospectionConfig{Endpoint: server.URL + "/introspect", Issuer: issuer, Audience: profile.Audience, ClientID: "fixture-introspector", ClientSecret: "fixture-secret", HTTPClient: server.Client()}
	auth, err := NewFailureDelegationIntrospector(cfg, profile, "acp-control-plane")
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	t.Run("current", func(t *testing.T) {
		got, err := auth.Authenticate(ctx, "fixture-delegation", peer)
		if err != nil || got.Subject != "alice" || calls.Load() != 1 {
			t.Fatalf("identity=%+v err=%v calls=%d", got, err, calls.Load())
		}
	})
	t.Run("revoked", func(t *testing.T) {
		revoked.Store(true)
		got, err := auth.Authenticate(ctx, "fixture-delegation", peer)
		if !errors.Is(err, ErrUnauthenticated) || got != (FailureDelegationIdentity{}) || calls.Load() != 2 {
			t.Fatalf("revocation not enforced: %v calls=%d", err, calls.Load())
		}
	})
	t.Run("wrong-peer-before-network", func(t *testing.T) {
		_, err := auth.Authenticate(ctx, "fixture-delegation", "spiffe://example.test/other")
		if !errors.Is(err, ErrUnauthenticated) || calls.Load() != 2 {
			t.Fatal("wrong peer reached issuer")
		}
	})
	t.Run("same-admission-audience", func(t *testing.T) {
		if _, err := NewFailureDelegationIntrospector(cfg, profile, profile.Audience); !errors.Is(err, ErrIdentityConfig) {
			t.Fatal("shared audience accepted")
		}
	})
	t.Run("issuer-down", func(t *testing.T) {
		server.Close()
		got, err := auth.Authenticate(ctx, "fixture-delegation", peer)
		if !errors.Is(err, ErrIdentityUnavailable) || got != (FailureDelegationIdentity{}) {
			t.Fatal("issuer failure accepted")
		}
	})
}
