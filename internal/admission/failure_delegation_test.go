package admission

import (
	"encoding/json"
	"testing"
	"time"
)

func TestFailureDelegationProfile(t *testing.T) {
	now := time.Unix(1800000000, 0).UTC()
	issuer := "https://issuer.example.test/realms/acp"
	peer := "spiffe://example.test/data-agent"
	profile := FailureDelegationProfile{Audience: "acp-failure-evidence", ActorClientID: "data-agent-evidence", ActorURI: peer}
	base := map[string]any{"active": true, "iss": issuer, "aud": []string{profile.Audience}, "sub": "alice", "client_id": profile.ActorClientID, "scope": "acp:failure-evidence:read", "token_type": "Bearer", "exp": now.Add(time.Minute).Unix(), "act": map[string]string{"iss": issuer, "sub": peer}}
	for _, tc := range []struct {
		name, field string
		value       any
		want        bool
	}{
		{"valid", "", nil, true}, {"aud-string", "aud", profile.Audience, true}, {"wrong-audience", "aud", "acp-control-plane", false}, {"multi-audience", "aud", []string{profile.Audience, "other"}, false}, {"inactive", "active", false, false}, {"wrong-issuer", "iss", "https://other.test", false}, {"expired", "exp", now.Unix(), false}, {"overlong", "exp", now.Add(6 * time.Minute).Unix(), false}, {"future-nbf", "nbf", now.Add(time.Second).Unix(), false}, {"null-nbf", "nbf", nil, false}, {"wrong-actor", "act", map[string]string{"iss": issuer, "sub": "spiffe://example.test/other"}, false}, {"nested-actor", "act", map[string]any{"iss": issuer, "sub": peer, "act": map[string]string{"sub": "other"}}, false}, {"wrong-client", "client_id", "other", false}, {"extra-scope", "scope", "acp:failure-evidence:read acp:run-intent:create", false}, {"direct-scope", "scope", "acp:run-intent:create", false}, {"pop", "cnf", map[string]string{"jkt": "key"}, false}, {"may-act", "may_act", nil, false}, {"refresh", "token_type", "refresh_token", false}, {"empty-subject", "sub", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			claims := map[string]any{}
			for k, v := range base {
				claims[k] = v
			}
			if tc.field != "" {
				claims[tc.field] = tc.value
			}
			raw, _ := json.Marshal(claims)
			got, err := validateFailureDelegation(raw, issuer, profile, peer, now)
			if tc.want {
				if err != nil || got.Subject != "alice" || got.ActorURI != peer || got.ClientID != profile.ActorClientID {
					t.Fatalf("valid delegation rejected: %+v %v", got, err)
				}
			} else if err == nil || got != (FailureDelegationIdentity{}) {
				t.Fatal("invalid delegation accepted")
			}
		})
	}
	raw, _ := json.Marshal(base)
	t.Run("wrong-verified-peer", func(t *testing.T) {
		if _, err := validateFailureDelegation(raw, issuer, profile, "spiffe://example.test/other", now); err == nil {
			t.Fatal("wrong peer accepted")
		}
	})
	t.Run("duplicate-actor-key", func(t *testing.T) {
		bad := []byte(`{"active":true,"iss":"https://issuer.example.test/realms/acp","aud":"acp-failure-evidence","sub":"alice","client_id":"data-agent-evidence","scope":"acp:failure-evidence:read","token_type":"Bearer","exp":1800000060,"act":{"iss":"https://issuer.example.test/realms/acp","sub":"other","sub":"spiffe://example.test/data-agent"}}`)
		if _, err := validateFailureDelegation(bad, issuer, profile, peer, now); err == nil {
			t.Fatal("duplicate actor accepted")
		}
	})
}
