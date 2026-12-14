package admission

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestFailureEvidenceGrantResolverFreshAuthority(t *testing.T) {
	issuer := "https://issuer.example.test"
	peer := "spiffe://example.test/data-agent"
	profile := FailureDelegationProfile{Audience: "acp-failure-evidence", ActorClientID: "evidence-client", ActorURI: peer}
	var requests atomic.Int32
	var revoked atomic.Bool
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"active": !revoked.Load(), "iss": issuer, "aud": profile.Audience, "sub": "alice", "client_id": profile.ActorClientID, "scope": failureEvidenceScope, "token_type": "Bearer", "exp": time.Now().Add(time.Minute).Unix(), "act": map[string]string{"iss": issuer, "sub": peer}})
	}))
	defer server.Close()
	auth, err := NewFailureDelegationIntrospector(IntrospectionConfig{Endpoint: server.URL, Issuer: issuer, Audience: profile.Audience, ClientID: "fixture", ClientSecret: "fixture-secret", HTTPClient: server.Client()}, profile, "acp-control-plane")
	if err != nil {
		t.Fatal(err)
	}
	uuid := "11111111-1111-4111-8111-111111111111"
	digest := "sha256:" + strings.Repeat("a", 64)
	ref := FailureEvidenceRef{TenantID: "tenant-a", ProjectID: "project-a", SubjectID: "subject-a", RunIntentID: uuid, RequestDigest: digest, RunID: uuid, AttemptID: uuid, TurnID: uuid, EventID: "event-a"}
	calls := 0
	mode := "valid"
	// Synthetic policy fixture; it proves composition, not real catalog grants.
	policy := func(ctx context.Context, id FailureDelegationIdentity, got FailureEvidenceRef) (FailureEvidenceDecision, error) {
		calls++
		if got != ref || id.Subject != "alice" || id.ActorURI != peer {
			t.Error("unexpected policy input")
		}
		d := FailureEvidenceDecision{Reference: got, Identity: id, PrincipalID: "principal-a", RevisionDigest: digest, ExpiresAt: time.Now().Add(time.Minute)}
		switch mode {
		case "denied":
			return FailureEvidenceDecision{}, ErrFailureGrantDenied
		case "unavailable":
			return FailureEvidenceDecision{}, errors.New("private internal error")
		case "other-event":
			d.Reference.EventID = "other"
		case "new-revision":
			d.RevisionDigest = "sha256:" + strings.Repeat("b", 64)
		}
		return d, nil
	}
	r, err := NewFailureEvidenceGrantResolver(auth, policy)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, mode         string
		revoked            bool
		want               error
		requests, policies int
		revision           string
	}{
		{"current", "valid", false, nil, 1, 1, digest},
		{"fresh-revision", "new-revision", false, nil, 2, 2, "sha256:" + strings.Repeat("b", 64)},
		{"policy-revoked", "denied", false, ErrFailureGrantDenied, 3, 3, ""},
		{"policy-unavailable", "unavailable", false, ErrFailureGrantUnavailable, 4, 4, ""},
		{"other-event", "other-event", false, ErrFailureGrantDenied, 5, 5, ""},
		{"identity-revoked", "valid", true, ErrFailureGrantDenied, 6, 5, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mode = tc.mode
			revoked.Store(tc.revoked)
			got, err := r.Resolve(context.Background(), "fixture-token", peer, ref)
			if !errors.Is(err, tc.want) || int(requests.Load()) != tc.requests || calls != tc.policies {
				t.Fatalf("err=%v requests=%d policies=%d", err, requests.Load(), calls)
			}
			if tc.want != nil && got != (FailureEvidenceGrant{}) {
				t.Fatal("grant returned on denial")
			}
			if tc.want == nil && (got.Reference != ref || got.RevisionDigest != tc.revision || !got.ExpiresAt.After(time.Now())) {
				t.Fatalf("invalid grant %+v", got)
			}
		})
	}
}
