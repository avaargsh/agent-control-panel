package main

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestGuardAuthorityRequiresDedicatedListenerAndLiveReleasePublication(t *testing.T) {
	env := map[string]string{
		"ACP_AUTHORITY_DATABASE_URL":   "postgres://local/isolated",
		"ACP_AUTHORITY_TLS_CERT":       "server.pem",
		"ACP_AUTHORITY_TLS_KEY":        "server.key",
		"ACP_AUTHORITY_CLIENT_CA":      "ca.pem",
		"ACP_AUTHORITY_PEER_SPIFFE_ID": "spiffe://example.org/decision",
		"ACP_AUTHORITY_TENANT":         "tenant-1",
		"ACP_AUTHORITY_LISTEN_ADDR":    "127.0.0.1:8444",
	}
	get := func(key string) string { return env[key] }
	if _, err := readConfig(get); err != nil {
		t.Fatal(err)
	}
	env["ACP_AUTHORITY_GUARD_PEER_SPIFFE_ID"] = "spiffe://example.org/ns/guard/sa/engageguard"
	if _, err := readConfig(get); err == nil {
		t.Fatal("Guard identity without dedicated listener accepted")
	}
	env["ACP_AUTHORITY_GUARD_LISTEN_ADDR"] = "127.0.0.1:8444"
	if _, err := readConfig(get); err == nil {
		t.Fatal("Guard shared Runtime/Decision authority socket")
	}
	env["ACP_AUTHORITY_GUARD_LISTEN_ADDR"] = "127.0.0.1:8445"
	if _, err := readConfig(get); err == nil {
		t.Fatal("Guard capability verified without immutable release publication")
	}
	env["ACP_AUTHORITY_RELEASE_DIRECTORY"] = "/tmp/release"
	env["ACP_AUTHORITY_PUBLICATION_KEY"] = "/tmp/key"
	c, err := readConfig(get)
	if err != nil || c.guardPeer != env["ACP_AUTHORITY_GUARD_PEER_SPIFFE_ID"] ||
		c.guardAddress != env["ACP_AUTHORITY_GUARD_LISTEN_ADDR"] {
		t.Fatalf("valid isolated Guard listener rejected: %+v %v", c, err)
	}
	delete(env, "ACP_AUTHORITY_GUARD_PEER_SPIFFE_ID")
	if _, err := readConfig(get); err == nil {
		t.Fatal("unbound Guard listener accepted")
	}
}

func TestReviewerPermissionListenerRequiresSeparateReadRole(t *testing.T) {
	env := map[string]string{
		"ACP_AUTHORITY_DATABASE_URL":         "postgres://authority/isolated",
		"ACP_AUTHORITY_TLS_CERT":             "server.pem",
		"ACP_AUTHORITY_TLS_KEY":              "server.key",
		"ACP_AUTHORITY_CLIENT_CA":            "ca.pem",
		"ACP_AUTHORITY_PEER_SPIFFE_ID":       "spiffe://example.org/decision",
		"ACP_AUTHORITY_TENANT":               "tenant-1",
		"ACP_AUTHORITY_LISTEN_ADDR":          "127.0.0.1:8444",
		"ACP_AUTHORITY_RELEASE_DIRECTORY":    "/tmp/release",
		"ACP_AUTHORITY_PUBLICATION_KEY":      "/tmp/key",
		"ACP_AUTHORITY_GUARD_PEER_SPIFFE_ID": "spiffe://example.org/ns/guard/sa/engageguard",
		"ACP_AUTHORITY_GUARD_LISTEN_ADDR":    "127.0.0.1:8445",
	}
	get := func(key string) string { return env[key] }
	env["ACP_REVIEWER_DATABASE_URL"] = "postgres://reviewer/isolated"
	if _, err := readConfig(get); err == nil {
		t.Fatal("reviewer endpoint accepted without schema and LOGIN pins")
	}
	env["ACP_REVIEWER_SCHEMA"] = "acp"
	if _, err := readConfig(get); err == nil {
		t.Fatal("reviewer endpoint accepted without exact LOGIN pin")
	}
	env["ACP_REVIEWER_LOGIN"] = "reviewer_read"
	c, err := readConfig(get)
	if err != nil || c.reviewerDSN != env["ACP_REVIEWER_DATABASE_URL"] ||
		c.reviewerSchema != "acp" || c.reviewerLogin != "reviewer_read" {
		t.Fatalf("valid dedicated reviewer reader rejected: %+v %v", c, err)
	}
	delete(env, "ACP_AUTHORITY_GUARD_PEER_SPIFFE_ID")
	delete(env, "ACP_AUTHORITY_GUARD_LISTEN_ADDR")
	if _, err := readConfig(get); err == nil {
		t.Fatal("reviewer permission API accepted without dedicated Guard mTLS listener")
	}
}

func TestGuardReadRoutesRequireFreshAuthorityRole(t *testing.T) {
	called := 0
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called++
		w.WriteHeader(http.StatusNoContent)
	})
	req := httptest.NewRequest(http.MethodPost, "/internal/v1/guard-capabilities:verify", nil)
	denied := httptest.NewRecorder()
	requireAuthorityReadRole(next, func(context.Context) error { return errors.New("role drift") }).ServeHTTP(denied, req)
	if denied.Code != http.StatusServiceUnavailable || called != 0 {
		t.Fatalf("Guard route bypassed role drift: status=%d calls=%d", denied.Code, called)
	}
	missing := httptest.NewRecorder()
	requireAuthorityReadRole(next, nil).ServeHTTP(missing, req)
	if missing.Code != http.StatusServiceUnavailable || called != 0 {
		t.Fatalf("Guard route accepted missing role guard: status=%d calls=%d", missing.Code, called)
	}
	ok := httptest.NewRecorder()
	requireAuthorityReadRole(next, func(context.Context) error { return nil }).ServeHTTP(ok, req)
	if ok.Code != http.StatusNoContent || called != 1 {
		t.Fatalf("Guard route rejected eligible reader: status=%d calls=%d", ok.Code, called)
	}
}

func TestLocalBoundReviewCandidateRequiresDisposableReader(t *testing.T) {
	env := map[string]string{
		"ACP_AUTHORITY_DATABASE_URL":         "postgres://acp_authority_fixture:local@127.0.0.1:5432/acp_golden_bound?sslmode=disable",
		"ACP_AUTHORITY_TLS_CERT":             "server.pem",
		"ACP_AUTHORITY_TLS_KEY":              "server.key",
		"ACP_AUTHORITY_CLIENT_CA":            "ca.pem",
		"ACP_AUTHORITY_PEER_SPIFFE_ID":       "spiffe://example.org/decision",
		"ACP_AUTHORITY_TENANT":               "tenant-1",
		"ACP_AUTHORITY_LISTEN_ADDR":          "127.0.0.1:8444",
		"ACP_AUTHORITY_RELEASE_DIRECTORY":    "/tmp/release",
		"ACP_AUTHORITY_PUBLICATION_KEY":      "/tmp/key",
		"ACP_AUTHORITY_GUARD_PEER_SPIFFE_ID": "spiffe://example.org/ns/guard/sa/engageguard",
		"ACP_AUTHORITY_GUARD_LISTEN_ADDR":    "127.0.0.1:8445",
	}
	get := func(key string) string { return env[key] }
	if c, err := readConfig(get); err != nil || c.localBoundReview {
		t.Fatal("candidate enabled by default or existing configuration rejected")
	}
	env["ACP_AUTHORITY_LOCAL_BOUND_REVIEW_CANDIDATE"] = "1"
	if c, err := readConfig(get); err != nil || !c.localBoundReview {
		t.Fatal("explicit isolated candidate rejected")
	}
	// The installed preview uses exactly acp_dev. The separate restricted
	// reader is still required; never accept the owner or lookalike names.
	original := env["ACP_AUTHORITY_DATABASE_URL"]
	env["ACP_AUTHORITY_DATABASE_URL"] = "postgres://acp_authority_fixture:local@127.0.0.1:5432/acp_dev?sslmode=disable"
	if c, err := readConfig(get); err != nil || !c.localBoundReview {
		t.Fatal("installed development database rejected")
	}
	env["ACP_AUTHORITY_DATABASE_URL"] = original
	for _, tc := range []struct{ key, value string }{
		{"ACP_AUTHORITY_DATABASE_URL", "postgres://acp_authority_fixture:local@127.0.0.1:5432/acp_production?sslmode=disable"},
		{"ACP_AUTHORITY_DATABASE_URL", "postgres://acp_authority_fixture:local@127.0.0.1:5432/acp_dev_other?sslmode=disable"},
		{"ACP_AUTHORITY_DATABASE_URL", "postgres://acp_dev:local@127.0.0.1:5432/acp_dev?sslmode=disable"},
		{"ACP_AUTHORITY_DATABASE_URL", "postgres://postgres:local@127.0.0.1:5432/acp_golden_bound?sslmode=disable"},
		{"ACP_AUTHORITY_DATABASE_URL", "postgres://acp_authority_fixture:local@localhost:5432/acp_golden_bound?sslmode=disable"},
		{"ACP_AUTHORITY_DATABASE_URL", "postgres://acp_authority_fixture:local@127.0.0.1:5432/acp_golden_bound?sslmode=prefer"},
		{"ACP_AUTHORITY_LISTEN_ADDR", "0.0.0.0:8444"},
		{"ACP_AUTHORITY_GUARD_LISTEN_ADDR", "0.0.0.0:8445"},
		{"ACP_AUTHORITY_GUARD_LISTEN_ADDR", "127.0.0.1:8444"},
		{"ACP_AUTHORITY_LOCAL_BOUND_REVIEW_CANDIDATE", "true"},
		{"ACP_AUTHORITY_GUARD_PEER_SPIFFE_ID", ""},
	} {
		t.Run(tc.key+tc.value, func(t *testing.T) {
			old := env[tc.key]
			env[tc.key] = tc.value
			defer func() { env[tc.key] = old }()
			if _, err := readConfig(get); err == nil {
				t.Fatal("candidate accepted non-isolated or unsafe configuration")
			}
		})
	}
}
