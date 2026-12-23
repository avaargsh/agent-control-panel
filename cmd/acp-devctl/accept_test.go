package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestAcceptanceConfigurationIsOptInAndLoopbackOnly(t *testing.T) {
	env := map[string]string{
		"ACP_DEV_ACCEPT_ENABLE": "true",
		"ACP_DEV_PG_ADDRESS":    "127.0.0.1:5432", "ACP_DEV_PG_PASSWORD_FILE": "/tmp/password",
		"ACP_DEV_OAUTH_ISSUER":   "https://127.0.0.1:8443/realms/test",
		"ACP_DEV_OAUTH_ENDPOINT": "https://127.0.0.1:8443/realms/test/introspect",
		"ACP_DEV_OAUTH_AUDIENCE": "acp", "ACP_DEV_OAUTH_CLIENT_ID": "acp",
		"ACP_DEV_OAUTH_CLIENT_SECRET_FILE": "/tmp/secret", "ACP_DEV_OAUTH_CA_FILE": "/tmp/ca",
		"ACP_DEV_RUNTIME_ORIGIN":    "https://127.0.0.1:12345",
		"ACP_DEV_RUNTIME_SPIFFE_ID": "spiffe://test/runtime",
		"ACP_DEV_RUNTIME_CA_FILE":   "/tmp/ca", "ACP_DEV_RUNTIME_CLIENT_CERT_FILE": "/tmp/cert",
		"ACP_DEV_RUNTIME_CLIENT_KEY_FILE": "/tmp/key",
	}
	get := func(k string) string { return env[k] }
	if _, err := acceptConfiguration(get); err != nil {
		t.Fatal(err)
	}
	for _, tc := range [][2]string{
		{"ACP_DEV_ACCEPT_ENABLE", ""}, {"ACP_DEV_PG_ADDRESS", "db.example:5432"},
		{"ACP_DEV_PG_ADDRESS", "localhost:5432"}, {"ACP_DEV_PG_ADDRESS", "127.0.0.1:0"},
		{"ACP_DEV_OAUTH_ISSUER", "https://identity.example:443"},
		{"ACP_DEV_OAUTH_ENDPOINT", "https://127.0.0.1:8444/introspect"},
		{"ACP_DEV_RUNTIME_ORIGIN", "https://example.org:443"},
		{"ACP_DEV_RUNTIME_ORIGIN", "https://127.0.0.1:12345/path"},
		{"ACP_DEV_RUNTIME_CLIENT_KEY_FILE", ""},
	} {
		before := env[tc[0]]
		env[tc[0]] = tc[1]
		if _, err := acceptConfiguration(get); err == nil {
			t.Fatalf("unsafe configuration accepted: %s", tc[0])
		}
		env[tc[0]] = before
	}
}

func TestAcceptanceCredentialFileIsBoundedPrivateAndNotSymlink(t *testing.T) {
	p := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(p, []byte("secret\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if got, err := acceptSecret(p); err != nil || got != "secret" {
		t.Fatalf("valid protected credential: %v", err)
	}
	if err := os.Chmod(p, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := acceptSecret(p); err == nil {
		t.Fatal("public credential accepted")
	}
	if err := os.Chmod(p, 0600); err != nil {
		t.Fatal(err)
	}
	link := p + "-link"
	if err := os.Symlink(p, link); err != nil {
		t.Fatal(err)
	}
	if _, err := acceptSecret(link); err == nil {
		t.Fatal("symlink credential accepted")
	}
	if _, err := readAcceptFile(p, true, 2); err == nil {
		t.Fatal("oversized data accepted")
	}
}
