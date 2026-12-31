package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	runpg "github.com/avaargsh/agent-control-panel/internal/runintent/postgres"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func completeEnv() map[string]string {
	return map[string]string{
		"ACP_GOAL_LISTEN_ADDR":              "127.0.0.1:9443",
		"ACP_GOAL_TLS_CERT_FILE":            "/tmp/acp-test-cert",
		"ACP_GOAL_TLS_KEY_FILE":             "/tmp/acp-test-key",
		"ACP_GOAL_PG_DSN_FILE":              "/tmp/acp-test-pg-dsn",
		"ACP_GOAL_OAUTH_CA_FILE":            "/tmp/acp-test-oauth-ca",
		"ACP_GOAL_OAUTH_ENDPOINT":           "https://issuer.example/introspect",
		"ACP_GOAL_OAUTH_ISSUER":             "https://issuer.example",
		"ACP_GOAL_OAUTH_AUDIENCE":           "acp-control-plane",
		"ACP_GOAL_OAUTH_CLIENT_ID":          "acp",
		"ACP_GOAL_OAUTH_CLIENT_SECRET_FILE": "/tmp/acp-test-oauth-secret",
		"ACP_GOAL_TENANT_ID":                "tenant-a",
		"ACP_GOAL_PROJECT_ID":               "project-a",
		"ACP_GOAL_AGENT_ID":                 "coding",
		"ACP_GOAL_RELEASE_ID":               "release-a",
		"ACP_GOAL_SESSION_ID":               "session-a",
		"ACP_GOAL_GITHUB_REPOSITORY":        "example/repository",
		"ACP_GOAL_TARGET_BRANCH":            "main",
		"ACP_GOAL_RULES_DIGEST":             "sha256:" + strings.Repeat("1", 64),
		"ACP_GOAL_MAX_TOKENS":               "2000",
		"ACP_GOAL_MAX_RUNTIME_SECONDS":      "1200",
		"ACP_GOAL_MAX_SANDBOX_SECONDS":      "600",
	}
}

func configuredEnv(m map[string]string) func(string) string {
	return func(key string) string { return m[key] }
}

func TestReadConfigRequiresExplicitLoopbackAndTrustedScope(t *testing.T) {
	env := completeEnv()
	if _, err := readConfig(configuredEnv(env)); err != nil {
		t.Fatalf("explicit safe configuration rejected: %v", err)
	}
	for _, tc := range []struct {
		name, key, replacement string
	}{
		{"missing certificate", "ACP_GOAL_TLS_CERT_FILE", ""},
		{"missing database secret", "ACP_GOAL_PG_DSN_FILE", ""},
		{"missing IdP trust", "ACP_GOAL_OAUTH_CA_FILE", ""},
		{"missing OAuth secret", "ACP_GOAL_OAUTH_CLIENT_SECRET_FILE", ""},
		{"missing tenant", "ACP_GOAL_TENANT_ID", ""},
		{"wildcard listener", "ACP_GOAL_LISTEN_ADDR", "0.0.0.0:9443"},
		{"external listener", "ACP_GOAL_LISTEN_ADDR", "192.0.2.1:9443"},
		{"hostname listener", "ACP_GOAL_LISTEN_ADDR", "localhost:9443"},
		{"non-TLS issuer", "ACP_GOAL_OAUTH_ISSUER", "http://issuer.example"},
		{"foreign repository", "ACP_GOAL_GITHUB_REPOSITORY", "../other"},
		{"invalid branch", "ACP_GOAL_TARGET_BRANCH", "../main"},
		{"invalid acceptance digest", "ACP_GOAL_RULES_DIGEST", "sha256:BAD"},
		{"unbounded tokens", "ACP_GOAL_MAX_TOKENS", "0"},
		{"unbounded runtime", "ACP_GOAL_MAX_RUNTIME_SECONDS", "999999999"},
		{"sandbox longer than run", "ACP_GOAL_MAX_SANDBOX_SECONDS", "9999"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bad := completeEnv()
			bad[tc.key] = tc.replacement
			if _, err := readConfig(configuredEnv(bad)); err == nil {
				t.Fatalf("unsafe %s configuration accepted", tc.name)
			}
		})
	}
}

func TestSecretFilesMustBePrivateRegularNonempty(t *testing.T) {
	directory := t.TempDir()
	secret := filepath.Join(directory, "secret")
	if err := os.WriteFile(secret, []byte("private-value\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if got, err := readSecretFile(secret); err != nil || got != "private-value" {
		t.Fatalf("private credential unexpectedly rejected: %v", err)
	}
	if err := os.Chmod(secret, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := readSecretFile(secret); err == nil {
		t.Fatal("world-readable credential accepted")
	}
	if err := os.Chmod(secret, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(secret, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := readSecretFile(secret); err == nil {
		t.Fatal("empty credential accepted")
	}
}

func TestServerFailsBeforeBindingWithMissingTLSFiles(t *testing.T) {
	c, err := readConfig(configuredEnv(completeEnv()))
	if err != nil {
		t.Fatal(err)
	}
	if err := serve(context.Background(), c); err == nil {
		t.Fatal("host started without trusted TLS key material")
	}
}

func TestUnprotectedBranchOverrideRequiresDevelopmentEnvironment(t *testing.T) {
	env := completeEnv()
	env["ACP_GOAL_ALLOW_UNPROTECTED_TEST_BRANCH"] = "true"
	if _, err := readConfig(configuredEnv(env)); err == nil {
		t.Fatal("unprotected branch override accepted outside development environment")
	}
	env["ACP_GOAL_ENV"] = "production"
	if _, err := readConfig(configuredEnv(env)); err == nil {
		t.Fatal("unprotected branch override accepted in production")
	}
	env["ACP_GOAL_ENV"] = "development"
	if cfg, err := readConfig(configuredEnv(env)); err != nil {
		t.Fatalf("explicit development override rejected: %v", err)
	} else if cfg.policy.RequireProtectedBranch {
		t.Fatal("explicit development override did not disable branch-protection requirement")
	}
}

func TestSecretFilesRejectSymbolicLinks(t *testing.T) {
	directory := t.TempDir()
	target := filepath.Join(directory, "target")
	link := filepath.Join(directory, "secret-link")
	if err := os.WriteFile(target, []byte("private-value"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if _, err := readSecretFile(link); err == nil {
		t.Fatal("symbolic link to a private credential was accepted")
	}
}

func writeTestServerKeyPair(t *testing.T, directory string, notBefore, notAfter time.Time, dnsNames []string, ips []net.IP) (string, string) {
	t.Helper()
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "ACP test server"},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     dnsNames,
		IPAddresses:  ips,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &privateKey.PublicKey, privateKey)
	if err != nil {
		t.Fatal(err)
	}
	privateDER, err := x509.MarshalPKCS8PrivateKey(privateKey)
	if err != nil {
		t.Fatal(err)
	}
	certPath := filepath.Join(directory, "server.crt")
	keyPath := filepath.Join(directory, "server.key")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privateDER}), 0600); err != nil {
		t.Fatal(err)
	}
	return certPath, keyPath
}

func TestLoadServerCertificateRequiresCurrentMatchingSAN(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	tests := []struct {
		name      string
		notBefore time.Time
		notAfter  time.Time
		dnsNames  []string
		ips       []net.IP
		wantErr   bool
	}{
		{name: "matching loopback IP", notBefore: now.Add(-time.Hour), notAfter: now.Add(time.Hour), ips: []net.IP{net.ParseIP("127.0.0.1")}},
		{name: "wrong DNS identity", notBefore: now.Add(-time.Hour), notAfter: now.Add(time.Hour), dnsNames: []string{"localhost"}, wantErr: true},
		{name: "expired", notBefore: now.Add(-2 * time.Hour), notAfter: now.Add(-time.Hour), ips: []net.IP{net.ParseIP("127.0.0.1")}, wantErr: true},
		{name: "not yet valid", notBefore: now.Add(time.Hour), notAfter: now.Add(2 * time.Hour), ips: []net.IP{net.ParseIP("127.0.0.1")}, wantErr: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			directory := t.TempDir()
			certPath, keyPath := writeTestServerKeyPair(t, directory, tc.notBefore, tc.notAfter, tc.dnsNames, tc.ips)
			certificate, err := loadServerCertificate(certPath, keyPath, "127.0.0.1", now)
			if tc.wantErr && err == nil {
				t.Fatal("invalid server certificate was accepted")
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("valid server certificate rejected: %v", err)
			}
			if !tc.wantErr && certificate.Leaf == nil {
				t.Fatal("parsed leaf certificate was not retained")
			}
		})
	}
}

func TestVerifyAuthoritySchemaRequiresLatestAdmissionMigration(t *testing.T) {
	dsn := os.Getenv("PGTEST_DSN")
	if dsn == "" {
		t.Skip("requires isolated PostgreSQL via PGTEST_DSN")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	admin, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close(context.Background())
	schema := fmt.Sprintf("test_goal_api_schema_%d", time.Now().UnixNano())
	if _, err := admin.Exec(ctx, "CREATE SCHEMA "+schema); err != nil {
		t.Fatal(err)
	}
	var receiptRole string
	defer func() {
		if _, err := admin.Exec(context.Background(), "DROP SCHEMA "+schema+" CASCADE"); err != nil {
			t.Error(err)
		}
		if receiptRole != "" {
			if _, err := admin.Exec(context.Background(), "DROP ROLE "+receiptRole); err != nil {
				t.Error(err)
			}
		}
	}()
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	cfg.ConnConfig.RuntimeParams["search_path"] = schema
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	if err := runpg.Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	if err := verifyAuthoritySchema(ctx, pool); err != nil {
		t.Fatalf("fully migrated ACP authority schema rejected: %v", err)
	}
	// Ordinary migration includes v1–16 and independent DAS v21.
	// Do not accept a v17 ledger until Goal has its own RLS cutover.
	var count, baseCount, dasCount int
	if err := pool.QueryRow(ctx, "SELECT count(*),count(*) FILTER (WHERE version BETWEEN 1 AND 16),count(*) FILTER (WHERE version=21 AND name='0021_das_entitlements.sql') FROM schema_migrations").Scan(&count, &baseCount, &dasCount); err != nil || count != 17 || baseCount != 16 || dasCount != 1 {
		t.Fatalf("ordinary migration must contain v1–16 and DAS v21: %d/%d/%d %v", count, baseCount, dasCount, err)
	}
	if _, err := pool.Exec(ctx, "INSERT INTO schema_migrations(version,name,checksum) VALUES(17,'0017_reviewer_tenant_policy_activation.sql',repeat('a',64))"); err != nil {
		t.Fatal(err)
	}
	if err := verifyAuthoritySchema(ctx, pool); err == nil {
		t.Fatal("Goal API accepted an unsupported v17 ledger")
	}
	if _, err := pool.Exec(ctx, "DELETE FROM schema_migrations WHERE version=17"); err != nil {
		t.Fatal(err)
	}
	if err := verifyAuthoritySchema(ctx, pool); err != nil {
		t.Fatalf("ordinary ledger replay after unsupported migration rejected: %v", err)
	}
	// Test the non-owner verifier independently of the producer/consumer
	// process acceptance. A role without ledger access must initially fail.
	role := fmt.Sprintf("test_goal_receipt_%d", time.Now().UnixNano())
	if _, err := admin.Exec(ctx, "CREATE ROLE "+role+" NOLOGIN NOINHERIT"); err != nil {
		t.Fatal(err)
	}
	receiptRole = role
	if _, err := pool.Exec(ctx, "GRANT USAGE ON SCHEMA "+schema+" TO "+role); err != nil {
		t.Fatal(err)
	}
	restrictedConfig := cfg.Copy()
	restrictedConfig.AfterConnect = func(ctx context.Context, conn *pgx.Conn) error {
		_, err := conn.Exec(ctx, "SET ROLE "+role)
		return err
	}
	restricted, err := pgxpool.NewWithConfig(ctx, restrictedConfig)
	if err != nil {
		t.Fatal(err)
	}
	defer restricted.Close()
	if err := verifyAuthoritySchema(ctx, restricted); err == nil {
		t.Fatal("non-owner without migration receipt was accepted")
	}
	if _, err := pool.Exec(ctx, "CREATE VIEW goal_migration_receipt AS SELECT version,name,checksum FROM schema_migrations"); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, "GRANT SELECT ON goal_migration_receipt TO "+role); err != nil {
		t.Fatal(err)
	}
	if err := verifyAuthoritySchema(ctx, restricted); err != nil {
		t.Fatalf("owner-bound migration receipt rejected: %v", err)
	}
	if err := runpg.Migrate(ctx, pool); err != nil {
		t.Fatalf("read-only receipt broke owner migration verification: %v", err)
	}
	if _, err := pool.Exec(ctx, "UPDATE schema_migrations SET checksum=repeat('0',64) WHERE version=12"); err != nil {
		t.Fatal(err)
	}
	for _, reader := range []*pgxpool.Pool{pool, restricted} {
		if err := verifyAuthoritySchema(ctx, reader); err == nil {
			t.Fatal("schema with a modified migration checksum was accepted")
		}
	}
	if _, err := pool.Exec(ctx, "DELETE FROM schema_migrations WHERE version=12"); err != nil {
		t.Fatal(err)
	}
	for _, reader := range []*pgxpool.Pool{pool, restricted} {
		if err := verifyAuthoritySchema(ctx, reader); err == nil {
			t.Fatal("schema missing admission-origin migration was accepted")
		}
	}
}

func TestGitHubBearerFileOptInOnlyForDisposableTestEnvironment(t *testing.T) {
	for _, tc := range []struct {
		name string
		env  string
		path string
		ok   bool
	}{
		{"anonymous production remains default", "production", "", true},
		{"production token file denied", "production", "/run/secrets/github", false},
		{"development token file denied", "development", "/run/secrets/github", false},
		{"test file accepted", "test", "/run/secrets/github", true},
		{"test empty file path remains anonymous", "test", "", true},
		{"test whitespace file path denied", "test", " /run/secrets/github", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := completeEnv()
			env["ACP_GOAL_ENV"] = tc.env
			env["ACP_GOAL_GITHUB_READ_TOKEN_FILE"] = tc.path
			cfg, err := readConfig(configuredEnv(env))
			if (err == nil) != tc.ok {
				t.Fatalf("test-only read-only GitHub token path policy mismatch: %v", err)
			}
			if tc.ok && cfg.githubReadTokenFile != tc.path {
				t.Fatal("configured private GitHub bearer file lost its explicit binding")
			}
		})
	}
}

func TestPostgresTLSVerifiesEveryCandidate(t *testing.T) {
	for _, tc := range []struct {
		name        string
		hosts       string
		mode        string
		wantAllowed bool
	}{
		{"local only", "127.0.0.1,::1", "disable", true},
		{"remote with hostname verification", "first.example,second.example", "verify-full", true},
		{"local primary with unverified remote fallback", "127.0.0.1,remote.example", "disable", false},
		{"remote fallback without hostname verification", "127.0.0.1,remote.example", "require", false},
		{"remote primary without hostname verification", "remote.example", "require", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			config, err := pgxpool.ParseConfig("host=" + tc.hosts + " user=acp dbname=acp sslmode=" + tc.mode)
			if err != nil {
				t.Fatal(err)
			}
			if err := verifyPostgresTLS(config); (err == nil) != tc.wantAllowed {
				t.Fatalf("verifyPostgresTLS returned %v, want allowed %v", err, tc.wantAllowed)
			}
		})
	}
}
