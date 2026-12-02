package runtimeinspect

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/avaargsh/agent-control-panel/internal/issuegoal"
	"github.com/avaargsh/agent-control-panel/internal/runintent"
	"github.com/jackc/pgx/v5"
)

// This lane uses the exact release programs, not an owner-backed handler.
// The database was checked empty before migrating; the runner destroys the
// entire disposable cluster (including this randomly named login) afterward.
func disposableGoalRoleDSN(t *testing.T, ctx context.Context, adminDSN, acl string) string {
	t.Helper()
	cfg, err := pgx.ParseConfig(adminDSN)
	parsed, parseErr := url.Parse(adminDSN)
	if err != nil || parseErr != nil || cfg.Host != "127.0.0.1" || cfg.Database != "acp72_disposable" || cfg.TLSConfig != nil || parsed.User == nil {
		t.Fatal("installed Goal requires the disposable owner database")
	}
	var nonce [16]byte
	var secret [32]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		t.Fatal(err)
	}
	if _, err := rand.Read(secret[:]); err != nil {
		t.Fatal(err)
	}
	role, password := fmt.Sprintf("acp_goal_%x", nonce), fmt.Sprintf("%x", secret)
	cmd := exec.CommandContext(ctx, "psql", "-XqAt", "-h", cfg.Host, "-p", strconv.Itoa(int(cfg.Port)),
		"-U", cfg.User, "-d", cfg.Database, "-v", "ON_ERROR_STOP=1",
		"-v", "goal_schema=public", "-v", "goal_role="+role, "-f", acl)
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "PGSSLMODE=disable",
		"PGPASSWORD=" + cfg.Password, "ACP_PREVIEW_DB_ROLE_PASSWORD=" + password}
	if err := cmd.Run(); err != nil {
		t.Fatal("installed Goal could not provision restricted role")
	}
	parsed.User = url.UserPassword(role, password)
	q := parsed.Query()
	q.Set("search_path", "public")
	parsed.RawQuery = q.Encode()
	dsn := parsed.String()
	conn, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal("installed Goal could not connect as restricted role")
	}
	defer conn.Close(ctx)
	var restricted bool
	if err := conn.QueryRow(ctx, `SELECT NOT rolsuper AND NOT rolcreatedb AND NOT rolcreaterole
		AND NOT rolbypassrls AND NOT rolreplication AND NOT rolinherit
		AND NOT EXISTS (SELECT 1 FROM pg_auth_members WHERE member=pg_roles.oid)
		AND NOT has_schema_privilege(current_user, current_schema(), 'CREATE')
		AND row_security_active('admission_memberships') AND row_security_active('run_intents')
		AND row_security_active('outbox_events')
		AND NOT has_table_privilege(current_user, 'run_intents', 'UPDATE')
		AND NOT has_table_privilege(current_user, 'outbox_events', 'SELECT,UPDATE,DELETE')
		FROM pg_roles WHERE rolname=current_user`).Scan(&restricted); err != nil || !restricted {
		t.Fatal("installed Goal role exceeds admission authority")
	}
	return dsn
}

type issueGoalReceipt struct {
	Schema  string           `json:"schema"`
	ID      string           `json:"run_intent_id"`
	Digest  string           `json:"request_digest"`
	Status  runintent.Status `json:"status"`
	Created bool             `json:"created"`
}

type disposableGoalProcess struct {
	url     string
	client  *http.Client
	cli     func(action, path string, extra ...string) issueGoalReceipt
	refresh func()
	hold    string
}

// testing.TempDir creates its numbered subdirectory with 0777 masked
// by the ambient umask. Explicit owner-only mode is required by the shipped
// CLI's HOLD precondition and also protects all local fixture credentials.
func privateDisposableGoalWorkspace(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal("installed Goal could not secure the fixture workspace")
	}
	return dir
}

func TestDisposableGoalWorkspacePrivate(t *testing.T) {
	dir := privateDisposableGoalWorkspace(t)
	info, err := os.Stat(dir)
	if err != nil || !info.IsDir() || info.Mode().Perm() != 0700 {
		t.Fatal("installed Goal HOLD directory must be owner-private")
	}
}

// Return a bounded diagnostic category only, never arbitrary child stderr.
func installedGoalCLIFailure(action, diagnostic string) string {
	line := strings.TrimSpace(diagnostic)
	if line == "acp-goal: hold record requires an existing private directory" {
		return "HOLD_DIRECTORY"
	}
	if line == "acp-goal: GoalSubmit transport failed; outcome unknown, inspect ACP before retrying" {
		return "SUBMIT_TRANSPORT"
	}
	if action == "submit" {
		for code := 400; code < 600; code++ {
			if line == fmt.Sprintf("acp-goal: GoalSubmit not accepted (HTTP %d); inspect ACP before retrying", code) ||
				line == fmt.Sprintf("acp-goal: GoalSubmit returned HTTP %d; outcome unknown, inspect ACP before retrying", code) {
				return fmt.Sprintf("SUBMIT_HTTP_%d", code)
			}
		}
	}
	switch action {
	case "prepare":
		return "PREPARE"
	case "submit":
		return "SUBMIT"
	case "status":
		return "STATUS"
	default:
		return "UNKNOWN"
	}
}

func TestInstalledGoalCLIFailureBounded(t *testing.T) {
	for _, tc := range []struct{ action, diagnostic, want string }{
		{"submit", "acp-goal: hold record requires an existing private directory", "HOLD_DIRECTORY"},
		{"submit", "acp-goal: GoalSubmit not accepted (HTTP 403); inspect ACP before retrying", "SUBMIT_HTTP_403"},
		{"submit", "acp-goal: GoalSubmit returned HTTP 503; outcome unknown, inspect ACP before retrying", "SUBMIT_HTTP_503"},
		{"submit", "acp-goal: GoalSubmit not accepted (HTTP 403); inspect ACP before retrying\nprivate-data", "SUBMIT"},
		{"status", "private-data", "STATUS"},
		{"unknown", "private-data", "UNKNOWN"},
	} {
		if got := installedGoalCLIFailure(tc.action, tc.diagnostic); got != tc.want {
			t.Fatalf("unexpected category %q, want %q", got, tc.want)
		}
	}
}

func startDisposableGoalProcess(t *testing.T, ctx context.Context, manifest issuegoal.Manifest, raw, prepared []byte, token string) *disposableGoalProcess {
	t.Helper()
	api, cli, acl := os.Getenv("ACP_DISPOSABLE_ISSUE_GOAL_API_BIN"), os.Getenv("ACP_DISPOSABLE_ISSUE_GOAL_CLI_BIN"), os.Getenv("ACP_DISPOSABLE_ISSUE_GOAL_ROLE_SQL")
	if api == cli {
		t.Fatal("installed Goal requires distinct API and CLI executables")
	}
	for _, path := range []string{api, cli, acl} {
		info, err := os.Lstat(path)
		if !filepath.IsAbs(path) || err != nil || !info.Mode().IsRegular() || (path != acl && info.Mode().Perm()&0111 == 0) {
			t.Fatal("installed Goal requires exact absolute executable and ACL fixture paths")
		}
	}
	dsn := disposableGoalRoleDSN(t, ctx, os.Getenv("ACP_DATABASE_URL"), acl)
	dir := privateDisposableGoalWorkspace(t)
	write := func(name string, data []byte) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal("installed Goal could not write private fixture file")
		}
		return path
	}
	roots, server, _ := testSPIFFECertificates(t)
	certPath, keyPath := filepath.Join(dir, "server.pem"), filepath.Join(dir, "server.key")
	writeProcessCertificate(t, certPath, keyPath, server)
	caPath := write("ca.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate[1]}))
	tokenPath := write("token", []byte(token+"\n"))
	manifestPath := write("manifest.json", raw)
	runCLI := func(args ...string) []byte {
		t.Helper()
		command := exec.CommandContext(ctx, cli, args...)
		command.Dir, command.Env = dir, []string{}
		var out, diagnostics bytes.Buffer
		command.Stdout, command.Stderr = &out, &diagnostics
		err := command.Run()
		if bytes.Contains(out.Bytes(), []byte(token)) || bytes.Contains(diagnostics.Bytes(), []byte(token)) {
			t.Fatal("installed Goal CLI leaked bearer")
		}
		if err != nil {
			t.Fatalf("installed Goal CLI failed: %s", installedGoalCLIFailure(args[0], diagnostics.String()))
		}
		return out.Bytes()
	}
	actual := runCLI("prepare", "--file", manifestPath)
	if !bytes.Equal(bytes.TrimSpace(actual), prepared) {
		t.Fatal("installed Goal CLI prepared different execution identity")
	}
	proposalPath := write("proposal.json", actual)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := listener.Addr().String()
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}
	issuer := os.Getenv("ACP_REAL_IDP_ISSUER")
	command := exec.CommandContext(ctx, api)
	command.Dir = dir
	command.Env = []string{
		"ACP_GOAL_ENV=test", "ACP_GOAL_ALLOW_UNPROTECTED_TEST_BRANCH=true",
		"ACP_GOAL_LISTEN_ADDR=" + address,
		"ACP_GOAL_TLS_CERT_FILE=" + certPath, "ACP_GOAL_TLS_KEY_FILE=" + keyPath,
		"ACP_GOAL_PG_DSN_FILE=" + write("dsn", []byte(dsn+"\n")),
		"ACP_GOAL_OAUTH_CA_FILE=" + os.Getenv("ACP_REAL_IDP_CA"),
		"ACP_GOAL_OAUTH_ISSUER=" + issuer,
		"ACP_GOAL_OAUTH_ENDPOINT=" + issuer + "/protocol/openid-connect/token/introspect",
		"ACP_GOAL_OAUTH_AUDIENCE=acp-control-plane", "ACP_GOAL_OAUTH_CLIENT_ID=acp-control-plane",
		"ACP_GOAL_OAUTH_CLIENT_SECRET_FILE=" + write("issuer-secret", []byte(os.Getenv("ACP_REAL_IDP_SECRET")+"\n")),
		"ACP_GOAL_TENANT_ID=" + manifest.Target.TenantID, "ACP_GOAL_PROJECT_ID=" + manifest.Target.ProjectID,
		"ACP_GOAL_AGENT_ID=" + manifest.Target.AgentID, "ACP_GOAL_RELEASE_ID=" + manifest.Target.ReleaseID,
		"ACP_GOAL_SESSION_ID=" + manifest.Target.SessionID,
		"ACP_GOAL_GITHUB_REPOSITORY=avaargsh/tmp", "ACP_GOAL_TARGET_BRANCH=" + manifest.TargetBranch,
		"ACP_GOAL_RULES_DIGEST=" + manifest.AcceptanceRulesDigest,
		"ACP_GOAL_MAX_TOKENS=" + strconv.FormatInt(manifest.Budget.MaxTokens, 10),
		"ACP_GOAL_MAX_RUNTIME_SECONDS=" + strconv.FormatInt(manifest.Budget.MaxRuntimeSeconds, 10),
		"ACP_GOAL_MAX_SANDBOX_SECONDS=" + strconv.FormatInt(manifest.Budget.MaxSandboxSeconds, 10),
	}
	// No inherited CI credentials, owner DSN, proxy or dispatch flags.
	if err := command.Start(); err != nil {
		t.Fatal("installed Goal API did not start")
	}
	done := make(chan struct{})
	go func() { _ = command.Wait(); close(done) }()
	t.Cleanup(func() {
		_ = command.Process.Kill()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Error("installed Goal API did not terminate")
		}
	})
	deadline := time.NewTimer(10 * time.Second)
	defer deadline.Stop()
	for {
		conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 300 * time.Millisecond}, "tcp", address, &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots})
		if err == nil {
			_ = conn.Close()
			break
		}
		select {
		case <-done:
			t.Fatal("installed Goal API exited before TLS readiness")
		case <-deadline.C:
			t.Fatal("installed Goal API TLS readiness timed out")
		case <-ctx.Done():
			t.Fatal("installed Goal API context expired")
		case <-time.After(100 * time.Millisecond):
		}
	}
	transport := &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots}}
	t.Cleanup(transport.CloseIdleConnections)
	base := "https://" + address
	return &disposableGoalProcess{
		url: base, client: &http.Client{Transport: transport, Timeout: 30 * time.Second}, hold: filepath.Join(dir, "hold.json"),
		cli: func(action, path string, extra ...string) issueGoalReceipt {
			t.Helper()
			out := runCLI(append([]string{action, "--file", proposalPath, "--url", base + path, "--token-file", tokenPath, "--ca-file", caPath}, extra...)...)
			var receipt issueGoalReceipt
			if json.Unmarshal(out, &receipt) != nil {
				t.Fatal("installed Goal CLI returned malformed receipt")
			}
			return receipt
		},
		refresh: func() {
			t.Helper()
			_, fresh, _ := mintLiveIssuerBearer(t, ctx)
			token = fresh
			write("token", []byte(fresh+"\n"))
		},
	}
}
