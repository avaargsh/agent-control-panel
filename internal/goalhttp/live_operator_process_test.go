package goalhttp

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/avaargsh/agent-control-panel/internal/issuegoal"
	runpg "github.com/avaargsh/agent-control-panel/internal/runintent/postgres"
	"github.com/jackc/pgx/v5/pgxpool"
)

// This helper intentionally runs two separate release binaries rather than
// invoking the HTTP handler/CLI inside the test runner. All authorities are
// disposable except the read-only public GitHub source.
type liveGoalProcessInput struct {
	DSN             string
	Schema          string
	Issuer          string
	IssuerCA        string
	ResourceSecret  string
	Bearer          string
	RefreshBearer   func() string
	GitHubReadToken string
	Manifest        issuegoal.Manifest
	Prepared        []byte
	RequestDigest   string
	Pool            *pgxpool.Pool
}

// Observe process completion without consuming the only Wait result. Both the
// readiness loop and teardown may observe an early exit. Only one goroutine
// calls Wait; closing done publishes err to every observer.
type goalProcessExit struct {
	done chan struct{}
	err  error
}

func watchGoalProcess(command *exec.Cmd) *goalProcessExit {
	exit := &goalProcessExit{done: make(chan struct{})}
	go func() {
		exit.err = command.Wait()
		close(exit.done)
	}()
	return exit
}

func (exit *goalProcessExit) shutdown(command *exec.Cmd, timeout time.Duration) error {
	select {
	case <-exit.done:
		return exit.err
	default:
	}
	_ = command.Process.Signal(syscall.SIGTERM)
	select {
	case <-exit.done:
		return exit.err
	case <-time.After(timeout):
	}
	_ = command.Process.Kill()
	select {
	case <-exit.done:
		return errors.New("Goal API process did not terminate within shutdown window")
	case <-time.After(timeout):
		return errors.New("Goal API process was not reaped after forced termination")
	}
}

func TestGoalProcessEarlyExitRemainsObservableDuringCleanup(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, "/bin/sh", "-c", "exit 23")
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	exit := watchGoalProcess(command)
	select {
	case <-exit.done:
	case <-ctx.Done():
		t.Fatal("test subprocess did not exit")
	}
	// Readiness consumes no unique event; cleanup can still reap the same
	// already-exited process instead of waiting forever on an empty channel.
	var early *exec.ExitError
	if !errors.As(exit.err, &early) || early.ExitCode() != 23 {
		t.Fatalf("unexpected early exit: %v", exit.err)
	}
	var cleaned *exec.ExitError
	if err := exit.shutdown(command, time.Second); !errors.As(err, &cleaned) || cleaned.ExitCode() != 23 {
		t.Fatalf("cleanup lost the original process exit: %v", err)
	}
}

func runLiveGoalProcessCLI(t *testing.T, ctx context.Context, in liveGoalProcessInput) {
	t.Helper()
	if os.Getenv("GITHUB_ACTIONS") != "true" || os.Getenv("ACP_REAL_GOAL_E2E") != "1" {
		t.Fatal("operator process acceptance requires the disposable GitHub CI live-provider job")
	}
	apiBin, cliBin := os.Getenv("ACP_REAL_GOAL_API_BIN"), os.Getenv("ACP_REAL_GOAL_CLI_BIN")
	if !filepath.IsAbs(apiBin) || !filepath.IsAbs(cliBin) || apiBin == cliBin {
		t.Fatal("operator acceptance requires distinct absolute Goal API and CLI binary paths")
	}
	for _, path := range []string{apiBin, cliBin} {
		if info, err := os.Lstat(path); err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0111 == 0 {
			t.Fatal("operator acceptance binary unavailable or not executable")
		}
	}
	workspace := t.TempDir()
	write := func(name string, data []byte, mode os.FileMode) string {
		t.Helper()
		path := filepath.Join(workspace, name)
		if err := os.WriteFile(path, data, mode); err != nil {
			t.Fatalf("could not prepare disposable operator input %s: %v", name, err)
		}
		return path
	}
	// Self-signed, ephemeral, serverAuth-only TLS identity with the *numeric*
	// listener SAN. Both binaries must verify this certificate normally.
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(9801),
		Subject:               pkix.Name{CommonName: "disposable ACP Goal API"},
		NotBefore:             now.Add(-time.Minute),
		NotAfter:              now.Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IsCA:                  true,
		BasicConstraintsValid: true,
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &privateKey.PublicKey, privateKey)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(privateKey)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	certFile := write("goal-server.pem", certPEM, 0600)
	keyFile := write("goal-server.key", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0600)
	CAFile := write("goal-server-ca.pem", certPEM, 0600)
	bearer := in.Bearer
	tokenFile := write("goal-token", []byte(bearer+"\n"), 0600)
	holdDir := filepath.Join(workspace, "hold")
	if err := os.Mkdir(holdDir, 0700); err != nil {
		t.Fatal("could not create private operator HOLD directory")
	}
	holdFile := filepath.Join(holdDir, "attempt.json")
	githubReadFile := write("github-read-token", []byte(in.GitHubReadToken+"\n"), 0600)
	secretFile := write("introspection-secret", []byte(in.ResourceSecret+"\n"), 0600)
	proposalFile := write("prepared-goal.json", in.Prepared, 0600)

	// Each live test already migrated and owns exactly this disposable schema.
	// The service process must connect to the same authority, not public.
	parsed, err := url.Parse(in.DSN)
	if err != nil {
		t.Fatal("disposable PostgreSQL DSN invalid")
	}
	query := parsed.Query()
	query.Set("search_path", in.Schema)
	parsed.RawQuery = query.Encode()
	processDSN := parsed.String()
	pgConfig, err := pgxpool.ParseConfig(processDSN)
	if err != nil || pgConfig.ConnConfig.RuntimeParams["search_path"] != in.Schema {
		t.Fatal("cannot bind independent Goal API process to the test PostgreSQL schema")
	}
	dsnFile := write("postgres-dsn", []byte(processDSN+"\n"), 0600)

	reserved, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := reserved.Addr().String()
	if err := reserved.Close(); err != nil {
		t.Fatal(err)
	}
	baseURL := "https://" + address
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(certPEM) {
		t.Fatal("disposable Goal API TLS CA unusable")
	}

	// Installed executables must work away from the source checkout and
	// receive only their explicit configuration, never the runner's
	// database DSN, CI credentials, proxy settings or inherited ACP flags.
	var command *exec.Cmd
	var processExit *goalProcessExit
	defer func() {
		if command != nil && processExit != nil {
			if err := processExit.shutdown(command, 5*time.Second); err != nil && ctx.Err() == nil {
				t.Errorf("Goal API process did not shut down cleanly: %v", err)
			}
		}
	}()
	startAPI := func() {
		t.Helper()
		command = exec.CommandContext(ctx, apiBin)
		command.Dir = t.TempDir()
		var apiStdout, apiStderr bytes.Buffer
		command.Stdout = &apiStdout
		command.Stderr = &apiStderr
		command.Env = []string{
			"ACP_GOAL_ENV=test",
			"ACP_GOAL_ALLOW_UNPROTECTED_TEST_BRANCH=true",
			"ACP_GOAL_GITHUB_READ_TOKEN_FILE=" + githubReadFile,
			"ACP_GOAL_LISTEN_ADDR=" + address,
			"ACP_GOAL_TLS_CERT_FILE=" + certFile,
			"ACP_GOAL_TLS_KEY_FILE=" + keyFile,
			"ACP_GOAL_PG_DSN_FILE=" + dsnFile,
			"ACP_GOAL_OAUTH_CA_FILE=" + in.IssuerCA,
			"ACP_GOAL_OAUTH_ENDPOINT=" + in.Issuer + "/protocol/openid-connect/token/introspect",
			"ACP_GOAL_OAUTH_ISSUER=" + in.Issuer,
			"ACP_GOAL_OAUTH_AUDIENCE=acp-control-plane",
			"ACP_GOAL_OAUTH_CLIENT_ID=acp-control-plane",
			"ACP_GOAL_OAUTH_CLIENT_SECRET_FILE=" + secretFile,
			"ACP_GOAL_TENANT_ID=" + in.Manifest.Target.TenantID,
			"ACP_GOAL_PROJECT_ID=" + in.Manifest.Target.ProjectID,
			"ACP_GOAL_AGENT_ID=" + in.Manifest.Target.AgentID,
			"ACP_GOAL_RELEASE_ID=" + in.Manifest.Target.ReleaseID,
			"ACP_GOAL_SESSION_ID=" + in.Manifest.Target.SessionID,
			"ACP_GOAL_GITHUB_REPOSITORY=avaargsh/agent-control-panel",
			"ACP_GOAL_TARGET_BRANCH=" + in.Manifest.TargetBranch,
			"ACP_GOAL_RULES_DIGEST=" + in.Manifest.AcceptanceRulesDigest,
			"ACP_GOAL_MAX_TOKENS=" + strconv.FormatInt(in.Manifest.Budget.MaxTokens, 10),
			"ACP_GOAL_MAX_RUNTIME_SECONDS=" + strconv.FormatInt(in.Manifest.Budget.MaxRuntimeSeconds, 10),
			"ACP_GOAL_MAX_SANDBOX_SECONDS=" + strconv.FormatInt(in.Manifest.Budget.MaxSandboxSeconds, 10),
		}
		if err := command.Start(); err != nil {
			t.Fatalf("Goal API subprocess did not start: %v", err)
		}
		processExit = watchGoalProcess(command)
		readyDeadline := time.NewTimer(10 * time.Second)
		defer readyDeadline.Stop()
		poll := time.NewTicker(100 * time.Millisecond)
		defer poll.Stop()
		ready := false
		for !ready {
			conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 300 * time.Millisecond},
				"tcp", address, &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots})
			if err == nil {
				_ = conn.Close()
				ready = true
				break
			}
			select {
			case <-processExit.done:
				t.Fatalf("Goal API binary failed readiness before any request: %v", processExit.err)
			case <-readyDeadline.C:
				t.Fatal("Goal API binary never passed authenticated loopback TLS readiness")
			case <-ctx.Done():
				t.Fatal("Goal API acceptance context expired before readiness")
			case <-poll.C:
			}
		}
	}
	startAPI()
	// The CLI is an *independent process* with no direct access to the test
	// pool or IdP internals, and must bind the reply to the prepared digest.
	runCLI := func(action, endpoint string, extra ...string) (map[string]any, error, string) {
		t.Helper()
		cliCtx, cancel := context.WithTimeout(ctx, 45*time.Second)
		defer cancel()
		args := []string{action, "--file", proposalFile, "--url", endpoint,
			"--token-file", tokenFile, "--ca-file", CAFile}
		cli := exec.CommandContext(cliCtx, cliBin, append(args, extra...)...)
		cli.Dir = t.TempDir()
		cli.Env = []string{}
		var output, diagnostics bytes.Buffer
		cli.Stdout, cli.Stderr = &output, &diagnostics
		err := cli.Run()
		if strings.Contains(output.String(), bearer) || strings.Contains(diagnostics.String(), bearer) ||
			strings.Contains(output.String(), in.Bearer) || strings.Contains(diagnostics.String(), in.Bearer) ||
			strings.Contains(output.String(), in.GitHubReadToken) || strings.Contains(diagnostics.String(), in.GitHubReadToken) {
			t.Fatal("operator CLI leaked disposable OAuth bearer")
		}
		if err != nil {
			return nil, err, output.String()
		}
		var receipt map[string]any
		if json.Unmarshal(output.Bytes(), &receipt) != nil {
			t.Fatal("operator CLI returned a malformed JSON acceptance receipt")
		}
		return receipt, nil, output.String()
	}
	first, err, _ := runCLI("submit", baseURL+SubmitPath, "--hold-record", holdFile)
	if err != nil || first["schema"] != AcceptanceVersion ||
		first["status"] != "PENDING" || first["created"] != true ||
		first["request_digest"] != in.RequestDigest {
		t.Fatalf("independent Goal API process + CLI did not create verified admission (CLI exit=%v)", err)
	}
	intentID, ok := first["run_intent_id"].(string)
	if !ok || intentID == "" {
		t.Fatal("independent CLI acceptance missing RunIntent ID")
	}
	var intents, outbox int64
	counts := func(want int64) {
		t.Helper()
		if err := in.Pool.QueryRow(ctx,
			"SELECT (SELECT count(*) FROM run_intents), (SELECT count(*) FROM outbox_events)").Scan(&intents, &outbox); err != nil {
			t.Fatal(err)
		}
		if intents != want || outbox != want {
			t.Fatalf("independent Goal API violated RunIntent/Outbox cardinality: got %d/%d want %d/%d", intents, outbox, want, want)
		}
	}
	counts(1)
	_, _, exactInput, err := issuegoal.DecodePrepared(in.Prepared)
	if err != nil {
		t.Fatal(err)
	}
	stored, err := runpg.New(in.Pool).GetExecutionInput(ctx, in.Manifest.Target.TenantID, intentID)
	if err != nil || !bytes.Equal(stored, exactInput) {
		t.Fatal("independent Goal API process did not durably store the exact authorized execution input")
	}
	// The original CLI-created local marker must remain conservative and
	// private even after a successful submit. It is not execution evidence.
	holdInfo, err := os.Lstat(holdFile)
	if err != nil || !holdInfo.Mode().IsRegular() || holdInfo.Mode().Perm() != 0600 ||
		holdInfo.Size() == 0 || holdInfo.Size() > 4096 {
		t.Fatal("installed CLI did not persist a private bounded HOLD record")
	}
	held, err := os.ReadFile(holdFile)
	if err != nil {
		t.Fatal("original HOLD record could not be read")
	}
	var marker struct {
		Schema         string           `json:"schema"`
		Disposition    string           `json:"disposition"`
		Target         issuegoal.Target `json:"target"`
		IdempotencyKey string           `json:"idempotency_key"`
		RequestDigest  string           `json:"request_digest"`
	}
	if json.Unmarshal(held, &marker) != nil || marker.Schema != "acp.goal-submit-hold/v1" ||
		marker.Disposition != "UNKNOWN/HOLD" || marker.Target != in.Manifest.Target ||
		marker.IdempotencyKey != in.Manifest.IdempotencyKey || marker.RequestDigest != in.RequestDigest ||
		bytes.Contains(held, []byte(in.Bearer)) || bytes.Contains(held, []byte(in.GitHubReadToken)) {
		t.Fatal("installed CLI HOLD marker did not bind the original attempt without credentials")
	}

	// Kill the actual installed API after PostgreSQL committed the first
	// admission. Reuse its exact config, schema, TLS identity and listener;
	// never resubmit to reconstruct an admission. Assert the OS wait status.
	if err := command.Process.Kill(); err != nil {
		t.Fatalf("could not inject installed Goal API SIGKILL: %v", err)
	}
	select {
	case <-processExit.done:
	case <-time.After(5 * time.Second):
		t.Fatal("SIGKILLed Goal API did not exit within the fault window")
	}
	var killed *exec.ExitError
	if !errors.As(processExit.err, &killed) {
		t.Fatal("Goal API did not terminate by the injected signal")
	}
	status, ok := killed.Sys().(syscall.WaitStatus)
	if !ok || !status.Signaled() || status.Signal() != syscall.SIGKILL {
		t.Fatal("Goal API process exit did not confirm SIGKILL")
	}
	command, processExit = nil, nil
	startAPI()
	if in.RefreshBearer == nil {
		t.Fatal("post-restart reconciliation requires fresh Keycloak identity")
	}
	bearer = in.RefreshBearer()
	if bearer == "" || bearer == in.Bearer {
		t.Fatal("post-restart reconciliation did not obtain a fresh Keycloak bearer")
	}
	if err := os.WriteFile(tokenFile, []byte(bearer+"\n"), 0600); err != nil {
		t.Fatal("could not update the private bearer file")
	}
	readback, err, _ := runCLI("status", baseURL+StatusPath, "--hold-record", holdFile)
	if err != nil || len(readback) != 4 || readback["schema"] != StatusVersion ||
		readback["run_intent_id"] != intentID || readback["request_digest"] != in.RequestDigest ||
		readback["status"] != "PENDING" {
		t.Fatalf("installed CLI did not reconcile the original RunIntent after SIGKILL (CLI exit=%v)", err)
	}
	counts(1)
	stored, err = runpg.New(in.Pool).GetExecutionInput(ctx, in.Manifest.Target.TenantID, intentID)
	if err != nil || !bytes.Equal(stored, exactInput) {
		t.Fatal("original durable execution input changed after API restart")
	}

	// A real external *role revocation* must deny an explicit replay before
	// reaching GitHub and must never produce a second durable effect.
	if _, err := in.Pool.Exec(ctx, "UPDATE admission_memberships SET role='VIEWER' WHERE tenant_id=$1 AND project_id=$2",
		in.Manifest.Target.TenantID, in.Manifest.Target.ProjectID); err != nil {
		t.Fatal(err)
	}
	denied, deniedErr, deniedOut := runCLI("submit", baseURL+SubmitPath)
	if deniedErr == nil || denied != nil || deniedOut != "" {
		t.Fatal("independent GoalSubmit CLI bypassed live database role revocation")
	}
	denied, deniedErr, deniedOut = runCLI("status", baseURL+StatusPath, "--hold-record", holdFile)
	if deniedErr == nil || denied != nil || deniedOut != "" {
		t.Fatal("installed CLI status bypassed live database role revocation")
	}
	// Independently distinguish an actual authorization denial from a
	// broken transport or expired token hidden behind the CLI's HOLD error.
	statusRequest, err := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+StatusPath, bytes.NewReader(in.Prepared))
	if err != nil {
		t.Fatal("could not construct independent status request")
	}
	statusRequest.Header.Set("Content-Type", "application/json")
	statusRequest.Header.Set("Authorization", "Bearer "+bearer)
	transport := &http.Transport{DisableKeepAlives: true,
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots}}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 5 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	response, err := client.Do(statusRequest)
	if err != nil {
		t.Fatal("revoked status did not reach the replacement Goal API")
	}
	defer response.Body.Close()
	var denial struct {
		Schema string `json:"schema"`
		Error  string `json:"error"`
	}
	if response.StatusCode != http.StatusNotFound || response.Header.Get("Cache-Control") != "no-store" ||
		json.NewDecoder(io.LimitReader(response.Body, 4096)).Decode(&denial) != nil ||
		denial.Schema != "acp.issue-goal-error/v1" || denial.Error != "not_found_or_denied" {
		t.Fatalf("replacement Goal API did not return the expected ambiguous authorization denial (HTTP %d)", response.StatusCode)
	}
	counts(1)
	finalHold, err := os.ReadFile(holdFile)
	finalInfo, statErr := os.Lstat(holdFile)
	if err != nil || statErr != nil || !os.SameFile(holdInfo, finalInfo) ||
		finalInfo.Mode().Perm() != 0600 || !bytes.Equal(held, finalHold) {
		t.Fatal("reconciliation changed or replaced the original private HOLD marker")
	}
	t.Logf("ACP_GOAL_INSTALLED_RECOVERY_BINDING: run_intent_id=%s status=PENDING", intentID)
	t.Log("ACP_GOAL_INSTALLED_RECOVERY_PASS: same RunIntent after SIGKILL; HOLD preserved; submit/status revoked (HTTP 404); one outbox; no dispatch")
	t.Logf("independent ACP Goal API and CLI, pinned HTTPS cert, disposable Keycloak, live public GitHub Issue and PostgreSQL: PASS (RunIntent and Outbox only, no dispatch)")
}
