package runtimeinspect

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/avaargsh/agent-control-panel/internal/admission"
	"github.com/avaargsh/agent-control-panel/internal/runintent"
	runpg "github.com/avaargsh/agent-control-panel/internal/runintent/postgres"
	"github.com/jackc/pgx/v5/pgxpool"
)

func installedGoldenRequired(t *testing.T, name string) string {
	t.Helper()
	if s := os.Getenv(name); s != "" {
		return s
	}
	t.Fatalf("missing isolated installed consumer configuration %s", name)
	return ""
}

type installedGoldenOperator struct {
	ctx                context.Context
	t                  *testing.T
	bin, manifest, dir string
	env                map[string]string
}

func newInstalledGoldenOperator(t *testing.T, ctx context.Context, intent runintent.Intent, origin, caFile, acpCertFile, acpKeyFile string) *installedGoldenOperator {
	t.Helper()
	required := func(name string) string { return installedGoldenRequired(t, name) }
	acpURL, e := url.Parse(required("ACP_DATABASE_URL"))
	if e != nil || acpURL.Hostname() != "127.0.0.1" || acpURL.Path != "/acp_dev" {
		t.Fatal("requires dedicated acp_dev")
	}
	bin := required("ACP_INSTALLED_DEVCTL")
	if !filepath.IsAbs(bin) {
		t.Fatal("requires installed command absolute path")
	}
	priv := t.TempDir()
	write := func(name, data string) string {
		t.Helper()
		p := filepath.Join(priv, name)
		if e := os.WriteFile(p, []byte(data), 0600); e != nil {
			t.Fatal("private fixture write failed")
		}
		return p
	}
	manifestRaw, e := json.Marshal(map[string]any{"tenant_id": intent.TenantID, "project_id": intent.ProjectID, "agent_id": intent.AgentID,
		"release_id": intent.ReleaseID, "session_id": intent.SessionID, "idempotency_key": intent.IdempotencyKey,
		"input": map[string]string{"objective": "sre_incident_triage", "service": "payments", "signal": "latency"}})
	if e != nil {
		t.Fatal(e)
	}
	manifest := write("sre.json", string(manifestRaw))
	secret := write("oauth-secret", required("ACP_REAL_IDP_SECRET"))
	issuer := required("ACP_REAL_IDP_ISSUER")
	pw := required("ACP_INSTALLED_ACP_PASSWORD_FILE")
	env := map[string]string{"ACP_DEV_ACCEPT_ENABLE": "true", "ACP_DEV_PG_ADDRESS": acpURL.Host, "ACP_DEV_PG_PASSWORD_FILE": pw,
		"ACP_DEV_OAUTH_ISSUER": issuer, "ACP_DEV_OAUTH_ENDPOINT": issuer + "/protocol/openid-connect/token/introspect",
		"ACP_DEV_OAUTH_AUDIENCE": "acp-control-plane", "ACP_DEV_OAUTH_CLIENT_ID": "acp-control-plane",
		"ACP_DEV_OAUTH_CLIENT_SECRET_FILE": secret, "ACP_DEV_OAUTH_CA_FILE": required("ACP_REAL_IDP_CA"),
		"ACP_DEV_RUNTIME_ORIGIN": origin, "ACP_DEV_RUNTIME_SPIFFE_ID": "spiffe://example.org/runtime",
		"ACP_DEV_RUNTIME_CA_FILE": caFile, "ACP_DEV_RUNTIME_CLIENT_CERT_FILE": acpCertFile, "ACP_DEV_RUNTIME_CLIENT_KEY_FILE": acpKeyFile}
	return &installedGoldenOperator{ctx: ctx, t: t, bin: bin, manifest: manifest, dir: priv, env: env}
}
func (p *installedGoldenOperator) invoke(op, token string) ([]byte, error) {
	p.t.Helper()
	bearer := filepath.Join(p.dir, "bearer")
	if e := os.WriteFile(bearer, []byte(token), 0600); e != nil {
		p.t.Fatal("private bearer file unavailable")
	}
	defer os.Remove(bearer)
	c := exec.CommandContext(p.ctx, p.bin, op, p.manifest, bearer)
	c.Env = goldenPathChildEnvironment()
	for k, v := range p.env {
		c.Env = append(c.Env, k+"="+v)
	}
	return c.Output()
}
func installedGoldenCLI(t *testing.T, ctx context.Context, intent runintent.Intent, origin, caFile, acpCertFile, acpKeyFile string) func(string, string) ([]byte, error) {
	return newInstalledGoldenOperator(t, ctx, intent, origin, caFile, acpCertFile, acpKeyFile).invoke
}
func (p *installedGoldenOperator) modelMCPReadback(token string, intent runintent.Intent, want KnownReadResult) {
	p.t.Helper()
	python := os.Getenv("ACP_SRE_MODEL_READBACK_PYTHON")
	if python == "" {
		return
	}
	required := func(name string) string { return installedGoldenRequired(p.t, name) }
	script, gateway, llama, weights := required("ACP_SRE_MODEL_READBACK_SCRIPT"), required("ACP_SRE_MODEL_GATEWAY"), required("ACP_SRE_MODEL_LLAMA_SERVER"), required("ACP_SRE_MODEL_WEIGHTS")
	for _, path := range []string{python, script, gateway, llama, weights} {
		if !filepath.IsAbs(path) {
			p.t.Fatal("absolute verified local model assets required")
		}
	}
	bearer := filepath.Join(p.dir, "model-bearer")
	if e := os.WriteFile(bearer, []byte(token), 0600); e != nil {
		p.t.Fatal(e)
	}
	defer os.Remove(bearer)
	receipt := filepath.Join(p.dir, "local-model-readback.json")
	config := map[string]any{"schema": "acp.sre-result-model-readback.v1", "cli": p.bin, "manifest": p.manifest, "bearer_file": bearer, "environment": p.env,
		"expected": map[string]string{"run_intent_id": intent.ID, "run_id": intent.RunID, "operation_id": want.OperationID, "evidence_digest": want.EvidenceDigest}, "receipt": receipt}
	raw, e := json.Marshal(config)
	if e != nil {
		p.t.Fatal(e)
	}
	path := filepath.Join(p.dir, "model-config.json")
	if e = os.WriteFile(path, raw, 0600); e != nil {
		p.t.Fatal(e)
	}
	cmd := exec.CommandContext(p.ctx, python, "-B", script, "--gateway", gateway, "--llama-server", llama, "--weights", weights, "--sre-readback-config", path)
	cmd.Env = goldenPathChildEnvironment()
	out, e := cmd.CombinedOutput()
	if e != nil || !bytes.Contains(out, []byte("ACP_SRE_REAL_MODEL_MCP_READBACK_PASS run="+intent.RunID)) ||
		!bytes.Contains(out, []byte("ACP_SRE_GATEWAY_MODEL_USAGE_PASS")) {
		p.t.Fatalf("local model/MCP readback failed: %v %s", e, out)
	}
	var audit struct {
		Fact struct {
			RunID          string `json:"run_id"`
			EvidenceDigest string `json:"evidence_digest"`
			Value          string `json:"value"`
		} `json:"fact"`
		ModelIsAuthority bool `json:"model_is_authority"`
		MCPCalls         int  `json:"mcp_calls"`
		CompletionTokens int  `json:"completion_tokens"`
	}
	raw, e = os.ReadFile(receipt)
	if e != nil || json.Unmarshal(raw, &audit) != nil || audit.Fact.RunID != intent.RunID || audit.Fact.EvidenceDigest != want.EvidenceDigest || audit.Fact.Value != want.Value ||
		audit.ModelIsAuthority || audit.MCPCalls != 1 || audit.CompletionTokens < 1 || audit.CompletionTokens > 24 {
		p.t.Fatal("model readback receipt not bound to actual fact")
	}
	p.t.Logf("actual installed model/MCP readback evidence: %s", out)
}

func admitInstalledGolden(t *testing.T, ctx context.Context, pool *pgxpool.Pool, repo *runpg.Repository,
	target runintent.Intent, input []byte, origin, caFile, acpCertFile, acpKeyFile string) runintent.Intent {
	t.Helper()
	_, token := provisionLiveIssuerCatalog(t, ctx, pool, target)
	call := installedGoldenCLI(t, ctx, target, origin, caFile, acpCertFile, acpKeyFile)
	first, e := call("admit-sre", token)
	var receipt struct {
		ID     string `json:"run_intent_id"`
		Status string `json:"status"`
	}
	if e != nil || json.Unmarshal(first, &receipt) != nil || receipt.ID == "" || receipt.Status != "PENDING" {
		t.Fatal("actual installed admission failed")
	}
	intent, e := repo.Get(ctx, target.TenantID, receipt.ID)
	if e != nil || intent.Status != runintent.Pending || intent.PrincipalID != target.PrincipalID ||
		intent.PrincipalSnapshot.SubjectID != target.PrincipalSnapshot.SubjectID || intent.PrincipalSnapshot.ActorID != intent.PrincipalSnapshot.SubjectID {
		t.Fatal("installed admission provenance mismatch")
	}
	raw, e := repo.GetExecutionInput(ctx, intent.TenantID, intent.ID)
	if e != nil || !bytes.Equal(raw, input) {
		t.Fatal("installed admission input mismatch")
	}
	replayed, e := call("admit-sre", token)
	if e != nil || !bytes.Equal(first, replayed) {
		t.Fatal("installed admission replay changed identity")
	}
	if _, e := pool.Exec(ctx, "UPDATE admission_memberships SET role='VIEWER' WHERE tenant_id=$1", intent.TenantID); e != nil {
		t.Fatal(e)
	}
	denied, e := call("admit-sre", token)
	if e == nil || len(denied) != 0 {
		t.Fatal("revoked installed admission replay disclosed state")
	}
	if _, e := pool.Exec(ctx, "UPDATE admission_memberships SET role='RUNNER' WHERE tenant_id=$1", intent.TenantID); e != nil {
		t.Fatal(e)
	}
	t.Logf("ACP_INSTALLED_GOLDEN_ADMISSION_PASS run_intent=%s exact_input=true replay=true revoked=denied", intent.ID)
	return intent
}

// This optional consumer uses the exact installed ACP and Runtime commands,
// against the SAME databases and live Temporal execution as Golden Path.
// All setup is isolated test-only; no fixture fact is inserted.
func verifyInstalledGoldenStatus(t *testing.T, ctx context.Context, pool, runtimePool *pgxpool.Pool,
	intent runintent.Intent, syncDir, certFile, keyFile, caFile, acpCertFile, acpKeyFile string, exited <-chan struct{}) {
	t.Helper()
	required := func(name string) string { return installedGoldenRequired(t, name) }
	rtURL, err := url.Parse(required("ACP_RUNTIME_DATABASE_URL"))
	if err != nil || rtURL.Hostname() != "127.0.0.1" || rtURL.Path != "/runtime_dev" {
		t.Fatal("requires dedicated runtime_dev")
	}
	api := required("ACP_INSTALLED_RUNTIME_API")
	if !filepath.IsAbs(api) {
		t.Fatal("requires absolute installed Runtime command")
	}

	waitFile := func(path string) string {
		t.Helper()
		for deadline := time.Now().Add(4 * time.Minute); time.Now().Before(deadline) && ctx.Err() == nil; {
			raw, e := os.ReadFile(path)
			if e == nil && len(raw) != 0 {
				return string(raw)
			}
			if e != nil && !os.IsNotExist(e) {
				t.Fatal("installed consumer marker unavailable")
			}
			select {
			case <-exited:
				t.Fatal("Runtime driver exited before installed consumer marker")
			case <-time.After(100 * time.Millisecond):
			}
		}
		t.Fatal("missing installed consumer marker")
		return ""
	}
	temporal := waitFile(filepath.Join(syncDir, "temporal-address"))
	host, _, e := net.SplitHostPort(temporal)
	if e != nil || host != "127.0.0.1" {
		t.Fatal("invalid live Temporal endpoint")
	}
	var owner bool
	if e := pool.QueryRow(ctx, `SELECT pg_get_userbyid(relowner)='acp_dev' FROM pg_class WHERE oid='public.run_intents'::regclass`).Scan(&owner); e != nil || !owner {
		t.Fatal("installed ACP owner profile missing")
	}
	if e := runtimePool.QueryRow(ctx, `SELECT pg_get_userbyid(relowner)='runtime_dev' FROM pg_class WHERE oid='public.runs'::regclass`).Scan(&owner); e != nil || !owner {
		t.Fatal("installed Runtime owner profile missing")
	}

	var want KnownReadResult
	if e := runtimePool.QueryRow(ctx, `SELECT operation_id::text,guard_attempt_id::text,evidence_digest,fact->>'value',(fact->>'observed_at')::timestamptz
		FROM runtime_known_read_results WHERE tenant_id=$1 AND run_id=$2::uuid`, intent.TenantID, intent.RunID).Scan(
		&want.OperationID, &want.AttemptID, &want.EvidenceDigest, &want.Value, &want.ObservedAt); e != nil || want.EvidenceDigest == "" {
		t.Fatal("actual terminal fact missing")
	}
	if want.Value == "" {
		t.Fatal("missing actual provider value")
	}
	priv := t.TempDir()
	rtPWraw, e := os.ReadFile(required("ACP_INSTALLED_RUNTIME_PASSWORD_FILE"))
	if e != nil {
		t.Fatal("isolated runtime password unavailable")
	}
	rtURL.User = url.UserPassword("runtime_dev", strings.TrimSpace(string(rtPWraw)))
	rtURL.RawQuery = "sslmode=disable"
	listener, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	addr := listener.Addr().String()
	_ = listener.Close()
	// Real installed Runtime service, restricted identity and DB; the exact
	// originating Temporal process stays alive until the consumer returns.
	cmd := exec.CommandContext(ctx, api)
	cmd.Env = append(goldenPathChildEnvironment(), "RUNTIME_DATABASE_URL="+rtURL.String(), "RUNTIME_TLS_CERT="+certFile,
		"RUNTIME_TLS_KEY="+keyFile, "RUNTIME_CLIENT_CA="+caFile, "RUNTIME_ACP_SPIFFE_ID=spiffe://example.org/acp",
		"RUNTIME_ACP_LISTEN_ADDR="+addr, "RUNTIME_DEV_REFERENCE_ENABLE=true", "RUNTIME_DEV_REFERENCE_TENANT="+intent.TenantID,
		"TEMPORAL_ADDRESS="+temporal)
	log, e := os.Create(filepath.Join(priv, "installed-runtime.log"))
	if e != nil {
		t.Fatal(e)
	}
	defer log.Close()
	cmd.Stdout, cmd.Stderr = log, log
	if e := cmd.Start(); e != nil {
		t.Fatal("actual installed Runtime launch failed")
	}
	defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()
	operator := newInstalledGoldenOperator(t, ctx, intent, "https://"+addr, caFile, acpCertFile, acpKeyFile)
	call := operator.invoke
	scope := admission.RunIntentCreateScope + " " + GoalDispatchScope + " " + SREStartScope
	_, token, _ := mintLiveIssuerBearerScope(t, ctx, scope)
	var result struct {
		RunIntentID     string           `json:"run_intent_id"`
		RunID           string           `json:"run_id"`
		WorkflowID      string           `json:"workflow_id"`
		RunStatus       string           `json:"run_status"`
		KnownReadResult *KnownReadResult `json:"known_read_result"`
	}
	var output []byte
	for deadline := time.Now().Add(18 * time.Second); time.Now().Before(deadline); {
		output, e = call("status-sre", token)
		if e == nil {
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	if e != nil {
		raw, _ := os.ReadFile(log.Name())
		t.Fatalf("installed status failed: %v Runtime log %s", e, raw)
	}
	if json.Unmarshal(output, &result) != nil || result.RunIntentID != intent.ID || result.RunID != intent.RunID || result.WorkflowID != intent.WorkflowID ||
		result.RunStatus != "SUCCEEDED" || result.KnownReadResult == nil || result.KnownReadResult.OperationID != want.OperationID ||
		result.KnownReadResult.AttemptID != want.AttemptID || result.KnownReadResult.EvidenceDigest != want.EvidenceDigest ||
		result.KnownReadResult.Value != want.Value || !result.KnownReadResult.ObservedAt.Equal(want.ObservedAt) {
		t.Fatal("installed CLI did not expose same genuine terminal fact")
	}
	// Same canonical run can be inspected, never restarted. Revocation
	// blocks disclosure even if the fact remains durably present.
	acceptReplay, e := call("accept-sre", token)
	if e != nil || !bytes.Contains(acceptReplay, []byte(intent.RunID)) {
		t.Fatal("installed acceptance replay did not recover same Run")
	}
	replay, e := call("start-sre", token)
	var started struct {
		RunID       string `json:"run_id"`
		WorkflowID  string `json:"workflow_id"`
		ExecutionID string `json:"execution_id"`
	}
	var execution string
	if err := runtimePool.QueryRow(ctx, "SELECT execution_id::text FROM runtime_decision_checkpoints WHERE run_id=$1::uuid", intent.RunID).Scan(&execution); err != nil {
		t.Fatal(err)
	}
	if e != nil || json.Unmarshal(replay, &started) != nil || started.RunID != intent.RunID || started.WorkflowID != intent.WorkflowID || started.ExecutionID != execution {
		t.Fatal("installed start replay did not recover exact execution")
	}
	if os.Getenv("ACP_SRE_MODEL_READBACK_PYTHON") != "" {
		_, modelToken, _ := mintLiveIssuerBearerScope(t, ctx, scope)
		operator.modelMCPReadback(modelToken, intent, want)
		_, token, _ = mintLiveIssuerBearerScope(t, ctx, scope)
	}
	if _, e := pool.Exec(ctx, "UPDATE admission_memberships SET enabled=false WHERE tenant_id=$1 AND client_id='acp-ci-runner'", intent.TenantID); e != nil {
		t.Fatal(e)
	}
	denied, e := call("status-sre", token)
	if e == nil || len(denied) != 0 {
		t.Fatal("revoked CLI disclosed result")
	}
	if _, e := pool.Exec(ctx, "UPDATE admission_memberships SET enabled=true WHERE tenant_id=$1 AND client_id='acp-ci-runner'", intent.TenantID); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(filepath.Join(syncDir, "cli-status-verified"), []byte(intent.RunID), 0600); e != nil {
		t.Fatal(e)
	}
	t.Logf("ACP_INSTALLED_GOLDEN_RESULT_PASS run=%s operation=%s evidence=%s value=%s same_temporal=true revoked_status=denied", intent.RunID, want.OperationID, want.EvidenceDigest, want.Value)
}
