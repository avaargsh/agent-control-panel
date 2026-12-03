package runtimeinspect

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/avaargsh/agent-control-panel/internal/authorityhttp"
	runpg "github.com/avaargsh/agent-control-panel/internal/runintent/postgres"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Independent, test-only mTLS catalog boundary. This observes current
// admission, not a Guard permit. It never exposes an owner DSN to the Worker.
func disposableIssueMCPAuthority(t *testing.T, repo *runpg.Repository, ref runpg.ExecutionAuthorityRef) ([]string, func()) {
	t.Helper()
	roots, serverCert, clientCert := testSPIFFECertificatesFor(t, "spiffe://example.org/acp-issue-tool", "spiffe://example.org/runtime-issue-tool")
	handler, err := authorityhttp.NewHandler(repo, "spiffe://example.org/runtime-issue-tool", ref.TenantID)
	if err != nil {
		t.Fatal(err)
	}
	var calls atomic.Int32
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		handler.ServeHTTP(w, r)
	}))
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{serverCert}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots}
	server.StartTLS()
	t.Cleanup(server.Close)
	dir := privateDisposableGoalWorkspace(t)
	cert, key, ca := filepath.Join(dir, "client.pem"), filepath.Join(dir, "client.key"), filepath.Join(dir, "ca.pem")
	writeProcessCertificate(t, cert, key, clientCert)
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: serverCert.Certificate[1]}), 0600); err != nil {
		t.Fatal(err)
	}
	transport := &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots, Certificates: []tls.Certificate{clientCert}}}
	t.Cleanup(transport.CloseIdleConnections)
	client := &http.Client{Timeout: 5 * time.Second, Transport: transport}
	// Invoked after the disposable owner revokes the original admission
	// membership. Neither this denial check nor the Worker invokes a tool
	// based on a revoked or unavailable catalog response.
	denied := func() {
		t.Helper()
		if calls.Load() != 3 {
			t.Fatal("expected pre-read, post-read and replacement Worker authority observations")
		}
		path := authorityhttp.PathPrefix + ref.RunIntentID + "?" + url.Values{"run_id": {ref.RunID}, "request_digest": {ref.RequestDigest}}.Encode()
		res, err := client.Get(server.URL + path)
		if err != nil {
			t.Fatal("MCP authority denial transport unavailable")
		}
		defer res.Body.Close()
		if res.StatusCode != http.StatusForbidden || calls.Load() != 4 {
			t.Fatal("MCP authority failed closed denial")
		}
	}
	return []string{
		"RUNTIME_ISSUE_MCP_URL=" + os.Getenv("ACP_DISPOSABLE_ISSUE_MCP_URL"),
		"RUNTIME_ISSUE_MCP_PYTHON=" + os.Getenv("ACP_DISPOSABLE_ISSUE_MCP_PYTHON"),
		"RUNTIME_ISSUE_MCP_SCRIPT=" + os.Getenv("ACP_DISPOSABLE_ISSUE_MCP_SCRIPT"),
		"RUNTIME_ISSUE_MCP_AUTHORITY=" + server.URL, "RUNTIME_ISSUE_MCP_CA=" + ca,
		"RUNTIME_ISSUE_MCP_CERT=" + cert, "RUNTIME_ISSUE_MCP_KEY=" + key,
	}, denied
}

func verifyIssueMCPReceipt(t *testing.T, ctx context.Context, pool *pgxpool.Pool, ref runpg.ExecutionAuthorityRef, input, output []byte) string {
	t.Helper()
	var source struct {
		Digest string `json:"issue_snapshot_digest"`
	}
	if json.Unmarshal(input, &source) != nil || source.Digest == "" {
		t.Fatal("MCP source binding unavailable")
	}
	var attempt, turn, toolExecutionID, observedDigest string
	var reservedAt, recordedAt time.Time
	var requests, receipts int
	if err := pool.QueryRow(ctx, `SELECT c.attempt_id::text,c.turn_id::text,q.tool_execution_id::text,m.issue_digest,q.reserved_at,m.recorded_at,
		(SELECT count(*) FROM runtime_coding_issue_requests),
		(SELECT count(*) FROM runtime_coding_issue_receipts)
		FROM runtime_coding_checkpoints c JOIN runtime_coding_issue_requests q USING (run_id)
		JOIN runtime_coding_issue_receipts m ON m.run_id=q.run_id AND m.issue_digest=q.issue_digest
		WHERE c.tenant_id=$1 AND c.run_id=$2::uuid AND c.run_intent_id=$3::uuid AND c.request_digest=$4`,
		ref.TenantID, ref.RunID, ref.RunIntentID, ref.RequestDigest).
		Scan(&attempt, &turn, &toolExecutionID, &observedDigest, &reservedAt, &recordedAt, &requests, &receipts); err != nil ||
		observedDigest != source.Digest || toolExecutionID == "" || reservedAt.IsZero() || recordedAt.IsZero() ||
		requests != 1 || receipts != 1 {
		t.Fatal("durable MCP receipt readback differs from admitted source")
	}
	binding := fmt.Sprintf("run_id=%s attempt_id=%s turn_id=%s issue_digest=%s tool_execution_id=%s", ref.RunID, attempt, turn, source.Digest, toolExecutionID)
	if bytes.Count(output, []byte("RUNTIME_ISSUE_MCP_RECEIPT_PASS: "+binding)) != 1 || bytes.Count(output, []byte("RUNTIME_ISSUE_MCP_RECEIPT_PASS:")) != 1 ||
		bytes.Count(output, []byte("RUNTIME_ISSUE_MCP_SIGKILL_RECOVERY_PASS: tool_execution_id="+toolExecutionID+" state=RECORDED")) != 1 ||
		bytes.Count(output, []byte("RUNTIME_ISSUE_MCP_SIGKILL_RECOVERY_PASS:")) != 1 {
		t.Fatal("MCP Temporal receipt or SIGKILL recovery differs from the durable checkpoint")
	}
	return binding
}
