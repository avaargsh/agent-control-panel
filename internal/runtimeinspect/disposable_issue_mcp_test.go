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
		if calls.Load() != 2 {
			t.Fatal("expected exactly two Worker authority observations")
		}
		path := authorityhttp.PathPrefix + ref.RunIntentID + "?" + url.Values{"run_id": {ref.RunID}, "request_digest": {ref.RequestDigest}}.Encode()
		res, err := client.Get(server.URL + path)
		if err != nil {
			t.Fatal("MCP authority denial transport unavailable")
		}
		defer res.Body.Close()
		if res.StatusCode != http.StatusForbidden || calls.Load() != 3 {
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
	var attempt, turn string
	if err := pool.QueryRow(ctx, `SELECT attempt_id::text,turn_id::text FROM runtime_coding_checkpoints
		WHERE tenant_id=$1 AND run_id=$2::uuid AND run_intent_id=$3::uuid AND request_digest=$4`, ref.TenantID, ref.RunID, ref.RunIntentID, ref.RequestDigest).Scan(&attempt, &turn); err != nil {
		t.Fatal("MCP checkpoint readback unavailable")
	}
	binding := fmt.Sprintf("run_id=%s attempt_id=%s turn_id=%s issue_digest=%s", ref.RunID, attempt, turn, source.Digest)
	if bytes.Count(output, []byte("RUNTIME_ISSUE_MCP_RECEIPT_PASS: "+binding)) != 1 || bytes.Count(output, []byte("RUNTIME_ISSUE_MCP_RECEIPT_PASS:")) != 1 {
		t.Fatal("MCP Temporal receipt differs from the admitted source or recovered checkpoint")
	}
	return binding
}
