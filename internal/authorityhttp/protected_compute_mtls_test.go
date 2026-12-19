package authorityhttp

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// Invoked from the existing non-skipped PG16 catalog integration test.
// Actual TLS handshake and catalog read; no Guard process or Permit issuance.
func testProtectedComputeObservationMTLS(t *testing.T, pool *pgxpool.Pool, p *Publisher, expected protectedComputeObservation, setEnabled func(bool)) {
	t.Helper()
	h, err := newGuardProtectedComputeObservationCandidate(pool, p, protectedTestPeer, expected.Authority.TenantID)
	if err != nil {
		t.Fatal(err)
	}
	serverCert, clientCert, roots := testProtectedTLS(t, protectedTestPeer)
	server := httptest.NewUnstartedServer(h)
	server.TLS = &tls.Config{
		MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert,
		ClientCAs: roots, Certificates: []tls.Certificate{serverCert},
	}
	server.StartTLS()
	defer server.Close()
	transport := &http.Transport{TLSClientConfig: &tls.Config{
		MinVersion: tls.VersionTLS13, RootCAs: roots, Certificates: []tls.Certificate{clientCert},
	}}
	defer transport.CloseIdleConnections()
	client := &http.Client{Timeout: 6 * time.Second, Transport: transport}
	q := protectedComputeObservationRequest{SchemaVersion: protectedComputeObservationSchema, Selector: expected.Selector}
	raw, err := json.Marshal(q)
	if err != nil {
		t.Fatal(err)
	}
	send := func(body []byte, want int) []byte {
		t.Helper()
		req, err := http.NewRequest(http.MethodPost, server.URL+protectedComputeObservationPath, bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Forwarded-Client-Cert", "spiffe://attacker/forged")
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		wire, err := io.ReadAll(io.LimitReader(resp.Body, 8192))
		if err != nil || resp.StatusCode != want || resp.Header.Get("Cache-Control") != "no-store" {
			t.Fatalf("observation response: status=%d want=%d err=%v", resp.StatusCode, want, err)
		}
		return wire
	}
	wire := send(raw, http.StatusOK)
	var receipt protectedComputeObservationReceipt
	dec := json.NewDecoder(bytes.NewReader(wire))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&receipt); err != nil ||
		receipt.SchemaVersion != protectedComputeObservationSchema || receipt.Status != "OBSERVED" ||
		receipt.TenantID != expected.Authority.TenantID || receipt.ProjectID != expected.Authority.ProjectID ||
		receipt.Selector != expected.Selector || receipt.ConfigDigest != expected.Authority.ConfigDigest ||
		receipt.ContractSHA256 != expected.ContractSHA256 || !receipt.ReleaseValidUntil.Equal(expected.ReleaseValidUntil) {
		t.Fatalf("unbound observation receipt: %v", err)
	}
	for _, body := range [][]byte{
		[]byte(strings.Replace(string(raw), `"run_id"`, `"RUN_ID"`, 1)),
		[]byte(strings.TrimSuffix(string(raw), "}") + `,"tenant_id":"foreign"}`),
		[]byte(strings.TrimSuffix(string(raw), "}") + `,"schema_version":"` + protectedComputeObservationSchema + `"}`),
	} {
		send(body, http.StatusBadRequest)
	}
	// A SandboxClaim is a different authority domain even if its ID is
	// byte-identical to a Run ID. Neither a logical lease intent nor caller
	// metadata proves the actual provider claim belongs to that Run.
	for _, tc := range []struct {
		name, resource string
	}{
		{"claim_equal_run_id", "sandbox-provider/sandbox-claim/" + q.Selector.RunID},
		{"claim_other_id", "sandbox-provider/sandbox-claim/other"},
		{"lease_intent_alias", "sandbox-provider/lease-intent/" + q.Selector.RunID},
	} {
		unproven := q
		unproven.Selector.ResourceRef = tc.resource
		body, err := json.Marshal(unproven)
		if err != nil {
			t.Fatal(err)
		}
		wire := send(body, http.StatusBadRequest)
		var denied map[string]string
		if err := json.Unmarshal(wire, &denied); err != nil || len(denied) != 1 || denied["error"] != "INVALID_REQUEST" {
			t.Fatalf("unproven owner %s returned an unexpected receipt: %v", tc.name, err)
		}
	}
	send(raw, http.StatusOK)
	t.Log("ACP_PROTECTED_COMPUTE_UNPROVEN_OWNER_DENIED cases=3 direct_run=observed production=false permit=false")
	changed := q
	changed.Selector.SubjectID = "other"
	changedRaw, err := json.Marshal(changed)
	if err != nil {
		t.Fatal(err)
	}
	send(changedRaw, http.StatusForbidden)
	setEnabled(false)
	defer setEnabled(true)
	send(raw, http.StatusForbidden)
	setEnabled(true)
	send(raw, http.StatusOK)

	noCertTransport := &http.Transport{TLSClientConfig: &tls.Config{
		MinVersion: tls.VersionTLS13, RootCAs: roots,
	}}
	defer noCertTransport.CloseIdleConnections()
	noCert := &http.Client{Timeout: 4 * time.Second, Transport: noCertTransport}
	req, err := http.NewRequest(http.MethodPost, server.URL+protectedComputeObservationPath, bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Forwarded-Client-Cert", protectedTestPeer)
	if resp, err := noCert.Do(req); err == nil {
		resp.Body.Close()
		t.Fatal("forwarded header bypassed client authentication")
	}
	t.Log("ACP_PROTECTED_COMPUTE_MTLS_PG_OBSERVATION_PASS tls13=true pg=true revoked=denied header_identity=denied production=false permit=false guard_process=false")
	if binary := os.Getenv("ACP_GUARD_COMPUTE_TEST_BIN"); binary != "" {
		testExternalGuardComputeObservation(t, binary, server.URL, clientCert, expected, setEnabled)
	}
}

// The opt-in test runner is an independently compiled Guard test binary from
// an exact source pin. The test fixture owns its temporary certificate keys;
// neither production credentials nor a Permit are passed to the subprocess.
func testExternalGuardComputeObservation(t *testing.T, binary, origin string, credential tls.Certificate, expected protectedComputeObservation, setEnabled func(bool)) {
	t.Helper()
	if !filepath.IsAbs(binary) || len(credential.Certificate) != 2 {
		t.Fatal("external Guard test requires an absolute binary path and disposable two-certificate chain")
	}
	dir := t.TempDir()
	write := func(name string, raw []byte) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, raw, 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	root := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: credential.Certificate[1]})
	leaf := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: credential.Certificate[0]})
	private, err := x509.MarshalPKCS8PrivateKey(credential.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	rootPath := write("root.pem", root)
	certPath := write("client.pem", append(leaf, root...))
	keyPath := write("client-key.pem", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: private}))
	receipt := protectedComputeObservationReceipt{
		SchemaVersion:     protectedComputeObservationSchema,
		Status:            "OBSERVED",
		TenantID:          expected.Authority.TenantID,
		ProjectID:         expected.Authority.ProjectID,
		Selector:          expected.Selector,
		ConfigDigest:      expected.Authority.ConfigDigest,
		ContractSHA256:    expected.ContractSHA256,
		ReleaseValidUntil: expected.ReleaseValidUntil,
	}
	raw, err := json.Marshal(receipt)
	if err != nil {
		t.Fatal(err)
	}
	expectedPath := write("expected.json", raw)
	run := func(phase, peer, want string) {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, binary, "-test.run=^TestExternalACPProtectedComputeCandidateObservation$", "-test.v", "-test.count=1")
		cmd.Env = []string{
			"GUARD_COMPUTE_OBSERVATION_ORIGIN=" + origin,
			"GUARD_COMPUTE_OBSERVATION_PEER=" + peer,
			"GUARD_COMPUTE_OBSERVATION_ROOTS=" + rootPath,
			"GUARD_COMPUTE_OBSERVATION_CERT=" + certPath,
			"GUARD_COMPUTE_OBSERVATION_KEY=" + keyPath,
			"GUARD_COMPUTE_OBSERVATION_EXPECTED=" + expectedPath,
			"GUARD_COMPUTE_OBSERVATION_PHASE=" + phase,
			"GUARD_COMPUTE_OBSERVATION_RESULT=" + want,
		}
		output, err := cmd.CombinedOutput()
		if err != nil || !strings.Contains(string(output), "--- PASS: TestExternalACPProtectedComputeCandidateObservation (") ||
			!strings.Contains(string(output), "GUARD_ACP_COMPUTE_OBSERVATION_PASS phase="+phase+" result="+want) ||
			strings.Contains(string(output), "--- SKIP:") {
			t.Fatalf("independent Guard observation %s: %v\n%s", phase, err, output)
		}
	}
	run("observed", protectedTestServerPeer, "observed")
	setEnabled(false)
	defer setEnabled(true)
	run("revoked", protectedTestServerPeer, "denied")
	setEnabled(true)
	run("restored", protectedTestServerPeer, "observed")
	run("wrong_peer", "spiffe://example.org/ns/acp/sa/other", "unavailable")
	t.Log("ACP_GUARD_PROTECTED_COMPUTE_EXTERNAL_CANDIDATE_PASS phases=4 pg=real mtls=real production=false permit=false")
}
