package authorityhttp

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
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
}
