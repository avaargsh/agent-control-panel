package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const (
	testReviewerURI = "spiffe://review.example/reviewer/alice"
	testGuardURI    = "spiffe://review.example/ns/guard/sa/approval"
	testOperation   = "operation-123"
)

func approvalReceiptForTest(status string, revoked bool, rev uint64) string {
	// Past expiry is allowed: the result is historical, not authorization.
	r := approvalStatusReceipt{OperationID: testOperation, ApprovalID: "approval-123", Status: status, Revision: rev, Revoked: &revoked, ExpiresAt: "2020-01-01T00:00:00Z"}
	raw, _ := json.Marshal(r)
	return string(raw)
}

func approvalTLSFixture(t *testing.T, handler http.Handler, serverURI, clientURI string) (args []string, keyPath string) {
	t.Helper()
	now := time.Now()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	root := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "review test CA"},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign}
	rootDER, err := x509.CreateCertificate(rand.Reader, root, root, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	root, err = x509.ParseCertificate(rootDER)
	if err != nil {
		t.Fatal(err)
	}
	issue := func(serial int64, identity string, usage x509.ExtKeyUsage) tls.Certificate {
		t.Helper()
		p, k, e := ed25519.GenerateKey(rand.Reader)
		if e != nil {
			t.Fatal(e)
		}
		u, e := url.Parse(identity)
		if e != nil {
			t.Fatal(e)
		}
		leaf := &x509.Certificate{SerialNumber: big.NewInt(serial), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
			KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{usage}, URIs: []*url.URL{u}}
		if usage == x509.ExtKeyUsageServerAuth {
			leaf.IPAddresses = []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")}
		}
		der, e := x509.CreateCertificate(rand.Reader, leaf, root, p, key)
		if e != nil {
			t.Fatal(e)
		}
		return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k}
	}
	serverCert := issue(2, serverURI, x509.ExtKeyUsageServerAuth)
	clientCert := issue(3, clientURI, x509.ExtKeyUsageClientAuth)
	pool := x509.NewCertPool()
	pool.AddCert(root)
	srv := httptest.NewUnstartedServer(handler)
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{serverCert}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	dir := t.TempDir()
	write := func(name, label string, data []byte) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: label, Bytes: data}), 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	caPath := write("ca.pem", "CERTIFICATE", rootDER)
	certPath := write("client.pem", "CERTIFICATE", clientCert.Certificate[0])
	keyDER, err := x509.MarshalPKCS8PrivateKey(clientCert.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	keyPath = write("key.pem", "PRIVATE KEY", keyDER)
	return []string{"approval-status", "--operation-id", testOperation, "--url", srv.URL + approvalStatusPath,
		"--ca-file", caPath, "--cert-file", certPath, "--key-file", keyPath, "--reviewer-spiffe", testReviewerURI, "--server-spiffe", testGuardURI}, keyPath
}

func writeApprovalTestResponse(w http.ResponseWriter, body string) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = io.WriteString(w, body)
}

func TestApprovalStatusCLIRecoversReadOnly(t *testing.T) {
	var calls atomic.Int32
	states := []string{approvalReceiptForTest("PENDING", false, 1), approvalReceiptForTest("APPROVED", false, 2), approvalReceiptForTest("APPROVED", true, 3)}
	args, _ := approvalTLSFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := int(calls.Add(1))
		raw, err := io.ReadAll(r.Body)
		if err != nil || r.Method != http.MethodPost || r.URL.Path != approvalStatusPath || string(raw) != `{"operation_id":"operation-123"}` ||
			r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" || r.TLS == nil || len(r.TLS.PeerCertificates) != 1 ||
			r.TLS.PeerCertificates[0].URIs[0].String() != testReviewerURI {
			t.Error("query crossed reviewer boundary")
		}
		if n > len(states) {
			t.Error("unexpected request")
			http.Error(w, "unexpected", 500)
			return
		}
		writeApprovalTestResponse(w, states[n-1])
	}), testGuardURI, testReviewerURI)
	for _, want := range states {
		var out, errOut bytes.Buffer
		if err := run(args, strings.NewReader(""), &out, &errOut); err != nil || strings.TrimSpace(out.String()) != want {
			t.Fatalf("approval recovery failed: %v %s", err, out.String())
		}
	}
	if calls.Load() != 3 {
		t.Fatalf("unexpected request count %d", calls.Load())
	}
}

func TestApprovalStatusCLIFailsClosed(t *testing.T) {
	valid := approvalReceiptForTest("PENDING", false, 1)
	for _, tc := range []struct {
		name, body string
		status     int
		header     string
	}{
		{"wrong operation", strings.Replace(valid, testOperation, "another-op", 1), 200, ""},
		{"missing operation", strings.Replace(valid, `"operation_id":"operation-123",`, "", 1), 200, ""},
		{"duplicate", strings.Replace(valid, `"status":"PENDING"`, `"status":"APPROVED","status":"PENDING"`, 1), 200, ""},
		{"case-folded", strings.Replace(valid, `"status"`, `"Status"`, 1), 200, ""},
		{"missing revoked", strings.Replace(valid, `,"revoked":false`, "", 1), 200, ""},
		{"unknown status", strings.Replace(valid, "PENDING", "RUNNING", 1), 200, ""},
		{"wrong revision", strings.Replace(valid, `"revision":1`, `"revision":3`, 1), 200, ""},
		{"unknown field", strings.TrimSuffix(valid, "}") + `,"permit":"secret"}`, 200, ""},
		{"oversized", strings.Repeat("x", 4097), 200, ""},
		{"not found", "private upstream detail", 404, ""},
		{"denied", "private upstream detail", 403, ""},
		{"unavailable", "private upstream detail", 503, ""},
		{"redirect", "private upstream detail", 307, ""},
		{"cacheable", valid, 200, "cache"},
		{"compressed", valid, 200, "compression"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			args, _ := approvalTLSFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				w.Header().Set("Content-Type", "application/json")
				w.Header().Set("Cache-Control", "no-store")
				switch tc.header {
				case "cache":
					w.Header().Set("Cache-Control", "public")
				case "compression":
					w.Header().Set("Content-Encoding", "gzip")
				}
				if tc.status == 307 {
					w.Header().Set("Location", "/internal/v1/approvals:decide")
				}
				w.WriteHeader(tc.status)
				_, _ = io.WriteString(w, tc.body)
			}), testGuardURI, testReviewerURI)
			var out, diagnostics bytes.Buffer
			err := run(args, strings.NewReader(""), &out, &diagnostics)
			if err == nil || !strings.Contains(err.Error(), "UNKNOWN/HOLD") || strings.Contains(err.Error(), "private upstream detail") || out.Len() != 0 || calls.Load() != 1 {
				t.Fatalf("untrusted receipt accepted: err=%v out=%q calls=%d", err, out.String(), calls.Load())
			}
		})
	}
}

func TestApprovalStatusCLIRejectsUnsafeCredentialOrServer(t *testing.T) {
	for _, tc := range []struct {
		name, server, client string
		unsafe               bool
	}{
		{"wrong server URI", "spiffe://review.example/ns/guard/sa/other", testReviewerURI, false},
		{"wrong reviewer", testGuardURI, "spiffe://review.example/reviewer/bob", false},
		{"workload credential", testGuardURI, "spiffe://review.example/ns/acp/sa/runtime", false},
		{"world-readable key", testGuardURI, testReviewerURI, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			args, key := approvalTLSFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				writeApprovalTestResponse(w, approvalReceiptForTest("PENDING", false, 1))
			}), tc.server, tc.client)
			if tc.unsafe {
				if err := os.Chmod(key, 0644); err != nil {
					t.Fatal(err)
				}
			}
			var out, diagnostics bytes.Buffer
			if err := run(args, strings.NewReader(""), &out, &diagnostics); err == nil || out.Len() != 0 || calls.Load() != 0 {
				t.Fatalf("unsafe credential reached handler: %v calls=%d", err, calls.Load())
			}
		})
	}
	// Reject remote or alternate-route URLs before opening credentials.
	for _, address := range []string{"https://example.com:443" + approvalStatusPath, "http://127.0.0.1:443" + approvalStatusPath, "https://127.0.0.1:443/internal/v1/approvals:decide", "https://127.0.0.1:443" + approvalStatusPath + "?x=1"} {
		var out, diagnostics bytes.Buffer
		err := run([]string{"approval-status", "--operation-id", testOperation, "--url", address, "--ca-file", "missing", "--cert-file", "missing", "--key-file", "missing", "--reviewer-spiffe", testReviewerURI, "--server-spiffe", testGuardURI}, strings.NewReader(""), &out, &diagnostics)
		if err == nil || !strings.Contains(err.Error(), approvalStatusPath) || out.Len() != 0 {
			t.Fatalf("bad URL did not fail before credentials: %v", err)
		}
	}
}
