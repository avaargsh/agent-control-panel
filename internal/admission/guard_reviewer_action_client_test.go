package admission

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const guardActionEvidenceTestServerSPIFFE = "spiffe://guard.test/ns/guard/sa/engageguard"
const guardActionEvidenceTestClientSPIFFE = "spiffe://guard.test/ns/acp/sa/authority"

type guardActionEvidenceTestIntent struct {
	TenantID       string    `json:"tenant_id"`
	ProjectID      string    `json:"project_id"`
	PrincipalID    string    `json:"principal_id"`
	ClientID       string    `json:"client_id"`
	OperationID    string    `json:"operation_id"`
	ActionHash     string    `json:"action_hash"`
	Permission     string    `json:"permission"`
	PolicyRevision string    `json:"policy_revision"`
	Command        string    `json:"command"`
	ExpiresAt      time.Time `json:"expires_at"`
}

type guardActionEvidenceTestRequest struct {
	SchemaVersion   string                        `json:"schema_version"`
	RequestID       string                        `json:"request_id"`
	Challenge       string                        `json:"challenge"`
	IssuerPrincipal string                        `json:"issuer_principal"`
	Intent          guardActionEvidenceTestIntent `json:"intent"`
}

type guardActionEvidenceTestReceipt struct {
	Request      guardActionEvidenceTestRequest `json:"request"`
	SourceDigest string                         `json:"source_digest"`
	ExpiresAt    time.Time                      `json:"expires_at"`
	Status       string                         `json:"status"`
}

func newGuardActionEvidenceTestTLS(t *testing.T, serverURI, clientURI string) (*x509.CertPool, tls.Certificate, tls.Certificate) {
	t.Helper()
	now := time.Now()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "reviewer-action-test-ca"},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	issue := func(serial int64, commonName, identity string, server bool) tls.Certificate {
		t.Helper()
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		uri, err := url.Parse(identity)
		if err != nil {
			t.Fatal(err)
		}
		usages := []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
		if server {
			usages = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		}
		template := &x509.Certificate{
			SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: commonName},
			NotBefore: now.Add(-time.Minute), NotAfter: now.Add(30 * time.Minute),
			KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: usages,
			URIs:        []*url.URL{uri},
			IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
		}
		if server {
			template.DNSNames = []string{"localhost"}
		}
		der, err := x509.CreateCertificate(rand.Reader, template, ca, &key.PublicKey, caKey)
		if err != nil {
			t.Fatal(err)
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return tls.Certificate{Certificate: [][]byte{cert.Raw, ca.Raw}, PrivateKey: key, Leaf: cert}
	}
	return roots, issue(2, "guard", serverURI, true), issue(3, "acp", clientURI, false)
}

func newGuardActionEvidenceTestRequest() ReviewerActionEvidenceRequest {
	return ReviewerActionEvidenceRequest{
		RequestID:       "22222222-2222-4222-8222-222222222222",
		Challenge:       strings.Repeat("d", 32),
		IssuerPrincipal: "issuer-1",
		Intent: ReviewerGrantIntent{
			TenantID: "tenant-a", ProjectID: "project-a", PrincipalID: "recipient-1", ClientID: "client-a",
			OperationID: "11111111-1111-4111-8111-111111111111", ActionHash: strings.Repeat("a", 64),
			Permission: "approval.decide", PolicyRevision: "policy-v1", Command: "issue",
			ExpiresAt: time.Now().UTC().Truncate(time.Microsecond).Add(5 * time.Minute),
		},
	}
}

func TestGuardReviewerActionEvidenceClientUsesPinnedTLSAndExactReceipt(t *testing.T) {
	request := newGuardActionEvidenceTestRequest()
	roots, serverCert, clientCert := newGuardActionEvidenceTestTLS(t, guardActionEvidenceTestServerSPIFFE, guardActionEvidenceTestClientSPIFFE)
	expected := guardActionEvidenceTestRequest{
		SchemaVersion: GuardReviewerActionEvidenceSchema,
		RequestID:     request.RequestID, Challenge: request.Challenge, IssuerPrincipal: request.IssuerPrincipal,
		Intent: guardActionEvidenceTestIntent{
			TenantID: request.Intent.TenantID, ProjectID: request.Intent.ProjectID,
			PrincipalID: request.Intent.PrincipalID, ClientID: request.Intent.ClientID,
			OperationID: request.Intent.OperationID, ActionHash: request.Intent.ActionHash,
			Permission: request.Intent.Permission, PolicyRevision: request.Intent.PolicyRevision,
			Command: request.Intent.Command, ExpiresAt: request.Intent.ExpiresAt,
		},
	}
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != GuardReviewerActionEvidencePath || r.Method != http.MethodPost {
			t.Errorf("unexpected authority request: %s %s", r.Method, r.URL.String())
		}
		var got guardActionEvidenceTestRequest
		if err := json.NewDecoder(r.Body).Decode(&got); err != nil || got != expected {
			t.Errorf("request binding mismatch: %+v err=%v", got, err)
		}
		w.Header().Set("Content-Type", "application/json")
		raw, err := json.Marshal(guardActionEvidenceTestReceipt{
			Request: expected, SourceDigest: strings.Repeat("b", 64),
			ExpiresAt: time.Now().UTC().Add(time.Minute), Status: "VERIFIED",
		})
		if err != nil {
			t.Errorf("marshal receipt: %v", err)
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		_, _ = w.Write(raw)
	}))
	server.TLS = &tls.Config{
		MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{serverCert},
		ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots,
	}
	server.StartTLS()
	defer server.Close()

	client, err := NewGuardReviewerActionEvidenceClient(server.URL, guardActionEvidenceTestServerSPIFFE, guardActionEvidenceTestClientSPIFFE, "tenant-a", roots, clientCert)
	if err != nil {
		t.Fatal(err)
	}
	defer client.CloseIdleConnections()
	receipt, err := client.ResolveReviewerActionEvidence(context.Background(), nil, request)
	if err != nil {
		t.Fatal(err)
	}
	if receipt.Request != request || receipt.SourceDigest != strings.Repeat("b", 64) || !receipt.ExpiresAt.After(time.Now()) {
		t.Fatalf("client returned unbound evidence receipt: %+v", receipt)
	}
}

func TestGuardReviewerActionEvidenceClientRejectsWrongServerIdentityAndReceiptDrift(t *testing.T) {
	request := newGuardActionEvidenceTestRequest()
	for _, tc := range []struct {
		name       string
		serverURI  string
		receiptMut func(*guardActionEvidenceTestReceipt)
		rawMut     func([]byte) []byte
		want       error
	}{
		{"wrong SPIFFE server", "spiffe://guard.test/ns/guard/sa/other", nil, nil, ErrPolicyUnavailable},
		{"wrong request echo", guardActionEvidenceTestServerSPIFFE, func(r *guardActionEvidenceTestReceipt) { r.Request.Challenge = strings.Repeat("e", 32) }, nil, ErrPolicyUnavailable},
		{"expired receipt", guardActionEvidenceTestServerSPIFFE, func(r *guardActionEvidenceTestReceipt) { r.ExpiresAt = time.Now().UTC().Add(-time.Second) }, nil, ErrPolicyUnavailable},
		{"excessive receipt lifetime", guardActionEvidenceTestServerSPIFFE, func(r *guardActionEvidenceTestReceipt) { r.ExpiresAt = time.Now().UTC().Add(10 * time.Minute) }, nil, ErrPolicyUnavailable},
		{"malformed source digest", guardActionEvidenceTestServerSPIFFE, func(r *guardActionEvidenceTestReceipt) { r.SourceDigest = strings.Repeat("g", 64) }, nil, ErrPolicyUnavailable},
		{"unverified status", guardActionEvidenceTestServerSPIFFE, func(r *guardActionEvidenceTestReceipt) { r.Status = "PENDING" }, nil, ErrPolicyUnavailable},
		{"encoder trailing newline", guardActionEvidenceTestServerSPIFFE, nil, func(raw []byte) []byte { return append(raw, '\n') }, ErrPolicyUnavailable},
		{"duplicate status field", guardActionEvidenceTestServerSPIFFE, nil, func(raw []byte) []byte {
			return append(raw[:len(raw)-1], []byte(`,"status":"VERIFIED"}`)...)
		}, ErrPolicyUnavailable},
		{"unknown receipt field", guardActionEvidenceTestServerSPIFFE, nil, func(raw []byte) []byte {
			return append(raw[:len(raw)-1], []byte(`,"unexpected":true}`)...)
		}, ErrPolicyUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			roots, serverCert, clientCert := newGuardActionEvidenceTestTLS(t, tc.serverURI, guardActionEvidenceTestClientSPIFFE)
			expected := guardActionEvidenceTestRequest{
				SchemaVersion: GuardReviewerActionEvidenceSchema,
				RequestID:     request.RequestID, Challenge: request.Challenge, IssuerPrincipal: request.IssuerPrincipal,
				Intent: guardActionEvidenceTestIntent{
					TenantID: request.Intent.TenantID, ProjectID: request.Intent.ProjectID,
					PrincipalID: request.Intent.PrincipalID, ClientID: request.Intent.ClientID,
					OperationID: request.Intent.OperationID, ActionHash: request.Intent.ActionHash,
					Permission: request.Intent.Permission, PolicyRevision: request.Intent.PolicyRevision,
					Command: request.Intent.Command, ExpiresAt: request.Intent.ExpiresAt,
				},
			}
			server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				receipt := guardActionEvidenceTestReceipt{
					Request: expected, SourceDigest: strings.Repeat("b", 64),
					ExpiresAt: time.Now().UTC().Add(time.Minute), Status: "VERIFIED",
				}
				if tc.receiptMut != nil {
					tc.receiptMut(&receipt)
				}
				w.Header().Set("Content-Type", "application/json")
				raw, err := json.Marshal(receipt)
				if err != nil {
					t.Errorf("marshal receipt: %v", err)
					w.WriteHeader(http.StatusInternalServerError)
					return
				}
				if tc.rawMut != nil {
					raw = tc.rawMut(raw)
				}
				_, _ = w.Write(raw)
			}))
			server.TLS = &tls.Config{
				MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{serverCert},
				ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots,
			}
			server.StartTLS()
			defer server.Close()
			client, err := NewGuardReviewerActionEvidenceClient(server.URL, guardActionEvidenceTestServerSPIFFE, guardActionEvidenceTestClientSPIFFE, "tenant-a", roots, clientCert)
			if err != nil {
				t.Fatal(err)
			}
			defer client.CloseIdleConnections()
			if _, err := client.ResolveReviewerActionEvidence(context.Background(), nil, request); !errors.Is(err, tc.want) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
		})
	}
}

func TestGuardReviewerActionEvidenceClientMapsExplicitDenial(t *testing.T) {
	request := newGuardActionEvidenceTestRequest()
	roots, serverCert, clientCert := newGuardActionEvidenceTestTLS(t, guardActionEvidenceTestServerSPIFFE, guardActionEvidenceTestClientSPIFFE)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusForbidden)
	}))
	server.TLS = &tls.Config{
		MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{serverCert},
		ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots,
	}
	server.StartTLS()
	defer server.Close()
	client, err := NewGuardReviewerActionEvidenceClient(server.URL, guardActionEvidenceTestServerSPIFFE, guardActionEvidenceTestClientSPIFFE, "tenant-a", roots, clientCert)
	if err != nil {
		t.Fatal(err)
	}
	defer client.CloseIdleConnections()
	if _, err := client.ResolveReviewerActionEvidence(context.Background(), nil, request); !errors.Is(err, ErrPolicyDenied) {
		t.Fatalf("explicit Guard denial mapped to %v", err)
	}
}

func TestGuardReviewerActionEvidenceClientRejectsSelfGrantBeforeNetwork(t *testing.T) {
	request := newGuardActionEvidenceTestRequest()
	request.IssuerPrincipal = request.Intent.PrincipalID
	roots, serverCert, clientCert := newGuardActionEvidenceTestTLS(t, guardActionEvidenceTestServerSPIFFE, guardActionEvidenceTestClientSPIFFE)
	var calls atomic.Int32
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusForbidden)
	}))
	server.TLS = &tls.Config{
		MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{serverCert},
		ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots,
	}
	server.StartTLS()
	defer server.Close()
	client, err := NewGuardReviewerActionEvidenceClient(server.URL, guardActionEvidenceTestServerSPIFFE, guardActionEvidenceTestClientSPIFFE, "tenant-a", roots, clientCert)
	if err != nil {
		t.Fatal(err)
	}
	defer client.CloseIdleConnections()
	for _, command := range []string{"issue", "revoke"} {
		t.Run(command, func(t *testing.T) {
			q := request
			q.Intent.Command = command
			if command == "revoke" {
				q.Intent.ExpiresAt = time.Time{}
			}
			if _, err := client.ResolveReviewerActionEvidence(context.Background(), nil, q); !errors.Is(err, ErrPolicyDenied) {
				t.Fatalf("self-directed reviewer request mapped to %v", err)
			}
			if got := calls.Load(); got != 0 {
				t.Fatalf("self-directed reviewer request reached Guard: %d calls", got)
			}
		})
	}
}
