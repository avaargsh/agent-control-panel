package authorityhttp

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

type reviewerReaderStub struct {
	tenant string
	q      GuardReviewerPermissionRequest
	err    error
	calls  int
}

func (s *reviewerReaderStub) VerifyReviewerPermission(_ context.Context, tenant string, q GuardReviewerPermissionRequest) error {
	s.tenant, s.q = tenant, q
	s.calls++
	return s.err
}

func TestGuardReviewerPermissionBoundary(t *testing.T) {
	const peer = "spiffe://example.org/ns/guard/sa/engageguard"
	const tenant = "tenant-a"
	q := GuardReviewerPermissionRequest{
		SchemaVersion: GuardReviewerPermissionSchema,
		ActorID:       "reviewer-1", OperationID: "11111111-1111-4111-8111-111111111111",
		ActionHash: strings.Repeat("a", 64), Permission: "approval.decide", Challenge: strings.Repeat("b", 32),
	}
	raw, err := json.Marshal(q)
	if err != nil {
		t.Fatal(err)
	}
	identity, err := url.Parse(peer)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	// Synthetic TLS state for handler boundary tests only. The actual
	// network handshake is a separate deployment integration gate.
	leaf := &x509.Certificate{Raw: []byte{1}, URIs: []*url.URL{identity},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	state := &tls.ConnectionState{HandshakeComplete: true, Version: tls.VersionTLS13,
		PeerCertificates: []*x509.Certificate{leaf}, VerifiedChains: [][]*x509.Certificate{{leaf}}}
	for _, tc := range []struct {
		name, body string
		plain      bool
		readerErr  error
		guardFail  int
		want       int
		calls      int
		guards     int
	}{
		{"exact grant", string(raw), false, nil, 0, 200, 1, 2},
		{"plaintext", string(raw), true, nil, 0, 401, 0, 0},
		{"denied", string(raw), false, ErrReviewerPermissionDenied, 0, 403, 1, 2},
		{"outage", string(raw), false, errors.New("private database error"), 0, 503, 1, 2},
		{"preflight failure", string(raw), false, nil, 1, 503, 0, 1},
		{"postflight failure", string(raw), false, nil, 2, 503, 1, 2},
		{"denial with postflight failure", string(raw), false, ErrReviewerPermissionDenied, 2, 503, 1, 2},
		{"tenant injection", strings.TrimSuffix(string(raw), "}") + `,"tenant_id":"other"}`, false, nil, 0, 400, 0, 0},
		{"duplicate actor", strings.TrimSuffix(string(raw), "}") + `,"actor_id":"reviewer-1"}`, false, nil, 0, 400, 0, 0},
		{"invalid permission", strings.Replace(string(raw), "approval.decide", "agent.invoke", 1), false, nil, 0, 400, 0, 0},
		{"oversized", strings.Repeat(" ", 2049), false, nil, 0, 400, 0, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reader := &reviewerReaderStub{err: tc.readerErr}
			guards := 0
			handler, err := NewGuardReviewerPermissionHandler(reader, peer, tenant, func(context.Context) error {
				guards++
				if guards == tc.guardFail {
					return ErrReviewerPermissionUnavailable
				}
				return nil
			})
			if err != nil {
				t.Fatal(err)
			}
			req := httptest.NewRequest(http.MethodPost, GuardReviewerPermissionPath, strings.NewReader(tc.body))
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("X-Forwarded-Client-Cert", peer)
			if !tc.plain {
				req.TLS = state
			}
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, req)
			if w.Code != tc.want || reader.calls != tc.calls || guards != tc.guards ||
				w.Header().Get("Cache-Control") != "no-store" || strings.Contains(w.Body.String(), "private database error") {
				t.Fatalf("status=%d reader=%d guards=%d body=%s", w.Code, reader.calls, guards, w.Body.String())
			}
			if tc.want == 200 {
				var receipt GuardReviewerPermissionReceipt
				if json.Unmarshal(w.Body.Bytes(), &receipt) != nil || reader.tenant != tenant || reader.q != q ||
					receipt.SchemaVersion != q.SchemaVersion || receipt.TenantID != tenant ||
					receipt.ActorID != q.ActorID || receipt.OperationID != q.OperationID ||
					receipt.ActionHash != q.ActionHash || receipt.Permission != q.Permission ||
					receipt.Challenge != q.Challenge || receipt.Status != "VERIFIED" {
					t.Fatalf("receipt not bound to exact request: %+v", receipt)
				}
			}
		})
	}
	if _, err := NewGuardReviewerPermissionHandler((*reviewerReaderStub)(nil), peer, tenant, func(context.Context) error { return nil }); err == nil {
		t.Fatal("typed nil reader accepted")
	}
	if _, err := NewGuardReviewerPermissionHandler(&reviewerReaderStub{}, peer, tenant, nil); err == nil {
		t.Fatal("missing role guard accepted")
	}
}
