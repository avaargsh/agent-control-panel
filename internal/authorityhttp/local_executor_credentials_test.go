package authorityhttp

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestLocalExecutorRegistryActualMTLSAndMonotonicRevocation(t *testing.T) {
	const peer = "spiffe://example.org/ns/guard/sa/engageguard"
	const tenant = "tenant-a"
	now := time.Now().UTC().Truncate(time.Microsecond)
	scope := LocalExecutorCredentialScope{TenantID: tenant, Audience: "sre-executor", ExecutorSPIFFEID: "spiffe://platform.example/ns/sre/sa/executor", LeafSHA256: strings.Repeat("a", 64), TrustRootSHA256: strings.Repeat("b", 64), ToolBindingDigest: strings.Repeat("c", 64)}
	first := LocalExecutorCredentialEvent{Scope: scope, Revision: 1, Status: "ACTIVE", NotBefore: now.Add(-time.Minute), ExpiresAt: now.Add(time.Minute)}
	var mu sync.Mutex
	events := []LocalExecutorCredentialEvent{first}
	reads := 0
	handler, err := NewLocalExecutorCredentialHandler(func() (LocalExecutorRegistrySnapshot, error) {
		mu.Lock()
		defer mu.Unlock()
		reads++
		return LocalExecutorRegistrySnapshot{SchemaVersion: LocalExecutorRegistrySchema, Events: append([]LocalExecutorCredentialEvent(nil), events...)}, nil
	}, peer, tenant)
	if err != nil {
		t.Fatal(err)
	}
	serverCert, clientCert, roots := testProtectedTLS(t, peer)
	s := httptest.NewUnstartedServer(handler)
	s.TLS = &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots, Certificates: []tls.Certificate{serverCert}}
	s.StartTLS()
	defer s.Close()
	client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots, Certificates: []tls.Certificate{clientCert}}}}
	defer client.CloseIdleConnections()
	q := localExecutorCredentialRequest{SchemaVersion: localExecutorCredentialSchema, Challenge: strings.Repeat("d", 64), LocalExecutorCredentialScope: scope}
	post := func(q localExecutorCredentialRequest, want int) localExecutorCredentialReceipt {
		t.Helper()
		raw, _ := json.Marshal(q)
		res, err := client.Post(s.URL+LocalExecutorCredentialPath, "application/json", bytes.NewReader(raw))
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		if res.StatusCode != want || res.Header.Get("Cache-Control") != "no-store" {
			t.Fatalf("credential inspection status=%d want=%d", res.StatusCode, want)
		}
		var receipt localExecutorCredentialReceipt
		if want == http.StatusOK && json.NewDecoder(res.Body).Decode(&receipt) != nil {
			t.Fatal("invalid receipt")
		}
		return receipt
	}
	receipt := post(q, 200)
	if receipt.localExecutorCredentialRequest != q || receipt.Status != "ACTIVE" || receipt.Revision != 1 || !receipt.ValidUntil.After(time.Now()) || receipt.ValidUntil.After(time.Now().Add(30*time.Second)) {
		t.Fatal("receipt not exactly scoped or bounded")
	}
	wrong := q
	wrong.LeafSHA256 = strings.Repeat("e", 64)
	post(wrong, 403)
	wrong = q
	wrong.Audience = "different-executor"
	post(wrong, 403)
	revoked := first
	revoked.Revision = 2
	revoked.Status = "REVOKED"
	mu.Lock()
	events = append(events, revoked)
	mu.Unlock()
	post(q, 403)
	// An older disk snapshot and a resurrection of the same certificate are
	// not valid authority, even if they still have an unexpired window.
	mu.Lock()
	events = []LocalExecutorCredentialEvent{first}
	mu.Unlock()
	post(q, 503)
	mu.Lock()
	reactivated := first
	reactivated.Revision = 3
	events = []LocalExecutorCredentialEvent{first, revoked, reactivated}
	mu.Unlock()
	post(q, 503)
	mu.Lock()
	events = []LocalExecutorCredentialEvent{first, revoked}
	mu.Unlock()
	post(q, 403)
	mu.Lock()
	defer mu.Unlock()
	if reads != 7 {
		t.Fatalf("registry cached or skipped inspection: reads=%d", reads)
	}
}
