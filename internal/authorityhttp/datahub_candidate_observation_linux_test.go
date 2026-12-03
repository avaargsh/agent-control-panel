//go:build linux

package authorityhttp

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestDataHubCandidateObservationMTLSAndCatalogRevocation(t *testing.T) {
	const peer = "spiffe://example.org/decision/metadata"
	now := time.Now().UTC().Truncate(time.Second)
	inSchema, outSchema := dataHubSchemaFixture(t, "input"), dataHubSchemaFixture(t, "output")
	ref, err := dataHubCaptureCandidateReference(inSchema, outSchema)
	if err != nil {
		t.Fatal(err)
	}
	a := Snapshot{SchemaVersion: "acp.run-authority.v1", TenantID: "tenant-1", ProjectID: "project-1", RunID: "22222222-2222-4222-8222-222222222222", RunIntentID: "11111111-1111-4111-8111-111111111111", RequestDigest: "sha256:" + strings.Repeat("a", 64), AgentID: "agent-1", AgentReleaseID: "release-1", SessionID: "session-1", PrincipalID: "principal-1", SubjectID: "subject-1", ActorID: "subject-1", PolicyRevision: "policy-1"}
	scope := dataHubCaptureScope{ResourceRef: "datahub-source." + strings.Repeat("b", 64), Arguments: dataHubCaptureArguments{DatasetURN: "urn:li:dataset:(sales)", SnapshotDigest: "sha256:" + strings.Repeat("c", 64), CandidateDigest: "sha256:" + strings.Repeat("d", 64), EnrollmentDigest: "sha256:" + strings.Repeat("e", 64)}}
	binding := strings.Repeat("f", 64)
	marshal := func(v any) []byte {
		t.Helper()
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	release := marshal(dataHubCaptureRelease{SchemaVersion: "acp.protected-metadata-candidate.v1", TenantID: a.TenantID, ProjectID: a.ProjectID, AgentID: a.AgentID, AgentReleaseID: a.AgentReleaseID, PolicyRevision: a.PolicyRevision, IssuedAt: now.Add(-time.Minute), ExpiresAt: now.Add(5 * time.Minute), Scope: scope, Capability: ref, ApprovalRequired: true, ToolBindingDigest: binding, Audience: "data-agent"})
	a.ConfigDigest = "sha256:" + sha256Hex(release)
	input := marshal(dataHubCaptureIntent{Objective: "datahub_lineage_capture", Scope: scope})
	projection := marshal(dataHubEnrollmentProjection{SchemaVersion: "acp.metadata-enrollment-projection.v1", Authority: a, Enabled: true, IssuedAt: now.Add(-time.Minute), ExpiresAt: now.Add(5 * time.Minute), Scope: scope, ToolBindingDigest: binding})
	releases, enrolled := t.TempDir(), t.TempDir()
	if err := os.WriteFile(filepath.Join(releases, sha256Hex(release)+".json"), release, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(enrolled, 0750); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(enrolled, dataHubEnrollmentProjectionName(a))
	publish := func() {
		t.Helper()
		if err := os.WriteFile(path+".tmp", projection, 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path+".tmp", 0640); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(path+".tmp", path); err != nil {
			t.Fatal(err)
		}
	}
	publish()
	root, err := openDataHubEnrollmentDirectory(enrolled, uint32(os.Geteuid()), uint32(os.Getegid()))
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	reader := &protectedRunReaderFixture{authority: a, input: input}
	var roleDenied atomic.Bool
	var roleCalls atomic.Int64
	guard := func(context.Context) error {
		roleCalls.Add(1)
		if roleDenied.Load() {
			return errors.New("reader role revoked")
		}
		return nil
	}
	if _, err := newDataHubCandidateObservationHandler(reader, nil, root, os.DirFS(releases), peer, a.TenantID, inSchema, outSchema); err == nil {
		t.Fatal("missing role guard accepted")
	}
	h, closer, err := NewDataHubCandidateObservationHandler(reader, guard, enrolled, uint32(os.Geteuid()), uint32(os.Getegid()), os.DirFS(releases), peer, a.TenantID, inSchema, outSchema)
	if err != nil {
		t.Fatal(err)
	}
	defer closer.Close()
	serverCert, clientCert, roots := testProtectedTLS(t, peer)
	server := httptest.NewUnstartedServer(h)
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots, Certificates: []tls.Certificate{serverCert}}
	server.StartTLS()
	defer server.Close()
	client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots, Certificates: []tls.Certificate{clientCert}}}}
	defer client.CloseIdleConnections()
	call := func(method, path string, want int) []byte {
		t.Helper()
		req, err := http.NewRequest(method, server.URL+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("X-Tenant-ID", "foreign-tenant")
		res, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		body, err := io.ReadAll(io.LimitReader(res.Body, 16384))
		if err != nil || res.StatusCode != want || res.Header.Get("Cache-Control") != "no-store" {
			t.Fatalf("response %d want %d: %s %v", res.StatusCode, want, body, err)
		}
		if want != http.StatusOK && strings.Contains(string(body), a.RunID) {
			t.Fatal("denied response leaked Run data")
		}
		return body
	}
	target := dataHubCandidateObservationPath + a.RunID
	var got dataHubCandidateWire
	if err := json.Unmarshal(call("GET", target, 200), &got); err != nil || got != (dataHubCandidateWire{SchemaVersion: "acp.metadata-candidate-observation.v1", Authority: a, Scope: scope, Capability: ref, ToolBindingDigest: binding, InputDigest: "sha256:" + sha256Hex(append([]byte("runtime-metadata-decision-input-v1\x00"), input...))}) {
		t.Fatalf("observation mismatch: %+v %v", got, err)
	}
	before := roleCalls.Load()
	call("GET", target+"?tenant=foreign", 400)
	call("POST", target, 405)
	call("GET", "/internal/v1/run-authority/"+a.RunID, 400)
	if roleCalls.Load() != before {
		t.Fatal("invalid selector reached catalog")
	}
	roleDenied.Store(true)
	call("GET", target, 503)
	roleDenied.Store(false)
	call("GET", target, 200)
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	call("GET", target, 503)
	// Simulate independent live catalog revocation before restoring an old
	// still-valid projection. File replay cannot override the catalog denial.
	reader.revoked.Store(true)
	publish()
	call("GET", target, 403)
	// Explicit limitation: re-enabling the catalog can restore the same Run.
	// This test is not a monotonic grant/revocation history or rollback fence.
	reader.revoked.Store(false)
	call("GET", target, 200)
	unauth := httptest.NewRecorder()
	req := httptest.NewRequest("GET", target, nil)
	req.Header.Set("X-Forwarded-Client-Cert", peer)
	h.ServeHTTP(unauth, req)
	if unauth.Code != 401 {
		t.Fatal("forwarded peer bypassed authentication")
	}
}
