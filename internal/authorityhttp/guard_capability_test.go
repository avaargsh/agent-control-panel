package authorityhttp

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestGuardCapabilityListenerRejectsMissingAuthorityOrForwardedIdentity(t *testing.T) {
	if _, err := NewGuardCapabilityHandler(nil, nil, "spiffe://example.org/ns/guard/sa/engageguard", "tenant-a"); err == nil {
		t.Fatal("unconfigured Guard capability listener started")
	}
	// No TLS handshake, even a forwarded certificate is untrusted.
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if verifiedPeer(r.TLS, "spiffe://example.org/ns/guard/sa/engageguard") {
			t.Fatal("forwarded identity forged verified TLS chain")
		}
		w.WriteHeader(http.StatusUnauthorized)
	})
	r := httptest.NewRequest(http.MethodPost, GuardCapabilityPath, nil)
	r.Header.Set("X-Forwarded-Client-Cert", "spiffe://example.org/ns/guard/sa/engageguard")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusUnauthorized {
		t.Fatal("untrusted forwarded certificate was accepted")
	}
}

func TestGuardCapabilityRequestRejectsCallerAuthorityFields(t *testing.T) {
	q := GuardCapabilityRequest{
		SchemaVersion: GuardCapabilitySchema,
		RunID:         "11111111-1111-4111-8111-111111111111",
		AgentID:       "agent-1", AgentReleaseID: "release-1",
		SessionID: "session-1", CapabilityID: "sre.metrics.read",
		CapabilityVersion: "1.0.0", ResourceRef: "payments",
	}
	if err := q.Validate(); err != nil {
		t.Fatal(err)
	}
	q.ResourceRef = "other service"
	if q.Validate() == nil {
		t.Fatal("unbounded resource selector accepted")
	}
}

func TestGuardReviewCapabilityCandidatesOverMTLS(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	for _, bound := range []bool{false, true} {
		name := "legacy_release"
		if bound {
			name = "bound_release"
		}
		t.Run(name, func(t *testing.T) {
			a, _, _, _ := protectedFixture(t, now)
			config := ReleaseConfig{
				SchemaVersion: "acp.release-publication.v1", TenantID: a.TenantID,
				ProjectID: a.ProjectID, AgentID: a.AgentID, AgentReleaseID: a.AgentReleaseID,
				PolicyRevision: a.PolicyRevision, CatalogVersion: "1.0.0",
				IssuedAt: now.Add(-time.Minute), ExpiresAt: now.Add(5 * time.Minute),
				Services: []string{"payments"},
				Capabilities: []CapabilityContract{{
					ID: "sre.metrics.read", Version: "1.0.0",
					InputSchema:  json.RawMessage(`{"type":"object","required":["service"]}`),
					OutputSchema: json.RawMessage(`{"type":"object","required":["series"]}`),
					EffectClass:  "read_only", Idempotency: "safe", TenantScoped: true,
				}},
			}
			if bound {
				config.SchemaVersion = "acp.release-publication.v2"
				config.ToolBindings = []ReleaseToolBinding{{
					SchemaVersion: "acp.tool-binding.v1", CapabilityID: "sre.metrics.read", CapabilityVersion: "1.0.0",
					ToolID: "fixture-sre.metrics.read", ToolVersion: "1.0.0", Audience: "fixture-sre-executor",
				}}
			}
			raw, err := json.Marshal(config)
			if err != nil {
				t.Fatal(err)
			}
			a.ConfigDigest = "sha256:" + sha256Hex(raw)
			dir := t.TempDir()
			releaseFile := filepath.Join(dir, sha256Hex(raw)+".json")
			if err := os.WriteFile(releaseFile, raw, 0600); err != nil {
				t.Fatal(err)
			}
			_, signingKey, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			publisher, err := NewPublisher(dir, signingKey)
			if err != nil {
				t.Fatal(err)
			}
			defer publisher.Close()
			reader := &protectedRunReaderFixture{
				authority: a,
				input:     []byte(`{"objective":"sre_incident_triage","service":"payments","signal":"latency"}`),
			}
			mux := http.NewServeMux()
			routes := []struct {
				path   string
				schema string
				new    func(GuardCapabilityReader, *Publisher, string, string) (http.Handler, error)
			}{
				{GuardCapabilityPath, GuardCapabilitySchema, NewGuardCapabilityHandler},
				{GuardReviewCapabilityPath, GuardReviewCapabilitySchema, NewGuardReviewCapabilityCandidateHandler},
				{GuardBoundReviewCapabilityPath, GuardBoundReviewCapabilitySchema, NewGuardBoundReviewCapabilityCandidateHandler},
			}
			for _, route := range routes {
				handler, err := route.new(reader, publisher, protectedTestPeer, a.TenantID)
				if err != nil {
					t.Fatal(err)
				}
				mux.Handle(route.path, handler)
			}
			serverCert, clientCert, roots := testProtectedTLS(t, protectedTestPeer)
			server := httptest.NewUnstartedServer(mux)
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
			client := &http.Client{Timeout: 5 * time.Second, Transport: transport}
			send := func(path string, body []byte, contentTypes ...string) (int, map[string]string) {
				t.Helper()
				req, err := http.NewRequest(http.MethodPost, server.URL+path, bytes.NewReader(body))
				if err != nil {
					t.Fatal(err)
				}
				for _, value := range contentTypes {
					req.Header.Add("Content-Type", value)
				}
				req.Header.Set("X-Forwarded-Client-Cert", "spiffe://attacker/other")
				response, err := client.Do(req)
				if err != nil {
					t.Fatal(err)
				}
				defer response.Body.Close()
				if response.Header.Get("Cache-Control") != "no-store" {
					t.Fatal("Guard projection is cacheable")
				}
				var result map[string]string
				if err := json.NewDecoder(io.LimitReader(response.Body, 4096)).Decode(&result); err != nil {
					t.Fatal(err)
				}
				return response.StatusCode, result
			}
			request := func(schema string) []byte {
				t.Helper()
				raw, err := json.Marshal(GuardCapabilityRequest{
					SchemaVersion: schema, RunID: a.RunID, AgentID: a.AgentID, AgentReleaseID: a.AgentReleaseID,
					SessionID: a.SessionID, CapabilityID: "sre.metrics.read", CapabilityVersion: "1.0.0", ResourceRef: "payments",
				})
				if err != nil {
					t.Fatal(err)
				}
				return raw
			}
			contract, err := capabilityReference(config.Capabilities[0])
			if err != nil {
				t.Fatal(err)
			}
			const expectedBinding = "8dc0cdc56ed754a698558bd09b44c400d20e86179d5dfe1d6060b62b2f800823"
			for _, route := range routes {
				code, result := send(route.path, request(route.schema), "application/json")
				if route.schema == GuardBoundReviewCapabilitySchema && !bound {
					if code != http.StatusForbidden || len(result) != 1 || result["error"] != "CAPABILITY_DENIED" {
						t.Fatalf("legacy release acquired complete binding: %d %+v", code, result)
					}
					continue
				}
				if code != http.StatusOK || result["schema_version"] != route.schema ||
					result["run_id"] != a.RunID || result["contract_sha256"] != contract.ContractSHA256 ||
					result["policy_revision"] != a.PolicyRevision || result["status"] != "VERIFIED" {
					t.Fatalf("exact review observation denied: %d %+v", code, result)
				}
				switch route.schema {
				case GuardCapabilitySchema:
					if len(result) != 11 || result["subject_id"] != "" || result["tool_binding_digest"] != "" || result["audience"] != "" {
						t.Fatal("legacy v1 receipt changed")
					}
				case GuardReviewCapabilitySchema:
					if len(result) != 12 || result["subject_id"] != a.SubjectID || result["tool_binding_digest"] != "" || result["audience"] != "" {
						t.Fatal("v2 subject-only receipt changed")
					}
				case GuardBoundReviewCapabilitySchema:
					if len(result) != 14 || result["subject_id"] != a.SubjectID ||
						result["tool_binding_digest"] != expectedBinding || result["audience"] != "fixture-sre-executor" ||
						result["tool_binding_digest"] == result["contract_sha256"] {
						t.Fatal("v3 did not derive exact independent release tuple")
					}
				}
			}
			if !bound {
				return
			}
			v3 := request(GuardBoundReviewCapabilitySchema)
			forged := append(append([]byte(nil), v3[:len(v3)-1]...), []byte(`,"audience":"forged"}`)...)
			if code, _ := send(GuardBoundReviewCapabilityPath, forged, "application/json"); code != http.StatusBadRequest {
				t.Fatalf("caller-supplied binding reached authority: %d", code)
			}
			if code, _ := send(GuardBoundReviewCapabilityPath, request(GuardReviewCapabilitySchema), "application/json"); code != http.StatusBadRequest {
				t.Fatalf("v2 downgrade accepted on v3: %d", code)
			}
			if code, _ := send(GuardBoundReviewCapabilityPath, v3, "application/json", "application/json"); code != http.StatusBadRequest {
				t.Fatalf("ambiguous representation accepted: %d", code)
			}
			foreign := bytes.Replace(v3, []byte(`"resource_ref":"payments"`), []byte(`"resource_ref":"other"`), 1)
			if code, _ := send(GuardBoundReviewCapabilityPath, foreign, "application/json"); code != http.StatusForbidden {
				t.Fatalf("foreign resource accepted: %d", code)
			}
			reader.revoked.Store(true)
			if code, _ := send(GuardBoundReviewCapabilityPath, v3, "application/json"); code != http.StatusForbidden {
				t.Fatalf("revoked source returned binding: %d", code)
			}
			reader.revoked.Store(false)
			if err := os.WriteFile(releaseFile, append(raw, ' '), 0600); err != nil {
				t.Fatal(err)
			}
			if code, _ := send(GuardBoundReviewCapabilityPath, v3, "application/json"); code != http.StatusServiceUnavailable {
				t.Fatalf("tampered release returned binding: %d", code)
			}
		})
	}
	t.Log("ACP_REVIEW_CAPABILITY_CANDIDATE_MTLS_PASS protocols=v1_v2_v3 original_subject=true binding_tuple=true revoke=true tamper=true production=false")
}
