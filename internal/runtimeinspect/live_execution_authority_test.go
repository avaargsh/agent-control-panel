package runtimeinspect

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/avaargsh/agent-control-panel/internal/authorityhttp"
	"github.com/avaargsh/agent-control-panel/internal/runintent"
	runpg "github.com/avaargsh/agent-control-panel/internal/runintent/postgres"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// This is a real TLS listener using the same actual OAuth-admitted and
// reconciled ACP Run, never a fake repository or caller tenant assertion.
func goldenReleaseArtifact(t *testing.T, target runintent.Intent) ([]byte, string) {
	t.Helper()
	// These are isolated operator-provisioned read-only contracts. No
	// executor or evidence producer is claimed by this publication test.
	now := time.Now().UTC().Truncate(time.Second)
	config := authorityhttp.ReleaseConfig{
		SchemaVersion: "acp.release-publication.v1", TenantID: target.TenantID, ProjectID: target.ProjectID,
		AgentID: target.AgentID, AgentReleaseID: target.ReleaseID, PolicyRevision: target.PrincipalSnapshot.PolicyRevision,
		CatalogVersion: "1.0.0", IssuedAt: now.Add(-time.Minute), ExpiresAt: now.Add(time.Hour),
		Services: []string{"payments"}, Capabilities: []authorityhttp.CapabilityContract{},
	}
	for _, id := range []string{"sre.changes.read", "sre.logs.read", "sre.metrics.read"} {
		config.Capabilities = append(config.Capabilities, authorityhttp.CapabilityContract{
			ID: id, Version: "1.0.0", InputSchema: json.RawMessage(`{"type":"object","required":["service"]}`),
			OutputSchema: json.RawMessage(`{"type":"object"}`),
			EffectClass:  "read_only", Idempotency: "safe", TenantScoped: true,
		})
	}
	if os.Getenv("ACP_GUARD_BOUND_CONFIG") != "" {
		// Fixed operator-provisioned test release bindings for the existing
		// source-bound review contract; no live tool/executor is implied.
		config.SchemaVersion = "acp.release-publication.v2"
		config.ToolBindings = []authorityhttp.ReleaseToolBinding{}
		for i, cap := range config.Capabilities {
			// The existing Decision Guard plan has canonical empty arguments;
			// the exact service selector travels separately as ResourceRef.
			config.Capabilities[i].InputSchema = json.RawMessage(`{"type":"object","properties":{},"additionalProperties":false}`)
			config.ToolBindings = append(config.ToolBindings, authorityhttp.ReleaseToolBinding{
				SchemaVersion: "acp.tool-binding.v1", CapabilityID: cap.ID, CapabilityVersion: cap.Version,
				ToolID: "fixture-" + cap.ID, ToolVersion: "1.0.0", Audience: "fixture-sre-executor",
			})
		}
	}
	raw, err := json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(raw)
	return raw, "sha256:" + hex.EncodeToString(sum[:])
}

func newLiveExecutionAuthorityReader(t *testing.T, pool *pgxpool.Pool, dsn, runtimeDSN string, repo *runpg.Repository, ref runpg.ExecutionAuthorityRef, admitted runintent.Intent, releaseArtifact []byte) (func(int), []string, *formalReviewerController) {
	t.Helper()
	const peer = "spiffe://example.org/decision"
	roots, serverCert, clientCert := testSPIFFECertificatesFor(t, "spiffe://example.org/acp", peer)
	const guardPeer = "spiffe://example.org/ns/guard/sa/engageguard"
	liveGuard := os.Getenv("ACP_LIVE_GUARD_CAPABILITY") == "1"
	liveReviewer := os.Getenv("ACP_LIVE_GUARD_REVIEWER") == "1"
	if liveReviewer && !liveGuard {
		t.Fatal("reviewer permission acceptance requires the dedicated Guard mTLS listener")
	}
	var guardCert tls.Certificate
	if liveGuard {
		// Guard uses a separate independent client CA and workload identity.
		// Only the dedicated Guard listener can authenticate that identity.
		_, _, guardCert = testSPIFFECertificatesFor(t, "spiffe://example.org/unused", guardPeer)
	}
	binary := os.Getenv("ACP_AUTHORITY_API_BIN")
	if binary == "" {
		t.Fatal("live Golden Path requires the compiled ACP authority service")
	}
	ctx := context.Background()
	// Dedicated disposable LOGIN: no DDL or writes. Provision the role only
	// inside the isolated Golden Path fixture; the API process never migrates.
	var random [16]byte
	if _, err := rand.Read(random[:]); err != nil {
		t.Fatal(err)
	}
	password := hex.EncodeToString(random[:])
	role := "acp_authority_" + password[:16]
	quoted := pgx.Identifier{role}.Sanitize()
	for _, stmt := range []string{
		"CREATE ROLE " + quoted + " LOGIN PASSWORD '" + password + "'",
		"GRANT USAGE ON SCHEMA public TO " + quoted,
		"GRANT SELECT ON run_intents,admission_tenants,admission_projects,admission_principals,admission_memberships,admission_releases,admission_sessions TO " + quoted,
	} {
		if _, err := pool.Exec(ctx, stmt); err != nil {
			t.Fatal("could not provision isolated authority reader role")
		}
	}
	t.Cleanup(func() {
		cleanupCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		admin, err := pgx.Connect(cleanupCtx, dsn)
		if err != nil {
			t.Error("could not connect for isolated role cleanup")
			return
		}
		defer admin.Close(cleanupCtx)
		if _, err := admin.Exec(cleanupCtx, "DROP OWNED BY "+quoted); err != nil {
			t.Error("could not release isolated role grants")
		}
		if _, err := admin.Exec(cleanupCtx, "DROP ROLE "+quoted); err != nil {
			t.Error("could not remove isolated authority LOGIN")
		}
	})
	dbURL, err := url.Parse(dsn)
	if err != nil || dbURL.Host == "" {
		t.Fatal("Golden Path requires isolated PostgreSQL URL")
	}
	dbURL.User = url.UserPassword(role, password)
	readDSN := dbURL.String()
	readConn, err := pgx.Connect(ctx, readDSN)
	if err != nil {
		t.Fatal("isolated read role login failed")
	}
	if _, err := readConn.Exec(ctx, "UPDATE run_intents SET updated_at=clock_timestamp() WHERE false"); err == nil {
		readConn.Close(ctx)
		t.Fatal("authority reader obtained write privilege")
	}
	_ = readConn.Close(ctx)
	reviewerRole, reviewerDSN, reviewerOperationID := "", "", ""
	reviewerActionHash := strings.Repeat("a", 64)
	if liveReviewer {
		var reviewerRandom [16]byte
		if _, err := rand.Read(reviewerRandom[:]); err != nil {
			t.Fatal(err)
		}
		reviewerPassword := hex.EncodeToString(reviewerRandom[:])
		reviewerRole = "acp_reviewer_" + reviewerPassword[:16]
		reviewerQuoted := pgx.Identifier{reviewerRole}.Sanitize()
		for _, stmt := range []string{
			"CREATE ROLE " + reviewerQuoted + " LOGIN PASSWORD '" + reviewerPassword + "'",
			"GRANT USAGE ON SCHEMA public TO " + reviewerQuoted,
			"GRANT SELECT ON admission_tenants,admission_projects,admission_principals,admission_memberships,admission_reviewer_grants TO " + reviewerQuoted,
		} {
			if _, err := pool.Exec(ctx, stmt); err != nil {
				t.Fatal("could not provision isolated reviewer reader role")
			}
		}
		reviewerDBURL, err := url.Parse(dsn)
		if err != nil || reviewerDBURL.Host == "" {
			t.Fatal("reviewer acceptance requires isolated PostgreSQL URL")
		}
		reviewerDBURL.User = url.UserPassword(reviewerRole, reviewerPassword)
		reviewerDSN = reviewerDBURL.String()
		var principalID, clientID, policyRevision string
		if err := pool.QueryRow(ctx, `
			SELECT i.principal_id,m.client_id,p.policy_revision
			FROM admission_principals i
			JOIN admission_memberships m ON m.tenant_id=i.tenant_id AND m.principal_id=i.principal_id
			JOIN admission_projects p ON p.tenant_id=m.tenant_id AND p.project_id=m.project_id
			WHERE i.tenant_id=$1 AND i.subject_id=$2 AND m.project_id=$3
			  AND i.enabled AND m.enabled AND p.enabled
			ORDER BY i.principal_id,m.client_id LIMIT 1
		`, ref.TenantID, admitted.PrincipalSnapshot.SubjectID, admitted.ProjectID).Scan(&principalID, &clientID, &policyRevision); err != nil {
			t.Fatal("could not resolve admitted reviewer fixture")
		}
		reviewerRandom[6] = (reviewerRandom[6] & 0x0f) | 0x40
		reviewerRandom[8] = (reviewerRandom[8] & 0x3f) | 0x80
		opHex := hex.EncodeToString(reviewerRandom[:])
		reviewerOperationID = opHex[:8] + "-" + opHex[8:12] + "-" + opHex[12:16] + "-" + opHex[16:20] + "-" + opHex[20:]
		if _, err := pool.Exec(ctx, `
			INSERT INTO admission_reviewer_grants
			(tenant_id,project_id,principal_id,client_id,operation_id,action_hash,permission,policy_revision,expires_at,revoked_at)
			VALUES ($1,$2,$3,$4,$5::uuid,$6,'approval.decide',$7,clock_timestamp()+interval '5 minutes',NULL)
		`, ref.TenantID, admitted.ProjectID, principalID, clientID, reviewerOperationID, reviewerActionHash, policyRevision); err != nil {
			t.Fatal("could not seed isolated reviewer grant")
		}
		reviewerConn, err := pgx.Connect(ctx, reviewerDSN)
		if err != nil {
			t.Fatal("isolated reviewer LOGIN failed")
		}
		if _, err := reviewerConn.Exec(ctx, "UPDATE admission_reviewer_grants SET revoked_at=clock_timestamp() WHERE operation_id=$1::uuid", reviewerOperationID); err == nil {
			_ = reviewerConn.Close(ctx)
			t.Fatal("reviewer reader obtained write privilege")
		}
		_ = reviewerConn.Close(ctx)
		t.Cleanup(func() {
			cleanupCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			admin, err := pgx.Connect(cleanupCtx, dsn)
			if err != nil {
				t.Error("could not connect for reviewer role cleanup")
				return
			}
			defer admin.Close(cleanupCtx)
			// Reviewer grants are intentionally immutable; the isolated
			// Golden Path database is discarded after this workflow.
			if _, err := admin.Exec(cleanupCtx, "DROP OWNED BY "+reviewerQuoted); err != nil {
				t.Error("could not release isolated reviewer role grants")
			}
			if _, err := admin.Exec(cleanupCtx, "DROP ROLE "+reviewerQuoted); err != nil {
				t.Error("could not remove isolated reviewer LOGIN")
			}
		})
	}
	var formal *formalReviewerController
	if os.Getenv("ACP_LIVE_FORMAL_REVIEWER_GRANT") == "1" {
		if !liveReviewer || os.Getenv("GUARD_EXTERNAL_METRICS_EFFECT") != "1" {
			t.Fatal("formal reviewer mode requires actual bound metrics acceptance")
		}
		formal = prepareFormalReviewerController(t, pool, dsn, ref, admitted, role, reviewerRole, binary)
	}
	dir := t.TempDir()
	releaseDir := filepath.Join(dir, "releases")
	if err := os.Mkdir(releaseDir, 0700); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(releaseArtifact)
	configDigest := hex.EncodeToString(sum[:])
	artifactPath := filepath.Join(releaseDir, configDigest+".json")
	if err := os.WriteFile(artifactPath, releaseArtifact, 0600); err != nil {
		t.Fatal(err)
	}
	signingPublic, signingKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	seedFile := filepath.Join(dir, "publication.seed")
	if err := os.WriteFile(seedFile, signingKey.Seed(), 0600); err != nil {
		t.Fatal(err)
	}
	clear(signingKey)
	certFile, keyFile, caFile := filepath.Join(dir, "acp-authority.pem"), filepath.Join(dir, "acp-authority.key"), filepath.Join(dir, "ca.pem")
	writeProcessCertificate(t, certFile, keyFile, serverCert)
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: serverCert.Certificate[1]})
	guardClientFile, guardKeyFile, guardRootsFile := "", "", ""
	if liveGuard {
		caPEM = append(caPEM, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: guardCert.Certificate[1]})...)
		guardClientFile, guardKeyFile = filepath.Join(dir, "guard-client.pem"), filepath.Join(dir, "guard-client.key")
		guardRootsFile = filepath.Join(dir, "guard-server-roots.pem")
		writeProcessCertificate(t, guardClientFile, guardKeyFile, guardCert)
		if err := os.WriteFile(guardRootsFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: serverCert.Certificate[1]}), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(caFile, caPEM, 0600); err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := listener.Addr().String()
	_ = listener.Close()
	origin := "https://" + addr
	guardAddr, guardOrigin := "", ""
	if liveGuard {
		guardListener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		guardAddr = guardListener.Addr().String()
		guardOrigin = "https://" + guardAddr
		_ = guardListener.Close()
	}
	proc := exec.Command(binary)
	proc.Env = append(goldenPathChildEnvironment(),
		"ACP_AUTHORITY_DATABASE_URL="+readDSN, "ACP_AUTHORITY_TLS_CERT="+certFile,
		"ACP_AUTHORITY_TLS_KEY="+keyFile, "ACP_AUTHORITY_CLIENT_CA="+caFile,
		"ACP_AUTHORITY_PEER_SPIFFE_ID="+peer, "ACP_AUTHORITY_TENANT="+ref.TenantID,
		"ACP_AUTHORITY_LISTEN_ADDR="+addr, "ACP_AUTHORITY_RELEASE_DIRECTORY="+releaseDir,
		"ACP_AUTHORITY_PUBLICATION_KEY="+seedFile)
	if liveGuard {
		proc.Env = append(proc.Env,
			"ACP_AUTHORITY_GUARD_PEER_SPIFFE_ID="+guardPeer,
			"ACP_AUTHORITY_GUARD_LISTEN_ADDR="+guardAddr)
	}
	if os.Getenv("ACP_GUARD_BOUND_CONFIG") != "" {
		if !liveGuard || os.Getenv("ACP_LIVE_GUARD_COMPOSED") != "1" {
			t.Fatal("bound controller requires actual four-authority Guard listener")
		}
		proc.Env = append(proc.Env, "ACP_AUTHORITY_LOCAL_BOUND_REVIEW_CANDIDATE=1")
	}
	if formal != nil {
		proc.Env = append(proc.Env, "ACP_LOCAL_EXECUTOR_REGISTRY_FILE="+formal.registryFile)
	}
	if liveReviewer {
		proc.Env = append(proc.Env,
			"ACP_REVIEWER_DATABASE_URL="+reviewerDSN,
			"ACP_REVIEWER_SCHEMA=public",
			"ACP_REVIEWER_LOGIN="+reviewerRole)
	}
	if err := proc.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = proc.Process.Kill(); _ = proc.Wait() })
	transport := &http.Transport{TLSClientConfig: &tls.Config{
		MinVersion: tls.VersionTLS13, RootCAs: roots, Certificates: []tls.Certificate{clientCert},
		VerifyConnection: func(state tls.ConnectionState) error {
			if len(state.VerifiedChains) == 0 || len(state.PeerCertificates) == 0 ||
				len(state.PeerCertificates[0].URIs) != 1 ||
				state.PeerCertificates[0].URIs[0].String() != "spiffe://example.org/acp" {
				return errors.New("unexpected ACP authority identity")
			}
			return nil
		},
	}}
	t.Cleanup(transport.CloseIdleConnections)
	h := &http.Client{Transport: transport, Timeout: 5 * time.Second}
	path := "/internal/v1/run-authority/" + ref.RunIntentID + "?" + url.Values{
		"run_id": {ref.RunID}, "request_digest": {ref.RequestDigest},
	}.Encode()
	call := func(client *http.Client, method, target string, want int) string {
		t.Helper()
		req, err := http.NewRequestWithContext(context.Background(), method, origin+target, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("X-Tenant-ID", "foreign")
		req.Header.Set("X-Forwarded-Client-Cert", peer)
		res, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		raw, err := io.ReadAll(io.LimitReader(res.Body, 512*1024+1))
		if err != nil || len(raw) > 512*1024 || res.StatusCode != want || res.Header.Get("Cache-Control") != "no-store" {
			t.Fatalf("live network authority expected %d, got %d: %v", want, res.StatusCode, err)
		}
		return string(raw)
	}
	ready := false
	for deadline := time.Now().Add(15 * time.Second); time.Now().Before(deadline); {
		response, err := h.Get(origin + path)
		if err == nil {
			_ = response.Body.Close()
			if response.StatusCode == http.StatusOK {
				ready = true
				break
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !ready {
		t.Fatal("actual ACP read-only authority service did not become ready")
	}
	if liveReviewer {
		reviewerTransport := &http.Transport{TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS13, RootCAs: roots, Certificates: []tls.Certificate{guardCert},
			VerifyConnection: func(state tls.ConnectionState) error {
				if len(state.VerifiedChains) == 0 || len(state.PeerCertificates) == 0 ||
					len(state.PeerCertificates[0].URIs) != 1 ||
					state.PeerCertificates[0].URIs[0].String() != "spiffe://example.org/acp" {
					return errors.New("unexpected ACP reviewer authority identity")
				}
				return nil
			},
		}}
		defer reviewerTransport.CloseIdleConnections()
		reviewerHTTP := &http.Client{Transport: reviewerTransport, Timeout: 5 * time.Second}
		if os.Getenv("ACP_GUARD_BOUND_CONFIG") != "" {
			// Prove the new local-only projection uses the dedicated Guard
			// identity and fresh reader role over the actual authority process.
			q := authorityhttp.GuardCapabilityRequest{
				SchemaVersion: authorityhttp.GuardBoundReviewCapabilitySchema,
				RunID:         ref.RunID, AgentID: admitted.AgentID, AgentReleaseID: admitted.ReleaseID,
				SessionID: admitted.SessionID, CapabilityID: "sre.metrics.read",
				CapabilityVersion: "1.0.0", ResourceRef: "payments",
			}
			raw, err := json.Marshal(q)
			if err != nil {
				t.Fatal(err)
			}
			callBound := func(client *http.Client, target string, want int) {
				t.Helper()
				req, err := http.NewRequestWithContext(ctx, http.MethodPost, target+authorityhttp.GuardBoundReviewCapabilityPath, bytes.NewReader(raw))
				if err != nil {
					t.Fatal(err)
				}
				req.Header.Set("Content-Type", "application/json")
				res, err := client.Do(req)
				if err != nil {
					t.Fatal(err)
				}
				defer res.Body.Close()
				if want == 0 {
					if res.StatusCode >= 200 && res.StatusCode < 300 {
						t.Fatal("bound review available on the Decision listener")
					}
					return
				}
				if res.StatusCode != want || res.Header.Get("Cache-Control") != "no-store" {
					t.Fatalf("actual bound review expected %d, got %d", want, res.StatusCode)
				}
			}
			callBound(reviewerHTTP, guardOrigin, http.StatusOK)
			callBound(h, guardOrigin, http.StatusUnauthorized)
			callBound(reviewerHTTP, origin, 0)
			if _, err := pool.Exec(ctx, "GRANT INSERT ON admission_tenants TO "+quoted); err != nil {
				t.Fatal(err)
			}
			callBound(reviewerHTTP, guardOrigin, http.StatusServiceUnavailable)
			if _, err := pool.Exec(ctx, "REVOKE INSERT ON admission_tenants FROM "+quoted); err != nil {
				t.Fatal(err)
			}
			callBound(reviewerHTTP, guardOrigin, http.StatusOK)
			t.Log("ACP_BOUND_REVIEW_LOCAL_MTLS_PASS correct_peer=verified wrong_peer=denied wrong_listener=denied reader_acl_drift=denied restored=true")
		}
		reviewerURL := guardOrigin + authorityhttp.GuardReviewerPermissionPath
		reviewerRequest := authorityhttp.GuardReviewerPermissionRequest{
			SchemaVersion: authorityhttp.GuardReviewerPermissionSchema,
			ActorID:       admitted.PrincipalSnapshot.SubjectID, OperationID: reviewerOperationID,
			ActionHash: reviewerActionHash, Permission: "approval.decide", Challenge: strings.Repeat("b", 32),
		}
		callReviewer := func(q authorityhttp.GuardReviewerPermissionRequest, injectTenant bool, want int) {
			t.Helper()
			raw, err := json.Marshal(q)
			if err != nil {
				t.Fatal(err)
			}
			req, err := http.NewRequestWithContext(ctx, http.MethodPost, reviewerURL, bytes.NewReader(raw))
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Content-Type", "application/json")
			if injectTenant {
				req.Header.Set("X-Tenant-ID", "tenant-attacker")
			}
			res, err := reviewerHTTP.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer res.Body.Close()
			body, err := io.ReadAll(io.LimitReader(res.Body, 4097))
			if err != nil || len(body) == 0 || len(body) > 4096 || res.StatusCode != want ||
				res.Header.Get("Cache-Control") != "no-store" {
				t.Fatalf("live Guard reviewer permission expected %d, got %d: %v %s", want, res.StatusCode, err, body)
			}
			if want == http.StatusOK {
				var receipt authorityhttp.GuardReviewerPermissionReceipt
				if json.Unmarshal(body, &receipt) != nil || receipt.SchemaVersion != q.SchemaVersion ||
					receipt.TenantID != ref.TenantID || receipt.ActorID != q.ActorID ||
					receipt.OperationID != q.OperationID || receipt.ActionHash != q.ActionHash ||
					receipt.Permission != q.Permission || receipt.Challenge != q.Challenge || receipt.Status != "VERIFIED" {
					t.Fatalf("reviewer permission receipt not bound to exact request: %+v", receipt)
				}
			}
		}
		callReviewer(reviewerRequest, false, http.StatusOK)
		denied := reviewerRequest
		denied.ActorID = "unknown-reviewer"
		callReviewer(denied, false, http.StatusForbidden)
		denied = reviewerRequest
		denied.Permission = "approval.revoke"
		callReviewer(denied, false, http.StatusForbidden)
		callReviewer(reviewerRequest, true, http.StatusBadRequest)
		if _, err := pool.Exec(ctx, "UPDATE admission_reviewer_grants SET revoked_at=clock_timestamp() WHERE tenant_id=$1 AND operation_id=$2::uuid", ref.TenantID, reviewerOperationID); err != nil {
			t.Fatal("could not revoke reviewer fixture")
		}
		callReviewer(reviewerRequest, false, http.StatusForbidden)
		reviewerQuoted := pgx.Identifier{reviewerRole}.Sanitize()
		if _, err := pool.Exec(ctx, "REVOKE SELECT ON admission_reviewer_grants FROM "+reviewerQuoted); err != nil {
			t.Fatal(err)
		}
		callReviewer(reviewerRequest, false, http.StatusServiceUnavailable)
		if _, err := pool.Exec(ctx, "GRANT SELECT ON admission_reviewer_grants TO "+reviewerQuoted); err != nil {
			t.Fatal(err)
		}
		callReviewer(reviewerRequest, false, http.StatusForbidden)
		t.Logf("actual ACP Guard reviewer permission mTLS endpoint verified, revoked and failed closed on reader-role drift for Run %s", ref.RunID)
	}
	call(h, http.MethodGet, path+"&tenant_id=foreign", http.StatusBadRequest)
	call(h, http.MethodPost, path, http.StatusMethodNotAllowed)
	call(h, http.MethodGet, strings.Replace(path, ref.RunID, "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", 1), http.StatusForbidden)
	badHandler, err := authorityhttp.NewHandler(repo, "spiffe://example.org/other", ref.TenantID)
	if err != nil {
		t.Fatal(err)
	}
	badServer := httptest.NewUnstartedServer(badHandler)
	badServer.TLS = &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert,
		ClientCAs: roots, Certificates: []tls.Certificate{serverCert}}
	badServer.StartTLS()
	defer badServer.Close()
	badReq, err := http.NewRequest(http.MethodGet, badServer.URL+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	badReq.Header.Set("X-Forwarded-Client-Cert", "spiffe://example.org/other")
	bad, err := h.Do(badReq)
	if err != nil {
		t.Fatal(err)
	}
	bad.Body.Close()
	if bad.StatusCode != http.StatusUnauthorized {
		t.Fatal("real TLS wrong peer spoofed authority")
	}
	pubPath := strings.Replace(path, authorityhttp.PathPrefix, authorityhttp.PublicationPathPrefix, 1)
	verifyPublication := func(body string) {
		t.Helper()
		var signed authorityhttp.SignedPublication
		if err := json.Unmarshal([]byte(body), &signed); err != nil || !ed25519.Verify(signingPublic, signed.Payload, signed.Signature) {
			t.Fatal("actual ACP service did not return authentic signed publication")
		}
		var p authorityhttp.Publication
		if err := json.Unmarshal(signed.Payload, &p); err != nil ||
			p.Authority.RunID != ref.RunID || p.Authority.RunIntentID != ref.RunIntentID ||
			p.Authority.RequestDigest != ref.RequestDigest || p.Authority.ConfigDigest != "sha256:"+configDigest ||
			p.Context.Authority != p.Authority || p.Context.Service != "payments" || p.Context.Objective != "sre_incident_triage" ||
			!bytes.Equal(p.CapabilityContent, releaseArtifact) || p.CapabilitySnapshot.SHA256 != configDigest ||
			len(p.Capabilities) != 3 {
			t.Fatal("signed publication differs from actual admitted release or persisted Run")
		}
		contextHash := sha256.Sum256(p.ContextContent)
		if p.ContextSnapshot.SHA256 != hex.EncodeToString(contextHash[:]) {
			t.Fatal("context content digest mismatch")
		}
	}
	first := call(h, http.MethodGet, pubPath, http.StatusOK)
	verifyPublication(first)
	// Separate Decision verifier executable, compiled from pinned actual
	// Decision repository. Expected binding is the authentic admitted intent
	// and recovered Runtime receipt, never parsed from signed publication.
	decisionBin := os.Getenv("ACP_DECISION_PUBLICATION_TEST_BIN")
	if decisionBin == "" {
		t.Fatal("Golden Path requires independent Decision verifier binary")
	}
	expected, err := json.Marshal(map[string]string{
		"tenant_id": admitted.TenantID, "run_intent_id": admitted.ID, "run_id": ref.RunID,
		"request_digest": admitted.RequestDigest, "project_id": admitted.ProjectID, "agent_id": admitted.AgentID,
		"agent_release_id": admitted.ReleaseID, "session_id": admitted.SessionID,
		"subject_id": admitted.PrincipalSnapshot.SubjectID, "actor_id": admitted.PrincipalSnapshot.ActorID,
		"policy_revision": admitted.PrincipalSnapshot.PolicyRevision, "config_digest": admitted.PrincipalSnapshot.ConfigDigest,
	})
	if err != nil {
		t.Fatal(err)
	}
	wireFile, publicFile, bindingFile := filepath.Join(dir, "signed.json"), filepath.Join(dir, "acp-public.key"), filepath.Join(dir, "expected.json")
	for path, raw := range map[string][]byte{wireFile: []byte(first), publicFile: signingPublic, bindingFile: expected} {
		if err := os.WriteFile(path, raw, 0600); err != nil {
			t.Fatal(err)
		}
	}
	verify := exec.Command(decisionBin, "-test.v", "-test.run=^TestExternalACPSignedPublication$", "-test.timeout=30s")
	verify.Env = append(goldenPathChildEnvironment(),
		"DECISION_EXTERNAL_ACP_PUBLICATION=1", "DECISION_PUBLICATION_FILE="+wireFile,
		"DECISION_ACP_PINNED_KEY_FILE="+publicFile, "DECISION_EXPECTED_BINDING_FILE="+bindingFile)
	output, err := verify.CombinedOutput()
	if err != nil || !bytes.Contains(output, []byte("--- PASS: TestExternalACPSignedPublication ")) {
		t.Fatalf("independent Decision verifier failed: %v %s", err, output)
	}
	t.Logf("independent Decision evidence:\n%s", output)
	if second := call(h, http.MethodGet, pubPath, http.StatusOK); first != second {
		t.Fatal("signed publication not stable for exact same Run")
	}
	// Corrupt or remove trusted bytes: cannot sign a replacement under the
	// original admission config digest, even if the catalog is still active.
	if err := os.WriteFile(artifactPath, append(bytes.Clone(releaseArtifact), ' '), 0600); err != nil {
		t.Fatal(err)
	}
	call(h, http.MethodGet, pubPath, http.StatusServiceUnavailable)
	if err := os.WriteFile(artifactPath, releaseArtifact, 0600); err != nil {
		t.Fatal(err)
	}
	if got := call(h, http.MethodGet, pubPath, http.StatusOK); got != first {
		t.Fatal("restored exact content did not restore original publication")
	}
	t.Logf("actual ACP signed Context/Capability publication verified for Run %s", ref.RunID)
	var liveEnv []string
	if os.Getenv("ACP_LIVE_DECISION") == "1" {
		runtimeOrigin, runtimeCA := startLiveRuntimeDecisionAuthority(t, runtimeDSN, dir, caFile, ref)
		decisionCertFile, decisionKeyFile := filepath.Join(dir, "decision-client.pem"), filepath.Join(dir, "decision-client.key")
		writeProcessCertificate(t, decisionCertFile, decisionKeyFile, clientCert)
		rootFile := filepath.Join(dir, "decision-roots.pem")
		acpCA, err := os.ReadFile(caFile)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(rootFile, append(acpCA, runtimeCA...), 0600); err != nil {
			t.Fatal(err)
		}
		liveEnv = []string{
			"RUNTIME_EXTERNAL_LIVE_DECISION=1",
			"DECISION_EXTERNAL_LIVE_CORE_BIN=" + os.Getenv("ACP_DECISION_LIVE_CORE_BIN"),
			"DECISION_LIVE_AGENT=" + admitted.AgentID,
			"DECISION_LIVE_ROOTS=" + rootFile,
			"DECISION_LIVE_CLIENT_CA=" + caFile,
			"DECISION_LIVE_CLIENT_CERT=" + decisionCertFile, "DECISION_LIVE_CLIENT_KEY=" + decisionKeyFile,
			"DECISION_LIVE_ACP_PUBLIC_KEY=" + publicFile, "DECISION_LIVE_ACP_ORIGIN=" + origin,
			"DECISION_LIVE_RUNTIME_ORIGIN=" + runtimeOrigin,
			"DECISION_LIVE_DATABASE_URL=" + os.Getenv("ACP_DECISION_DATABASE_URL"),
			"DECISION_LIVE_SLI_SRE_BIN=" + os.Getenv("ACP_LIVE_SLI_SRE_BIN"),
			"DECISION_LIVE_SLI_PROM_BIN=" + os.Getenv("ACP_LIVE_SLI_PROM_BIN"),
		}
	}
	// Passed only to the same-Run test subprocess. Guard must present
	// its own mTLS client certificate against ACP's dedicated read-only
	// capability listener. Nothing here issues a Permit.
	if os.Getenv("ACP_LIVE_GUARD_COMPOSED") == "1" {
		trustedBinary := os.Getenv("ACP_DECISION_TRUSTED_TURN_BIN")
		if trustedBinary != "" {
			liveEnv = append(liveEnv, "DECISION_TRUSTED_TURN_BIN="+trustedBinary)
		}
		if !liveGuard || guardOrigin == "" || guardRootsFile == "" {
			t.Fatal("three-authority mode requires dedicated ACP Guard listener")
		}
		liveEnv = append(liveEnv,
			"DECISION_LIVE_GUARD_COMPOSED_ACP_ORIGIN="+guardOrigin,
			"DECISION_LIVE_GUARD_COMPOSED_ACP_PEER=spiffe://example.org/acp",
			"DECISION_LIVE_GUARD_COMPOSED_ACP_ROOTS="+guardRootsFile,
			"DECISION_LIVE_GUARD_COMPOSED_ACP_CERT="+guardClientFile,
			"DECISION_LIVE_GUARD_COMPOSED_ACP_KEY="+guardKeyFile)
		if config := os.Getenv("ACP_GUARD_BOUND_CONFIG"); config != "" {
			if !filepath.IsAbs(config) {
				t.Fatal("absolute restricted bound fixture required")
			}
			liveEnv = append(liveEnv, "DECISION_LIVE_GUARD_BOUND_CONFIG="+config)
			if os.Getenv("GUARD_EXTERNAL_METRICS_EFFECT") == "1" {
				liveEnv = append(liveEnv, "GUARD_EXTERNAL_METRICS_EFFECT=1")
				if os.Getenv("GUARD_EXTERNAL_KNOWN_READ") == "1" {
					liveEnv = append(liveEnv, "GUARD_EXTERNAL_KNOWN_READ=1")
				}
			}
			if os.Getenv("ACP_GUARD_RUNTIME_SUBMISSION") == "1" {
				liveEnv = append(liveEnv, "RUNTIME_GUARD_SUBMISSION=1")
			}
		}
	}
	// Compile the actual EngageGuard CapabilityAuthority client in its own
	// repository and call the real isolated ACP read-only server. This
	// runs on the SAME actual OAuth-admitted/reconciled Run, and specifically
	// after the original OAuth client is disabled then restored.
	var runGuardClient func(want int)
	if liveGuard {
		guardBinary := os.Getenv("ACP_GUARD_TEST_BIN")
		if guardBinary == "" {
			t.Fatal("missing independently compiled EngageGuard capability binary")
		}
		ready := false
		for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); {
			connection, err := net.DialTimeout("tcp", guardAddr, time.Second)
			if err == nil {
				_ = connection.Close()
				ready = true
				break
			}
			time.Sleep(50 * time.Millisecond)
		}
		if !ready {
			t.Fatal("ACP dedicated Guard capability listener did not start")
		}
		runGuardClient = func(want int) {
			t.Helper()
			expect := "verified"
			if want == http.StatusForbidden {
				expect = "revoked"
			}
			run := exec.Command(guardBinary, "-test.v", "-test.run=^TestExternalLiveACPCapabilityClient$", "-test.timeout=25s")
			run.Env = append(goldenPathChildEnvironment(),
				"GUARD_EXTERNAL_LIVE_ACP=1", "GUARD_ACP_EXPECT="+expect,
				"GUARD_ACP_ORIGIN="+guardOrigin, "GUARD_ACP_PEER=spiffe://example.org/acp",
				"GUARD_ACP_ROOTS="+guardRootsFile, "GUARD_ACP_CLIENT_CERT="+guardClientFile,
				"GUARD_ACP_CLIENT_KEY="+guardKeyFile, "GUARD_ACP_TENANT="+admitted.TenantID,
				"GUARD_ACP_RUN="+ref.RunID, "GUARD_ACP_AGENT="+admitted.AgentID,
				"GUARD_ACP_RELEASE="+admitted.ReleaseID, "GUARD_ACP_SESSION="+admitted.SessionID)
			output, err := run.CombinedOutput()
			marker := "real EngageGuard ACPCapabilityClient verified same-Run " + ref.RunID
			if expect == "revoked" {
				marker = "real EngageGuard ACPCapabilityClient denied revoked same-Run " + ref.RunID
			}
			if err != nil || !bytes.Contains(output, []byte("--- PASS: TestExternalLiveACPCapabilityClient ")) ||
				!bytes.Contains(output, []byte(marker)) {
				t.Fatalf("actual Guard ACP CapabilityAuthority %s failed: %v %s", expect, err, output)
			}
			t.Logf("independent real Guard ACP capability evidence: %s", output)
			if os.Getenv("ACP_LIVE_GUARD_PROTECTED") == "1" {
				// Use the SAME original real OAuth/Runtime Run and the SAME
				// independent ACP Guard-only mTLS listener. The trusted
				// Release remains SRE read-only: write escalation must be
				// denied before, during and after source revocation.
				protected := exec.Command(guardBinary, "-test.v", "-test.run=^TestExternalLiveACPProtectedWorkspaceClient$", "-test.timeout=25s")
				protected.Env = append(goldenPathChildEnvironment(),
					"GUARD_EXTERNAL_LIVE_PROTECTED_ACP=1", "GUARD_ACP_EXPECT="+expect,
					"GUARD_ACP_ORIGIN="+guardOrigin, "GUARD_ACP_PEER=spiffe://example.org/acp",
					"GUARD_ACP_ROOTS="+guardRootsFile, "GUARD_ACP_CLIENT_CERT="+guardClientFile,
					"GUARD_ACP_CLIENT_KEY="+guardKeyFile, "GUARD_ACP_TENANT="+admitted.TenantID,
					"GUARD_ACP_RUN="+ref.RunID, "GUARD_ACP_AGENT="+admitted.AgentID,
					"GUARD_ACP_RELEASE="+admitted.ReleaseID, "GUARD_ACP_SESSION="+admitted.SessionID,
					"GUARD_ACP_SUBJECT="+admitted.PrincipalSnapshot.SubjectID,
					"GUARD_ACP_POLICY="+admitted.PrincipalSnapshot.PolicyRevision)
				result, err := protected.CombinedOutput()
				marker := "actual ACP and independent Guard denied protected write on readonly same-Run " + ref.RunID + " while read remained verified"
				if expect == "revoked" {
					marker = "actual ACP and independent Guard denied protected write and revoked original OAuth source on same-Run " + ref.RunID
				}
				if err != nil || !bytes.Contains(result, []byte("--- PASS: TestExternalLiveACPProtectedWorkspaceClient ")) ||
					!bytes.Contains(result, []byte(marker)) {
					t.Fatalf("actual ACP/EngageGuard protected-readonly anti-escalation %s failed: %v %s", expect, err, result)
				}
				t.Logf("source-pinned ACP/Guard protected anti-escalation evidence: %s", result)
			}
		}
	}
	return func(want int) {
		t.Helper()
		body := call(h, http.MethodGet, path, want)
		pubBody := call(h, http.MethodGet, pubPath, want)
		if runGuardClient != nil {
			runGuardClient(want)
		}
		if want != http.StatusOK {
			return
		}
		verifyPublication(pubBody)
		if pubBody != first {
			t.Fatal("publication changed after catalog restoration")
		}
		var wire map[string]any
		if json.Unmarshal([]byte(body), &wire) != nil || wire["schema_version"] != "acp.run-authority.v1" ||
			wire["tenant_id"] != ref.TenantID || wire["run_intent_id"] != ref.RunIntentID ||
			wire["run_id"] != ref.RunID || wire["request_digest"] != ref.RequestDigest ||
			wire["agent_id"] != "agent-1" || wire["session_id"] != "session-1" ||
			wire["agent_release_id"] != "release-1" || wire["policy_revision"] != "policy-revision-1" ||
			strings.Contains(body, "acp-ci-runner") || strings.Contains(body, "admission_issuer") ||
			strings.Contains(body, "execution_input") || strings.Contains(body, "permit") {
			t.Fatalf("invalid returned authority reference: %s", body)
		}
	}, liveEnv, formal
}
