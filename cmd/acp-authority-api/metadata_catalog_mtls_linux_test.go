//go:build linux

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/avaargsh/agent-control-panel/internal/authorityhttp"
	"github.com/avaargsh/agent-control-panel/internal/runintent"
	runpg "github.com/avaargsh/agent-control-panel/internal/runintent/postgres"
	"github.com/jackc/pgx/v5/pgxpool"
)

// This gate uses the real ACP repository and existing production reader-role
// checker. Synthetic catalog and accepted Run fixture are not a Runtime ACK,
// authenticated business enrollment issuance, or protected-effect approval.
func TestMetadataObservationLiveCatalogMTLS(t *testing.T) {
	dsn := os.Getenv("PGTEST_DSN")
	if dsn == "" {
		t.Skip("PGTEST_DSN is not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	admin, database := isolatedAuthorityRoleTestDatabase(t, ctx, dsn)
	defer admin.Close(context.Background())
	const schema = "metadata_catalog"
	if _, err := admin.Exec(ctx, "CREATE SCHEMA "+schema); err != nil {
		t.Fatal(err)
	}
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	cfg.ConnConfig.Database = database
	cfg.ConnConfig.RuntimeParams["search_path"] = schema
	owner, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close()
	if err := runpg.Migrate(ctx, owner); err != nil {
		t.Fatal(err)
	}
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := owner.Exec(ctx, query, args...); err != nil {
			t.Fatal(err)
		}
	}
	marshal := func(v any) []byte {
		t.Helper()
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	hash := func(raw []byte) string { return fmt.Sprintf("%x", sha256.Sum256(raw)) }
	readSchema := func(kind string) []byte {
		t.Helper()
		raw, err := os.ReadFile(filepath.Join("..", "..", "contracts", "datahub", "v0.1", "lineage-capture."+kind+".schema.json"))
		if err != nil {
			t.Fatal(err)
		}
		var compact bytes.Buffer
		if err := json.Compact(&compact, raw); err != nil {
			t.Fatal(err)
		}
		return compact.Bytes()
	}
	in, out := readSchema("input"), readSchema("output")
	contract := authorityhttp.CapabilityContract{ID: "data.metadata.lineage.capture", Version: "0.1.0", InputSchema: in, OutputSchema: out, EffectClass: "protected_write", Idempotency: "guard_permit_once", TenantScoped: true}
	ref := authorityhttp.CapabilityRef{ID: contract.ID, Version: contract.Version, ContractSHA256: hash(marshal(contract)), InputSchemaRef: "sha256:" + hash(in), OutputSchemaRef: "sha256:" + hash(out), EffectClass: contract.EffectClass, Idempotency: contract.Idempotency, TenantScoped: true}
	now := time.Now().UTC().Truncate(time.Second)
	a := authorityhttp.Snapshot{SchemaVersion: "acp.run-authority.v1", TenantID: "tenant-metadata", ProjectID: "project-1", RunIntentID: "11111111-1111-4111-8111-111111111111", RunID: "22222222-2222-4222-8222-222222222222", AgentID: "agent-1", AgentReleaseID: "release-1", SessionID: "session-1", PrincipalID: "principal-1", SubjectID: "subject-1", ActorID: "subject-1", PolicyRevision: "policy-1"}
	scope := fmt.Sprintf(`{"resource_ref":"datahub-source.%s","arguments":{"dataset_urn":"urn:li:dataset:(sales)","snapshot_digest":"sha256:%s","candidate_digest":"sha256:%s","enrollment_digest":"sha256:%s"}}`, strings.Repeat("a", 64), strings.Repeat("b", 64), strings.Repeat("c", 64), strings.Repeat("d", 64))
	input := []byte(`{"objective":"datahub_lineage_capture","scope":` + scope + `}`)
	binding := strings.Repeat("e", 64)
	issued, expires := now.Add(-time.Minute).Format(time.RFC3339), now.Add(5*time.Minute).Format(time.RFC3339)
	release := []byte(fmt.Sprintf(`{"schema_version":"acp.protected-metadata-candidate.v1","tenant_id":"%s","project_id":"%s","agent_id":"%s","agent_release_id":"%s","policy_revision":"%s","issued_at":"%s","expires_at":"%s","scope":%s,"capability":%s,"approval_required":true,"tool_binding_digest":"%s","audience":"data-agent"}`, a.TenantID, a.ProjectID, a.AgentID, a.AgentReleaseID, a.PolicyRevision, issued, expires, scope, marshal(ref), binding))
	a.ConfigDigest = "sha256:" + hash(release)
	exec("INSERT INTO admission_tenants VALUES ($1,true)", a.TenantID)
	exec("INSERT INTO admission_projects VALUES ($1,$2,true,$3)", a.TenantID, a.ProjectID, a.PolicyRevision)
	exec("INSERT INTO admission_principals VALUES ($1,'https://identity.example.test','alice',$2,$3,true)", a.TenantID, a.PrincipalID, a.SubjectID)
	exec("INSERT INTO admission_memberships VALUES ($1,$2,$3,'original-client','RUNNER',true),($1,$2,$3,'replacement-client','RUNNER',true)", a.TenantID, a.ProjectID, a.PrincipalID)
	exec("INSERT INTO admission_releases VALUES ($1,$2,$3,$4,$5,true)", a.TenantID, a.ProjectID, a.AgentID, a.AgentReleaseID, a.ConfigDigest)
	exec("INSERT INTO admission_sessions VALUES ($1,$2,$3,$4,$5,$6,true)", a.TenantID, a.ProjectID, a.SessionID, a.AgentID, a.AgentReleaseID, a.PrincipalID)
	intent := runintent.Intent{ID: a.RunIntentID, TenantID: a.TenantID, PrincipalID: a.PrincipalID, ProjectID: a.ProjectID, AgentID: a.AgentID, ReleaseID: a.AgentReleaseID, SessionID: a.SessionID, IdempotencyKey: "metadata-fixture", Version: 1, Status: runintent.Pending}
	intent.RequestDigest, err = runintent.ExecutionInputDigest(intent, input)
	if err != nil {
		t.Fatal(err)
	}
	a.RequestDigest = intent.RequestDigest
	claims := runpg.CatalogClaims{Issuer: "https://identity.example.test", Subject: "alice", ClientID: "original-client", ExpiresAt: now.Add(time.Hour)}
	repo := runpg.New(owner)
	resolved, err := repo.ResolveCatalogAuthorization(ctx, intent, claims)
	if err != nil {
		t.Fatal(err)
	}
	intent.PrincipalSnapshot = resolved.Snapshot
	event := runpg.Event{ID: "33333333-3333-4333-8333-333333333333", Producer: "agent-control-panel", Type: "agent.run-intent.created", SchemaVersion: 1, TenantID: a.TenantID, AggregateType: "run_intent", AggregateID: a.RunIntentID, AggregateVersion: 1, OccurredAt: now, CorrelationID: "metadata-fixture", Payload: json.RawMessage(`{"run_intent_id":"` + a.RunIntentID + `"}`)}
	if _, created, err := repo.CreateWithCatalog(ctx, intent, event, input, claims); err != nil || !created {
		t.Fatalf("catalog admission fixture: %v %v", created, err)
	}
	// Test-only accepted binding; do not infer a real Runtime receipt.
	exec("UPDATE run_intents SET status='ACCEPTED',runtime_run_id=$2,workflow_id=$3,version=version+1 WHERE id=$1::uuid", intent.ID, a.RunID, "agent-run/v1/"+a.RunID)
	role := fmt.Sprintf("acp_metadata_reader_%d", time.Now().UnixNano())
	var passwordBytes [24]byte
	if _, err := rand.Read(passwordBytes[:]); err != nil {
		t.Fatal(err)
	}
	password := fmt.Sprintf("%x", passwordBytes)
	exec("CREATE ROLE " + role + " LOGIN PASSWORD '" + password + "'")
	defer func() {
		if _, err := admin.Exec(context.Background(), "DROP OWNED BY "+role); err != nil {
			t.Errorf("drop reader grants: %v", err)
		}
		if _, err := admin.Exec(context.Background(), "DROP ROLE "+role); err != nil {
			t.Errorf("drop reader: %v", err)
		}
	}()
	exec("GRANT USAGE ON SCHEMA " + schema + " TO " + role)
	for _, table := range []string{"run_intents", "admission_tenants", "admission_projects", "admission_principals", "admission_memberships", "admission_releases", "admission_sessions"} {
		exec("GRANT SELECT ON " + schema + "." + table + " TO " + role)
	}
	readerCfg := cfg.Copy()
	readerCfg.ConnConfig.User, readerCfg.ConnConfig.Password = role, password
	readerCfg.ConnConfig.RuntimeParams["default_transaction_read_only"] = "on"
	reader, err := pgxpool.NewWithConfig(ctx, readerCfg)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	if err := verifyAuthorityDatabaseRole(ctx, reader); err != nil {
		t.Fatal(err)
	}
	if err := verifyAuthorityDatabaseRole(ctx, owner); err == nil {
		t.Fatal("owner passed role guard")
	}
	enrollment, releases := t.TempDir(), t.TempDir()
	if err := os.Chmod(enrollment, 0750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(releases, hash(release)+".json"), release, 0600); err != nil {
		t.Fatal(err)
	}
	projection := []byte(fmt.Sprintf(`{"schema_version":"acp.metadata-enrollment-projection.v1","authority":%s,"enabled":true,"issued_at":"%s","expires_at":"%s","scope":%s,"tool_binding_digest":"%s"}`, marshal(a), issued, expires, scope, binding))
	path := filepath.Join(enrollment, hash([]byte("acp-metadata-enrollment-projection-v1\x00"+a.TenantID+"\x00"+a.ProjectID+"\x00"+a.RunID))+".json")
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
	const peer = "spiffe://example.org/decision/metadata"
	h, closer, err := authorityhttp.NewDataHubCandidateObservationHandler(runpg.New(reader), func(ctx context.Context) error { return verifyAuthorityDatabaseRole(ctx, reader) }, enrollment, uint32(os.Geteuid()), uint32(os.Getegid()), os.DirFS(releases), peer, a.TenantID, in, out)
	if err != nil {
		t.Fatal(err)
	}
	defer closer.Close()
	serverCert, clientCert, roots := metadataCatalogTLS(t, peer)
	server := httptest.NewUnstartedServer(h)
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots, Certificates: []tls.Certificate{serverCert}}
	server.StartTLS()
	defer server.Close()
	client := &http.Client{Timeout: 6 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots, Certificates: []tls.Certificate{clientCert}}}}
	defer client.CloseIdleConnections()
	want := fmt.Sprintf(`{"schema_version":"acp.metadata-candidate-observation.v1","authority":%s,"scope":%s,"capability":%s,"tool_binding_digest":"%s","input_digest":"sha256:%s"}`, marshal(a), scope, marshal(ref), binding, hash(append([]byte("runtime-metadata-decision-input-v1\x00"), input...)))
	call := func(status int) {
		t.Helper()
		res, err := client.Get(server.URL + "/internal/v1/metadata-candidate-observation/" + a.RunID)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		raw, err := io.ReadAll(io.LimitReader(res.Body, 16385))
		if err != nil || res.StatusCode != status || res.Header.Get("Cache-Control") != "no-store" {
			t.Fatalf("HTTP %d want %d: %s %v", res.StatusCode, status, raw, err)
		}
		if status == 200 && string(bytes.TrimSpace(raw)) != want {
			t.Fatal("authority did not match independently constructed fixture")
		}
		if status != 200 && (strings.Contains(string(raw), a.RunID) || strings.Contains(string(raw), "dataset_urn")) {
			t.Fatal("denial leaked observation")
		}
	}
	call(200)
	exec("GRANT UPDATE ON " + schema + ".admission_projects TO " + role)
	call(503)
	exec("REVOKE UPDATE ON " + schema + ".admission_projects FROM " + role)
	call(200)
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	call(503)
	exec("UPDATE admission_memberships SET enabled=false WHERE client_id='original-client'")
	publish() // Restore the exact still-unexpired projection bytes.
	call(403) // Replacement RUNNER membership cannot resurrect original admission.
	exec("UPDATE admission_memberships SET enabled=true WHERE client_id='original-client'")
	call(200) // Explicitly document the existing reversible catalog limitation.
	exec("UPDATE admission_projects SET policy_revision='policy-2'")
	call(403)
	exec("UPDATE admission_projects SET policy_revision='policy-1'")
	call(200)
	exec("UPDATE admission_releases SET enabled=false")
	call(403)
}

func metadataCatalogTLS(t *testing.T, peer string) (tls.Certificate, tls.Certificate, *x509.CertPool) {
	t.Helper()
	now := time.Now()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	root := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, root, root, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	mint := func(serial int64, server bool) tls.Certificate {
		t.Helper()
		p, k, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		leaf := &x509.Certificate{SerialNumber: big.NewInt(serial), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature}
		if server {
			leaf.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
			leaf.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
		} else {
			leaf.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
			u, err := url.Parse(peer)
			if err != nil {
				t.Fatal(err)
			}
			leaf.URIs = []*url.URL{u}
		}
		b, err := x509.CreateCertificate(rand.Reader, leaf, ca, p, key)
		if err != nil {
			t.Fatal(err)
		}
		return tls.Certificate{Certificate: [][]byte{b, der}, PrivateKey: k}
	}
	return mint(2, true), mint(3, false), roots
}
