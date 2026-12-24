package runtimeinspect

// Same-Run controller for the opt-in local reviewer operator acceptance.
// The writer and OAuth credential remain in ACP. Guard only receives a
// certificate authority, a short-lived grant decision and the real ACP reader
// endpoint; a separate Guard mTLS action evidence listener resolves the hash.
import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/avaargsh/agent-control-panel/internal/admission"
	"github.com/avaargsh/agent-control-panel/internal/authorityhttp"
	"github.com/avaargsh/agent-control-panel/internal/runintent"
	runpg "github.com/avaargsh/agent-control-panel/internal/runintent/postgres"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const formalReviewerActor = "isolated-metrics-reviewer"
const formalIssuerPrincipal = "isolated-formal-grant-issuer"
const formalIssuerClient = "acp-ci-reviewer-issuer"
const formalIssuerPeer = "spiffe://example.org/ns/acp/sa/formal-reviewer-issuer"

const formalExecutorSPIFFE = "spiffe://platform.example/ns/engageguard/sa/metrics-executor"

type formalReviewerController struct {
	registryFile                                                                   string
	executorFiles                                                                  map[string][]byte
	executorSnapshot                                                               authorityhttp.LocalExecutorRegistrySnapshot
	pool                                                                           *pgxpool.Pool
	bin, dir, dsnFile, issuerCA, issuerSecretFile, clientCert, clientKey, clientCA string
	writer                                                                         string
	oid                                                                            uint32
	pin                                                                            string
	tenant, project, runID, reviewerPrincipal, reviewerClient, policy              string
	issuer                                                                         admission.Identity
}

func writeFormalPrivate(dir, name string, b []byte) (string, error) {
	p := filepath.Join(dir, name)
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, b, 0600); err != nil {
		return "", err
	}
	if err := os.Rename(tmp, p); err != nil {
		return "", err
	}
	return p, nil
}
func (c *formalReviewerController) freshBearer(ctx context.Context) (string, admission.Identity, error) {
	return c.tokenWithScope(ctx, admission.ReviewerGrantManageScope)
}

func (c *formalReviewerController) tokenWithScope(ctx context.Context, scope string) (string, admission.Identity, error) {
	var zero admission.Identity
	issuer := os.Getenv("ACP_REAL_IDP_ISSUER")
	raw, err := os.ReadFile(c.issuerCA)
	if err != nil {
		return "", zero, err
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(raw) {
		return "", zero, errors.New("issuer root missing")
	}
	transport := &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots}}
	h := &http.Client{Transport: transport, Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	defer h.CloseIdleConnections()
	form := url.Values{"grant_type": {"client_credentials"}, "scope": {scope}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, issuer+"/protocol/openid-connect/token", strings.NewReader(form.Encode()))
	if err != nil {
		return "", zero, err
	}
	req.SetBasicAuth(formalIssuerClient, os.Getenv("ACP_REAL_REVIEWER_ISSUER_SECRET"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	res, err := h.Do(req)
	if err != nil {
		return "", zero, err
	}
	defer res.Body.Close()
	var issued struct {
		Token string `json:"access_token"`
	}
	if res.StatusCode != http.StatusOK || json.NewDecoder(io.LimitReader(res.Body, 65536)).Decode(&issued) != nil || issued.Token == "" {
		return "", zero, errors.New("actual reviewer issuer token rejected")
	}
	auth, err := admission.NewIntrospector(admission.IntrospectionConfig{Endpoint: issuer + "/protocol/openid-connect/token/introspect", Issuer: issuer, Audience: "acp-control-plane", ClientID: "acp-control-plane", ClientSecret: os.Getenv("ACP_REAL_IDP_SECRET"), HTTPClient: h})
	if err != nil {
		return "", zero, err
	}
	id, err := auth.Authenticate(ctx, issued.Token)
	if err != nil || id.ClientID != formalIssuerClient || id.Subject == "" || (scope == admission.ReviewerGrantManageScope) != strings.Contains(" "+id.Scope+" ", " "+admission.ReviewerGrantManageScope+" ") {
		return "", zero, errors.New("real reviewer issuer introspection rejected")
	}
	return issued.Token, id, nil
}

func prepareFormalReviewerController(t *testing.T, pool *pgxpool.Pool, dsn string, ref runpg.ExecutionAuthorityRef, admitted runintent.Intent, authorityReader, reviewerReader, bin string) *formalReviewerController {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()
	f := &formalReviewerController{pool: pool, bin: bin, dir: dir, tenant: ref.TenantID, project: admitted.ProjectID, runID: ref.RunID, reviewerPrincipal: formalReviewerActor, reviewerClient: "isolated-reviewer-client", policy: admitted.PrincipalSnapshot.PolicyRevision}
	write := func(name string, b []byte) string {
		t.Helper()
		p, err := writeFormalPrivate(dir, name, b)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	raw, err := os.ReadFile(os.Getenv("ACP_REAL_IDP_CA"))
	if err != nil {
		t.Fatal(err)
	}
	f.issuerCA = write("issuer-ca.pem", raw)
	f.issuerSecretFile = write("introspection.key", []byte(os.Getenv("ACP_REAL_IDP_SECRET")))
	_, identity, err := f.freshBearer(ctx)
	if err != nil {
		t.Fatal(err)
	}
	f.issuer = identity
	for _, entry := range []struct {
		q    string
		args []any
	}{
		{"INSERT INTO admission_principals VALUES ($1,$2,$3,$4,$5,true)", []any{f.tenant, identity.Issuer, identity.Subject, formalIssuerPrincipal, formalIssuerPrincipal}},
		{"INSERT INTO admission_memberships VALUES ($1,$2,$3,$4,'RUNNER',true)", []any{f.tenant, f.project, formalIssuerPrincipal, formalIssuerClient}},
		{"INSERT INTO admission_principals VALUES ($1,$2,$3,$4,$5,true)", []any{f.tenant, identity.Issuer, "fixture-reviewer-identity", f.reviewerPrincipal, formalReviewerActor}},
		{"INSERT INTO admission_memberships VALUES ($1,$2,$3,$4,'RUNNER',true)", []any{f.tenant, f.project, f.reviewerPrincipal, f.reviewerClient}},
	} {
		if _, err := pool.Exec(ctx, entry.q, entry.args...); err != nil {
			t.Fatal(err)
		}
	}
	var secret [24]byte
	if _, err = rand.Read(secret[:]); err != nil {
		t.Fatal(err)
	}
	password := hex.EncodeToString(secret[:])
	f.writer = "acp_reviewer_writer_" + password[:16]
	writerQuoted := pgx.Identifier{f.writer}.Sanitize()
	for _, q := range []string{
		"CREATE ROLE " + writerQuoted + " LOGIN PASSWORD '" + password + "'",
		"GRANT USAGE ON SCHEMA public TO " + writerQuoted,
		"GRANT SELECT ON admission_tenants,admission_projects,admission_principals,admission_memberships,admission_reviewer_grants TO " + writerQuoted,
		"GRANT INSERT ON admission_reviewer_grants TO " + writerQuoted,
		"GRANT UPDATE (revoked_at) ON admission_reviewer_grants TO " + writerQuoted,
	} {
		if _, err := pool.Exec(ctx, q); err != nil {
			t.Fatal("isolated reviewer writer provision failed")
		}
	}
	writerURL, err := url.Parse(dsn)
	if err != nil {
		t.Fatal(err)
	}
	writerURL.User = url.UserPassword(f.writer, password)
	f.dsnFile = write("writer-dsn", []byte(writerURL.String()))
	ownerSource := dsn
	if os.Getenv("ACP_INSTALLED_DEVCTL") != "" {
		ownerURL, err := url.Parse(dsn)
		if err != nil || ownerURL.Path != "/acp_dev" || ownerURL.Hostname() != "127.0.0.1" {
			t.Fatal("installed owner DSN rejected")
		}
		password, err := os.ReadFile(os.Getenv("ACP_INSTALLED_ACP_PASSWORD_FILE"))
		if err != nil {
			t.Fatal("installed owner password unavailable")
		}
		ownerURL.User = url.UserPassword("acp_dev", strings.TrimSpace(string(password)))
		ownerSource = ownerURL.String()
	}
	ownerDSN := write("owner-dsn", []byte(ownerSource))
	bindings := []runpg.ReviewerTenantPolicyBinding{}
	for _, b := range []struct {
		name           string
		catalog, write bool
	}{{authorityReader, true, false}, {reviewerReader, false, false}, {f.writer, false, true}} {
		var oid uint32
		if err := pool.QueryRow(ctx, "SELECT oid FROM pg_catalog.pg_roles WHERE rolname=$1", b.name).Scan(&oid); err != nil {
			t.Fatal(err)
		}
		bindings = append(bindings, runpg.ReviewerTenantPolicyBinding{Login: b.name, RoleOID: oid, Tenant: f.tenant, CatalogOnly: b.catalog, Writer: b.write})
		if b.write {
			f.oid = oid
		}
	}
	t.Cleanup(func() {
		cleanup, stop := context.WithTimeout(context.Background(), 10*time.Second)
		defer stop()
		admin, err := pgx.Connect(cleanup, dsn)
		if err != nil {
			t.Error("isolated reviewer cleanup unavailable")
			return
		}
		defer admin.Close(cleanup)
		// Only this isolated Golden DB's policies are removed before dropping
		// the disposable LOGINs; no user/production catalog is modified.
		for _, b := range bindings {
			for _, table := range []string{"admission_tenants", "admission_projects", "admission_principals", "admission_memberships", "admission_reviewer_grants", "reviewer_grant_audit"} {
				for _, kind := range []string{"select", "insert", "update", "catalog_lock", "catalog_no_write"} {
					for _, prefix := range []string{"reviewer_tenant_", "reviewer_audit_"} {
						p := pgx.Identifier{fmt.Sprintf("%s%d_%s", prefix, b.RoleOID, kind)}.Sanitize()
						_, _ = admin.Exec(cleanup, "DROP POLICY IF EXISTS "+p+" ON "+pgx.Identifier{table}.Sanitize())
					}
				}
			}
		}
		if _, err := admin.Exec(cleanup, "DROP OWNED BY "+writerQuoted); err != nil {
			t.Error("writer cleanup failed")
		}
		if _, err := admin.Exec(cleanup, "DROP ROLE "+writerQuoted); err != nil {
			t.Error("writer role cleanup failed")
		}
	})
	profileRaw, _ := json.Marshal(map[string]any{"schema_version": "acp.local-reviewer-profile.v1", "database_url_file": ownerDSN, "schema": "public", "bindings": bindings, "writer_login": f.writer})
	profile := write("profile.json", profileRaw)
	cmd := exec.CommandContext(ctx, bin, "--local-reviewer-profile-config", profile)
	cmd.Env = goldenPathChildEnvironment()
	var output bytes.Buffer
	cmd.Stdout = &output
	cmd.Stderr = &output
	if err := cmd.Run(); err != nil {
		t.Fatalf("actual owner profile CLI: %v %s", err, output.String())
	}
	var receipt struct {
		Version   int    `json:"migration_version"`
		WriterOID uint32 `json:"writer_oid"`
		Pin       string `json:"catalog_fingerprint"`
	}
	if json.Unmarshal(output.Bytes(), &receipt) != nil || receipt.Version != 20 || receipt.WriterOID != f.oid || len(receipt.Pin) != 64 {
		t.Fatal("owner-attested v20 profile receipt missing")
	}
	f.pin = receipt.Pin
	_, _, client := testSPIFFECertificatesFor(t, "spiffe://example.org/unused", formalIssuerPeer)
	f.clientCert = filepath.Join(dir, "review-issuer.pem")
	f.clientKey = filepath.Join(dir, "review-issuer.key")
	writeProcessCertificate(t, f.clientCert, f.clientKey, client)
	f.clientCA = write("reviewer-client-ca.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: client.Certificate[1]}))
	if err := f.prepareExecutorRegistry(); err != nil {
		t.Fatal(err)
	}
	t.Log("ACP_LOCAL_REVIEWER_PROFILE_PASS version=20 isolated_owner=true")
	return f
}

// Owner-provisioned local credentials. Two valid leaves share a workload
// SPIFFE URI, but the real registry permits only the explicitly pinned leaf.
func (f *formalReviewerController) prepareExecutorRegistry() error {
	f.executorFiles = make(map[string][]byte)
	now := time.Now().UTC().Truncate(time.Microsecond)
	caPub, caKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	caTemplate := &x509.Certificate{SerialNumber: big.NewInt(1001), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, caPub, caKey)
	if err != nil {
		return err
	}
	ca, err := x509.ParseCertificate(caDER)
	if err != nil {
		return err
	}
	f.executorFiles["formal-executor-ca.pem"] = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	var leafHash string
	for i, kind := range []string{"executor", "wrong-executor"} {
		pub, key, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return err
		}
		uri, _ := url.Parse(formalExecutorSPIFFE)
		leaf := &x509.Certificate{SerialNumber: big.NewInt(int64(1002 + i)), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, URIs: []*url.URL{uri}}
		der, err := x509.CreateCertificate(rand.Reader, leaf, ca, pub, caKey)
		if err != nil {
			return err
		}
		k, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			return err
		}
		f.executorFiles["formal-"+kind+".pem"] = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
		f.executorFiles["formal-"+kind+".key"] = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: k})
		if i == 0 {
			hash := sha256.Sum256(der)
			leafHash = hex.EncodeToString(hash[:])
		}
	}
	rootHash := sha256.Sum256(caDER)
	binding := sha256.Sum256([]byte(`{"schema_version":"acp.tool-binding.v1","capability_id":"sre.metrics.read","capability_version":"1.0.0","tool_id":"fixture-sre.metrics.read","tool_version":"1.0.0","audience":"fixture-sre-executor"}`))
	f.executorSnapshot = authorityhttp.LocalExecutorRegistrySnapshot{SchemaVersion: authorityhttp.LocalExecutorRegistrySchema, Events: []authorityhttp.LocalExecutorCredentialEvent{
		{Scope: authorityhttp.LocalExecutorCredentialScope{TenantID: f.tenant, Audience: "fixture-sre-executor", ToolBindingDigest: hex.EncodeToString(binding[:]), ExecutorSPIFFEID: formalExecutorSPIFFE, LeafSHA256: leafHash, TrustRootSHA256: hex.EncodeToString(rootHash[:])}, Revision: 1, Status: "ACTIVE", NotBefore: now.Add(-time.Minute), ExpiresAt: now.Add(10 * time.Minute)},
	}}
	raw, err := json.Marshal(f.executorSnapshot)
	if err != nil {
		return err
	}
	f.registryFile, err = writeFormalPrivate(f.dir, "executor-registry.json", raw)
	return err
}

type formalReviewerOffer struct {
	RunID       string `json:"run_id"`
	OperationID string `json:"operation_id"`
	ActionHash  string `json:"action_hash"`
	Policy      string `json:"policy_revision"`
	Origin      string `json:"origin"`
	ServerCA    string `json:"server_ca"`
}

const formalEvidencePeer = "spiffe://example.org/ns/guard/sa/reviewer-evidence"

func formalEvidencePeerForFixture() string {
	if os.Getenv("GUARD_LITERAL_COMPOSED_FULL") == "1" {
		return "spiffe://platform.example/ns/guard/sa/reviewer-evidence"
	}
	return formalEvidencePeer
}

func (f *formalReviewerController) coordinate(ctx context.Context, dir string) error {
	raw, err := os.ReadFile(f.clientCA)
	if err != nil {
		return err
	}
	for name, data := range f.executorFiles {
		if _, err := writeFormalPrivate(dir, name, data); err != nil {
			return err
		}
	}
	if _, err = writeFormalPrivate(dir, "formal-review-client-ca.pem", raw); err != nil {
		return err
	}
	wait := func(name string) ([]byte, error) {
		deadline := time.Now().Add(3 * time.Minute)
		for time.Now().Before(deadline) {
			raw, err := os.ReadFile(filepath.Join(dir, name))
			if err == nil && len(raw) > 0 {
				return raw, nil
			}
			if err != nil && !os.IsNotExist(err) {
				return nil, err
			}
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(50 * time.Millisecond):
			}
		}
		return nil, fmt.Errorf("missing %s", name)
	}
	raw, err = wait("formal-review-offer.json")
	if err != nil {
		return err
	}
	var offer formalReviewerOffer
	if json.Unmarshal(raw, &offer) != nil || offer.RunID != f.runID || offer.Policy != f.policy || offer.OperationID == "" || len(offer.ActionHash) != 64 {
		return errors.New("same-Run reviewer offer rejected")
	}
	serverCA, err := writeFormalPrivate(f.dir, "guard-evidence-ca.pem", []byte(offer.ServerCA))
	if err != nil {
		return err
	}
	issue := admission.ReviewerGrantIntent{TenantID: f.tenant, ProjectID: f.project, PrincipalID: f.reviewerPrincipal, ClientID: f.reviewerClient, OperationID: offer.OperationID, ActionHash: offer.ActionHash, Permission: "approval.decide", PolicyRevision: f.policy, Command: "issue", ExpiresAt: time.Now().UTC().Truncate(time.Microsecond).Add(3 * time.Minute)}
	revoke := issue
	revoke.Command = "revoke"
	revoke.ExpiresAt = time.Time{}
	expiry := time.Now().UTC().Truncate(time.Microsecond).Add(4 * time.Minute)
	entries := []admission.ReviewerIssuerEntry{}
	for _, q := range []admission.ReviewerGrantIntent{issue, revoke} {
		entries = append(entries, admission.ReviewerIssuerEntry{Issuer: f.issuer.Issuer, Subject: f.issuer.Subject, ClientID: f.issuer.ClientID, PrincipalID: formalIssuerPrincipal, Intent: q})
	}
	type result struct {
		Changed         bool       `json:"changed"`
		Historical      bool       `json:"historical"`
		RequestDigest   string     `json:"request_digest"`
		AuthorityDigest string     `json:"authority_digest"`
		RevokedAt       *time.Time `json:"revoked_at"`
	}
	applyWith := func(q admission.ReviewerGrantIntent, id, pin, scope string, allowlist []admission.ReviewerIssuerEntry) (result, error) {
		var zero result
		token, identity, err := f.tokenWithScope(ctx, scope)
		if err != nil || identity.Subject != f.issuer.Subject {
			return zero, errors.New("fresh actual issuer credential unavailable")
		}
		bearer, err := writeFormalPrivate(f.dir, "bearer", []byte(token))
		if err != nil {
			return zero, err
		}
		cfg := map[string]any{"schema_version": "acp.local-reviewer-grant.v1", "database_url_file": f.dsnFile, "schema": "public", "writer_login": f.writer, "writer_oid": f.oid, "catalog_fingerprint": pin,
			"oauth":             map[string]any{"issuer": f.issuer.Issuer, "audience": "acp-control-plane", "introspection_client_id": "acp-control-plane", "introspection_secret_file": f.issuerSecretFile, "ca_file": f.issuerCA},
			"guard":             map[string]any{"origin": offer.Origin, "server_spiffe_id": formalEvidencePeerForFixture(), "client_spiffe_id": formalIssuerPeer, "ca_file": serverCA, "certificate_file": f.clientCert, "private_key_file": f.clientKey},
			"policy_expires_at": expiry, "operator_allowlist": allowlist, "bearer_file": bearer, "request_id": id, "intent": q}
		encoded, _ := json.Marshal(cfg)
		config, err := writeFormalPrivate(f.dir, "grant.json", encoded)
		if err != nil {
			return zero, err
		}
		cmd := exec.CommandContext(ctx, f.bin, "--local-reviewer-grant-config", config)
		cmd.Env = goldenPathChildEnvironment()
		output, err := cmd.CombinedOutput()
		if err != nil {
			return zero, fmt.Errorf("actual reviewer grant CLI: %v %s", err, output)
		}
		var r result
		if json.Unmarshal(output, &r) != nil || len(r.RequestDigest) != 64 || len(r.AuthorityDigest) != 64 {
			return zero, errors.New("durable grant receipt invalid")
		}
		return r, nil
	}
	apply := func(q admission.ReviewerGrantIntent, id string) (result, error) {
		return applyWith(q, id, f.pin, admission.ReviewerGrantManageScope, entries)
	}
	// Real issuer without management scope, wrong owner pin and exact
	// allowlisted but forged action hash all fail before any grant/audit row.
	if _, err := applyWith(issue, "c1010000-0000-4000-8000-000000000003", f.pin, "acp-ci-observe", entries); err == nil {
		return errors.New("real issuer without manage scope obtained grant")
	}
	if _, err := applyWith(issue, "c1010000-0000-4000-8000-000000000004", strings.Repeat("f", 64), admission.ReviewerGrantManageScope, entries); err == nil {
		return errors.New("unattested writer pin obtained grant")
	}
	forged := issue
	forged.ActionHash = strings.Repeat("e", 64)
	if forged.ActionHash == issue.ActionHash {
		forged.ActionHash = strings.Repeat("d", 64)
	}
	forgedEntries := []admission.ReviewerIssuerEntry{{Issuer: f.issuer.Issuer, Subject: f.issuer.Subject, ClientID: f.issuer.ClientID, PrincipalID: formalIssuerPrincipal, Intent: forged}}
	if _, err := applyWith(forged, "c1010000-0000-4000-8000-000000000005", f.pin, admission.ReviewerGrantManageScope, forgedEntries); err == nil {
		return errors.New("Guard evidence mismatch obtained grant")
	}
	var g0, a0 int
	if err := f.pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM admission_reviewer_grants WHERE operation_id=$1::uuid),(SELECT count(*) FROM reviewer_grant_audit WHERE operation_id=$1::uuid)`, offer.OperationID).Scan(&g0, &a0); err != nil || g0 != 0 || a0 != 0 {
		return errors.New("negative reviewer operations changed ledger")
	}
	const issueID = "c1010000-0000-4000-8000-000000000001"
	const revokeID = "c1010000-0000-4000-8000-000000000002"
	first, err := apply(issue, issueID)
	if err != nil || !first.Changed || first.Historical {
		return fmt.Errorf("formal issue: %v", err)
	}
	replayed, err := apply(issue, issueID)
	if err != nil || !replayed.Historical || first.RequestDigest != replayed.RequestDigest || first.AuthorityDigest != replayed.AuthorityDigest {
		return fmt.Errorf("formal issue replay: %v", err)
	}
	if _, err = writeFormalPrivate(dir, "formal-review-ready", []byte(offer.OperationID)); err != nil {
		return err
	}
	approved, err := wait("formal-review-approved")
	if err != nil || string(approved) != offer.OperationID {
		return fmt.Errorf("actual Guard approval did not use formal grant: %v", err)
	}
	revoked, err := apply(revoke, revokeID)
	if err != nil || !revoked.Changed || revoked.RevokedAt == nil {
		return fmt.Errorf("formal revoke: %v", err)
	}
	revokeReplay, err := apply(revoke, revokeID)
	if err != nil || !revokeReplay.Historical || revokeReplay.RevokedAt == nil || !revokeReplay.RevokedAt.Equal(*revoked.RevokedAt) {
		return errors.New("formal revoke replay did not return durable receipt")
	}
	var grants, audits int
	var isRevoked bool
	if err = f.pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM admission_reviewer_grants WHERE operation_id=$1::uuid),
		(SELECT count(*) FROM reviewer_grant_audit WHERE operation_id=$1::uuid),
		(SELECT revoked_at IS NOT NULL FROM admission_reviewer_grants WHERE operation_id=$1::uuid)`, offer.OperationID).Scan(&grants, &audits, &isRevoked); err != nil || grants != 1 || audits != 2 || !isRevoked {
		return fmt.Errorf("formal grant/audit readback failed: %v", err)
	}
	if _, err = writeFormalPrivate(dir, "formal-review-revoked", []byte(offer.OperationID)); err != nil {
		return err
	}
	// The independent local operator revokes the actual issued certificate,
	// not a synthetic ACTIVE callback inside the Guard test.
	revokeExecutor, err := wait("formal-executor-revoke")
	if err != nil || string(revokeExecutor) != offer.OperationID {
		return fmt.Errorf("executor revocation marker: %v", err)
	}
	event := f.executorSnapshot.Events[0]
	event.Revision = 2
	event.Status = "REVOKED"
	f.executorSnapshot.Events = append(f.executorSnapshot.Events, event)
	raw, err = json.Marshal(f.executorSnapshot)
	if err != nil {
		return err
	}
	if _, err = writeFormalPrivate(f.dir, "executor-registry.json", raw); err != nil {
		return err
	}
	_, err = writeFormalPrivate(dir, "formal-executor-revoked", []byte(offer.OperationID))
	return err
}
