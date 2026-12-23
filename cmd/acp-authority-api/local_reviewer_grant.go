// Local development operator entry point. The existing read-only authority
// listener never receives issuer bearer tokens or writer DSNs. The bounded
// one-shot process requires separately provisioned v20 writer privileges,
// an independent owner-attested catalog pin, real OAuth introspection, and
// live mTLS evidence of the exact accepted Guard action.
package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/avaargsh/agent-control-panel/internal/admission"
	runpg "github.com/avaargsh/agent-control-panel/internal/runintent/postgres"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const localReviewerGrantSchema = "acp.local-reviewer-grant.v1"

var (
	errLocalReviewerConfig        = errors.New("local reviewer grant configuration rejected")
	errLocalReviewerDenied        = errors.New("local reviewer grant denied or unavailable")
	errLocalReviewerCommitUnknown = errors.New("local reviewer grant commit outcome unknown; replay the exact request ID")
)

type localReviewerGrantConfig struct {
	SchemaVersion      string `json:"schema_version"`
	DatabaseURLFile    string `json:"database_url_file"`
	Schema             string `json:"schema"`
	WriterLogin        string `json:"writer_login"`
	WriterOID          uint32 `json:"writer_oid"`
	CatalogFingerprint string `json:"catalog_fingerprint"`
	Issuer             struct {
		Origin                string `json:"issuer"`
		Audience              string `json:"audience"`
		IntrospectionClientID string `json:"introspection_client_id"`
		SecretFile            string `json:"introspection_secret_file"`
		CAFile                string `json:"ca_file"`
	} `json:"oauth"`
	Guard struct {
		Origin   string `json:"origin"`
		Peer     string `json:"server_spiffe_id"`
		Client   string `json:"client_spiffe_id"`
		CAFile   string `json:"ca_file"`
		CertFile string `json:"certificate_file"`
		KeyFile  string `json:"private_key_file"`
	} `json:"guard"`
	PolicyExpiresAt time.Time                       `json:"policy_expires_at"`
	Entries         []admission.ReviewerIssuerEntry `json:"operator_allowlist"`
	BearerFile      string                          `json:"bearer_file"`
	RequestID       string                          `json:"request_id"`
	Intent          admission.ReviewerGrantIntent   `json:"intent"`
}

type localReviewerReceipt struct {
	SchemaVersion   string     `json:"schema_version"`
	RequestID       string     `json:"request_id"`
	Changed         bool       `json:"changed"`
	Historical      bool       `json:"historical"`
	RequestDigest   string     `json:"request_digest"`
	AuthorityDigest string     `json:"authority_digest"`
	RevokedAt       *time.Time `json:"revoked_at,omitempty"`
}

// A private regular file is opened once and checked via its actual fd. The
// final path may not be a symlink, device, FIFO, or group/world-accessible.
func readLocalReviewerFile(path string, limit int64) ([]byte, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, errLocalReviewerConfig
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, errLocalReviewerConfig
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 || st.Size() < 1 || st.Size() > limit {
		return nil, errLocalReviewerConfig
	}
	owner, ok := st.Sys().(*syscall.Stat_t)
	if !ok || owner.Uid != uint32(os.Geteuid()) {
		return nil, errLocalReviewerConfig
	}
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || len(b) == 0 || int64(len(b)) > limit {
		return nil, errLocalReviewerConfig
	}
	return b, nil
}
func localReviewerSecret(path string) (string, error) {
	raw, err := readLocalReviewerFile(path, 65536)
	if err != nil {
		return "", err
	}
	v := strings.TrimRight(string(raw), "\r\n")
	if v == "" || strings.ContainsAny(v, "\x00\r\n") {
		return "", errLocalReviewerConfig
	}
	return v, nil
}
func localReviewerRoots(path string) (*x509.CertPool, error) {
	raw, err := readLocalReviewerFile(path, 65536)
	if err != nil {
		return nil, err
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(raw) {
		return nil, errLocalReviewerConfig
	}
	return roots, nil
}

func localReviewerURL(value string, pathAllowed bool) (*url.URL, error) {
	u, err := url.Parse(value)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Opaque != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" ||
		u.RawPath != "" || u.String() != value || (!pathAllowed && u.Path != "") ||
		(u.Hostname() != "127.0.0.1" && (!pathAllowed || u.Hostname() != "localhost")) {
		return nil, errLocalReviewerConfig
	}
	port, e := strconv.Atoi(u.Port())
	if e != nil || port < 1 || port > 65535 || strconv.Itoa(port) != u.Port() {
		return nil, errLocalReviewerConfig
	}
	return u, nil
}

// Owner configuration still rejects ambiguous JSON, including aliases that
// encoding/json otherwise matches case-insensitively. Bound recursion before
// decoding so a malformed file cannot exhaust the stack.
func decodeLocalReviewerConfig(raw []byte, dst any) bool {
	scan := json.NewDecoder(bytes.NewReader(raw))
	scan.UseNumber()
	var value func(int) bool
	value = func(depth int) bool {
		if depth > 64 {
			return false
		}
		token, err := scan.Token()
		if err != nil {
			return false
		}
		d, ok := token.(json.Delim)
		if !ok {
			return true
		}
		switch d {
		case '{':
			seen := map[string]bool{}
			for scan.More() {
				k, err := scan.Token()
				name, ok := k.(string)
				if err != nil || !ok || seen[strings.ToLower(name)] {
					return false
				}
				seen[strings.ToLower(name)] = true
				if !value(depth + 1) {
					return false
				}
			}
			close, err := scan.Token()
			return err == nil && close == json.Delim('}')
		case '[':
			for scan.More() {
				if !value(depth + 1) {
					return false
				}
			}
			close, err := scan.Token()
			return err == nil && close == json.Delim(']')
		default:
			return false
		}
	}
	if !value(0) {
		return false
	}
	if _, err := scan.Token(); err != io.EOF {
		return false
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	return dec.Decode(dst) == nil && dec.Decode(new(any)) == io.EOF
}

func parseLocalReviewerConfig(raw []byte) (localReviewerGrantConfig, error) {
	var c localReviewerGrantConfig
	if !decodeLocalReviewerConfig(raw, &c) || c.SchemaVersion != localReviewerGrantSchema ||
		!reviewerMutationSchema.MatchString(c.Schema) || strings.HasPrefix(c.Schema, "pg_") || c.Schema == "information_schema" ||
		c.WriterLogin == "" || c.WriterOID == 0 || !reviewerMutationDigest.MatchString(c.CatalogFingerprint) ||
		!reviewerMutationUUID.MatchString(c.RequestID) || c.Intent.TenantID == "" || len(c.Entries) == 0 {
		return localReviewerGrantConfig{}, errLocalReviewerConfig
	}
	issuer, err := localReviewerURL(c.Issuer.Origin, true)
	if err != nil || !strings.HasPrefix(issuer.Path, "/realms/") || strings.Count(issuer.Path, "/") != 2 || strings.HasSuffix(issuer.Path, "/") {
		return localReviewerGrantConfig{}, errLocalReviewerConfig
	}
	if _, err = localReviewerURL(c.Guard.Origin, false); err != nil {
		return localReviewerGrantConfig{}, errLocalReviewerConfig
	}
	return c, nil
}

// The installed developer database is a single exact name. Its installer
// owner is never interchangeable with the independently attested writer.
// The existing isolated reviewer/Golden Path profiles remain supported.
func localReviewerDatabaseAllowed(database, user string, owner bool) bool {
	if database == "acp_dev" {
		if owner {
			return user == "acp_dev"
		}
		return strings.HasPrefix(user, "acp_reviewer_writer_") && len(user) > len("acp_reviewer_writer_")
	}
	return database == "acp_reviewer_dev" || database == "acp_golden_bound" ||
		strings.HasPrefix(database, "acp_reviewer_ci_") || strings.HasPrefix(database, "acp_authority_isolated_")
}

// The explicit local envelope is not a production credential provider.
// Close the pool on every invocation; no listener, automatic retry or
// migration runs with writer credentials.
func runLocalReviewerGrant(ctx context.Context, path string, out io.Writer) error {
	if ctx == nil || out == nil || ctx.Err() != nil {
		return errLocalReviewerConfig
	}
	raw, err := readLocalReviewerFile(path, 1<<20)
	if err != nil {
		return err
	}
	c, err := parseLocalReviewerConfig(raw)
	if err != nil {
		return err
	}
	dsn, err := localReviewerSecret(c.DatabaseURLFile)
	if err != nil {
		return err
	}
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil || cfg.ConnConfig.Host != "127.0.0.1" || cfg.ConnConfig.Port == 0 || cfg.ConnConfig.TLSConfig != nil ||
		len(cfg.ConnConfig.Fallbacks) != 0 || cfg.ConnConfig.User != c.WriterLogin || cfg.ConnConfig.Password == "" ||
		!localReviewerDatabaseAllowed(cfg.ConnConfig.Database, cfg.ConnConfig.User, false) {
		return errLocalReviewerConfig
	}
	// Do not accept startup session overrides from a configuration DSN.
	cfg.ConnConfig.RuntimeParams = map[string]string{"search_path": c.Schema, "default_transaction_read_only": "off"}
	cfg.MaxConns = 1
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return errLocalReviewerDenied
	}
	defer pool.Close()
	secret, err := localReviewerSecret(c.Issuer.SecretFile)
	if err != nil {
		return err
	}
	bearer, err := localReviewerSecret(c.BearerFile)
	if err != nil {
		return err
	}
	issuerRoots, err := localReviewerRoots(c.Issuer.CAFile)
	if err != nil {
		return err
	}
	// Even localhost is dialled as numeric loopback; no DNS/proxy/redirect.
	// Preserve the HTTPS hostname for real Keycloak TLS verification.
	dialer := &net.Dialer{Timeout: 3 * time.Second}
	transport := &http.Transport{
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: issuerRoots},
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, e := net.SplitHostPort(addr)
			if e != nil || (host != "localhost" && host != "127.0.0.1") {
				return nil, errLocalReviewerConfig
			}
			return dialer.DialContext(ctx, network, net.JoinHostPort("127.0.0.1", port))
		},
	}
	defer transport.CloseIdleConnections()
	auth, err := admission.NewIntrospector(admission.IntrospectionConfig{
		Endpoint: c.Issuer.Origin + "/protocol/openid-connect/token/introspect", Issuer: c.Issuer.Origin,
		Audience: c.Issuer.Audience, ClientID: c.Issuer.IntrospectionClientID, ClientSecret: secret,
		HTTPClient: &http.Client{Transport: transport},
	})
	if err != nil {
		return errLocalReviewerConfig
	}
	policy, err := admission.NewReviewerIssuerPolicy(auth, runpg.New(pool), c.PolicyExpiresAt, c.Entries)
	if err != nil {
		return errLocalReviewerConfig
	}
	guardRoots, err := localReviewerRoots(c.Guard.CAFile)
	if err != nil {
		return err
	}
	cert, err := readLocalReviewerFile(c.Guard.CertFile, 65536)
	if err != nil {
		return err
	}
	key, err := readLocalReviewerFile(c.Guard.KeyFile, 65536)
	if err != nil {
		return err
	}
	credential, err := tls.X509KeyPair(cert, key)
	if err != nil {
		return errLocalReviewerConfig
	}
	client, err := admission.NewGuardReviewerActionEvidenceClient(c.Guard.Origin, c.Guard.Peer, c.Guard.Client, c.Intent.TenantID, guardRoots, credential)
	if err != nil {
		return errLocalReviewerConfig
	}
	defer client.CloseIdleConnections()
	tx, err := pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.Serializable})
	if err != nil {
		return errLocalReviewerDenied
	}
	defer func() {
		cleanup, stop := context.WithTimeout(context.Background(), 2*time.Second)
		defer stop()
		_ = tx.Rollback(cleanup)
	}()
	receipt, err := applyReviewerFormalGrantTransaction(ctx, tx, c.Schema, c.WriterLogin, c.WriterOID, c.CatalogFingerprint, policy, bearer, c.RequestID, c.Intent, client.ResolveReviewerActionEvidence)
	if err != nil {
		// Bounded development operator diagnostics contain only a static
		// category; never return the underlying DB, token, or HTTP details.
		switch {
		case errors.Is(err, admission.ErrUnauthenticated):
			return fmt.Errorf("%w: issuer authentication", errLocalReviewerDenied)
		case errors.Is(err, admission.ErrPolicyDenied):
			return fmt.Errorf("%w: policy or action evidence denied", errLocalReviewerDenied)
		case errors.Is(err, admission.ErrPolicyUnavailable):
			return fmt.Errorf("%w: current authority unavailable", errLocalReviewerDenied)
		default:
			return fmt.Errorf("%w: ledger or catalog preflight", errLocalReviewerDenied)
		}
	}
	if err = tx.Commit(ctx); err != nil {
		return errLocalReviewerCommitUnknown
	}
	r := localReviewerReceipt{SchemaVersion: "acp.local-reviewer-grant-receipt.v1", RequestID: c.RequestID,
		Changed: receipt.Changed, Historical: receipt.Historical, RequestDigest: receipt.RequestDigest, AuthorityDigest: receipt.AuthorityDigest}
	if !receipt.RevokedAt.IsZero() {
		at := receipt.RevokedAt.UTC()
		r.RevokedAt = &at
	}
	// A lost stdout/pipe response is also uncertain; never claim rollback.
	if err = json.NewEncoder(out).Encode(r); err != nil {
		return errLocalReviewerCommitUnknown
	}
	return nil
}
