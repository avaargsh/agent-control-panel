package main

import (
	"context"
	"crypto/rand"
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
	"strconv"
	"strings"
	"time"

	"github.com/avaargsh/agent-control-panel/internal/admission"
	"github.com/avaargsh/agent-control-panel/internal/issuegoal"
	runpg "github.com/avaargsh/agent-control-panel/internal/runintent/postgres"
	runtimeinspect "github.com/avaargsh/agent-control-panel/internal/runtimeinspect"
	"github.com/jackc/pgx/v5/pgxpool"
)

// The acceptance entry point is deliberately a trusted local development
// operator command, separate from the admission-only Goal HTTP host and its
// limited database login. It never creates an issuer/client identity, installs
// a credential, starts a worker or dispatches a protected effect.
type acceptConfig struct {
	pgAddress, pgPassword                        string
	issuer, endpoint, audience, clientID, secret string
	oauthCA                                      string
	runtimeOrigin, runtimeSPIFFE, runtimeCA      string
	runtimeCert, runtimeKey                      string
}

func acceptConfiguration(getenv func(string) string) (acceptConfig, error) {
	var c acceptConfig
	if getenv("ACP_DEV_ACCEPT_ENABLE") != "true" {
		return c, errors.New("local Runtime acceptance is disabled")
	}
	c = acceptConfig{
		pgAddress: getenv("ACP_DEV_PG_ADDRESS"), pgPassword: getenv("ACP_DEV_PG_PASSWORD_FILE"),
		issuer: getenv("ACP_DEV_OAUTH_ISSUER"), endpoint: getenv("ACP_DEV_OAUTH_ENDPOINT"),
		audience: getenv("ACP_DEV_OAUTH_AUDIENCE"), clientID: getenv("ACP_DEV_OAUTH_CLIENT_ID"),
		secret: getenv("ACP_DEV_OAUTH_CLIENT_SECRET_FILE"), oauthCA: getenv("ACP_DEV_OAUTH_CA_FILE"),
		runtimeOrigin: getenv("ACP_DEV_RUNTIME_ORIGIN"), runtimeSPIFFE: getenv("ACP_DEV_RUNTIME_SPIFFE_ID"),
		runtimeCA: getenv("ACP_DEV_RUNTIME_CA_FILE"), runtimeCert: getenv("ACP_DEV_RUNTIME_CLIENT_CERT_FILE"),
		runtimeKey: getenv("ACP_DEV_RUNTIME_CLIENT_KEY_FILE"),
	}
	host, port, err := net.SplitHostPort(c.pgAddress)
	if err != nil || host != "127.0.0.1" || !validPort(port) {
		return acceptConfig{}, errors.New("acceptance requires a numeric loopback development database address")
	}
	issuer, err := localHTTPS(c.issuer)
	if err != nil {
		return acceptConfig{}, errors.New("acceptance requires a local HTTPS identity issuer")
	}
	endpoint, err := localHTTPS(c.endpoint)
	if err != nil || endpoint.Host != issuer.Host || endpoint.Path == "" {
		return acceptConfig{}, errors.New("acceptance requires a trusted same-origin HTTPS introspection endpoint")
	}
	origin, err := localHTTPS(c.runtimeOrigin)
	if err != nil || origin.Path != "" {
		return acceptConfig{}, errors.New("acceptance requires a local HTTPS Runtime origin")
	}
	for _, value := range []string{c.pgPassword, c.audience, c.clientID, c.secret, c.oauthCA,
		c.runtimeSPIFFE, c.runtimeCA, c.runtimeCert, c.runtimeKey} {
		if value == "" {
			return acceptConfig{}, errors.New("explicit local acceptance configuration is incomplete")
		}
	}
	return c, nil
}

func validPort(raw string) bool {
	n, err := strconv.Atoi(raw)
	return err == nil && n > 0 && n <= 65535 && strconv.Itoa(n) == raw
}

func localHTTPS(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Hostname() != "127.0.0.1" ||
		!validPort(u.Port()) || u.User != nil || u.RawQuery != "" || u.ForceQuery ||
		u.Fragment != "" || u.Opaque != "" || u.String() != raw {
		return nil, errors.New("invalid local HTTPS origin")
	}
	return u, nil
}

// Accept only a bounded, regular operator-owned credential file. Lstat plus
// SameFile rejects symlink substitution without echoing paths or contents.
func readAcceptFile(path string, private bool, limit int64) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() == 0 || info.Size() > limit ||
		(private && info.Mode().Perm()&0077 != 0) {
		return nil, errors.New("required local acceptance file unavailable or invalid")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, errors.New("required local acceptance file unavailable or invalid")
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !opened.Mode().IsRegular() || !os.SameFile(info, opened) ||
		(private && opened.Mode().Perm()&0077 != 0) {
		return nil, errors.New("required local acceptance file unavailable or invalid")
	}
	raw, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || len(raw) == 0 || int64(len(raw)) > limit {
		return nil, errors.New("required local acceptance file unavailable or invalid")
	}
	return raw, nil
}

func acceptSecret(path string) (string, error) {
	b, err := readAcceptFile(path, true, 1<<16)
	if err != nil {
		return "", err
	}
	s := strings.TrimSuffix(string(b), "\n")
	if s == "" || strings.ContainsAny(s, "\r\n\x00") {
		return "", errors.New("invalid local acceptance credential file")
	}
	return s, nil
}

func acceptRoots(path string) (*x509.CertPool, error) {
	b, err := readAcceptFile(path, false, 1<<20)
	if err != nil {
		return nil, err
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(b) {
		return nil, errors.New("invalid local acceptance CA bundle")
	}
	return roots, nil
}

func runAcceptance(args []string, getenv func(string) string, out io.Writer) error {
	if len(args) != 3 || !isAcceptanceCommand(args[0]) {
		return errors.New("usage: acp-devctl accept|reconcile PREPARED_GOAL BEARER_FILE or admit-sre|accept-sre|reconcile-sre|start-sre|status-sre SRE_MANIFEST BEARER_FILE")
	}
	if os.Geteuid() == 0 {
		return errors.New("local acceptance requires a non-root development operator")
	}
	c, err := acceptConfiguration(getenv)
	if err != nil {
		return err
	}
	sre := strings.HasSuffix(args[0], "-sre")
	limit := int64(issuegoal.MaxPreparedBytes)
	if sre {
		limit = runtimeinspect.MaxSREManifestBytes
	}
	prepared, err := readAcceptFile(args[1], false, limit)
	if err != nil {
		return err
	}
	if sre {
		if runtimeinspect.ValidateSREManifest(prepared) != nil {
			return errors.New("invalid typed SRE manifest")
		}
	} else if _, _, _, err := issuegoal.DecodePrepared(prepared); err != nil {
		return errors.New("invalid prepared Goal")
	}
	bearer, err := acceptSecret(args[2])
	if err != nil {
		return err
	}
	password, err := acceptSecret(c.pgPassword)
	if err != nil || !devPassword.MatchString(password) {
		return errors.New("invalid development database password file")
	}
	oauthSecret, err := acceptSecret(c.secret)
	if err != nil {
		return err
	}
	oauthRoots, err := acceptRoots(c.oauthCA)
	if err != nil {
		return err
	}
	auth, err := admission.NewIntrospector(admission.IntrospectionConfig{
		Endpoint: c.endpoint, Issuer: c.issuer, Audience: c.audience,
		ClientID: c.clientID, ClientSecret: oauthSecret,
		HTTPClient: &http.Client{Transport: &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: oauthRoots, MinVersion: tls.VersionTLS12},
			Proxy:           nil,
		}},
	})
	if err != nil {
		return errors.New("invalid local acceptance OAuth configuration")
	}
	runtimeRoots, err := acceptRoots(c.runtimeCA)
	if err != nil {
		return err
	}
	certPEM, err := readAcceptFile(c.runtimeCert, false, 1<<20)
	if err != nil {
		return err
	}
	keyPEM, err := readAcceptFile(c.runtimeKey, true, 1<<16)
	if err != nil {
		return err
	}
	identity, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return errors.New("invalid local acceptance workload identity")
	}
	client, err := runtimeinspect.NewClient(c.runtimeOrigin, c.runtimeSPIFFE, runtimeRoots, identity)
	if err != nil {
		return errors.New("invalid local acceptance Runtime configuration")
	}
	dsn := url.URL{Scheme: "postgres", User: url.UserPassword("acp_dev", password),
		Host: c.pgAddress, Path: "/acp_dev", RawQuery: "sslmode=disable&search_path=public&options="}
	config, err := pgxpool.ParseConfig(dsn.String())
	if err != nil || config.ConnConfig.Host != "127.0.0.1" || config.ConnConfig.Database != "acp_dev" ||
		config.ConnConfig.User != "acp_dev" || len(config.ConnConfig.Fallbacks) != 0 ||
		config.ConnConfig.RuntimeParams["search_path"] != "public" || config.ConnConfig.RuntimeParams["options"] != "" {
		return errors.New("invalid local acceptance database configuration")
	}
	config.MaxConns = 4
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		return errors.New("local acceptance database unavailable")
	}
	defer pool.Close()

	var owner [16]byte
	if _, err := io.ReadFull(rand.Reader, owner[:]); err != nil {
		return errors.New("could not create local lease owner")
	}
	if sre {
		result, err := runtimeinspect.WithAuthorizedSRE(ctx, runpg.New(pool), client, auth, bearer, prepared,
			runtimeinspect.SREOperation(args[0]), fmt.Sprintf("acp-devctl-%x", owner[:]), 45*time.Second)
		if result.Intent.ID != "" {
			response := struct {
				Schema          string                          `json:"schema"`
				RunIntentID     string                          `json:"run_intent_id"`
				RequestDigest   string                          `json:"request_digest"`
				Status          string                          `json:"status"`
				RunID           string                          `json:"run_id,omitempty"`
				WorkflowID      string                          `json:"workflow_id,omitempty"`
				ExecutionID     string                          `json:"execution_id,omitempty"`
				RunStatus       runtimeinspect.RunStatus        `json:"run_status,omitempty"`
				KnownReadResult *runtimeinspect.KnownReadResult `json:"known_read_result,omitempty"`
			}{"acp.dev.sre-reference/v1", result.Intent.ID, result.Intent.RequestDigest, string(result.Intent.Status),
				result.Intent.RunID, result.Intent.WorkflowID, result.ExecutionID, result.RunStatus, result.KnownReadResult}
			if json.NewEncoder(out).Encode(response) != nil {
				return errors.New("could not write authorized SRE receipt")
			}
		}
		if err != nil {
			return errors.New("local SRE operation unconfirmed or denied; inspect authorized state")
		}
		return nil
	}
	operation := runtimeinspect.AcceptGoal
	if args[0] == "reconcile" {
		operation = runtimeinspect.ReconcileGoal
	}
	intent, err := runtimeinspect.WithAuthorizedGoal(ctx, runpg.New(pool), client, auth, bearer,
		prepared, operation, fmt.Sprintf("acp-devctl-%x", owner[:]), 45*time.Second)
	if intent.ID != "" {
		// Only the independently re-authorized read is returned by the
		// core. No raw input, OAuth token, DSN or credential is printed.
		response := struct {
			Schema        string `json:"schema"`
			RunIntentID   string `json:"run_intent_id"`
			RequestDigest string `json:"request_digest"`
			Status        string `json:"status"`
			RunID         string `json:"run_id,omitempty"`
			WorkflowID    string `json:"workflow_id,omitempty"`
		}{"acp.dev.goal-runtime-acceptance/v1", intent.ID, intent.RequestDigest, string(intent.Status), intent.RunID, intent.WorkflowID}
		if encodeErr := json.NewEncoder(out).Encode(response); encodeErr != nil {
			return errors.New("could not write authoritative receipt")
		}
	}
	if err != nil {
		// Never log transport or SQL errors; state remains queryable under
		// the original auth. UNKNOWN is not permission to retry acceptance.
		return errors.New("acceptance or reconciliation not confirmed; inspect current authorized state")
	}
	return nil
}

func isAcceptanceCommand(op string) bool {
	switch op {
	case "accept", "reconcile", "admit-sre", "accept-sre", "reconcile-sre", "start-sre", "status-sre":
		return true
	default:
		return false
	}
}
