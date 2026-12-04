package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"mime"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"
)

const (
	approvalStatusPath = "/internal/v1/approvals:query-operation"
	approvalUnknown    = "Guard approval status unconfirmed; UNKNOWN/HOLD, do not infer authorization or absence"
	maxApprovalReceipt = 4096
	maxReviewerPEM     = 64 << 10
)

var (
	reviewerURI = regexp.MustCompile(`^spiffe://[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?/reviewer/[A-Za-z0-9._-]+$`)
	guardURI    = regexp.MustCompile(`^spiffe://[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?/ns/[a-z0-9](?:[a-z0-9._-]*[a-z0-9])?/sa/[a-z0-9](?:[a-z0-9._-]*[a-z0-9])?$`)
)

// The receipt is a historical Guard-owned snapshot, never a Permit. A
// revoked or expired approval may still be returned so a reconnecting user
// can reconcile the original operation instead of submitting a new one.
type approvalStatusReceipt struct {
	OperationID string `json:"operation_id"`
	ApprovalID  string `json:"approval_id"`
	Status      string `json:"status"`
	Revision    uint64 `json:"revision"`
	Revoked     *bool  `json:"revoked"`
	ExpiresAt   string `json:"expires_at"`
}

func approvalStatus(args []string, stdout, stderr io.Writer) error {
	flags := flag.NewFlagSet("approval-status", flag.ContinueOnError)
	flags.SetOutput(stderr)
	op := flags.String("operation-id", "", "exact previously known operation ID")
	endpoint := flags.String("url", "", "direct loopback HTTPS "+approvalStatusPath+" endpoint")
	ca := flags.String("ca-file", "", "explicit Guard TLS CA bundle")
	cert := flags.String("cert-file", "", "reviewer's independently provisioned client certificate PEM")
	key := flags.String("key-file", "", "reviewer's private regular key file (0600)")
	reviewer := flags.String("reviewer-spiffe", "", "exact reviewer SPIFFE URI (not a workload identity)")
	server := flags.String("server-spiffe", "", "exact Guard server workload SPIFFE URI")
	if err := flags.Parse(args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if flags.NArg() != 0 || !validApprovalID(*op) || *ca == "" || *cert == "" || *key == "" ||
		!validApprovalSPIFFE(*reviewer, reviewerURI) || !validApprovalSPIFFE(*server, guardURI) {
		return errors.New("approval-status requires exact operation ID, URL, CA, reviewer certificate and private key, reviewer and server SPIFFE identities")
	}
	if err := validGoalLoopbackURL(*endpoint, approvalStatusPath); err != nil {
		return err
	}
	roots, err := explicitGoalTrustRoots(*ca)
	if err != nil {
		return errors.New("Guard TLS trust anchor unavailable or invalid")
	}
	certPEM, err := readReviewerPEM(*cert, false)
	if err != nil {
		return err
	}
	keyPEM, err := readReviewerPEM(*key, true)
	if err != nil {
		return err
	}
	credential, err := tls.X509KeyPair(certPEM, keyPEM)
	clear(keyPEM)
	if err != nil || len(credential.Certificate) == 0 {
		return errors.New("reviewer TLS credential invalid")
	}
	leaf, err := x509.ParseCertificate(credential.Certificate[0])
	if err != nil || !exactApprovalIdentity(leaf, *reviewer, x509.ExtKeyUsageClientAuth) {
		return errors.New("reviewer TLS identity invalid")
	}

	// Ordinary hostname/IP and CA verification remains enabled; the SPIFFE
	// URI is an additional exact identity pin. Do not proxy or redirect,
	// forward bearer credentials, reuse connections or accept compression.
	transport := &http.Transport{
		DisableKeepAlives: true, DisableCompression: true,
		TLSHandshakeTimeout: 3 * time.Second, ResponseHeaderTimeout: 5 * time.Second,
		MaxResponseHeaderBytes: maxApprovalReceipt,
		TLSClientConfig: &tls.Config{
			MinVersion:   tls.VersionTLS13,
			RootCAs:      roots,
			Certificates: []tls.Certificate{credential},
			VerifyConnection: func(state tls.ConnectionState) error {
				if state.Version != tls.VersionTLS13 || len(state.VerifiedChains) == 0 ||
					len(state.PeerCertificates) == 0 ||
					!exactApprovalIdentity(state.PeerCertificates[0], *server, x509.ExtKeyUsageServerAuth) {
					return errors.New("Guard TLS identity invalid")
				}
				return nil
			},
		},
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 8 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	body, err := json.Marshal(struct {
		OperationID string `json:"operation_id"`
	}{*op})
	if err != nil {
		return errors.New(approvalUnknown)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, *endpoint, bytes.NewReader(body))
	if err != nil {
		return errors.New(approvalUnknown)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return errors.New(approvalUnknown)
	}
	defer resp.Body.Close()
	contentTypes := resp.Header.Values("Content-Type")
	cache := resp.Header.Values("Cache-Control")
	if resp.StatusCode != http.StatusOK || len(contentTypes) != 1 ||
		len(cache) != 1 || !strings.EqualFold(strings.TrimSpace(cache[0]), "no-store") ||
		len(resp.Header.Values("Content-Encoding")) != 0 || resp.ContentLength > maxApprovalReceipt {
		return errors.New(approvalUnknown)
	}
	media, params, err := mime.ParseMediaType(contentTypes[0])
	if err != nil || media != "application/json" || len(params) != 0 {
		return errors.New(approvalUnknown)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxApprovalReceipt+1))
	if err != nil || len(raw) == 0 || len(raw) > maxApprovalReceipt || ctx.Err() != nil {
		return errors.New(approvalUnknown)
	}
	receipt, err := decodeApprovalStatus(raw, *op)
	if err != nil || ctx.Err() != nil {
		return errors.New(approvalUnknown)
	}
	return json.NewEncoder(stdout).Encode(receipt)
}

func validApprovalID(s string) bool {
	if len(s) == 0 || len(s) > 512 {
		return false
	}
	for _, c := range []byte(s) {
		if c < 0x21 || c > 0x7e {
			return false
		}
	}
	return true
}

func validApprovalSPIFFE(raw string, pattern *regexp.Regexp) bool {
	if !pattern.MatchString(raw) {
		return false
	}
	u, err := url.Parse(raw)
	return err == nil && u.String() == raw && u.RawPath == "" && u.Opaque == "" &&
		u.User == nil && u.RawQuery == "" && !u.ForceQuery && u.Fragment == ""
}

func exactApprovalIdentity(leaf *x509.Certificate, want string, usage x509.ExtKeyUsage) bool {
	now := time.Now()
	if leaf == nil || leaf.IsCA || leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0 ||
		leaf.KeyUsage&(x509.KeyUsageCertSign|x509.KeyUsageCRLSign) != 0 ||
		len(leaf.URIs) != 1 || leaf.URIs[0] == nil || leaf.URIs[0].String() != want ||
		now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) {
		return false
	}
	for _, u := range leaf.ExtKeyUsage {
		if u == usage {
			return true
		}
	}
	return false
}

func readReviewerPEM(path string, private bool) ([]byte, error) {
	fail := errors.New("reviewer TLS credential file unavailable or unsafe")
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > maxReviewerPEM ||
		(private && info.Mode().Perm()&0077 != 0) {
		return nil, fail
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, fail
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !opened.Mode().IsRegular() || !os.SameFile(info, opened) ||
		(private && opened.Mode().Perm()&0077 != 0) {
		return nil, fail
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxReviewerPEM+1))
	if err != nil || len(raw) == 0 || len(raw) > maxReviewerPEM {
		clear(raw)
		return nil, fail
	}
	return raw, nil
}

func decodeApprovalStatus(raw []byte, operation string) (approvalStatusReceipt, error) {
	var receipt approvalStatusReceipt
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&receipt) != nil || decoder.Decode(new(any)) != io.EOF {
		return approvalStatusReceipt{}, errors.New(approvalUnknown)
	}
	// Match Guard's canonical struct encoding, rejecting duplicate or
	// differently cased fields, null/missing fields and ambiguous receipts.
	canonical, err := json.Marshal(receipt)
	if err != nil || !bytes.Equal(canonical, bytes.TrimSpace(raw)) ||
		receipt.OperationID != operation || !validApprovalID(receipt.ApprovalID) || receipt.Revoked == nil {
		return approvalStatusReceipt{}, errors.New(approvalUnknown)
	}
	revision := uint64(1)
	switch receipt.Status {
	case "PENDING":
	case "APPROVED", "REJECTED":
		revision = 2
	default:
		return approvalStatusReceipt{}, errors.New(approvalUnknown)
	}
	if *receipt.Revoked {
		revision++
	}
	expires, err := time.Parse(time.RFC3339Nano, receipt.ExpiresAt)
	if err != nil || expires.IsZero() || expires.UTC().Format(time.RFC3339Nano) != receipt.ExpiresAt ||
		receipt.Revision != revision {
		return approvalStatusReceipt{}, errors.New(approvalUnknown)
	}
	return receipt, nil
}
