package admission

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"net/url"
	"regexp"
	"time"

	"github.com/jackc/pgx/v5"
)

const (
	GuardReviewerActionEvidenceSchema = "guard.reviewer-action-evidence.v1"
	GuardReviewerActionEvidencePath   = "/internal/v1/reviewer-action-evidence:verify"
	maxGuardReviewerActionReceipt     = 8 * 1024
)

var guardReviewerActionSPIFFE = regexp.MustCompile(`^spiffe://[a-z0-9](?:[a-z0-9.-]*[a-z0-9])/ns/[a-z0-9](?:[a-z0-9._-]*[a-z0-9])/sa/[a-z0-9](?:[a-z0-9._-]*[a-z0-9])$`)

type guardReviewerActionIntent struct {
	TenantID       string    `json:"tenant_id"`
	ProjectID      string    `json:"project_id"`
	PrincipalID    string    `json:"principal_id"`
	ClientID       string    `json:"client_id"`
	OperationID    string    `json:"operation_id"`
	ActionHash     string    `json:"action_hash"`
	Permission     string    `json:"permission"`
	PolicyRevision string    `json:"policy_revision"`
	Command        string    `json:"command"`
	ExpiresAt      time.Time `json:"expires_at"`
}

type guardReviewerActionRequest struct {
	SchemaVersion   string                    `json:"schema_version"`
	RequestID       string                    `json:"request_id"`
	Challenge       string                    `json:"challenge"`
	IssuerPrincipal string                    `json:"issuer_principal"`
	Intent          guardReviewerActionIntent `json:"intent"`
}

type guardReviewerActionReceipt struct {
	Request      guardReviewerActionRequest `json:"request"`
	SourceDigest string                     `json:"source_digest"`
	ExpiresAt    time.Time                  `json:"expires_at"`
	Status       string                     `json:"status"`
}

// GuardReviewerActionEvidenceClient is a dedicated ACP-to-Guard mTLS client.
// It returns only short-lived evidence that a persisted accepted operation
// resolves to the exact ActionHash in the issuer intent. It is not a grant,
// risk decision, Permit, execution approval or distributed transaction.
type GuardReviewerActionEvidenceClient struct {
	origin string
	tenant string
	http   *http.Client
}

func validGuardReviewerActionSPIFFE(identity string) bool {
	if !guardReviewerActionSPIFFE.MatchString(identity) {
		return false
	}
	u, err := url.Parse(identity)
	return err == nil && u.Scheme == "spiffe" && u.Host != "" &&
		u.User == nil && u.Opaque == "" && u.RawQuery == "" &&
		!u.ForceQuery && u.Fragment == "" && u.RawPath == "" &&
		u.String() == identity
}

func NewGuardReviewerActionEvidenceClient(
	origin, expectedServerSPIFFE, expectedClientSPIFFE, tenant string, roots *x509.CertPool, credential tls.Certificate,
) (*GuardReviewerActionEvidenceClient, error) {
	u, err := url.Parse(origin)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" ||
		u.User != nil || u.Opaque != "" || u.Path != "" || u.RawPath != "" ||
		u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.String() != origin ||
		!validGuardReviewerActionSPIFFE(expectedServerSPIFFE) ||
		!validGuardReviewerActionSPIFFE(expectedClientSPIFFE) ||
		!validPolicyID(tenant) || roots == nil || len(roots.Subjects()) == 0 ||
		len(credential.Certificate) == 0 || credential.PrivateKey == nil {
		return nil, ErrPolicyUnavailable
	}
	leaf, err := x509.ParseCertificate(credential.Certificate[0])
	if err != nil || leaf == nil || leaf.IsCA ||
		leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0 ||
		len(leaf.URIs) != 1 || leaf.URIs[0] == nil ||
		leaf.URIs[0].String() != expectedClientSPIFFE {
		return nil, ErrPolicyUnavailable
	}
	now := time.Now()
	if now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) || !hasReviewerClientAuth(leaf) {
		return nil, ErrPolicyUnavailable
	}

	transport := &http.Transport{
		DisableKeepAlives:      true,
		TLSHandshakeTimeout:    3 * time.Second,
		ResponseHeaderTimeout:  10 * time.Second,
		MaxResponseHeaderBytes: maxGuardReviewerActionReceipt,
		TLSClientConfig: &tls.Config{
			MinVersion:   tls.VersionTLS13,
			RootCAs:      roots.Clone(),
			Certificates: []tls.Certificate{credential},
			VerifyConnection: func(state tls.ConnectionState) error {
				if state.Version != tls.VersionTLS13 ||
					len(state.VerifiedChains) == 0 || len(state.PeerCertificates) == 0 {
					return ErrPolicyUnavailable
				}
				server := state.PeerCertificates[0]
				now := time.Now()
				if server == nil || server.IsCA || len(server.URIs) != 1 ||
					server.URIs[0] == nil || server.URIs[0].String() != expectedServerSPIFFE ||
					now.Before(server.NotBefore) || !now.Before(server.NotAfter) ||
					server.KeyUsage&x509.KeyUsageDigitalSignature == 0 ||
					!hasReviewerServerAuth(server) {
					return ErrPolicyUnavailable
				}
				return nil
			},
		},
	}
	client := &http.Client{
		Transport: transport,
		Timeout:   12 * time.Second,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	return &GuardReviewerActionEvidenceClient{origin: origin, tenant: tenant, http: client}, nil
}

func hasReviewerClientAuth(cert *x509.Certificate) bool {
	for _, usage := range cert.ExtKeyUsage {
		if usage == x509.ExtKeyUsageClientAuth {
			return true
		}
	}
	return false
}

func hasReviewerServerAuth(cert *x509.Certificate) bool {
	for _, usage := range cert.ExtKeyUsage {
		if usage == x509.ExtKeyUsageServerAuth {
			return true
		}
	}
	return false
}

func (c *GuardReviewerActionEvidenceClient) CloseIdleConnections() {
	if c != nil && c.http != nil {
		c.http.CloseIdleConnections()
	}
}

func (c *GuardReviewerActionEvidenceClient) ResolveReviewerActionEvidence(
	ctx context.Context, _ pgx.Tx, request ReviewerActionEvidenceRequest,
) (ReviewerActionEvidenceReceipt, error) {
	var zero ReviewerActionEvidenceReceipt
	if c == nil || c.http == nil || ctx == nil || ctx.Err() != nil {
		return zero, ErrPolicyUnavailable
	}
	if request.RequestID == "" || !reviewerOperationID.MatchString(request.RequestID) ||
		len(request.Challenge) != 32 || !isLowerHex(request.Challenge) ||
		!validPolicyID(request.IssuerPrincipal) ||
		request.IssuerPrincipal == request.Intent.PrincipalID ||
		request.Intent.TenantID != c.tenant ||
		!validPolicyID(request.Intent.ProjectID) ||
		!validPolicyID(request.Intent.PrincipalID) ||
		!validPolicyID(request.Intent.ClientID) ||
		!reviewerOperationID.MatchString(request.Intent.OperationID) ||
		!reviewerActionHash.MatchString(request.Intent.ActionHash) ||
		!validPolicyID(request.Intent.PolicyRevision) ||
		(request.Intent.Permission != "approval.query" &&
			request.Intent.Permission != "approval.decide" &&
			request.Intent.Permission != "approval.revoke") {
		return zero, ErrPolicyDenied
	}
	if request.Intent.Command == "issue" {
		if !request.Intent.ExpiresAt.After(time.Now()) {
			return zero, ErrPolicyDenied
		}
	} else if request.Intent.Command == "revoke" {
		if !request.Intent.ExpiresAt.IsZero() {
			return zero, ErrPolicyDenied
		}
	} else {
		return zero, ErrPolicyDenied
	}

	q := guardReviewerActionRequest{
		SchemaVersion: GuardReviewerActionEvidenceSchema,
		RequestID:     request.RequestID, Challenge: request.Challenge,
		IssuerPrincipal: request.IssuerPrincipal,
		Intent: guardReviewerActionIntent{
			TenantID: request.Intent.TenantID, ProjectID: request.Intent.ProjectID,
			PrincipalID: request.Intent.PrincipalID, ClientID: request.Intent.ClientID,
			OperationID: request.Intent.OperationID, ActionHash: request.Intent.ActionHash,
			Permission: request.Intent.Permission, PolicyRevision: request.Intent.PolicyRevision,
			Command: request.Intent.Command, ExpiresAt: request.Intent.ExpiresAt.UTC(),
		},
	}
	payload, err := json.Marshal(q)
	if err != nil {
		return zero, ErrPolicyUnavailable
	}
	httpRequest, err := http.NewRequestWithContext(ctx, http.MethodPost, c.origin+GuardReviewerActionEvidencePath, bytes.NewReader(payload))
	if err != nil {
		return zero, ErrPolicyUnavailable
	}
	httpRequest.Header.Set("Content-Type", "application/json")
	httpRequest.Header.Set("Accept", "application/json")
	response, err := c.http.Do(httpRequest)
	if err != nil || ctx.Err() != nil {
		return zero, ErrPolicyUnavailable
	}
	defer response.Body.Close()
	if response.StatusCode == http.StatusForbidden {
		return zero, ErrPolicyDenied
	}
	if response.StatusCode != http.StatusOK ||
		response.ContentLength > maxGuardReviewerActionReceipt {
		return zero, ErrPolicyUnavailable
	}
	contentTypes := response.Header.Values("Content-Type")
	if len(contentTypes) != 1 {
		return zero, ErrPolicyUnavailable
	}
	mediaType, params, err := mime.ParseMediaType(contentTypes[0])
	if err != nil || mediaType != "application/json" || len(params) != 0 ||
		len(response.Header.Values("Content-Encoding")) != 0 {
		return zero, ErrPolicyUnavailable
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, maxGuardReviewerActionReceipt+1))
	if err != nil || len(raw) == 0 || len(raw) > maxGuardReviewerActionReceipt || ctx.Err() != nil {
		return zero, ErrPolicyUnavailable
	}
	var receipt guardReviewerActionReceipt
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&receipt) != nil {
		return zero, ErrPolicyUnavailable
	}
	var trailing any
	if decoder.Decode(&trailing) != io.EOF {
		return zero, ErrPolicyUnavailable
	}
	canonical, err := json.Marshal(receipt)
	if err != nil || !bytes.Equal(canonical, raw) ||
		receipt.Request != q || receipt.Status != "VERIFIED" ||
		!reviewerActionHash.MatchString(receipt.SourceDigest) {
		return zero, ErrPolicyUnavailable
	}
	now := time.Now().UTC()
	_, offset := receipt.ExpiresAt.Zone()
	if offset != 0 || !receipt.ExpiresAt.After(now) ||
		receipt.ExpiresAt.After(now.Add(2*time.Minute)) || ctx.Err() != nil {
		return zero, ErrPolicyUnavailable
	}
	return ReviewerActionEvidenceReceipt{
		Request: request, SourceDigest: receipt.SourceDigest,
		ExpiresAt: receipt.ExpiresAt.UTC(),
	}, nil
}

func isLowerHex(value string) bool {
	for i := 0; i < len(value); i++ {
		c := value[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

var _ ReviewerActionEvidenceAuthority = (*GuardReviewerActionEvidenceClient)(nil).ResolveReviewerActionEvidence
