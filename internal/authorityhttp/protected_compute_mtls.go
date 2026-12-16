package authorityhttp

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// Candidate-only observation route; not mounted by the shipped authority API.
const (
	protectedComputeObservationPath   = "/internal/candidate/v1/guard-protected-compute:observe"
	protectedComputeObservationSchema = "acp.guard-protected-compute-observation.candidate.v1"
)

type protectedComputeObservationRequest struct {
	SchemaVersion string                   `json:"schema_version"`
	Selector      protectedComputeSelector `json:"selector"`
}

// Only binding metadata, never raw admission input, credentials or a Permit.
type protectedComputeObservationReceipt struct {
	SchemaVersion     string                   `json:"schema_version"`
	Status            string                   `json:"status"`
	TenantID          string                   `json:"tenant_id"`
	ProjectID         string                   `json:"project_id"`
	Selector          protectedComputeSelector `json:"selector"`
	ConfigDigest      string                   `json:"config_digest"`
	ContractSHA256    string                   `json:"contract_sha256"`
	ReleaseValidUntil time.Time                `json:"release_valid_until"`
}

func validProtectedComputeSelector(q protectedComputeSelector) bool {
	for _, value := range []string{q.AgentID, q.ReleaseID, q.SessionID, q.SubjectID, q.PolicyRevision} {
		if !publicationID.MatchString(value) {
			return false
		}
	}
	return idPattern.MatchString(q.RunID) &&
		(q.CapabilityID == "compute.workload.create" || q.CapabilityID == "compute.workload.delete") &&
		q.Version == "1.0.0" && q.ResourceRef == "agent-runtime/run/"+q.RunID &&
		q.Audience == "compute-control-panel" && protectedWorkspaceDigest.MatchString(q.ToolBindingDigest)
}

// Requires a separate TLS 1.3 listener with RequireAndVerifyClientCert.
// Neither tenant nor trusted peer can be selected by an HTTP request.
func newGuardProtectedComputeObservationCandidate(pool *pgxpool.Pool, publisher *Publisher, guardPeer, tenant string) (http.Handler, error) {
	if pool == nil || publisher == nil || publisher.root == nil ||
		!validIdentity(guardPeer) || !publicationID.MatchString(tenant) {
		return nil, ErrPublicationUnavailable
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		fail := func(status int, code string) {
			w.WriteHeader(status)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": code})
		}
		if !verifiedPeer(r.TLS, guardPeer) {
			fail(http.StatusUnauthorized, "UNAUTHENTICATED")
			return
		}
		if r.Method != http.MethodPost || r.URL.Path != protectedComputeObservationPath ||
			r.URL.RawPath != "" || r.URL.RawQuery != "" || r.URL.ForceQuery {
			fail(http.StatusNotFound, "NOT_FOUND")
			return
		}
		if values := r.Header.Values("Content-Type"); len(values) != 1 || values[0] != "application/json" || r.Body == nil {
			fail(http.StatusBadRequest, "INVALID_REQUEST")
			return
		}
		defer r.Body.Close()
		raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 4096))
		var q protectedComputeObservationRequest
		if err != nil || !decodeProtectedJSON(raw, 4096, &q) ||
			q.SchemaVersion != protectedComputeObservationSchema || !validProtectedComputeSelector(q.Selector) {
			fail(http.StatusBadRequest, "INVALID_REQUEST")
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 4*time.Second)
		defer cancel()
		got, err := resolveCurrentProtectedCompute(ctx, pool, publisher, tenant, q.Selector)
		if ctx.Err() != nil {
			fail(http.StatusServiceUnavailable, "AUTHORITY_UNAVAILABLE")
			return
		}
		if errors.Is(err, ErrProtectedComputeDenied) {
			fail(http.StatusForbidden, "CAPABILITY_DENIED")
			return
		}
		if err != nil || got.Authority.TenantID != tenant || got.Selector != q.Selector {
			fail(http.StatusServiceUnavailable, "AUTHORITY_UNAVAILABLE")
			return
		}
		if !got.ReleaseValidUntil.After(time.Now().UTC()) {
			fail(http.StatusForbidden, "CAPABILITY_DENIED")
			return
		}
		_ = json.NewEncoder(w).Encode(protectedComputeObservationReceipt{
			SchemaVersion: protectedComputeObservationSchema, Status: "OBSERVED",
			TenantID: got.Authority.TenantID, ProjectID: got.Authority.ProjectID,
			Selector: got.Selector, ConfigDigest: got.Authority.ConfigDigest,
			ContractSHA256: got.ContractSHA256, ReleaseValidUntil: got.ReleaseValidUntil,
		})
	}), nil
}
