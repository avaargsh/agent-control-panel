package authorityhttp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"regexp"
	"time"
)

const GuardReviewerPermissionPath = "/internal/v1/guard-reviewer-permissions:verify"
const GuardReviewerPermissionSchema = "acp.guard-reviewer-permission.v1"

var (
	ErrReviewerPermissionDenied      = errors.New("reviewer permission denied")
	ErrReviewerPermissionUnavailable = errors.New("reviewer permission authority unavailable")
	reviewerActorPattern             = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$`)
	reviewerHashPattern              = regexp.MustCompile(`^[0-9a-f]{64}$`)
	reviewerChallengePattern         = regexp.MustCompile(`^[0-9a-f]{32}$`)
)

type GuardReviewerPermissionRequest struct {
	SchemaVersion string `json:"schema_version"`
	ActorID       string `json:"actor_id"`
	OperationID   string `json:"operation_id"`
	ActionHash    string `json:"action_hash"`
	Permission    string `json:"permission"`
	Challenge     string `json:"challenge"`
}

func (q GuardReviewerPermissionRequest) valid() bool {
	return q.SchemaVersion == GuardReviewerPermissionSchema &&
		reviewerActorPattern.MatchString(q.ActorID) && idPattern.MatchString(q.OperationID) &&
		reviewerHashPattern.MatchString(q.ActionHash) && reviewerChallengePattern.MatchString(q.Challenge) &&
		(q.Permission == "approval.query" || q.Permission == "approval.decide" || q.Permission == "approval.revoke")
}

type GuardReviewerPermissionReceipt struct {
	SchemaVersion string `json:"schema_version"`
	TenantID      string `json:"tenant_id"`
	ActorID       string `json:"actor_id"`
	OperationID   string `json:"operation_id"`
	ActionHash    string `json:"action_hash"`
	Permission    string `json:"permission"`
	Challenge     string `json:"challenge"`
	Status        string `json:"status"`
}

// ReviewerPermissionReader must resolve a current explicit reviewer grant
// scoped to the exact tenant, authenticated Guard-asserted actor, operation,
// action digest and permission. RUNNER/VIEWER or capability access are not
// approval grants. Missing or stale authority must not return success.
type ReviewerPermissionReader interface {
	VerifyReviewerPermission(context.Context, string, GuardReviewerPermissionRequest) error
}

// NewGuardReviewerPermissionHandler is an unmounted candidate for a
// dedicated Guard-only TLS1.3 listener. Guard is trusted to assert a
// previously authenticated human actor; arbitrary callers are not.
// The required fresh read guard and real permission source must be
// provisioned independently. No Permit or Approval is issued here.
func NewGuardReviewerPermissionHandler(reader ReviewerPermissionReader, peer, tenant string, readGuard func(context.Context) error) (http.Handler, error) {
	if nilReaderInterface(reader) || readGuard == nil || !validIdentity(peer) || !validTenant(tenant) {
		return nil, ErrReviewerPermissionUnavailable
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		fail := func(status int, code string) {
			w.WriteHeader(status)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": code})
		}
		if !verifiedPeer(r.TLS, peer) {
			fail(http.StatusUnauthorized, "UNAUTHENTICATED")
			return
		}
		if r.URL.Path != GuardReviewerPermissionPath || r.URL.RawPath != "" ||
			r.URL.RawQuery != "" || r.URL.ForceQuery || r.Method != http.MethodPost {
			fail(http.StatusNotFound, "NOT_FOUND")
			return
		}
		if v := r.Header.Values("Content-Type"); len(v) != 1 || v[0] != "application/json" ||
			len(r.Header.Values("Content-Encoding")) != 0 || len(r.Header.Values("Authorization")) != 0 ||
			len(r.Header.Values("X-Tenant-ID")) != 0 || r.Body == nil {
			fail(http.StatusBadRequest, "INVALID_REQUEST")
			return
		}
		defer r.Body.Close()
		raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 2048))
		var q GuardReviewerPermissionRequest
		if err != nil || json.Unmarshal(raw, &q) != nil || !q.valid() {
			fail(http.StatusBadRequest, "INVALID_REQUEST")
			return
		}
		canonical, err := json.Marshal(q)
		if err != nil || !bytes.Equal(raw, canonical) {
			fail(http.StatusBadRequest, "INVALID_REQUEST")
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 4*time.Second)
		defer cancel()
		if readGuard(ctx) != nil || ctx.Err() != nil {
			fail(http.StatusServiceUnavailable, "AUTHORITY_UNAVAILABLE")
			return
		}
		err = reader.VerifyReviewerPermission(ctx, tenant, q)
		// Always re-attest, even for a denied read. This narrows the DCL
		// race without claiming atomic protection against privileged DDL.
		if readGuard(ctx) != nil || ctx.Err() != nil {
			fail(http.StatusServiceUnavailable, "AUTHORITY_UNAVAILABLE")
			return
		}
		if errors.Is(err, ErrReviewerPermissionDenied) {
			fail(http.StatusForbidden, "REVIEWER_DENIED")
			return
		}
		if err != nil {
			fail(http.StatusServiceUnavailable, "AUTHORITY_UNAVAILABLE")
			return
		}
		_ = json.NewEncoder(w).Encode(GuardReviewerPermissionReceipt{
			SchemaVersion: q.SchemaVersion, TenantID: tenant, ActorID: q.ActorID,
			OperationID: q.OperationID, ActionHash: q.ActionHash, Permission: q.Permission,
			Challenge: q.Challenge, Status: "VERIFIED",
		})
	}), nil
}
