package authorityhttp

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"
)

const LocalExecutorCredentialPath = "/internal/v1/executor-credentials:inspect"
const localExecutorCredentialSchema = "platform.executor-credential.v1"
const LocalExecutorRegistrySchema = "acp.local-executor-credential-registry.v1"

var localExecutorIdentifier = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.:-]{0,254}$`)
var localExecutorSPIFFE = regexp.MustCompile(`^spiffe://[a-z0-9](?:[a-z0-9.-]*[a-z0-9])/ns/[a-z0-9](?:[a-z0-9._-]*[a-z0-9])/sa/[a-z0-9](?:[a-z0-9._-]*[a-z0-9])$`)
var localExecutorNonce = regexp.MustCompile(`^[0-9a-f]{64}$`)

// LocalExecutorCredentialScope is a registry key, not a caller credential.
// The actual Guard PEP separately verifies the presented executor mTLS leaf.
type LocalExecutorCredentialScope struct {
	TenantID          string `json:"tenant_id"`
	Audience          string `json:"audience"`
	ToolBindingDigest string `json:"tool_binding_digest"`
	ExecutorSPIFFEID  string `json:"executor_spiffe_id"`
	LeafSHA256        string `json:"leaf_sha256"`
	TrustRootSHA256   string `json:"trust_root_sha256"`
}

func (s LocalExecutorCredentialScope) valid(tenant string) bool {
	nonzero := func(v string) bool { return localExecutorNonce.MatchString(v) && v != strings.Repeat("0", 64) }
	return s.TenantID == tenant && validTenant(s.TenantID) && localExecutorIdentifier.MatchString(s.Audience) &&
		localExecutorSPIFFE.MatchString(s.ExecutorSPIFFEID) && nonzero(s.ToolBindingDigest) && nonzero(s.LeafSHA256) && nonzero(s.TrustRootSHA256)
}

type localExecutorCredentialRequest struct {
	SchemaVersion string `json:"schema_version"`
	Challenge     string `json:"challenge"`
	LocalExecutorCredentialScope
}
type localExecutorCredentialReceipt struct {
	localExecutorCredentialRequest
	Status     string    `json:"status"`
	Revision   int64     `json:"revision"`
	ValidUntil time.Time `json:"valid_until"`
}

// LocalExecutorCredentialEvent is an operator-owned, append-only lifecycle
// entry for one exact leaf/root/tool scope. Revocation is terminal for a leaf;
// rotation requires a new certificate. This is not an automated production
// credential issuer or a substitute for a deployment's workload identity.
type LocalExecutorCredentialEvent struct {
	Scope     LocalExecutorCredentialScope `json:"scope"`
	Revision  int64                        `json:"revision"`
	Status    string                       `json:"status"`
	NotBefore time.Time                    `json:"not_before"`
	ExpiresAt time.Time                    `json:"expires_at"`
}
type LocalExecutorRegistrySnapshot struct {
	SchemaVersion string                         `json:"schema_version"`
	Events        []LocalExecutorCredentialEvent `json:"events"`
}

// The independent operator supplies a private, durable local file loader.
// No network request can write this registry. Every inspection reads fresh
// contents. Reject rewrite/truncation relative to the observed history
// during this process; the local operator owns persistence across restart.
func NewLocalExecutorCredentialHandler(load func() (LocalExecutorRegistrySnapshot, error), peer, tenant string) (http.Handler, error) {
	if load == nil || !validIdentity(peer) || !validTenant(tenant) {
		return nil, ErrReviewerPermissionUnavailable
	}
	var mu sync.Mutex
	var previous []LocalExecutorCredentialEvent
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Type", "application/json")
		fail := func(status int) {
			w.WriteHeader(status)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "EXECUTOR_CREDENTIAL_UNAVAILABLE"})
		}
		if !verifiedPeer(r.TLS, peer) {
			fail(http.StatusUnauthorized)
			return
		}
		if r.Method != http.MethodPost || r.URL.Path != LocalExecutorCredentialPath || r.URL.RawPath != "" || r.URL.RawQuery != "" || r.URL.ForceQuery {
			fail(http.StatusNotFound)
			return
		}
		if v := r.Header.Values("Content-Type"); len(v) != 1 || v[0] != "application/json" || len(r.Header.Values("Content-Encoding")) != 0 || len(r.Header.Values("Authorization")) != 0 || len(r.Header.Values("X-Tenant-ID")) != 0 || r.Body == nil {
			fail(http.StatusBadRequest)
			return
		}
		defer r.Body.Close()
		raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 4096))
		var q localExecutorCredentialRequest
		if err != nil || json.Unmarshal(raw, &q) != nil || q.SchemaVersion != localExecutorCredentialSchema || !localExecutorNonce.MatchString(q.Challenge) || !q.LocalExecutorCredentialScope.valid(tenant) {
			fail(http.StatusForbidden)
			return
		}
		canonical, err := json.Marshal(q)
		if err != nil || !bytes.Equal(canonical, raw) {
			fail(http.StatusBadRequest)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		snapshot, err := load()
		if err != nil || snapshot.SchemaVersion != LocalExecutorRegistrySchema || len(snapshot.Events) > 256 || len(snapshot.Events) < len(previous) {
			fail(http.StatusServiceUnavailable)
			return
		}
		snapshot.Events = append([]LocalExecutorCredentialEvent(nil), snapshot.Events...)
		current := map[LocalExecutorCredentialScope]LocalExecutorCredentialEvent{}
		for idx, event := range snapshot.Events {
			event.NotBefore = event.NotBefore.UTC()
			event.ExpiresAt = event.ExpiresAt.UTC()
			if !event.Scope.valid(tenant) || event.Revision != int64(idx+1) || event.NotBefore.IsZero() || !event.ExpiresAt.After(event.NotBefore) || event.ExpiresAt.Sub(event.NotBefore) > 24*time.Hour ||
				!event.NotBefore.Equal(event.NotBefore.Truncate(time.Microsecond)) || !event.ExpiresAt.Equal(event.ExpiresAt.Truncate(time.Microsecond)) {
				fail(http.StatusServiceUnavailable)
				return
			}
			if idx < len(previous) && event != previous[idx] {
				fail(http.StatusServiceUnavailable)
				return
			}
			old, exists := current[event.Scope]
			if (!exists && event.Status != "ACTIVE") || (exists && (old.Status != "ACTIVE" || event.Status != "REVOKED" || !old.NotBefore.Equal(event.NotBefore) || !old.ExpiresAt.Equal(event.ExpiresAt))) {
				fail(http.StatusServiceUnavailable)
				return
			}
			snapshot.Events[idx] = event
			current[event.Scope] = event
		}
		previous = append([]LocalExecutorCredentialEvent(nil), snapshot.Events...)
		event, exists := current[q.LocalExecutorCredentialScope]
		now := time.Now().UTC()
		if !exists || event.Status != "ACTIVE" || now.Before(event.NotBefore) || !now.Before(event.ExpiresAt) || r.Context().Err() != nil {
			fail(http.StatusForbidden)
			return
		}
		until := now.Add(15 * time.Second)
		if event.ExpiresAt.Before(until) {
			until = event.ExpiresAt
		}
		until = until.Truncate(time.Microsecond)
		if !until.After(time.Now()) {
			fail(http.StatusForbidden)
			return
		}
		_ = json.NewEncoder(w).Encode(localExecutorCredentialReceipt{localExecutorCredentialRequest: q, Status: "ACTIVE", Revision: event.Revision, ValidUntil: until})
	}), nil
}
