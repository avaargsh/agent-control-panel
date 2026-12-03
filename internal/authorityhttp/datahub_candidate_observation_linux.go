//go:build linux

package authorityhttp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"strings"
)

const dataHubCandidateObservationPath = "/internal/v1/metadata-candidate-observation/"

// This unpublished wire carries consistency observations, not a signed
// publication, grant, reviewer decision or execution Permit.
type dataHubCandidateWire struct {
	SchemaVersion     string              `json:"schema_version"`
	Authority         Snapshot            `json:"authority"`
	Scope             dataHubCaptureScope `json:"scope"`
	Capability        CapabilityRef       `json:"capability"`
	ToolBindingDigest string              `json:"tool_binding_digest"`
	InputDigest       string              `json:"input_digest"`
}

// newDataHubCandidateObservationHandler is an unmounted integration candidate.
// It requires a separately configured TLS1.3 listener and confined release FS,
// a current catalog reader, independent role guard and pinned enrollment
// directory. The only request selector is a Run ID; tenant and peer are
// deployment pins. It cannot attest business enrollment issuance, prevent a
// trusted catalog administrator from restoring old policy, or authorize an
// effect. Production registration remains disabled pending those gates.
func newDataHubCandidateObservationHandler(reader GuardCapabilityReader, readGuard func(context.Context) error, enrollment *dataHubEnrollmentDirectory, releases fs.FS, peer, tenant string, inputSchema, outputSchema []byte) (http.Handler, error) {
	if nilReaderInterface(reader) || readGuard == nil || enrollment == nil || enrollment.dir == nil || nilReaderInterface(releases) || !validIdentity(peer) || !publicationID.MatchString(tenant) {
		return nil, ErrPublicationUnavailable
	}
	in, out := bytes.Clone(inputSchema), bytes.Clone(outputSchema)
	if _, err := dataHubCaptureCandidateReference(in, out); err != nil {
		return nil, err
	}
	resolve := dataHubFileEnrollment(enrollment)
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
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			fail(http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED")
			return
		}
		runID := strings.TrimPrefix(r.URL.Path, dataHubCandidateObservationPath)
		if !strings.HasPrefix(r.URL.Path, dataHubCandidateObservationPath) || !idPattern.MatchString(runID) || r.URL.RawPath != "" || r.URL.RawQuery != "" || r.URL.ForceQuery || r.ContentLength != 0 || len(r.TransferEncoding) != 0 {
			fail(http.StatusBadRequest, "INVALID_REQUEST")
			return
		}
		if r.Body != nil {
			if raw, err := io.ReadAll(io.LimitReader(r.Body, 1)); err != nil || len(raw) != 0 {
				fail(http.StatusBadRequest, "INVALID_REQUEST")
				return
			}
		}
		got, err := observeCurrentDataHubCandidate(r.Context(), reader, readGuard, resolve, releases, tenant, runID, in, out)
		switch {
		case r.Context().Err() != nil:
			fail(http.StatusServiceUnavailable, "METADATA_OBSERVATION_UNAVAILABLE")
		case errors.Is(err, ErrPublicationDenied):
			fail(http.StatusForbidden, "METADATA_OBSERVATION_DENIED")
		case err != nil:
			fail(http.StatusServiceUnavailable, "METADATA_OBSERVATION_UNAVAILABLE")
		default:
			_ = json.NewEncoder(w).Encode(dataHubCandidateWire{SchemaVersion: "acp.metadata-candidate-observation.v1", Authority: got.Authority, Scope: got.Scope, Capability: got.Capability, ToolBindingDigest: got.ToolBindingDigest, InputDigest: got.InputDigest})
		}
	}), nil
}

// NewDataHubCandidateObservationHandler opens the pinned enrollment directory
// for an explicitly configured non-production integration listener. The caller
// owns the returned closer and must stop the listener before closing it.
// This does not register a route, provision identities, approve a capability,
// or turn a filesystem observation into authorization.
func NewDataHubCandidateObservationHandler(reader GuardCapabilityReader, readGuard func(context.Context) error, directory string, producerUID, readerGID uint32, releases fs.FS, peer, tenant string, inputSchema, outputSchema []byte) (http.Handler, io.Closer, error) {
	root, err := openDataHubEnrollmentDirectory(directory, producerUID, readerGID)
	if err != nil {
		return nil, nil, ErrPublicationUnavailable
	}
	h, err := newDataHubCandidateObservationHandler(reader, readGuard, root, releases, peer, tenant, inputSchema, outputSchema)
	if err != nil {
		_ = root.Close()
		return nil, nil, err
	}
	return h, root, nil
}
