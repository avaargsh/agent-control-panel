package authorityhttp

import (
	"bytes"
	"context"
	"errors"
	"io"
	"io/fs"
	"strings"
	"time"

	runpg "github.com/avaargsh/agent-control-panel/internal/runintent/postgres"
)

// dataHubCurrentEnrollment resolves the current scope and tool binding from
// independently provisioned authority, using only ACP-owned Run identity.
// Do not derive them from the original input or candidate release. A real
// implementation and its own authorization/revocation checks are required.
type dataHubCurrentEnrollment func(context.Context, Snapshot) (dataHubCaptureScope, string, error)

// dataHubCandidateObservation is an unpublished consistency result. InputDigest
// uses Runtime's typed metadata-input domain, not the ACP request commitment.
// It must never be consumed as approval, current authorization or a Permit.
type dataHubCandidateObservation struct {
	Authority         Snapshot
	Scope             dataHubCaptureScope
	Capability        CapabilityRef
	ToolBindingDigest string
	InputDigest       string
}

// observeCurrentDataHubCandidate composes the existing live Run reader with an
// independent enrollment source and a trusted, confined release filesystem.
// It is intentionally not mounted or exposed. A successful check only means
// two observations agreed; it is not atomic with any effect and grants no
// approval, Permit, publication or dispatch. tenant is operator-pinned.
func observeCurrentDataHubCandidate(ctx context.Context, reader GuardCapabilityReader, readGuard func(context.Context) error, enrollment dataHubCurrentEnrollment, releases fs.FS, tenant, run string, inputSchema, outputSchema []byte) (dataHubCandidateObservation, error) {
	var empty dataHubCandidateObservation
	if ctx == nil || nilReaderInterface(reader) || readGuard == nil || enrollment == nil || nilReaderInterface(releases) || !publicationID.MatchString(tenant) || !idPattern.MatchString(run) {
		return empty, ErrPublicationUnavailable
	}
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	ref, err := dataHubCaptureCandidateReference(inputSchema, outputSchema)
	if err != nil {
		return empty, err
	}
	read := func() (Snapshot, []byte, error) {
		if ctx.Err() != nil || readGuard(ctx) != nil || ctx.Err() != nil {
			return Snapshot{}, nil, ErrPublicationUnavailable
		}
		current, input, err := reader.GetGuardRunAuthority(ctx, tenant, run)
		input = bytes.Clone(input)
		// A failed post-read role attestation invalidates even a denial result.
		if ctx.Err() != nil || readGuard(ctx) != nil || ctx.Err() != nil {
			return Snapshot{}, nil, ErrPublicationUnavailable
		}
		if errors.Is(err, runpg.ErrCatalogDenied) {
			return Snapshot{}, nil, ErrPublicationDenied
		}
		if err != nil || current.Ref.TenantID != tenant || current.Ref.RunID != run || current.Snapshot.ValidateForProject(current.Snapshot.ProjectID) != nil {
			return Snapshot{}, nil, ErrPublicationUnavailable
		}
		return Snapshot{SchemaVersion: "acp.run-authority.v1", TenantID: tenant, RunIntentID: current.Ref.RunIntentID, RunID: run, RequestDigest: current.Ref.RequestDigest, ProjectID: current.Snapshot.ProjectID, AgentID: current.AgentID, AgentReleaseID: current.ReleaseID, SessionID: current.SessionID, PrincipalID: current.PrincipalID, SubjectID: current.Snapshot.SubjectID, ActorID: current.Snapshot.ActorID, PolicyRevision: current.Snapshot.PolicyRevision, ConfigDigest: current.Snapshot.ConfigDigest}, input, nil
	}
	a, input, err := read()
	if err != nil {
		return empty, err
	}
	scope, binding, err := enrollment(ctx, a)
	if err != nil || ctx.Err() != nil {
		return empty, ErrPublicationUnavailable
	}
	if !digestPattern.MatchString(a.ConfigDigest) {
		return empty, ErrPublicationDenied
	}
	f, err := releases.Open(strings.TrimPrefix(a.ConfigDigest, "sha256:") + ".json")
	if err != nil {
		return empty, ErrPublicationUnavailable
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxReleaseBytes {
		return empty, ErrPublicationUnavailable
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxReleaseBytes+1))
	if err != nil || len(raw) == 0 || len(raw) > maxReleaseBytes || ctx.Err() != nil {
		return empty, ErrPublicationUnavailable
	}
	if err := checkDataHubCandidateBinding(a, input, raw, run, scope, ref, binding, time.Now().UTC()); err != nil {
		return empty, err
	}
	b, nextInput, err := read()
	if err != nil {
		return empty, err
	}
	if a != b || !bytes.Equal(input, nextInput) {
		return empty, ErrPublicationDenied
	}
	nextScope, nextBinding, err := enrollment(ctx, b)
	if err != nil || ctx.Err() != nil {
		return empty, ErrPublicationUnavailable
	}
	if scope != nextScope || binding != nextBinding {
		return empty, ErrPublicationDenied
	}
	if err := checkDataHubCandidateBinding(b, nextInput, raw, run, nextScope, ref, nextBinding, time.Now().UTC()); err != nil {
		return empty, err
	}
	if ctx.Err() != nil {
		return empty, ErrPublicationUnavailable
	}
	// checkDataHubCandidateBinding has verified exact canonical typed bytes
	// against the separately resolved scope. Runtime canonicalizes the same
	// typed fields after storage normalization, in this exact domain.
	digest := "sha256:" + sha256Hex(append([]byte("runtime-metadata-decision-input-v1\x00"), nextInput...))
	return dataHubCandidateObservation{Authority: b, Scope: nextScope, Capability: ref, ToolBindingDigest: nextBinding, InputDigest: digest}, nil
}
