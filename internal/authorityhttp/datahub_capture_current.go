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

// checkCurrentDataHubCandidate composes the existing live Run reader with an
// independent enrollment source and a trusted, confined release filesystem.
// It is intentionally not mounted or exposed. A successful check only means
// two observations agreed; it is not atomic with any effect and grants no
// approval, Permit, publication or dispatch. tenant is operator-pinned.
func checkCurrentDataHubCandidate(ctx context.Context, reader GuardCapabilityReader, readGuard func(context.Context) error, enrollment dataHubCurrentEnrollment, releases fs.FS, tenant, run string, inputSchema, outputSchema []byte) error {
	if ctx == nil || nilReaderInterface(reader) || readGuard == nil || enrollment == nil || nilReaderInterface(releases) || !publicationID.MatchString(tenant) || !idPattern.MatchString(run) {
		return ErrPublicationUnavailable
	}
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	ref, err := dataHubCaptureCandidateReference(inputSchema, outputSchema)
	if err != nil {
		return err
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
		return err
	}
	scope, binding, err := enrollment(ctx, a)
	if err != nil || ctx.Err() != nil {
		return ErrPublicationUnavailable
	}
	if !digestPattern.MatchString(a.ConfigDigest) {
		return ErrPublicationDenied
	}
	f, err := releases.Open(strings.TrimPrefix(a.ConfigDigest, "sha256:") + ".json")
	if err != nil {
		return ErrPublicationUnavailable
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxReleaseBytes {
		return ErrPublicationUnavailable
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxReleaseBytes+1))
	if err != nil || len(raw) == 0 || len(raw) > maxReleaseBytes || ctx.Err() != nil {
		return ErrPublicationUnavailable
	}
	if err := checkDataHubCandidateBinding(a, input, raw, run, scope, ref, binding, time.Now().UTC()); err != nil {
		return err
	}
	b, nextInput, err := read()
	if err != nil {
		return err
	}
	if a != b || !bytes.Equal(input, nextInput) {
		return ErrPublicationDenied
	}
	nextScope, nextBinding, err := enrollment(ctx, b)
	if err != nil || ctx.Err() != nil {
		return ErrPublicationUnavailable
	}
	if scope != nextScope || binding != nextBinding {
		return ErrPublicationDenied
	}
	return checkDataHubCandidateBinding(b, nextInput, raw, run, nextScope, ref, nextBinding, time.Now().UTC())
}
