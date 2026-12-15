package authorityhttp

import (
	"bytes"
	"context"
	"errors"
	"time"

	runpg "github.com/avaargsh/agent-control-panel/internal/runintent/postgres"
	"github.com/jackc/pgx/v5/pgxpool"
)

// resolveCurrentProtectedWorkspace is an internal observation, not an HTTP
// endpoint or authorization fence. The host must independently authenticate
// and scope the tenant. The same dedicated pool supplies role attestation
// and catalog reads; this narrows, but cannot eliminate, DCL TOCTOU.
func resolveCurrentProtectedWorkspace(
	ctx context.Context, pool *pgxpool.Pool, publisher *Publisher, tenant, runID, workspaceID string,
) (protectedWorkspaceResolution, error) {
	var zero protectedWorkspaceResolution
	if ctx == nil || ctx.Err() != nil || pool == nil || publisher == nil || publisher.root == nil {
		return zero, ErrPublicationUnavailable
	}
	if !publicationID.MatchString(tenant) || !idPattern.MatchString(runID) || !publicationID.MatchString(workspaceID) {
		return zero, ErrProtectedWorkspaceDenied
	}
	reader := runpg.New(pool)
	read := func() (runpg.ExecutionAuthority, []byte, error) {
		var empty runpg.ExecutionAuthority
		if runpg.VerifyAuthorityDatabaseRole(ctx, pool) != nil || ctx.Err() != nil {
			return empty, nil, ErrPublicationUnavailable
		}
		current, input, err := reader.GetGuardRunAuthority(ctx, tenant, runID)
		if ctx.Err() != nil || runpg.VerifyAuthorityDatabaseRole(ctx, pool) != nil || ctx.Err() != nil {
			return empty, nil, ErrPublicationUnavailable
		}
		if errors.Is(err, runpg.ErrCatalogDenied) {
			return empty, nil, ErrProtectedWorkspaceDenied
		}
		if err != nil || current.Ref.TenantID != tenant || current.Ref.RunID != runID ||
			current.PrincipalID == "" || current.ReleaseID == "" ||
			current.Snapshot.ValidateForProject(current.Snapshot.ProjectID) != nil {
			return empty, nil, ErrPublicationUnavailable
		}
		return current, bytes.Clone(input), nil
	}
	current, input, err := read()
	if err != nil {
		return zero, err
	}
	a := Snapshot{
		SchemaVersion: "acp.run-authority.v1", TenantID: current.Ref.TenantID,
		RunIntentID: current.Ref.RunIntentID, RunID: current.Ref.RunID,
		RequestDigest: current.Ref.RequestDigest,
		ProjectID:     current.Snapshot.ProjectID,
		AgentID:       current.AgentID, AgentReleaseID: current.ReleaseID,
		SessionID: current.SessionID, PrincipalID: current.PrincipalID,
		SubjectID: current.Snapshot.SubjectID, ActorID: current.Snapshot.ActorID,
		PolicyRevision: current.Snapshot.PolicyRevision,
		ConfigDigest:   current.Snapshot.ConfigDigest,
	}
	raw, err := publisher.readProtectedWorkspaceRelease(a.ConfigDigest)
	if err != nil || ctx.Err() != nil {
		return zero, ErrPublicationUnavailable
	}
	// Re-read the independent live catalog after the file observation. A
	// change is not a new authorization, and matching observations do not
	// make the later distributed effect atomic.
	fresh, freshInput, err := read()
	if err != nil {
		return zero, err
	}
	if fresh != current || !bytes.Equal(freshInput, input) {
		return zero, ErrPublicationUnavailable
	}
	got, err := resolveProtectedWorkspaceRelease(a, input, raw, tenant, runID, workspaceID, time.Now().UTC())
	if ctx.Err() != nil || runpg.VerifyAuthorityDatabaseRole(ctx, pool) != nil || ctx.Err() != nil {
		return zero, ErrPublicationUnavailable
	}
	if err != nil {
		return zero, err
	}
	if !got.ReleaseExpiresAt.After(time.Now().UTC()) {
		return zero, ErrProtectedWorkspaceDenied
	}
	return got, nil
}
