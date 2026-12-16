package authorityhttp

import (
	"context"
	"time"

	runpg "github.com/avaargsh/agent-control-panel/internal/runintent/postgres"
	"github.com/jackc/pgx/v5/pgxpool"
)

// resolveCurrentProtectedCompute is an opt-in internal catalog observation.
// The caller must separately authenticate and scope the tenant and Guard
// identity. It is not a listener, approval, Permit or external-effect fence.
func resolveCurrentProtectedCompute(
	ctx context.Context, pool *pgxpool.Pool, publisher *Publisher, tenant string, q protectedComputeSelector,
) (protectedComputeObservation, error) {
	var zero protectedComputeObservation
	a, input, raw, err := readStableProtectedRelease(ctx, pool, publisher, tenant, q.RunID, ErrProtectedComputeDenied)
	if err != nil {
		return zero, err
	}
	got, err := verifyProtectedComputeCandidate(a, input, raw, q, time.Now().UTC())
	if ctx.Err() != nil || runpg.VerifyAuthorityDatabaseRole(ctx, pool) != nil || ctx.Err() != nil {
		return zero, ErrPublicationUnavailable
	}
	if err != nil {
		return zero, err
	}
	if !got.ReleaseValidUntil.After(time.Now().UTC()) {
		return zero, ErrProtectedComputeDenied
	}
	return got, nil
}
