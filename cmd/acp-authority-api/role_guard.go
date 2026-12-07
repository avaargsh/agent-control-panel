package main

import (
	"context"

	runpg "github.com/avaargsh/agent-control-panel/internal/runintent/postgres"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Keep the existing command boundary while sharing the exact role policy
// with the internal pre-approval reader.
func verifyAuthorityDatabaseRole(ctx context.Context, pool *pgxpool.Pool) error {
	return runpg.VerifyAuthorityDatabaseRole(ctx, pool)
}
