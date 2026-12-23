package postgres

import (
	"context"
	"errors"

	"github.com/avaargsh/agent-control-panel/internal/runintent"
	"github.com/jackc/pgx/v5"
)

// verifyCatalogIntent is used with the intent row already locked. The
// original admitted OAuth identity cannot be substituted by another grant
// for the same principal. Require the exact immutable input and current
// catalog snapshot; lock the same authoritative rows used during admission.
func verifyCatalogIntent(ctx context.Context, tx pgx.Tx, current runintent.Intent, claims CatalogClaims) error {
	var sameOrigin bool
	var input []byte
	err := tx.QueryRow(ctx, `SELECT
		admission_issuer IS NOT DISTINCT FROM $3::text AND
		admission_external_subject IS NOT DISTINCT FROM $4::text AND
		admission_client_id IS NOT DISTINCT FROM $5::text, execution_input
		FROM run_intents WHERE tenant_id=$1 AND id=$2::uuid`,
		current.TenantID, current.ID, claims.Issuer, claims.Subject, claims.ClientID).Scan(&sameOrigin, &input)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrCatalogDenied
	}
	if err != nil {
		return ErrCatalogUnavailable
	}
	if !sameOrigin || runintent.VerifyExecutionInput(current, input) != nil {
		return ErrCatalogDenied
	}
	binding, err := resolveCatalogAuthorization(ctx, tx, current, claims, true)
	if err != nil {
		return err
	}
	if binding.PrincipalID != current.PrincipalID || binding.Snapshot != current.PrincipalSnapshot {
		return ErrCatalogDenied
	}
	return nil
}

// GetCatalogIntent checks an existing intent against its original current
// catalog identity and immutable execution binding. The caller authenticates
// the supplied claims. This is only a point-in-time check, not a permit that
// remains valid across a remote network operation.
func (r *Repository) GetCatalogIntent(ctx context.Context, tenantID, id string, claims CatalogClaims) (runintent.Intent, error) {
	return r.catalogIntent(ctx, tenantID, id, claims, false)
}

// GetActiveCatalogClaim also checks the database's lease clock while the
// row is locked. A caller may not read a historically live lease and issue
// a new network request once that lease has expired.
func (r *Repository) GetActiveCatalogClaim(ctx context.Context, tenantID, id string, claims CatalogClaims) (runintent.Intent, error) {
	return r.catalogIntent(ctx, tenantID, id, claims, true)
}

func (r *Repository) catalogIntent(ctx context.Context, tenantID, id string, claims CatalogClaims, activeClaim bool) (runintent.Intent, error) {
	if r == nil || r.pool == nil {
		return runintent.Intent{}, ErrCatalogUnavailable
	}
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return runintent.Intent{}, ErrCatalogUnavailable
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	intent, err := scanIntent(tx.QueryRow(ctx,
		"SELECT "+selectIntentColumns+" FROM run_intents WHERE tenant_id=$1 AND id=$2::uuid FOR SHARE",
		tenantID, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return runintent.Intent{}, ErrCatalogDenied
	}
	if err != nil {
		return runintent.Intent{}, ErrCatalogUnavailable
	}
	if err := verifyCatalogIntent(ctx, tx, intent, claims); err != nil {
		return runintent.Intent{}, err
	}
	if activeClaim {
		if intent.Status != runintent.Dispatching && intent.Status != runintent.Reconciling {
			return runintent.Intent{}, ErrInvalidTransition
		}
		var active bool
		if err := tx.QueryRow(ctx, "SELECT clock_timestamp() < $1::timestamptz", intent.LeaseExpiresAt).Scan(&active); err != nil {
			return runintent.Intent{}, ErrCatalogUnavailable
		}
		if !active {
			return runintent.Intent{}, runintent.ErrLeaseExpired
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return runintent.Intent{}, ErrCatalogUnavailable
	}
	return intent, nil
}
