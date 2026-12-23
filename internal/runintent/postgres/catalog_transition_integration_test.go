package postgres

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/avaargsh/agent-control-panel/internal/runintent"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

func catalogTransitionFixture(t *testing.T) (*Repository, *pgxpool.Pool, runintent.Intent, CatalogClaims) {
	t.Helper()
	repo, pool := testRepository(t)
	ctx := context.Background()
	for _, stmt := range []string{
		"INSERT INTO admission_tenants VALUES ('tenant-integration',true)",
		"INSERT INTO admission_projects VALUES ('tenant-integration','project-1',true,'policy-1')",
		"INSERT INTO admission_principals VALUES ('tenant-integration','https://identity.example.test','alice','principal-integration','subject-1',true)",
		"INSERT INTO admission_memberships VALUES ('tenant-integration','project-1','principal-integration','client-1','RUNNER',true), ('tenant-integration','project-1','principal-integration','client-2','RUNNER',true)",
		"INSERT INTO admission_releases VALUES ('tenant-integration','project-1','agent-1','release-1','sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb',true)",
		"INSERT INTO admission_sessions VALUES ('tenant-integration','project-1','session-1','agent-1','release-1','principal-integration',true)",
	} {
		if _, err := pool.Exec(ctx, stmt); err != nil {
			t.Fatal(err)
		}
	}
	i := testIntent(981)
	raw := []byte(`{"task":"acceptance-only"}`)
	var err error
	i.RequestDigest, err = runintent.ExecutionInputDigest(i, raw)
	if err != nil {
		t.Fatal(err)
	}
	claims := CatalogClaims{Issuer: "https://identity.example.test", Subject: "alice", ClientID: "client-1", ExpiresAt: time.Now().Add(time.Hour)}
	binding, err := repo.ResolveCatalogAuthorization(ctx, i, claims)
	if err != nil {
		t.Fatal(err)
	}
	i.PrincipalSnapshot = binding.Snapshot
	i, created, err := repo.CreateWithCatalog(ctx, i, testEvent(i, 1, 98101, eventCreated), raw, claims)
	if err != nil || !created {
		t.Fatalf("create catalog intent: %v", err)
	}
	return repo, pool, i, claims
}

func TestCatalogClaimRejectsRevocationAndOriginDrift(t *testing.T) {
	repo, pool, i, claims := catalogTransitionFixture(t)
	ctx := context.Background()
	claim, err := i.ClaimDispatch(i.Version, "fixture", time.Now().UTC(), time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	ev := testEvent(claim, claim.Version, 98102, "agent.run-intent.dispatching")
	deny := func(c CatalogClaims) {
		t.Helper()
		if _, err := repo.GetCatalogIntent(ctx, i.TenantID, i.ID, c); !errors.Is(err, ErrCatalogDenied) {
			t.Fatalf("read authorization not denied: %v", err)
		}
		if _, err := repo.CompareAndSwapCatalogClaim(ctx, i.TenantID, i.ID, i.Version, claim, ev, c); !errors.Is(err, ErrCatalogDenied) {
			t.Fatalf("claim authorization not denied: %v", err)
		}
		current, err := repo.Get(ctx, i.TenantID, i.ID)
		if err != nil || current.Status != runintent.Pending || current.Version != 1 || countOutbox(t, pool, i.ID) != 1 {
			t.Fatalf("denied operation changed state/outbox: %+v %v", current, err)
		}
	}
	for _, c := range []CatalogClaims{
		{Issuer: claims.Issuer, Subject: claims.Subject, ClientID: "client-2", ExpiresAt: claims.ExpiresAt},
		{Issuer: claims.Issuer, Subject: claims.Subject, ClientID: claims.ClientID, ExpiresAt: time.Now().Add(-time.Second)},
		{Issuer: claims.Issuer, Subject: "other", ClientID: claims.ClientID, ExpiresAt: claims.ExpiresAt},
		{},
	} {
		deny(c)
	}
	for _, tc := range [][2]string{
		{"UPDATE admission_memberships SET enabled=false WHERE client_id='client-1'", "UPDATE admission_memberships SET enabled=true WHERE client_id='client-1'"},
		{"UPDATE admission_memberships SET role='VIEWER' WHERE client_id='client-1'", "UPDATE admission_memberships SET role='RUNNER' WHERE client_id='client-1'"},
		{"UPDATE admission_projects SET policy_revision='policy-2'", "UPDATE admission_projects SET policy_revision='policy-1'"},
		{"UPDATE admission_releases SET config_digest='sha256:'||repeat('c',64)", "UPDATE admission_releases SET config_digest='sha256:'||repeat('b',64)"},
		{"UPDATE admission_sessions SET enabled=false", "UPDATE admission_sessions SET enabled=true"},
	} {
		if _, err := pool.Exec(ctx, tc[0]); err != nil {
			t.Fatal(err)
		}
		deny(claims)
		if _, err := pool.Exec(ctx, tc[1]); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := repo.GetActiveCatalogClaim(ctx, i.TenantID, i.ID, claims); !errors.Is(err, ErrInvalidTransition) {
		t.Fatalf("pending is not an active claim: %v", err)
	}
	stored, err := repo.CompareAndSwapCatalogClaim(ctx, i.TenantID, i.ID, i.Version, claim, ev, claims)
	if err != nil || stored.Status != runintent.Dispatching || countOutbox(t, pool, i.ID) != 2 {
		t.Fatalf("authorized claim failed: %+v %v", stored, err)
	}
	if _, err := repo.GetActiveCatalogClaim(ctx, i.TenantID, i.ID, claims); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, "UPDATE admission_memberships SET enabled=false WHERE client_id='client-1'"); err != nil {
		t.Fatal(err)
	}
	if _, err := repo.GetActiveCatalogClaim(ctx, i.TenantID, i.ID, claims); !errors.Is(err, ErrCatalogDenied) {
		t.Fatalf("post-claim revocation not observed: %v", err)
	}
	// Outcome persistence is independent of caller disclosure or a later
	// grant. The existing lease/fence still controls this final write.
	next, err := stored.RecordDispatchOutcome(stored.Version, stored.LeaseOwner, stored.FenceToken, time.Now().UTC(), runintent.DispatchOutcome{
		TenantID: stored.TenantID, RunIntentID: stored.ID, RequestDigest: stored.RequestDigest, Kind: runintent.DispatchAmbiguous,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := repo.CompareAndSwap(ctx, i.TenantID, i.ID, stored.Version, next,
		testEvent(next, next.Version, 98103, "agent.run-intent.unknown")); err != nil {
		t.Fatal(err)
	}
	if countOutbox(t, pool, i.ID) != 3 {
		t.Fatal("ambiguous outcome was not durably recorded exactly once")
	}
}

func TestCatalogClaimHoldsCatalogLockUntilOutboxCommit(t *testing.T) {
	repo, pool, i, claims := catalogTransitionFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	blocker, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer blocker.Rollback(context.Background())
	if _, err := blocker.Exec(ctx, "LOCK TABLE outbox_events IN SHARE MODE"); err != nil {
		t.Fatal(err)
	}
	claim, err := i.ClaimDispatch(i.Version, "fixture", time.Now().UTC(), time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	ev := testEvent(claim, claim.Version, 98104, "agent.run-intent.dispatching")
	done := make(chan error, 1)
	go func() {
		_, err := repo.CompareAndSwapCatalogClaim(ctx, i.TenantID, i.ID, i.Version, claim, ev, claims)
		done <- err
	}()
	// Wait for the real blocked INSERT, not a scheduling sleep. At this
	// point the intent and authorization rows must still be locked.
	var blocked bool
	for !blocked && ctx.Err() == nil {
		if err := pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE datname=current_database()
			AND wait_event_type='Lock' AND query LIKE 'INSERT INTO outbox_events%')`).Scan(&blocked); err != nil {
			t.Fatal(err)
		}
		if !blocked {
			time.Sleep(20 * time.Millisecond)
		}
	}
	if !blocked {
		t.Fatal("claim did not reach blocked Outbox write")
	}
	revoker, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer revoker.Rollback(context.Background())
	if _, err := revoker.Exec(ctx, "SET LOCAL lock_timeout='100ms'"); err != nil {
		t.Fatal(err)
	}
	_, err = revoker.Exec(ctx, "UPDATE admission_memberships SET enabled=false WHERE client_id='client-1'")
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != "55P03" {
		t.Fatalf("revocation did not wait for claim transaction: %v", err)
	}
	_ = revoker.Rollback(ctx)
	if err := blocker.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, "UPDATE admission_memberships SET enabled=false WHERE client_id='client-1'"); err != nil {
		t.Fatal(err)
	}
	if _, err := repo.GetActiveCatalogClaim(ctx, i.TenantID, i.ID, claims); !errors.Is(err, ErrCatalogDenied) {
		t.Fatalf("post-commit revocation not enforced: %v", err)
	}
}

func TestCatalogClaimDoesNotCommitAfterTokenExpiresWaitingForOutbox(t *testing.T) {
	repo, pool, i, claims := catalogTransitionFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	blocker, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer blocker.Rollback(context.Background())
	if _, err := blocker.Exec(ctx, "LOCK TABLE outbox_events IN SHARE MODE"); err != nil {
		t.Fatal(err)
	}
	// Use the PostgreSQL clock, not elapsed time on the test runner.
	if err := pool.QueryRow(ctx, "SELECT clock_timestamp() + interval '2 seconds'").Scan(&claims.ExpiresAt); err != nil {
		t.Fatal(err)
	}
	claim, err := i.ClaimDispatch(i.Version, "fixture", time.Now().UTC(), time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	ev := testEvent(claim, claim.Version, 98105, "agent.run-intent.dispatching")
	done := make(chan error, 1)
	go func() {
		_, err := repo.CompareAndSwapCatalogClaim(ctx, i.TenantID, i.ID, i.Version, claim, ev, claims)
		done <- err
	}()
	var blocked bool
	for !blocked && ctx.Err() == nil {
		if err := pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE datname=current_database()
			AND wait_event_type='Lock' AND query LIKE 'INSERT INTO outbox_events%')`).Scan(&blocked); err != nil {
			t.Fatal(err)
		}
		if !blocked {
			time.Sleep(20 * time.Millisecond)
		}
	}
	if !blocked {
		t.Fatal("claim did not reach blocked Outbox insert")
	}
	var expired bool
	for !expired && ctx.Err() == nil {
		if err := pool.QueryRow(ctx, "SELECT clock_timestamp() >= $1", claims.ExpiresAt).Scan(&expired); err != nil {
			t.Fatal(err)
		}
		if !expired {
			time.Sleep(40 * time.Millisecond)
		}
	}
	if err := blocker.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-done; !errors.Is(err, ErrCatalogDenied) {
		t.Fatalf("expired claim not denied: %v", err)
	}
	current, err := repo.Get(ctx, i.TenantID, i.ID)
	if err != nil || current.Status != runintent.Pending || current.Version != 1 || countOutbox(t, pool, i.ID) != 1 {
		t.Fatalf("expired claim did not roll back: %+v %v", current, err)
	}
}
