package postgres

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"github.com/avaargsh/agent-control-panel/internal/researchlock"
	"github.com/avaargsh/agent-control-panel/internal/runintent"
	"github.com/avaargsh/agent-control-panel/internal/workspace"
)

type authorizedEvidenceReader struct {
	data      []byte
	calls     int
	afterRead func()
}

func (r *authorizedEvidenceReader) ReadAsset(_ context.Context, _, _ string, _ workspace.Asset) ([]byte, error) {
	r.calls++
	if r.afterRead != nil {
		r.afterRead()
	}
	return r.data, nil
}

// Catalog and persistence are real PostgreSQL. The DAS grant reader and
// object provider are deliberate test doubles. No live Runtime admission,
// entitlement service, or production data is asserted by this test.
func TestAuthorizedWorkspaceEvidence(t *testing.T) {
	repo, pool := testRepository(t)
	ctx := context.Background()
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := pool.Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	for _, stmt := range []string{
		"INSERT INTO admission_tenants VALUES ('tenant-integration',true)",
		"INSERT INTO admission_projects VALUES ('tenant-integration','project-1',true,'policy-1')",
		"INSERT INTO admission_principals VALUES ('tenant-integration','https://identity.example.test','alice','principal-integration','subject-1',true)",
		"INSERT INTO admission_memberships VALUES ('tenant-integration','project-1','principal-integration','client-1','RUNNER',true), ('tenant-integration','project-1','principal-integration','client-2','RUNNER',true)",
		"INSERT INTO admission_releases VALUES ('tenant-integration','project-1','agent-1','release-1','sha256:'||repeat('b',64),true)",
		"INSERT INTO admission_sessions VALUES ('tenant-integration','project-1','session-1','agent-1','release-1','principal-integration',true)",
	} {
		exec(stmt)
	}
	claims := CatalogClaims{Issuer: "https://identity.example.test", Subject: "alice", ClientID: "client-1", ExpiresAt: time.Now().Add(time.Hour)}
	raw := []byte(`{"objective":"sre_incident_triage","service":"payments","signal":"latency"}`)
	makeIntent := func(n int) runintent.Intent {
		t.Helper()
		i := testIntent(n)
		var err error
		i.RequestDigest, err = runintent.ExecutionInputDigest(i, raw)
		if err != nil {
			t.Fatal(err)
		}
		a, err := repo.ResolveCatalogAuthorization(ctx, i, claims)
		if err != nil {
			t.Fatal(err)
		}
		i.PrincipalSnapshot = a.Snapshot
		return i
	}
	i := makeIntent(98621)
	lock := pinnedFixture(i.ID)
	// ACP policy revision and DAS entitlement policy are independent.
	lock.PolicyRevision = "das-policy-1"
	e := testEvent(i, 1, 98631, eventCreated)
	if _, inserted, err := repo.CreatePinnedWithCatalog(ctx, i, e, raw, claims, lock); err != nil || !inserted {
		t.Fatalf("combined admission create: %v inserted=%v", err, inserted)
	}
	fresh := New(pool)
	storedLock, err := fresh.GetCapabilityLock(ctx, i.TenantID, i.ID)
	storedInput, inputErr := fresh.GetExecutionInput(ctx, i.TenantID, i.ID)
	if err != nil || inputErr != nil || storedLock != lock || !bytes.Equal(storedInput, raw) || countOutbox(t, pool, i.ID) != 1 {
		t.Fatalf("combined admission lost durable state: %v %v", err, inputErr)
	}
	ref := ExecutionAuthorityRef{TenantID: i.TenantID, RunIntentID: i.ID, RequestDigest: i.RequestDigest, RunID: "11111111-1111-4111-8111-111111111111"}

	t.Run("atomic_replay_and_rollback", func(t *testing.T) {
		retry := i
		retry.ID = testIntent(98622).ID
		replayLock := lock
		replayLock.RunIntentID = retry.ID
		event := testEvent(retry, 1, 98632, eventCreated)
		if got, inserted, err := fresh.CreatePinnedWithCatalog(ctx, retry, event, raw, claims, replayLock); err != nil || inserted || got.ID != i.ID {
			t.Fatalf("combined exact replay: %v inserted=%v", err, inserted)
		}
		other := claims
		other.ClientID = "client-2"
		if _, _, err := fresh.CreatePinnedWithCatalog(ctx, retry, event, raw, other, replayLock); !errors.Is(err, ErrIdempotencyConflict) {
			t.Fatalf("other OAuth client replay allowed: %v", err)
		}
		changed := replayLock
		changed.SubscriptionID = "other-subscription"
		if _, _, err := fresh.CreatePinnedWithCatalog(ctx, retry, event, raw, claims, changed); !errors.Is(err, ErrIdempotencyConflict) {
			t.Fatalf("changed subscription replay allowed: %v", err)
		}
		if _, _, err := fresh.CreateWithCatalog(ctx, retry, event, raw, claims); !errors.Is(err, ErrIdempotencyConflict) {
			t.Fatalf("replay dropped pin: %v", err)
		}
		if _, _, err := fresh.CreatePinnedWithCatalog(ctx, retry, event, []byte(`{"changed":true}`), claims, replayLock); !errors.Is(err, runintent.ErrExecutionInputMismatch) {
			t.Fatalf("changed execution input accepted: %v", err)
		}
		exec("UPDATE admission_memberships SET enabled=false WHERE client_id='client-1'")
		if _, _, err := fresh.CreatePinnedWithCatalog(ctx, retry, event, raw, claims, replayLock); !errors.Is(err, ErrCatalogDenied) {
			t.Fatalf("revoked OAuth client replay allowed: %v", err)
		}
		exec("UPDATE admission_memberships SET enabled=true WHERE client_id='client-1'")
		next := makeIntent(98623)
		if _, _, err := fresh.CreatePinnedWithCatalog(ctx, next, testEvent(next, 1, 98631, eventCreated), raw, claims, pinnedFixture(next.ID)); err == nil {
			t.Fatal("duplicate Outbox unexpectedly committed")
		}
		if _, err := fresh.Get(ctx, next.TenantID, next.ID); !errors.Is(err, ErrNotFound) {
			t.Fatalf("rollback left intent: %v", err)
		}
		if _, err := fresh.GetCapabilityLock(ctx, next.TenantID, next.ID); !errors.Is(err, ErrNotFound) {
			t.Fatalf("rollback left lock: %v", err)
		}
		if countOutbox(t, pool, i.ID) != 1 {
			t.Fatal("combined replay duplicated outbox")
		}
	})

	if _, _, err := repo.OpenWorkspace(ctx, lock); err != nil {
		t.Fatal(err)
	}
	body := []byte("synthetic incident evidence")
	asset := pinnedEvidenceAsset("incidents/payments/rca.json", body)
	if _, _, err := repo.StageWorkspaceAsset(ctx, lock, "authorized-stage", asset, 300, approveAssets{}); err != nil {
		t.Fatal(err)
	}
	pin, err := repo.CommitStagedWorkspace(ctx, lock, WorkspaceCommitInput{CommitID: "authorized-commit", ExpectedRevision: 0, Assets: []workspace.Asset{asset}}, approveAssets{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := repo.CommitStagedWorkspace(ctx, lock, WorkspaceCommitInput{CommitID: "authorized-latest-empty", ExpectedRevision: 1}, nil); err != nil {
		t.Fatal(err)
	}
	grant := researchlock.Entitlement{
		TenantID: lock.TenantID, PrincipalID: lock.PrincipalID, PackageID: lock.PackageID, SubscriptionID: lock.SubscriptionID,
		PolicyRevision: lock.PolicyRevision, ValidFrom: time.Now().Add(-time.Hour), ValidUntil: time.Now().Add(time.Hour),
	}
	loadCalls := 0
	load := func(_ context.Context, got researchlock.Lock) (researchlock.Entitlement, error) {
		loadCalls++
		if got != lock {
			t.Fatalf("entitlement lookup used wrong lock: %+v", got)
		}
		return grant, nil
	}
	deny := func(t *testing.T, ref ExecutionAuthorityRef, pin WorkspaceCommitReceipt, read *authorizedEvidenceReader, reader func(context.Context, researchlock.Lock) (researchlock.Entitlement, error), expected error, calls int) {
		t.Helper()
		got, err := fresh.ReadAuthorizedWorkspaceEvidence(ctx, ref, pin, asset, read, reader)
		if !errors.Is(err, expected) || got != nil || read.calls != calls {
			t.Fatalf("gate released bytes or called provider incorrectly: err=%v want=%v calls=%d want=%d", err, expected, read.calls, calls)
		}
	}
	t.Run("pending_denied", func(t *testing.T) {
		deny(t, ref, pin, &authorizedEvidenceReader{data: body}, load, ErrCatalogDenied, 0)
		if loadCalls != 0 {
			t.Fatal("pending intent reached entitlement store")
		}
	})
	// Isolated fixture transition, not an authenticated Runtime receipt.
	exec("UPDATE run_intents SET status='ACCEPTED',runtime_run_id=$2,workflow_id=$3,version=version+1 WHERE id=$1::uuid", i.ID, ref.RunID, "agent-run/v1/"+ref.RunID)
	t.Run("historical_positive", func(t *testing.T) {
		start := loadCalls
		reader := &authorizedEvidenceReader{data: body}
		got, err := fresh.ReadAuthorizedWorkspaceEvidence(ctx, ref, pin, asset, reader, load)
		if err != nil || !bytes.Equal(got, body) || reader.calls != 1 || loadCalls-start != 2 {
			t.Fatalf("expected exact old bytes and two fresh grants: %v", err)
		}
	})
	t.Run("scope_and_receipt_denied", func(t *testing.T) {
		foreign := ref
		foreign.TenantID = "foreign"
		deny(t, foreign, pin, &authorizedEvidenceReader{data: body}, load, ErrCatalogDenied, 0)
		wrongRun := ref
		wrongRun.RunID = "22222222-2222-4222-8222-222222222222"
		deny(t, wrongRun, pin, &authorizedEvidenceReader{data: body}, load, ErrCatalogDenied, 0)
		wrong := pin
		wrong.RunIntentID = testIntent(98623).ID
		deny(t, ref, wrong, &authorizedEvidenceReader{data: body}, load, ErrWorkspaceScope, 0)
		deny(t, ref, pin, &authorizedEvidenceReader{data: body}, nil, ErrCatalogUnavailable, 0)
	})
	t.Run("catalog_revocation_before_or_during_read", func(t *testing.T) {
		exec("UPDATE admission_memberships SET enabled=false WHERE client_id='client-1'")
		deny(t, ref, pin, &authorizedEvidenceReader{data: body}, load, ErrCatalogDenied, 0)
		exec("UPDATE admission_memberships SET enabled=true WHERE client_id='client-1'")
		deny(t, ref, pin, &authorizedEvidenceReader{data: body, afterRead: func() { exec("UPDATE admission_memberships SET enabled=false WHERE client_id='client-1'") }}, load, ErrCatalogDenied, 1)
		exec("UPDATE admission_memberships SET enabled=true WHERE client_id='client-1'")
	})
	t.Run("entitlement_denied_before_read", func(t *testing.T) {
		for _, change := range []func(*researchlock.Entitlement){
			func(g *researchlock.Entitlement) { g.Revoked = true },
			func(g *researchlock.Entitlement) { g.ValidUntil = time.Now().Add(-time.Minute) },
			func(g *researchlock.Entitlement) { g.ValidFrom = time.Now().Add(time.Minute) },
			func(g *researchlock.Entitlement) { g.SubscriptionID = "other" },
			func(g *researchlock.Entitlement) { g.PolicyRevision = "new-policy" },
			func(g *researchlock.Entitlement) { g.PackageID = "other-package" },
			func(g *researchlock.Entitlement) { g.TenantID = "other-tenant" },
			func(g *researchlock.Entitlement) { g.PrincipalID = "other-principal" },
		} {
			bad := grant
			change(&bad)
			deny(t, ref, pin, &authorizedEvidenceReader{data: body}, func(context.Context, researchlock.Lock) (researchlock.Entitlement, error) { return bad, nil }, researchlock.ErrUnauthorized, 0)
		}
	})
	t.Run("entitlement_revoked_during_read", func(t *testing.T) {
		deny(t, ref, pin, &authorizedEvidenceReader{data: body, afterRead: func() { grant.Revoked = true }}, load, researchlock.ErrUnauthorized, 1)
		grant.Revoked = false
	})
	t.Run("entitlement_service_failure", func(t *testing.T) {
		unavailable := errors.New("synthetic entitlement store unavailable")
		deny(t, ref, pin, &authorizedEvidenceReader{data: body}, func(context.Context, researchlock.Lock) (researchlock.Entitlement, error) {
			return researchlock.Entitlement{}, unavailable
		}, unavailable, 0)
		reads := 0
		deny(t, ref, pin, &authorizedEvidenceReader{data: body}, func(context.Context, researchlock.Lock) (researchlock.Entitlement, error) {
			reads++
			if reads == 1 {
				return grant, nil
			}
			return researchlock.Entitlement{}, unavailable
		}, unavailable, 1)
	})
	t.Run("cancelled_during_read", func(t *testing.T) {
		c, cancel := context.WithCancel(ctx)
		defer cancel()
		reader := &authorizedEvidenceReader{data: body, afterRead: cancel}
		got, err := fresh.ReadAuthorizedWorkspaceEvidence(c, ref, pin, asset, reader, load)
		if got != nil || !errors.Is(err, context.Canceled) || reader.calls != 1 {
			t.Fatalf("cancelled read released bytes: %v", err)
		}
	})
	t.Run("postgres_entitlement_authority", func(t *testing.T) {
		checkDenied := func(reader *authorizedEvidenceReader, calls int) {
			t.Helper()
			got, err := fresh.ReadCatalogWorkspaceEvidence(ctx, ref, pin, asset, reader)
			if got != nil || !errors.Is(err, researchlock.ErrUnauthorized) || reader.calls != calls {
				t.Fatalf("real grant gate released bytes or accessed provider: calls=%d want=%d err=%v", reader.calls, calls, err)
			}
		}
		// Empty authority grants nothing; a same-subscription foreign tenant
		// cannot qualify the persisted local RunIntent.
		checkDenied(&authorizedEvidenceReader{data: body}, 0)
		exec("INSERT INTO admission_tenants VALUES ('other-tenant',true)")
		exec("INSERT INTO admission_principals VALUES ('other-tenant','https://identity.example.test','alice','principal-integration','other-subject',true)")
		exec(`INSERT INTO das_entitlements VALUES ('other-tenant',$1,$2,$3,$4,clock_timestamp()-interval '1 hour',clock_timestamp()+interval '1 hour')`,
			lock.SubscriptionID, lock.PrincipalID, lock.PackageID, lock.PolicyRevision)
		checkDenied(&authorizedEvidenceReader{data: body}, 0)
		// Provisioning is a privileged test fixture, not a new public writer.
		exec(`INSERT INTO das_entitlements VALUES ($1,$2,$3,$4,$5,clock_timestamp()-interval '1 hour',clock_timestamp()+interval '1 hour')`,
			lock.TenantID, lock.SubscriptionID, lock.PrincipalID, lock.PackageID, lock.PolicyRevision)
		reader := &authorizedEvidenceReader{data: body}
		got, err := fresh.ReadCatalogWorkspaceEvidence(ctx, ref, pin, asset, reader)
		if err != nil || !bytes.Equal(got, body) || reader.calls != 1 {
			t.Fatalf("real persisted entitlement did not qualify historical read: %v", err)
		}
		for _, mismatch := range []func(*researchlock.Lock){
			func(l *researchlock.Lock) { l.PackageID = "wrong-package" },
			func(l *researchlock.Lock) { l.PrincipalID = "wrong-principal" },
			func(l *researchlock.Lock) { l.PolicyRevision = "new-policy" },
		} {
			m := lock
			mismatch(&m)
			if _, err := fresh.GetLiveDASEntitlement(ctx, m); !errors.Is(err, researchlock.ErrUnauthorized) {
				t.Fatalf("wrong exact grant binding qualified: %v", err)
			}
		}
		for _, period := range []struct{ id, from, until string }{
			{"expired", "-2 hours", "-1 hour"}, {"future", "1 hour", "2 hours"},
		} {
			exec(`INSERT INTO das_entitlements VALUES ($1,$2,$3,$4,$5,clock_timestamp()+$6::text::interval,clock_timestamp()+$7::text::interval)`,
				lock.TenantID, period.id, lock.PrincipalID, lock.PackageID, lock.PolicyRevision, period.from, period.until)
			m := lock
			m.SubscriptionID = period.id
			if _, err := fresh.GetLiveDASEntitlement(ctx, m); !errors.Is(err, researchlock.ErrUnauthorized) {
				t.Fatalf("out-of-period real grant qualified: %v", err)
			}
		}
		// The object read happens before the database revocation commit;
		// its bytes must still be discarded by the post-I/O authority read.
		checkDenied(&authorizedEvidenceReader{data: body, afterRead: func() {
			exec("INSERT INTO das_entitlement_revocations(tenant_id,subscription_id) VALUES ($1,$2)", lock.TenantID, lock.SubscriptionID)
		}}, 1)
		// A fresh repository sees revocation as well--not a process cache.
		fresh = New(pool)
		checkDenied(&authorizedEvidenceReader{data: body}, 0)
		exec(`INSERT INTO das_entitlements VALUES ($1,'replacement',$2,$3,'new-policy',clock_timestamp()-interval '1 hour',clock_timestamp()+interval '1 hour')`,
			lock.TenantID, lock.PrincipalID, lock.PackageID)
		checkDenied(&authorizedEvidenceReader{data: body}, 0)
		for _, stmt := range []string{
			"DELETE FROM das_entitlement_revocations",
			"UPDATE das_entitlement_revocations SET revoked_at=clock_timestamp()",
			"UPDATE das_entitlements SET valid_until=clock_timestamp()+interval '2 hours'",
			"DELETE FROM das_entitlements",
			"TRUNCATE das_entitlements,das_entitlement_revocations",
		} {
			if _, err := pool.Exec(ctx, stmt); err == nil {
				t.Fatalf("immutable grant history mutated: %s", stmt)
			}
		}
		checkDenied(&authorizedEvidenceReader{data: body}, 0)
		var grants, revokes int
		if err := pool.QueryRow(ctx, "SELECT (SELECT count(*) FROM das_entitlements),(SELECT count(*) FROM das_entitlement_revocations)").Scan(&grants, &revokes); err != nil || grants != 5 || revokes != 1 {
			t.Fatalf("unexpected authoritative row count: %d/%d %v", grants, revokes, err)
		}
		t.Log("DAS_LIVE_EVIDENCE_PASS: exact_grant historical_read revoked_during_io denied_replacement immutable_history")
	})
	var intents, locks, revision, commits, refs int
	if err := pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM run_intents), (SELECT count(*) FROM run_capability_locks), (SELECT manifest_revision FROM research_workspaces), (SELECT count(*) FROM workspace_manifest_commits), (SELECT count(*) FROM workspace_blob_commit_refs)`).Scan(&intents, &locks, &revision, &commits, &refs); err != nil || intents != 1 || locks != 1 || revision != 2 || commits != 2 || refs != 1 || countOutbox(t, pool, i.ID) != 1 {
		t.Fatalf("gate mutated durable state: %d/%d/%d/%d/%d %v", intents, locks, revision, commits, refs, err)
	}
	t.Log("WORKSPACE_AUTHORIZED_EVIDENCE_PASS: combined_admission=atomic historical_read=verified catalog_and_entitlement_rechecked no_mutation")
}
