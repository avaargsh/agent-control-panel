package postgres

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/avaargsh/agent-control-panel/internal/runintent"
)

// An expired worker can still construct a valid outcome from its cached
// claim. After takeover, neither a late receipt nor a lost ACK may replace
// the reconciled Run or append an event, even with a fresh event ID.
func TestCASRejectsLateDispatchAfterReconciledAcceptance(t *testing.T) {
	repository, pool := testRepository(t)
	ctx := context.Background()
	intent := testIntent(816)
	created, inserted, err := repository.Create(ctx, intent, testEvent(intent, 1, 8161, eventCreated))
	if err != nil || !inserted {
		t.Fatalf("create RunIntent: inserted=%v err=%v", inserted, err)
	}
	dispatching, err := created.ClaimDispatch(created.Version, "worker-old", time.Now().UTC(), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	dispatching, err = repository.CompareAndSwap(ctx, intent.TenantID, intent.ID, created.Version, dispatching,
		testEvent(dispatching, dispatching.Version, 8162, "agent.run-intent.dispatching"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx,
		"UPDATE run_intents SET lease_expires_at = clock_timestamp() - interval '1 second' WHERE id = $1::uuid",
		intent.ID); err != nil {
		t.Fatal(err)
	}

	expired, err := repository.Get(ctx, intent.TenantID, intent.ID)
	if err != nil {
		t.Fatal(err)
	}
	unknown, err := expired.ExpireLease(expired.Version, expired.LeaseExpiresAt)
	if err != nil {
		t.Fatal(err)
	}
	unknown, err = repository.CompareAndSwap(ctx, intent.TenantID, intent.ID, expired.Version, unknown,
		testEvent(unknown, unknown.Version, 8163, "agent.run-intent.unknown"))
	if err != nil {
		t.Fatal(err)
	}
	claim, err := unknown.BeginReconciliation(unknown.Version, "replacement", time.Now().UTC(), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	claim, err = repository.CompareAndSwap(ctx, intent.TenantID, intent.ID, unknown.Version, claim,
		testEvent(claim, claim.Version, 8164, "agent.run-intent.reconciling"))
	if err != nil {
		t.Fatal(err)
	}
	recovered, err := claim.ApplyReconciliationResult(claim.Version, claim.LeaseOwner, claim.FenceToken, time.Now().UTC(), runintent.ReconciliationResult{
		TenantID: intent.TenantID, RunIntentID: intent.ID, RequestDigest: intent.RequestDigest,
		Kind: runintent.RuntimeFound, RunID: "runtime-run-816", WorkflowID: "agent-run/v1/runtime-run-816",
	})
	if err != nil {
		t.Fatal(err)
	}
	recovered, err = repository.CompareAndSwap(ctx, intent.TenantID, intent.ID, claim.Version, recovered,
		testEvent(recovered, recovered.Version, 8165, "agent.run-intent.accepted"))
	if err != nil || recovered.Status != runintent.Accepted || recovered.FenceToken != dispatching.FenceToken+2 {
		t.Fatalf("recovery: %+v, %v", recovered, err)
	}

	for i, kind := range []runintent.DispatchOutcomeKind{runintent.DispatchAccepted, runintent.DispatchAmbiguous} {
		outcome := runintent.DispatchOutcome{TenantID: intent.TenantID, RunIntentID: intent.ID, RequestDigest: intent.RequestDigest, Kind: kind}
		eventType := "agent.run-intent.unknown"
		if kind == runintent.DispatchAccepted {
			outcome.RunID, outcome.WorkflowID = recovered.RunID, recovered.WorkflowID
			eventType = "agent.run-intent.accepted"
		}
		late, err := dispatching.RecordDispatchOutcome(dispatching.Version, dispatching.LeaseOwner, dispatching.FenceToken, time.Now().UTC(), outcome)
		if err != nil {
			t.Fatal(err)
		}
		_, err = repository.CompareAndSwap(ctx, intent.TenantID, intent.ID, dispatching.Version, late,
			testEvent(late, late.Version, 8166+i, eventType))
		if !errors.Is(err, ErrStaleVersion) {
			t.Fatalf("late %s: got %v, want ErrStaleVersion", kind, err)
		}
	}
	stored, err := repository.Get(ctx, intent.TenantID, intent.ID)
	if err != nil || stored.Status != runintent.Accepted || stored.Version != 5 || stored.FenceToken != recovered.FenceToken ||
		stored.RunID != recovered.RunID || stored.WorkflowID != recovered.WorkflowID {
		t.Fatalf("late worker changed recovered state: %+v, %v", stored, err)
	}
	var history string
	err = pool.QueryRow(ctx, `SELECT string_agg(aggregate_version::text || ':' || event_type, ',' ORDER BY aggregate_version)
 FROM outbox_events WHERE aggregate_id = $1`, intent.ID).Scan(&history)
	want := "1:" + eventCreated + ",2:agent.run-intent.dispatching,3:agent.run-intent.unknown,4:agent.run-intent.reconciling,5:agent.run-intent.accepted"
	if err != nil || history != want {
		t.Fatalf("outbox = %q, want %q, err=%v", history, want, err)
	}
}
