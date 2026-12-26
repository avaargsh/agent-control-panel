package runtimeinspect

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/avaargsh/agent-control-panel/internal/runintent"
	runpg "github.com/avaargsh/agent-control-panel/internal/runintent/postgres"
)

type lateDispatchStore struct {
	recoveryStoreFixture
	staleWrite error
}

func (s *lateDispatchStore) CompareAndSwap(ctx context.Context, tenant, id string, version uint64, next runintent.Intent, event runpg.Event) (runintent.Intent, error) {
	stale := version < s.intent.Version
	got, err := s.recoveryStoreFixture.CompareAndSwap(ctx, tenant, id, version, next, event)
	if stale {
		s.staleWrite = err
	}
	return got, err
}

// Model a database that has expired the dispatch lease while the old
// worker still considers it live. Interleave at Accept so the late write
// must fail at the store, without timing sleeps or a shared wall clock.
func TestDispatchOnceLateCompletionAfterReconciliation(t *testing.T) {
	for _, lost := range []bool{false, true} {
		name := "late-receipt"
		if lost {
			name = "lost-ack"
		}
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			initial := pendingDispatchFixture(t)
			store := &lateDispatchStore{recoveryStoreFixture: recoveryStoreFixture{intent: initial}}
			starts, inspections := 0, 0
			const runID = "00000000-0000-4000-8000-000000000042"
			inspect := inspectionFixture(func(_ context.Context, req InspectRequest) (Inspection, error) {
				inspections++
				return Inspection{Status: Found, TenantID: req.TenantID, RunIntentID: req.RunIntentID, RequestDigest: req.RequestDigest, RunID: runID, WorkflowID: "agent-run/v1/" + runID}, nil
			})
			lostACK := errors.New("response dropped")
			accept := acceptFunc(func(_ context.Context, claim runintent.Intent) (runintent.DispatchOutcome, error) {
				starts++
				if starts != 1 || store.intent.Status != runintent.Dispatching || store.intent.Version != claim.Version {
					t.Fatal("unexpected or unclaimed dispatch")
				}
				recovered, err := ReconcileOnce(ctx, store, inspect, initial.TenantID, initial.ID, "replacement", time.Minute)
				if err != nil || recovered.Status != runintent.Accepted || recovered.RunID != runID || recovered.FenceToken <= claim.FenceToken {
					t.Fatalf("takeover failed: %+v %v", recovered, err)
				}
				if lost {
					return runintent.DispatchOutcome{}, lostACK
				}
				return runintent.DispatchOutcome{Kind: runintent.DispatchAccepted, TenantID: claim.TenantID, RunIntentID: claim.ID, RequestDigest: claim.RequestDigest, RunID: runID, WorkflowID: "agent-run/v1/" + runID}, nil
			})
			dispatch := func() (runintent.Intent, error) {
				return DispatchOnce(ctx, store, accept, initial.TenantID, initial.ID, "original", time.Minute)
			}
			if _, err := dispatch(); err == nil || !errors.Is(err, store.staleWrite) {
				t.Fatalf("expected stale write to fail, got %v", err)
			}
			got, err := dispatch()
			if err != nil || got.Status != runintent.Accepted || got.RunID != runID || got.Version != initial.Version+4 || got.FenceToken != 3 || starts != 1 || inspections != 1 {
				t.Fatalf("unexpected replay: %+v err=%v starts=%d inspections=%d", got, err, starts, inspections)
			}
			want := []string{"dispatching", "unknown", "reconciling", "accepted"}
			if len(store.events) != len(want) {
				t.Fatalf("outbox count = %d, want %d", len(store.events), len(want))
			}
			for i, event := range store.events {
				if event.Type != "agent.run-intent."+want[i] || event.AggregateVersion != initial.Version+uint64(i)+1 {
					t.Fatalf("unexpected event %d: %+v", i, event)
				}
			}
		})
	}
}
