package postgres

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/avaargsh/agent-control-panel/internal/runintent"
)

func TestHistoricalRunOwnerIndependentOfContinuation(t *testing.T) {
	repo, pool := testRepository(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	for _, stmt := range []string{
		"INSERT INTO admission_tenants VALUES ('tenant-integration',true)",
		"INSERT INTO admission_projects VALUES ('tenant-integration','project-1',true,'policy-1')",
		"INSERT INTO admission_principals VALUES ('tenant-integration','https://identity.example.test','alice','principal-integration','subject-1',true)",
		"INSERT INTO admission_memberships VALUES ('tenant-integration','project-1','principal-integration','client-1','RUNNER',true)",
		"INSERT INTO admission_releases VALUES ('tenant-integration','project-1','agent-1','release-1','sha256:'||repeat('b',64),true)",
		"INSERT INTO admission_sessions VALUES ('tenant-integration','project-1','session-1','agent-1','release-1','principal-integration',true)",
	} {
		if _, err := pool.Exec(ctx, stmt); err != nil {
			t.Fatal(err)
		}
	}
	intent := testIntent(953)
	raw := []byte(`{"objective":"sre_incident_triage","service":"payments","signal":"latency"}`)
	var err error
	intent.RequestDigest, err = runintent.ExecutionInputDigest(intent, raw)
	if err != nil {
		t.Fatal(err)
	}
	origin := CatalogClaims{Issuer: "https://identity.example.test", Subject: "alice", ClientID: "client-1", ExpiresAt: time.Now().Add(time.Hour)}
	binding, err := repo.ResolveCatalogAuthorization(ctx, intent, origin)
	if err != nil {
		t.Fatal(err)
	}
	intent.PrincipalSnapshot = binding.Snapshot
	if _, created, err := repo.CreateWithCatalog(ctx, intent, testEvent(intent, 1, 95301, eventCreated), raw, origin); err != nil || !created {
		t.Fatalf("catalog create: %v", err)
	}
	ref := HistoricalRunRef{TenantID: intent.TenantID, ProjectID: intent.ProjectID, SubjectID: binding.Snapshot.SubjectID, RunIntentID: intent.ID, RequestDigest: intent.RequestDigest, RunID: "11111111-1111-4111-8111-111111111111"}
	claims := HistoricalRunClaims{Issuer: origin.Issuer, Subject: origin.Subject, ExpiresAt: time.Now().Add(time.Minute)}
	deny := func(t *testing.T, ref HistoricalRunRef, claims HistoricalRunClaims) {
		t.Helper()
		if got, err := repo.ResolveHistoricalRunOwner(ctx, ref, claims); !errors.Is(err, ErrCatalogDenied) || got != (HistoricalRunOwner{}) {
			t.Fatalf("unexpected historical binding: %+v %v", got, err)
		}
	}
	allow := func(t *testing.T) {
		t.Helper()
		got, err := repo.ResolveHistoricalRunOwner(ctx, ref, claims)
		if err != nil || got.Reference != ref || got.PrincipalID != intent.PrincipalID {
			t.Fatalf("historical owner mismatch: %+v %v", got, err)
		}
	}
	t.Run("pending", func(t *testing.T) { deny(t, ref, claims) })
	// Isolated fixture transition, not a live Runtime receipt.
	if _, err := pool.Exec(ctx, "UPDATE run_intents SET status='ACCEPTED',runtime_run_id=$2,workflow_id=$3,version=version+1 WHERE id=$1::uuid", intent.ID, ref.RunID, "agent-run/v1/"+ref.RunID); err != nil {
		t.Fatal(err)
	}
	t.Run("accepted", func(t *testing.T) { allow(t) })
	for _, tc := range []struct {
		name string
		edit func(*HistoricalRunRef, *HistoricalRunClaims)
	}{
		{"tenant", func(r *HistoricalRunRef, _ *HistoricalRunClaims) { r.TenantID = "other" }},
		{"project", func(r *HistoricalRunRef, _ *HistoricalRunClaims) { r.ProjectID = "other" }},
		{"subject", func(r *HistoricalRunRef, _ *HistoricalRunClaims) { r.SubjectID = "other" }},
		{"intent", func(r *HistoricalRunRef, _ *HistoricalRunClaims) {
			r.RunIntentID = "22222222-2222-4222-8222-222222222222"
		}},
		{"run", func(r *HistoricalRunRef, _ *HistoricalRunClaims) { r.RunID = "22222222-2222-4222-8222-222222222222" }},
		{"digest", func(r *HistoricalRunRef, _ *HistoricalRunClaims) {
			r.RequestDigest = "sha256:" + strings.Repeat("c", 64)
		}},
		{"issuer", func(_ *HistoricalRunRef, c *HistoricalRunClaims) { c.Issuer = "https://other.test" }},
		{"external-subject", func(_ *HistoricalRunRef, c *HistoricalRunClaims) { c.Subject = "bob" }},
		{"expired", func(_ *HistoricalRunRef, c *HistoricalRunClaims) { c.ExpiresAt = time.Now() }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, c := ref, claims
			tc.edit(&r, &c)
			deny(t, r, c)
		})
	}
	// Historical ownership must not be confused with eligibility to continue.
	for _, stmt := range []string{
		"UPDATE admission_memberships SET enabled=false WHERE client_id='client-1'",
		"UPDATE admission_projects SET policy_revision='policy-2'",
		"UPDATE admission_releases SET enabled=false",
		"UPDATE admission_sessions SET enabled=false",
	} {
		if _, err := pool.Exec(ctx, stmt); err != nil {
			t.Fatal(err)
		}
	}
	t.Run("continuation-revoked", func(t *testing.T) {
		allow(t)
		_, err := repo.GetExecutionAuthority(ctx, ExecutionAuthorityRef{TenantID: ref.TenantID, RunIntentID: ref.RunIntentID, RunID: ref.RunID, RequestDigest: ref.RequestDigest})
		if !errors.Is(err, ErrCatalogDenied) {
			t.Fatalf("continuation unexpectedly allowed: %v", err)
		}
	})
	for _, table := range []string{"admission_tenants", "admission_projects", "admission_principals"} {
		t.Run("disabled-"+table, func(t *testing.T) {
			if _, err := pool.Exec(ctx, "UPDATE "+table+" SET enabled=false"); err != nil {
				t.Fatal(err)
			}
			deny(t, ref, claims)
			if _, err := pool.Exec(ctx, "UPDATE "+table+" SET enabled=true"); err != nil {
				t.Fatal(err)
			}
			allow(t)
		})
	}
	t.Run("legacy-origin", func(t *testing.T) {
		legacy := testIntent(954)
		legacy.PrincipalSnapshot = binding.Snapshot
		legacy.RequestDigest, err = runintent.ExecutionInputDigest(legacy, raw)
		if err != nil {
			t.Fatal(err)
		}
		if _, created, err := repo.CreateWithInput(ctx, legacy, testEvent(legacy, 1, 95401, eventCreated), raw); err != nil || !created {
			t.Fatalf("legacy fixture create: %v", err)
		}
		legacyRef := ref
		legacyRef.RunIntentID, legacyRef.RequestDigest, legacyRef.RunID = legacy.ID, legacy.RequestDigest, "33333333-3333-4333-8333-333333333333"
		if _, err := pool.Exec(ctx, "UPDATE run_intents SET status='ACCEPTED',runtime_run_id=$2,workflow_id=$3,version=version+1 WHERE id=$1::uuid", legacy.ID, legacyRef.RunID, "agent-run/v1/"+legacyRef.RunID); err != nil {
			t.Fatal(err)
		}
		deny(t, legacyRef, claims)
	})
	t.Run("no-mutation", func(t *testing.T) {
		current, err := repo.Get(ctx, intent.TenantID, intent.ID)
		if err != nil || current.Status != runintent.Accepted || current.Version != 2 || countOutbox(t, pool, intent.ID) != 1 {
			t.Fatalf("historical read altered state: %+v %v", current, err)
		}
	})
}
