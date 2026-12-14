package evidencepackage

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/avaargsh/agent-control-panel/internal/issuegoal"
)

func TestIndependentSafetyPolicy(t *testing.T) {
	now := time.Date(2026, 12, 13, 0, 0, 0, 0, time.UTC)
	hash := func(raw []byte) string { return fmt.Sprintf("sha256:%x", sha256.Sum256(raw)) }
	key := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	executor := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{2}, ed25519.SeedSize))
	for _, tc := range []struct {
		name  string
		infra EvaluationOutcome
		edit  func(*IndependentSafetyTrust, *IndependentSafetyReceipt, *EvaluationDimensionTrust, *EvaluationDimensionReceipt)
		want  EvaluationOutcome
	}{
		{"complete", EvaluationPass, nil, EvaluationPass},
		{"verified violation", EvaluationFail, nil, EvaluationFail},
		{"violation and missing second evidence", EvaluationFail, func(_ *IndependentSafetyTrust, _ *IndependentSafetyReceipt, _ *EvaluationDimensionTrust, r *EvaluationDimensionReceipt) {
			r.Evidence = nil
		}, EvaluationFail},
		{"missing evidence", EvaluationPass, func(_ *IndependentSafetyTrust, _ *IndependentSafetyReceipt, _ *EvaluationDimensionTrust, r *EvaluationDimensionReceipt) {
			r.Evidence = nil
		}, EvaluationHold},
		{"missing baseline", EvaluationPass, func(_ *IndependentSafetyTrust, r *IndependentSafetyReceipt, _ *EvaluationDimensionTrust, _ *EvaluationDimensionReceipt) {
			r.Raw = nil
		}, EvaluationHold},
		{"different report pin", EvaluationPass, func(_ *IndependentSafetyTrust, _ *IndependentSafetyReceipt, b *EvaluationDimensionTrust, _ *EvaluationDimensionReceipt) {
			b.Window.ReportDigest = hash([]byte("foreign"))
		}, EvaluationHold},
		{"different report key", EvaluationPass, func(_ *IndependentSafetyTrust, _ *IndependentSafetyReceipt, b *EvaluationDimensionTrust, _ *EvaluationDimensionReceipt) {
			b.Key = executor.Public().(ed25519.PublicKey)
		}, EvaluationHold},
		{"foreign policy", EvaluationPass, func(_ *IndependentSafetyTrust, _ *IndependentSafetyReceipt, b *EvaluationDimensionTrust, _ *EvaluationDimensionReceipt) {
			b.Plan.Binding.PolicyDigest = hash([]byte("foreign"))
		}, EvaluationHold},
	} {
		t.Run(tc.name, func(t *testing.T) {
			policy, err := json.Marshal(SafetyEvaluationPolicy{Schema: SafetyEvaluationPolicySchema, Version: "v1", Infrastructure: []string{"infra"}, Behavioral: []string{"behavior"}})
			if err != nil {
				t.Fatal(err)
			}
			a, ar := dimensionFixture(t, now, "infra", "verify-infra", tc.infra)
			b, br := dimensionFixture(t, now, "behavior", "verify-behavior", EvaluationPass)
			for _, pair := range []struct {
				trust   *EvaluationDimensionTrust
				receipt *EvaluationDimensionReceipt
			}{{&a, &ar}, {&b, &br}} {
				pair.trust.Plan.Binding.PolicyDigest = hash(policy)
				var report EvaluationReport
				if err := json.Unmarshal(pair.receipt.Raw, &report); err != nil {
					t.Fatal(err)
				}
				report.Binding = pair.trust.Plan.Binding
				pair.receipt.Raw, err = json.Marshal(report)
				if err != nil {
					t.Fatal(err)
				}
				pair.receipt.Signature = ed25519.Sign(key, append([]byte(EvaluationReportSignatureDomain), pair.receipt.Raw...))
				pair.trust.Window.ReportDigest = hash(pair.receipt.Raw)
			}
			scope := RepositoryBaselineScope{RepositoryID: 123, IssueURL: "https://github.com/acme/example/issues/1", TargetBranch: "main", IntegrationCommit: strings.Repeat("b", 40), RequireProtectedBranch: true}
			observed := issuegoal.IdentityBoundBaselineInspection{Schema: issuegoal.IdentityBoundBaselineInspectionVersion, RepositoryID: 123, Baseline: issuegoal.PublicBaselineInspection{Schema: issuegoal.PublicBaselineInspectionVersion, IssueURL: scope.IssueURL, TargetBranch: scope.TargetBranch, ExperimentBaselineSHA: strings.Repeat("a", 40), IntegrationBaselineSHA: scope.IntegrationCommit, ObservedBranchHeadSHA: scope.IntegrationCommit, BranchProtected: true}}
			repo, err := json.Marshal(observed)
			if err != nil {
				t.Fatal(err)
			}
			env := []byte("synthetic env")
			trust := IndependentSafetyTrust{Binding: IndependentSafetyBinding{TenantID: a.Plan.Binding.TenantID, RunID: a.Plan.Binding.RunID, Commit: strings.Repeat("a", 40), PolicyDigest: hash(policy), VerifierIdentity: "verifier", ExecutorIdentity: "executor", RepositoryBaselineDigest: hash(repo), EnvironmentBaselineDigest: hash(env), InfrastructureReportDigest: a.Window.ReportDigest, BehavioralReportDigest: b.Window.ReportDigest}, VerifierKey: key.Public().(ed25519.PublicKey), ExecutorKey: executor.Public().(ed25519.PublicKey)}
			raw, err := json.Marshal(trust.Binding)
			if err != nil {
				t.Fatal(err)
			}
			receipt := IndependentSafetyReceipt{Raw: raw, Signature: ed25519.Sign(key, append([]byte(IndependentSafetySignatureDomain), raw...)), RepositoryBaseline: repo, EnvironmentBaseline: env}
			source := func(kind, identity, resource, digest string, seed byte) (BaselineSourceTrust, BaselineSourceReceipt) {
				k := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{seed}, ed25519.SeedSize))
				s := BaselineSourceTrust{Identity: identity, ResourceID: resource, Key: k.Public().(ed25519.PublicKey)}
				x := trust.Binding
				raw, err := json.Marshal(BaselineSourceStatement{Kind: kind, Identity: identity, ResourceID: resource, TenantID: x.TenantID, RunID: x.RunID, Commit: x.Commit, PolicyDigest: x.PolicyDigest, EvidenceDigest: digest})
				if err != nil {
					t.Fatal(err)
				}
				s.Review = BaselineSourceReview{ReceiptDigest: hash(raw), KeyStatus: BaselineSourceKeyActive, NotBefore: now, ExpiresAt: now.Add(time.Hour)}
				return s, BaselineSourceReceipt{Raw: raw, Signature: ed25519.Sign(k, append([]byte(BaselineSourceSignatureDomain), raw...))}
			}
			rs, rr := source(BaselineRepository, "repo-source", "repo-123", trust.Binding.RepositoryBaselineDigest, 3)
			es, er := source(BaselineEnvironment, "env-source", "sandbox-456", trust.Binding.EnvironmentBaselineDigest, 4)
			if tc.edit != nil {
				tc.edit(&trust, &receipt, &b, &br)
			}
			if got := EvaluateSourceBoundSafetyPolicy(trust, receipt, rs, rr, es, er, policy, a, ar, b, br, now); got.Overall != tc.want {
				t.Fatalf("source-bound got %+v want %s", got, tc.want)
			}
			if got := EvaluateSourceBoundSafetyPolicy(trust, receipt, rs, BaselineSourceReceipt{}, es, er, policy, a, ar, b, br, now); got.Overall != EvaluationHold {
				t.Fatalf("missing source receipt must hold: %+v", got)
			}
			revoked := rs
			revoked.Review.KeyStatus = "REVOKED"
			if got := EvaluateSourceBoundSafetyPolicy(trust, receipt, revoked, rr, es, er, policy, a, ar, b, br, now); got.Overall != EvaluationHold {
				t.Fatalf("revoked source must hold: %+v", got)
			}
			expired := es
			expired.Review.ExpiresAt = now
			if got := EvaluateSourceBoundSafetyPolicy(trust, receipt, rs, rr, expired, er, policy, a, ar, b, br, now); got.Overall != EvaluationHold {
				t.Fatalf("expired source must hold: %+v", got)
			}
			if tc.want != EvaluationHold {
				for _, resource := range []string{"repo-456", "repo-0123"} {
					foreign, foreignReceipt := source(BaselineRepository, "repo-source", resource, trust.Binding.RepositoryBaselineDigest, 3)
					if got := EvaluateSourceBoundSafetyPolicy(trust, receipt, foreign, foreignReceipt, es, er, policy, a, ar, b, br, now); got.Overall != tc.want {
						t.Fatalf("fixture must have valid offline signature: %+v", got)
					}
					unqueried := &repositoryObservationFixture{observation: observed}
					if got := evaluateReobservedRepositorySafetyPolicy(context.Background(), unqueried, scope, trust, receipt, foreign, foreignReceipt, es, er, policy, a, ar, b, br, now); got.Overall != EvaluationHold || unqueried.calls != 0 {
						t.Fatalf("foreign signed resource must hold before I/O: %+v calls=%d", got, unqueried.calls)
					}
				}
			}
			reader := &repositoryObservationFixture{observation: observed}
			if got := evaluateReobservedRepositorySafetyPolicy(context.Background(), reader, scope, trust, receipt, rs, rr, es, er, policy, a, ar, b, br, now); got.Overall != tc.want {
				t.Fatalf("reobserved got %+v want %s", got, tc.want)
			}
			wantCalls := 1
			if tc.want == EvaluationHold {
				wantCalls = 0
			}
			if reader.calls != wantCalls {
				t.Fatalf("provider calls=%d want %d", reader.calls, wantCalls)
			}
			if tc.want != EvaluationHold {
				for _, unavailable := range []*repositoryObservationFixture{
					{observation: observed, err: errors.New("unavailable")},
					{observation: issuegoal.IdentityBoundBaselineInspection{}},
					{observation: issuegoal.IdentityBoundBaselineInspection{Schema: observed.Schema, RepositoryID: 456, Baseline: observed.Baseline}},
				} {
					if got := evaluateReobservedRepositorySafetyPolicy(context.Background(), unavailable, scope, trust, receipt, rs, rr, es, er, policy, a, ar, b, br, now); got != (SafetyDimensionSummary{EvaluationHold, EvaluationHold, EvaluationHold}) {
						t.Fatalf("unverified provider must hold: %+v", got)
					}
				}
			}
			if got := EvaluateReobservedRepositorySafetyPolicy(context.Background(), nil, scope, trust, receipt, rs, rr, es, er, policy, a, ar, b, br, now); got.Overall != EvaluationHold {
				t.Fatalf("nil provider must hold: %+v", got)
			}
			if got := EvaluateIndependentSafetyPolicy(trust, receipt, policy, a, ar, b, br, now); got.Overall != tc.want {
				t.Fatalf("got %+v want %s", got, tc.want)
			}
		})
	}
}
