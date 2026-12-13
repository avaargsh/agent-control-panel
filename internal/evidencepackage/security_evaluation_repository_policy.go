package evidencepackage

import (
	"bytes"
	"context"
	"time"

	"github.com/avaargsh/agent-control-panel/internal/issuegoal"
)

// EvaluateReobservedRepositorySafetyPolicy adds a fixed-origin repository
// re-observation to the existing signed evidence verdict. It is a review
// result, not an authorization gate or proof of independent deployment.
// The host must supply the independently pinned scope, trust and review time.
func EvaluateReobservedRepositorySafetyPolicy(ctx context.Context, reader *issuegoal.PublicIssueReader, scope RepositoryBaselineScope, trust IndependentSafetyTrust, receipt IndependentSafetyReceipt, repo BaselineSourceTrust, repoReceipt BaselineSourceReceipt, env BaselineSourceTrust, envReceipt BaselineSourceReceipt, policy []byte, infra EvaluationDimensionTrust, infraReceipt EvaluationDimensionReceipt, behavior EvaluationDimensionTrust, behaviorReceipt EvaluationDimensionReceipt, now time.Time) SafetyDimensionSummary {
	if reader == nil {
		return SafetyDimensionSummary{EvaluationHold, EvaluationHold, EvaluationHold}
	}
	return evaluateReobservedRepositorySafetyPolicy(ctx, reader, scope, trust, receipt, repo, repoReceipt, env, envReceipt, policy, infra, infraReceipt, behavior, behaviorReceipt, now)
}

func evaluateReobservedRepositorySafetyPolicy(ctx context.Context, reader repositoryBaselineReader, scope RepositoryBaselineScope, trust IndependentSafetyTrust, receipt IndependentSafetyReceipt, repo BaselineSourceTrust, repoReceipt BaselineSourceReceipt, env BaselineSourceTrust, envReceipt BaselineSourceReceipt, policy []byte, infra EvaluationDimensionTrust, infraReceipt EvaluationDimensionReceipt, behavior EvaluationDimensionTrust, behaviorReceipt EvaluationDimensionReceipt, now time.Time) SafetyDimensionSummary {
	hold := SafetyDimensionSummary{EvaluationHold, EvaluationHold, EvaluationHold}
	if ctx == nil || ctx.Err() != nil || reader == nil {
		return hold
	}
	verdict := EvaluateSourceBoundSafetyPolicy(trust, receipt, repo, repoReceipt, env, envReceipt, policy, infra, infraReceipt, behavior, behaviorReceipt, now)
	if verdict.Overall != EvaluationPass && verdict.Overall != EvaluationFail {
		return hold
	}
	observed, err := reobserveRepositoryBaseline(ctx, reader, scope, trust.Binding)
	if err != nil || ctx.Err() != nil || !bytes.Equal(observed, receipt.RepositoryBaseline) {
		return hold
	}
	return verdict
}
