package evidencepackage

import "time"

// EvaluateSourceBoundSafetyPolicy requires independent source attestations
// and current pinned source review windows before the existing baseline and
// report checks. Missing, expired or unauthenticated sources HOLD; this remains an offline verdict, not an authorization gate.
func EvaluateSourceBoundSafetyPolicy(trust IndependentSafetyTrust, receipt IndependentSafetyReceipt, repo BaselineSourceTrust, repoReceipt BaselineSourceReceipt, env BaselineSourceTrust, envReceipt BaselineSourceReceipt, policy []byte, infra EvaluationDimensionTrust, infraReceipt EvaluationDimensionReceipt, behavior EvaluationDimensionTrust, behaviorReceipt EvaluationDimensionReceipt, now time.Time) SafetyDimensionSummary {
	if !verifyBaselineSourceReview(repo.Review, repoReceipt.Raw, now) ||
		!verifyBaselineSourceReview(env.Review, envReceipt.Raw, now) ||
		!VerifyIndependentBaselineSources(trust, repo, repoReceipt, env, envReceipt) {
		return SafetyDimensionSummary{EvaluationHold, EvaluationHold, EvaluationHold}
	}
	return EvaluateIndependentSafetyPolicy(trust, receipt, policy, infra, infraReceipt, behavior, behaviorReceipt, now)
}
