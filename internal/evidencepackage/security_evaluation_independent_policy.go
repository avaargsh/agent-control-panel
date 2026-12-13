package evidencepackage

import (
	"bytes"
	"time"
)

// EvaluateIndependentSafetyPolicy requires a separate signed baseline binding
// before delegating to the existing report, policy and evidence verifier.
// This offline candidate does not establish independent IAM, retrieve original
// repository or provider observations, or authorize any protected effect.
func EvaluateIndependentSafetyPolicy(trust IndependentSafetyTrust, receipt IndependentSafetyReceipt, policy []byte, infra EvaluationDimensionTrust, infraReceipt EvaluationDimensionReceipt, behavior EvaluationDimensionTrust, behaviorReceipt EvaluationDimensionReceipt, now time.Time) SafetyDimensionSummary {
	hold := SafetyDimensionSummary{EvaluationHold, EvaluationHold, EvaluationHold}
	if !VerifyIndependentSafetyBaseline(trust, receipt) {
		return hold
	}
	b := trust.Binding
	for _, dimension := range []struct {
		trust  EvaluationDimensionTrust
		digest string
	}{{infra, b.InfrastructureReportDigest}, {behavior, b.BehavioralReportDigest}} {
		p := dimension.trust.Plan.Binding
		if p.TenantID != b.TenantID || p.RunID != b.RunID || p.PolicyDigest != b.PolicyDigest || dimension.trust.Window.ReportDigest != dimension.digest || !bytes.Equal(dimension.trust.Key, trust.VerifierKey) {
			return hold
		}
	}
	return EvaluatePinnedSafetyPolicy(policy, infra, infraReceipt, behavior, behaviorReceipt, now)
}
