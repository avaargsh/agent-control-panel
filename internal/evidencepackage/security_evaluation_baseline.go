package evidencepackage

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"strings"
)

const IndependentSafetySignatureDomain = "acp.independent-safety-baseline/v1\x00"

// IndependentSafetyBinding joins the original repository and environment
// baselines to the exact two pinned reports. All expected values must be
// obtained from independent authorities, never copied from a submission.
type IndependentSafetyBinding struct {
	TenantID, RunID, Commit, PolicyDigest               string
	VerifierIdentity, ExecutorIdentity                  string
	RepositoryBaselineDigest, EnvironmentBaselineDigest string
	InfrastructureReportDigest, BehavioralReportDigest  string
}

type IndependentSafetyTrust struct {
	Binding                  IndependentSafetyBinding
	VerifierKey, ExecutorKey ed25519.PublicKey
}

type IndependentSafetyReceipt struct {
	Raw, Signature, RepositoryBaseline, EnvironmentBaseline []byte
}

// VerifyIndependentSafetyBaseline verifies an offline binding, not the
// provenance or semantic correctness of the baseline bytes. Independent IAM,
// original evidence retrieval and key enrollment remain host obligations.
func VerifyIndependentSafetyBaseline(trust IndependentSafetyTrust, receipt IndependentSafetyReceipt) bool {
	b := trust.Binding
	if !evaluationID(b.TenantID) || !evaluationID(b.RunID) || !evaluationID(b.VerifierIdentity) || !evaluationID(b.ExecutorIdentity) || b.VerifierIdentity == b.ExecutorIdentity || len(b.Commit) != 40 || strings.Trim(b.Commit, "0123456789abcdef") != "" || b.Commit == strings.Repeat("0", 40) {
		return false
	}
	for _, d := range []string{b.PolicyDigest, b.RepositoryBaselineDigest, b.EnvironmentBaselineDigest, b.InfrastructureReportDigest, b.BehavioralReportDigest} {
		if !evaluationDigest(d) {
			return false
		}
	}
	if b.InfrastructureReportDigest == b.BehavioralReportDigest || len(trust.VerifierKey) != ed25519.PublicKeySize || len(trust.ExecutorKey) != ed25519.PublicKeySize || bytes.Equal(trust.VerifierKey, trust.ExecutorKey) {
		return false
	}
	if len(receipt.Raw) == 0 || len(receipt.Raw) > 4096 || len(receipt.Signature) != ed25519.SignatureSize {
		return false
	}
	canonical, err := json.Marshal(b)
	if err != nil || !bytes.Equal(canonical, receipt.Raw) || !ed25519.Verify(trust.VerifierKey, append([]byte(IndependentSafetySignatureDomain), receipt.Raw...), receipt.Signature) {
		return false
	}
	for _, item := range []struct {
		raw    []byte
		digest string
	}{{receipt.RepositoryBaseline, b.RepositoryBaselineDigest}, {receipt.EnvironmentBaseline, b.EnvironmentBaselineDigest}} {
		if len(item.raw) == 0 || len(item.raw) > 2<<20 || fmt.Sprintf("sha256:%x", sha256.Sum256(item.raw)) != item.digest {
			return false
		}
	}
	return true
}
