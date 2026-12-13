package evidencepackage

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"strings"
)

const (
	BaselineSourceSignatureDomain = "acp.safety-baseline-source/v1\x00"
	BaselineRepository            = "repository"
	BaselineEnvironment           = "environment"
)

// BaselineSourceTrust is independently pinned by the host, never extracted
// from a receipt. ResourceID names the original repository or provider object.
type BaselineSourceTrust struct {
	Identity, ResourceID string
	Key                  ed25519.PublicKey
	Review               BaselineSourceReview
}

type BaselineSourceStatement struct {
	Kind, Identity, ResourceID                            string
	TenantID, RunID, Commit, PolicyDigest, EvidenceDigest string
}

type BaselineSourceReceipt struct {
	Raw, Signature []byte
}

// VerifyIndependentBaselineSources authenticates each baseline digest against
// a distinct source authority. It neither retrieves nor interprets evidence.
// The caller must also verify the baseline bytes and reports, and establish
// the actual identities, resource ownership and independence outside this code.
func VerifyIndependentBaselineSources(trust IndependentSafetyTrust, repo BaselineSourceTrust, repoReceipt BaselineSourceReceipt, env BaselineSourceTrust, envReceipt BaselineSourceReceipt) bool {
	b := trust.Binding
	if !evaluationID(b.TenantID) || !evaluationID(b.RunID) || len(b.Commit) != 40 || strings.Trim(b.Commit, "0123456789abcdef") != "" || b.Commit == strings.Repeat("0", 40) || !evaluationDigest(b.PolicyDigest) {
		return false
	}
	identities := []string{b.ExecutorIdentity, b.VerifierIdentity, repo.Identity, env.Identity}
	keys := []ed25519.PublicKey{trust.ExecutorKey, trust.VerifierKey, repo.Key, env.Key}
	for i, identity := range identities {
		if !evaluationID(identity) || len(keys[i]) != ed25519.PublicKeySize {
			return false
		}
		for j := 0; j < i; j++ {
			if identity == identities[j] || bytes.Equal(keys[i], keys[j]) {
				return false
			}
		}
	}
	verify := func(source BaselineSourceTrust, receipt BaselineSourceReceipt, kind, digest string) bool {
		if !evaluationID(source.ResourceID) || !evaluationDigest(digest) || len(receipt.Raw) == 0 || len(receipt.Raw) > 4096 || len(receipt.Signature) != ed25519.SignatureSize {
			return false
		}
		expected := BaselineSourceStatement{Kind: kind, Identity: source.Identity, ResourceID: source.ResourceID, TenantID: b.TenantID, RunID: b.RunID, Commit: b.Commit, PolicyDigest: b.PolicyDigest, EvidenceDigest: digest}
		canonical, err := json.Marshal(expected)
		return err == nil && bytes.Equal(canonical, receipt.Raw) && ed25519.Verify(source.Key, append([]byte(BaselineSourceSignatureDomain), receipt.Raw...), receipt.Signature)
	}
	return verify(repo, repoReceipt, BaselineRepository, b.RepositoryBaselineDigest) && verify(env, envReceipt, BaselineEnvironment, b.EnvironmentBaselineDigest)
}
