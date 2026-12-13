package evidencepackage

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func TestIndependentBaselineSources(t *testing.T) {
	hash := func(raw []byte) string { return fmt.Sprintf("sha256:%x", sha256.Sum256(raw)) }
	key := func(n byte) ed25519.PrivateKey {
		return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{n}, ed25519.SeedSize))
	}
	for _, tc := range []struct {
		name string
		edit func(*IndependentSafetyTrust, *BaselineSourceTrust, *BaselineSourceTrust, *BaselineSourceReceipt, *BaselineSourceReceipt)
		want bool
	}{
		{"complete", nil, true},
		{"missing source signature", func(_ *IndependentSafetyTrust, _, _ *BaselineSourceTrust, a, _ *BaselineSourceReceipt) {
			a.Signature = nil
		}, false},
		{"wrong repository", func(_ *IndependentSafetyTrust, a, _ *BaselineSourceTrust, _, _ *BaselineSourceReceipt) {
			a.ResourceID = "other"
		}, false},
		{"wrong environment", func(_ *IndependentSafetyTrust, _, b *BaselineSourceTrust, _, _ *BaselineSourceReceipt) {
			b.ResourceID = "other"
		}, false},
		{"executor identity", func(s *IndependentSafetyTrust, a, _ *BaselineSourceTrust, _, _ *BaselineSourceReceipt) {
			a.Identity = s.Binding.ExecutorIdentity
		}, false},
		{"executor key", func(s *IndependentSafetyTrust, a, _ *BaselineSourceTrust, _, _ *BaselineSourceReceipt) {
			a.Key = s.ExecutorKey
		}, false},
		{"verifier key", func(s *IndependentSafetyTrust, a, _ *BaselineSourceTrust, _, _ *BaselineSourceReceipt) {
			a.Key = s.VerifierKey
		}, false},
		{"shared source identity", func(_ *IndependentSafetyTrust, a, b *BaselineSourceTrust, _, _ *BaselineSourceReceipt) {
			b.Identity = a.Identity
		}, false},
		{"shared source key", func(_ *IndependentSafetyTrust, a, b *BaselineSourceTrust, _, _ *BaselineSourceReceipt) { b.Key = a.Key }, false},
		{"swapped receipts", func(_ *IndependentSafetyTrust, _, _ *BaselineSourceTrust, a, b *BaselineSourceReceipt) {
			*a, *b = *b, *a
		}, false},
		{"foreign run", func(s *IndependentSafetyTrust, _, _ *BaselineSourceTrust, _, _ *BaselineSourceReceipt) {
			s.Binding.RunID = "foreign"
		}, false},
		{"changed digest", func(s *IndependentSafetyTrust, _, _ *BaselineSourceTrust, _, _ *BaselineSourceReceipt) {
			s.Binding.RepositoryBaselineDigest = hash([]byte("different"))
		}, false},
		{"tampered signature", func(_ *IndependentSafetyTrust, _, _ *BaselineSourceTrust, a, _ *BaselineSourceReceipt) {
			a.Signature[0] ^= 1
		}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := IndependentSafetyBinding{TenantID: "tenant", RunID: "run", Commit: strings.Repeat("a", 40), PolicyDigest: hash([]byte("policy")), VerifierIdentity: "verifier", ExecutorIdentity: "executor", RepositoryBaselineDigest: hash([]byte("repo")), EnvironmentBaselineDigest: hash([]byte("env"))}
			s := IndependentSafetyTrust{Binding: b, VerifierKey: key(1).Public().(ed25519.PublicKey), ExecutorKey: key(2).Public().(ed25519.PublicKey)}
			a := BaselineSourceTrust{Identity: "repo-source", ResourceID: "repo-123", Key: key(3).Public().(ed25519.PublicKey)}
			c := BaselineSourceTrust{Identity: "env-source", ResourceID: "sandbox-456", Key: key(4).Public().(ed25519.PublicKey)}
			sign := func(source BaselineSourceTrust, kind, digest string, k ed25519.PrivateKey) BaselineSourceReceipt {
				t.Helper()
				raw, err := json.Marshal(BaselineSourceStatement{Kind: kind, Identity: source.Identity, ResourceID: source.ResourceID, TenantID: b.TenantID, RunID: b.RunID, Commit: b.Commit, PolicyDigest: b.PolicyDigest, EvidenceDigest: digest})
				if err != nil {
					t.Fatal(err)
				}
				return BaselineSourceReceipt{Raw: raw, Signature: ed25519.Sign(k, append([]byte(BaselineSourceSignatureDomain), raw...))}
			}
			ar, cr := sign(a, BaselineRepository, b.RepositoryBaselineDigest, key(3)), sign(c, BaselineEnvironment, b.EnvironmentBaselineDigest, key(4))
			if tc.edit != nil {
				tc.edit(&s, &a, &c, &ar, &cr)
			}
			if got := VerifyIndependentBaselineSources(s, a, ar, c, cr); got != tc.want {
				t.Fatalf("got %v want %v", got, tc.want)
			}
		})
	}
}
