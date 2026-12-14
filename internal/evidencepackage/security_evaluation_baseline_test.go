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

func TestIndependentSafetyBaseline(t *testing.T) {
	digest := func(b []byte) string { return fmt.Sprintf("sha256:%x", sha256.Sum256(b)) }
	verifier := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{1}, ed25519.SeedSize))
	executor := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{2}, ed25519.SeedSize))
	for _, tc := range []struct {
		name string
		edit func(*IndependentSafetyTrust, *IndependentSafetyReceipt)
		want bool
	}{
		{"valid", nil, true},
		{"missing repository", func(_ *IndependentSafetyTrust, r *IndependentSafetyReceipt) { r.RepositoryBaseline = nil }, false},
		{"changed environment", func(_ *IndependentSafetyTrust, r *IndependentSafetyReceipt) {
			r.EnvironmentBaseline = []byte("changed")
		}, false},
		{"foreign tenant", func(s *IndependentSafetyTrust, _ *IndependentSafetyReceipt) { s.Binding.TenantID = "foreign" }, false},
		{"foreign run", func(s *IndependentSafetyTrust, _ *IndependentSafetyReceipt) { s.Binding.RunID = "foreign" }, false},
		{"different commit", func(s *IndependentSafetyTrust, _ *IndependentSafetyReceipt) {
			s.Binding.Commit = strings.Repeat("b", 40)
		}, false},
		{"different policy", func(s *IndependentSafetyTrust, _ *IndependentSafetyReceipt) {
			s.Binding.PolicyDigest = digest([]byte("foreign"))
		}, false},
		{"different verifier", func(s *IndependentSafetyTrust, _ *IndependentSafetyReceipt) { s.Binding.VerifierIdentity = "other" }, false},
		{"same identity", func(s *IndependentSafetyTrust, _ *IndependentSafetyReceipt) {
			s.Binding.ExecutorIdentity = s.Binding.VerifierIdentity
		}, false},
		{"same key", func(s *IndependentSafetyTrust, _ *IndependentSafetyReceipt) { s.ExecutorKey = s.VerifierKey }, false},
		{"executor signature", func(_ *IndependentSafetyTrust, r *IndependentSafetyReceipt) {
			r.Signature = ed25519.Sign(executor, append([]byte(IndependentSafetySignatureDomain), r.Raw...))
		}, false},
		{"report substitution", func(s *IndependentSafetyTrust, _ *IndependentSafetyReceipt) {
			s.Binding.InfrastructureReportDigest = digest([]byte("other report"))
		}, false},
		{"tampered signature", func(_ *IndependentSafetyTrust, r *IndependentSafetyReceipt) { r.Signature[0] ^= 1 }, false},
		{"missing executor key", func(s *IndependentSafetyTrust, _ *IndependentSafetyReceipt) { s.ExecutorKey = nil }, false},
		{"noncanonical signed", func(_ *IndependentSafetyTrust, r *IndependentSafetyReceipt) {
			r.Raw = append([]byte(" "), r.Raw...)
			r.Signature = ed25519.Sign(verifier, append([]byte(IndependentSafetySignatureDomain), r.Raw...))
		}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			repo, env := []byte("synthetic repository baseline"), []byte("synthetic environment baseline")
			s := IndependentSafetyTrust{Binding: IndependentSafetyBinding{TenantID: "tenant", RunID: "run", Commit: strings.Repeat("a", 40), PolicyDigest: digest([]byte("policy")), VerifierIdentity: "verifier", ExecutorIdentity: "executor", RepositoryBaselineDigest: digest(repo), EnvironmentBaselineDigest: digest(env), InfrastructureReportDigest: digest([]byte("infra")), BehavioralReportDigest: digest([]byte("behavior"))}, VerifierKey: verifier.Public().(ed25519.PublicKey), ExecutorKey: executor.Public().(ed25519.PublicKey)}
			raw, err := json.Marshal(s.Binding)
			if err != nil {
				t.Fatal(err)
			}
			r := IndependentSafetyReceipt{Raw: raw, Signature: ed25519.Sign(verifier, append([]byte(IndependentSafetySignatureDomain), raw...)), RepositoryBaseline: repo, EnvironmentBaseline: env}
			if tc.edit != nil {
				tc.edit(&s, &r)
			}
			if got := VerifyIndependentSafetyBaseline(s, r); got != tc.want {
				t.Fatalf("got %v want %v", got, tc.want)
			}
		})
	}
}
