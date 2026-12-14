package optimizationgate

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func labelFixture() (LabelReviewPolicy, LabelReviewStatement, ed25519.PrivateKey, map[string]ed25519.PublicKey, time.Time) {
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{42}, ed25519.SeedSize))
	binding := LabelReviewBinding{
		TenantID: "tenant-a", ProjectID: "project-a", ReviewerID: "owner-a", PolicyRevision: "policy-1",
		SourceHead: strings.Repeat("a", 40), CandidatesDigest: "sha256:" + strings.Repeat("b", 64),
		PacketDigest: "sha256:" + strings.Repeat("c", 64), DecisionsDigest: "sha256:" + strings.Repeat("d", 64),
		ReviewStatusDigest: "sha256:" + strings.Repeat("e", 64), Nonce: strings.Repeat("f", 64),
		ReviewedPairs: 30,
	}
	policy := LabelReviewPolicy{Binding: binding, VerifierKeyID: "label-review-v1"}
	now := time.Unix(1800000000, 0).UTC()
	statement := LabelReviewStatement{Schema: LabelReviewSchema, Binding: binding,
		Disposition: "review_complete", IssuedAt: now.Unix() - 10, ExpiresAt: now.Unix() + 300}
	return policy, statement, key, map[string]ed25519.PublicKey{policy.VerifierKeyID: key.Public().(ed25519.PublicKey)}, now
}

func signedLabel(t *testing.T, statement LabelReviewStatement, key ed25519.PrivateKey, domain, keyID string) []byte {
	t.Helper()
	payload, err := json.Marshal(statement)
	if err != nil {
		t.Fatal(err)
	}
	wire, err := json.Marshal(SignedReceipt{KeyID: keyID, Payload: payload,
		Signature: base64.StdEncoding.EncodeToString(ed25519.Sign(key, append([]byte(domain), payload...)))})
	if err != nil {
		t.Fatal(err)
	}
	return wire
}

func TestLabelReviewEvidenceExactBinding(t *testing.T) {
	p, s, key, keys, now := labelFixture()
	got, err := VerifyLabelReviewEvidence(p, signedLabel(t, s, key, LabelReviewDomain, p.VerifierKeyID), keys, now)
	if err != nil || got != s {
		t.Fatalf("valid evidence rejected: %v", err)
	}
}

func TestLabelReviewEvidenceRejectsBindingDrift(t *testing.T) {
	for name, mutate := range map[string]func(*LabelReviewStatement){
		"tenant":      func(s *LabelReviewStatement) { s.Binding.TenantID = "other" },
		"project":     func(s *LabelReviewStatement) { s.Binding.ProjectID = "other" },
		"reviewer":    func(s *LabelReviewStatement) { s.Binding.ReviewerID = "other" },
		"policy":      func(s *LabelReviewStatement) { s.Binding.PolicyRevision = "other" },
		"head":        func(s *LabelReviewStatement) { s.Binding.SourceHead = strings.Repeat("1", 40) },
		"candidate":   func(s *LabelReviewStatement) { s.Binding.CandidatesDigest = s.Binding.PacketDigest },
		"packet":      func(s *LabelReviewStatement) { s.Binding.PacketDigest = s.Binding.DecisionsDigest },
		"decisions":   func(s *LabelReviewStatement) { s.Binding.DecisionsDigest = s.Binding.PacketDigest },
		"status":      func(s *LabelReviewStatement) { s.Binding.ReviewStatusDigest = s.Binding.PacketDigest },
		"nonce":       func(s *LabelReviewStatement) { s.Binding.Nonce = strings.Repeat("1", 64) },
		"coverage":    func(s *LabelReviewStatement) { s.Binding.ReviewedPairs-- },
		"disposition": func(s *LabelReviewStatement) { s.Disposition = "training_approved" },
		"schema":      func(s *LabelReviewStatement) { s.Schema = ReceiptSchema },
	} {
		t.Run(name, func(t *testing.T) {
			p, s, key, keys, now := labelFixture()
			mutate(&s)
			if _, err := VerifyLabelReviewEvidence(p, signedLabel(t, s, key, LabelReviewDomain, p.VerifierKeyID), keys, now); err == nil {
				t.Fatal("signed but mismatched evidence accepted")
			}
		})
	}
}

func TestLabelReviewEvidenceRejectsTimeAndTrustFailures(t *testing.T) {
	p, s, key, keys, now := labelFixture()
	wire := signedLabel(t, s, key, LabelReviewDomain, p.VerifierKeyID)
	for _, at := range []time.Time{time.Time{}, now.Add(-time.Hour), time.Unix(s.ExpiresAt, 0)} {
		if _, err := VerifyLabelReviewEvidence(p, wire, keys, at); err == nil {
			t.Fatal("invalid time accepted")
		}
	}
	s.ExpiresAt = s.IssuedAt + 901
	if _, err := VerifyLabelReviewEvidence(p, signedLabel(t, s, key, LabelReviewDomain, p.VerifierKeyID), keys, now); err == nil {
		t.Fatal("overlong validity accepted")
	}
	_, s, _, _, _ = labelFixture()
	other := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{43}, ed25519.SeedSize))
	keys["other-scope"] = other.Public().(ed25519.PublicKey)
	for _, bad := range [][]byte{
		signedLabel(t, s, key, "", p.VerifierKeyID),
		signedLabel(t, s, other, LabelReviewDomain, p.VerifierKeyID),
		signedLabel(t, s, other, LabelReviewDomain, "other-scope"),
		bytes.Replace(wire, []byte("owner-a"), []byte("owner-b"), 1),
		bytes.Replace(wire, []byte(`"key_id":`), []byte(`"key_id":"label-review-v1","key_id":`), 1),
	} {
		if _, err := VerifyLabelReviewEvidence(p, bad, keys, now); err == nil {
			t.Fatal("untrusted wire accepted")
		}
	}
	if _, err := VerifyLabelReviewEvidence(p, wire, nil, now); err == nil {
		t.Fatal("missing trusted anchor accepted")
	}
}

func TestLabelReviewEvidenceRejectsInvalidPolicy(t *testing.T) {
	for _, mutate := range []func(*LabelReviewPolicy){
		func(p *LabelReviewPolicy) { p.VerifierKeyID = "" },
		func(p *LabelReviewPolicy) { p.Binding.Nonce = "" },
		func(p *LabelReviewPolicy) { p.Binding.ReviewerID = "../owner" },
		func(p *LabelReviewPolicy) { p.Binding.ReviewedPairs = 0 },
		func(p *LabelReviewPolicy) { p.Binding.ReviewStatusDigest = "sha256:bad" },
	} {
		p, s, key, keys, now := labelFixture()
		wire := signedLabel(t, s, key, LabelReviewDomain, p.VerifierKeyID)
		mutate(&p)
		if _, err := VerifyLabelReviewEvidence(p, wire, keys, now); err == nil {
			t.Fatal("invalid policy accepted")
		}
	}
}
