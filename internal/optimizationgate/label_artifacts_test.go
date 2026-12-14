package optimizationgate

import (
	"crypto/ed25519"
	"encoding/json"
	"testing"
)

func artifactFixture(p LabelReviewPolicy) (LabelReviewPolicy, LabelReviewArtifacts) {
	a := LabelReviewArtifacts{Candidates: []byte("candidates"), Packet: []byte("packet"), Decisions: []byte("decisions")}
	p.Binding.CandidatesDigest = labelArtifactDigest(a.Candidates)
	p.Binding.PacketDigest = labelArtifactDigest(a.Packet)
	p.Binding.DecisionsDigest = labelArtifactDigest(a.Decisions)
	status := labelReviewStatus{
		CandidatesSHA256: p.Binding.CandidatesDigest[7:], PacketSHA256: p.Binding.PacketDigest[7:],
		DecisionsSHA256: p.Binding.DecisionsDigest[7:], Reviewer: p.Binding.ReviewerID,
		ReviewerAuthority: "unverified", Schema: "acp.discovery-review-status.v1",
		Status: "HOLD_UNVERIFIED_REVIEWER", Counts: labelReviewCounts{Confirmed: 28, Relabeled: 1, Discarded: 1},
	}
	a.Status, _ = json.Marshal(status)
	p.Binding.ReviewStatusDigest = labelArtifactDigest(a.Status)
	return p, a
}

func TestLabelReviewArtifactsComplete(t *testing.T) {
	p, s, key, keys, now := labelFixture()
	p, a := artifactFixture(p)
	s.Binding = p.Binding
	if got, err := VerifyLabelReviewArtifacts(p, a, signedLabel(t, s, key, LabelReviewDomain, p.VerifierKeyID), keys, now); err != nil || got != s {
		t.Fatalf("valid artifact binding rejected: %v", err)
	}
}

func TestLabelReviewArtifactsRejectsChangedBytes(t *testing.T) {
	for _, mutate := range []func(*LabelReviewArtifacts){
		func(a *LabelReviewArtifacts) { a.Candidates = nil },
		func(a *LabelReviewArtifacts) { a.Packet = []byte("other") },
		func(a *LabelReviewArtifacts) { a.Decisions = []byte("other") },
		func(a *LabelReviewArtifacts) { a.Status = append(a.Status, '\n') },
	} {
		p, s, key, keys, now := labelFixture()
		p, a := artifactFixture(p)
		s.Binding = p.Binding
		mutate(&a)
		if _, err := VerifyLabelReviewArtifacts(p, a, signedLabel(t, s, key, LabelReviewDomain, p.VerifierKeyID), keys, now); err == nil {
			t.Fatal("changed bytes accepted")
		}
	}
}

func TestLabelReviewArtifactsRejectsSignedInvalidStatus(t *testing.T) {
	for name, mutate := range map[string]func(*labelReviewStatus){
		"pending":   func(s *labelReviewStatus) { s.Counts.Pending = 1 },
		"coverage":  func(s *labelReviewStatus) { s.Counts.Confirmed-- },
		"negative":  func(s *labelReviewStatus) { s.Counts.Discarded = -1 },
		"approved":  func(s *labelReviewStatus) { s.TrainingApproved = true },
		"reviewer":  func(s *labelReviewStatus) { s.Reviewer = "other" },
		"authority": func(s *labelReviewStatus) { s.ReviewerAuthority = "verified" },
		"packet":    func(s *labelReviewStatus) { s.PacketSHA256 = s.DecisionsSHA256 },
		"status":    func(s *labelReviewStatus) { s.Status = "HOLD_PENDING_REVIEW" },
	} {
		t.Run(name, func(t *testing.T) {
			p, s, key, keys, now := labelFixture()
			p, a := artifactFixture(p)
			var status labelReviewStatus
			if err := json.Unmarshal(a.Status, &status); err != nil {
				t.Fatal(err)
			}
			mutate(&status)
			a.Status, _ = json.Marshal(status)
			p.Binding.ReviewStatusDigest = labelArtifactDigest(a.Status)
			s.Binding = p.Binding
			if _, err := VerifyLabelReviewArtifacts(p, a, signedLabel(t, s, key, LabelReviewDomain, p.VerifierKeyID), keys, now); err == nil {
				t.Fatal("invalid signed status accepted")
			}
		})
	}
}

func TestLabelReviewArtifactsStillRequiresTrustedSignature(t *testing.T) {
	p, s, key, _, now := labelFixture()
	p, a := artifactFixture(p)
	s.Binding = p.Binding
	if _, err := VerifyLabelReviewArtifacts(p, a, signedLabel(t, s, key, LabelReviewDomain, p.VerifierKeyID), map[string]ed25519.PublicKey{}, now); err == nil {
		t.Fatal("no trust anchor accepted")
	}
}
