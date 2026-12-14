package optimizationgate

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"time"
)

const maxLabelArtifactBytes = 64 << 20

// LabelReviewArtifacts are the original bytes of the four independently pinned
// artifacts. The issuer must still replay the detailed review and check Owner
// membership. This verifier neither consumes a nonce nor grants training.
type LabelReviewArtifacts struct {
	Candidates []byte
	Packet     []byte
	Decisions  []byte
	Status     []byte
}

// Field order matches the Python canonical JSON review status format.
type labelReviewCounts struct {
	Confirmed int64 `json:"confirmed"`
	Discarded int64 `json:"discarded"`
	Pending   int64 `json:"pending"`
	Relabeled int64 `json:"relabeled"`
}

type labelReviewStatus struct {
	CandidatesSHA256  string            `json:"candidates_sha256"`
	Counts            labelReviewCounts `json:"counts"`
	DecisionsSHA256   string            `json:"decisions_sha256"`
	PacketSHA256      string            `json:"packet_sha256"`
	Reviewer          string            `json:"reviewer"`
	ReviewerAuthority string            `json:"reviewer_authority"`
	Schema            string            `json:"schema"`
	Status            string            `json:"status"`
	TrainingApproved  bool              `json:"training_approved"`
}

func labelArtifactDigest(raw []byte) string {
	sum := sha256.Sum256(raw)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// VerifyLabelReviewArtifacts adds original-byte checks and a complete-review
// status check to VerifyLabelReviewEvidence. Its return value is evidence only.
func VerifyLabelReviewArtifacts(policy LabelReviewPolicy, artifacts LabelReviewArtifacts, wire []byte, keys map[string]ed25519.PublicKey, now time.Time) (LabelReviewStatement, error) {
	statement, err := VerifyLabelReviewEvidence(policy, wire, keys, now)
	if err != nil {
		return LabelReviewStatement{}, err
	}
	b := policy.Binding
	for _, item := range []struct {
		raw    []byte
		digest string
	}{
		{artifacts.Candidates, b.CandidatesDigest}, {artifacts.Packet, b.PacketDigest},
		{artifacts.Decisions, b.DecisionsDigest}, {artifacts.Status, b.ReviewStatusDigest},
	} {
		if len(item.raw) == 0 || len(item.raw) > maxLabelArtifactBytes || labelArtifactDigest(item.raw) != item.digest {
			return LabelReviewStatement{}, ErrUntrustedReceipt
		}
	}
	if len(artifacts.Status) > maxSignedReceiptBytes {
		return LabelReviewStatement{}, ErrInvalidContract
	}
	var status labelReviewStatus
	// The CLI writes one newline; the digest above binds even that byte.
	if err := decodeCanonical(bytes.TrimSuffix(artifacts.Status, []byte("\n")), &status); err != nil {
		return LabelReviewStatement{}, err
	}
	c := status.Counts
	if status.Schema != "acp.discovery-review-status.v1" || status.Status != "HOLD_UNVERIFIED_REVIEWER" ||
		status.TrainingApproved || status.ReviewerAuthority != "unverified" || status.Reviewer != b.ReviewerID ||
		"sha256:"+status.CandidatesSHA256 != b.CandidatesDigest || "sha256:"+status.PacketSHA256 != b.PacketDigest ||
		"sha256:"+status.DecisionsSHA256 != b.DecisionsDigest || c.Pending != 0 ||
		c.Confirmed < 0 || c.Confirmed > b.ReviewedPairs || c.Relabeled < 0 || c.Relabeled > b.ReviewedPairs ||
		c.Discarded < 0 || c.Discarded > b.ReviewedPairs || c.Confirmed+c.Relabeled+c.Discarded != b.ReviewedPairs {
		return LabelReviewStatement{}, ErrUntrustedReceipt
	}
	return statement, nil
}
