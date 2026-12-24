package evidencepackage

import (
	"crypto/sha256"
	"fmt"
	"time"
)

const BaselineSourceKeyActive = "ACTIVE"

// BaselineSourceReview is a host-pinned authorization snapshot for an exact
// source receipt. It must be obtained from independent trusted state, not
// from the submission. This is not a live revocation lookup or observation time.
type BaselineSourceReview struct {
	ReceiptDigest, KeyStatus string
	NotBefore, ExpiresAt     time.Time
}

func verifyBaselineSourceReview(review BaselineSourceReview, raw []byte, now time.Time) bool {
	return review.KeyStatus == BaselineSourceKeyActive &&
		!now.IsZero() && !review.NotBefore.IsZero() && !review.ExpiresAt.IsZero() &&
		review.NotBefore.Before(review.ExpiresAt) && !now.Before(review.NotBefore) && now.Before(review.ExpiresAt) &&
		len(raw) > 0 && len(raw) <= 4096 && evaluationDigest(review.ReceiptDigest) &&
		fmt.Sprintf("sha256:%x", sha256.Sum256(raw)) == review.ReceiptDigest
}
