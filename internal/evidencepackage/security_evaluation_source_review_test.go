package evidencepackage

import (
	"crypto/sha256"
	"fmt"
	"testing"
	"time"
)

func TestBaselineSourceReview(t *testing.T) {
	now := time.Date(2026, 12, 13, 0, 0, 0, 0, time.UTC)
	raw := []byte("synthetic source receipt")
	for _, tc := range []struct {
		name string
		edit func(*BaselineSourceReview, *time.Time, *[]byte)
		want bool
	}{
		{"active", nil, true},
		{"unknown status", func(r *BaselineSourceReview, _ *time.Time, _ *[]byte) { r.KeyStatus = "" }, false},
		{"revoked", func(r *BaselineSourceReview, _ *time.Time, _ *[]byte) { r.KeyStatus = "REVOKED" }, false},
		{"expired", func(r *BaselineSourceReview, n *time.Time, _ *[]byte) { r.ExpiresAt = *n }, false},
		{"not yet valid", func(r *BaselineSourceReview, n *time.Time, _ *[]byte) { r.NotBefore = n.Add(time.Second) }, false},
		{"zero clock", func(_ *BaselineSourceReview, n *time.Time, _ *[]byte) { *n = time.Time{} }, false},
		{"missing window", func(r *BaselineSourceReview, _ *time.Time, _ *[]byte) { r.NotBefore = time.Time{} }, false},
		{"missing digest", func(r *BaselineSourceReview, _ *time.Time, _ *[]byte) { r.ReceiptDigest = "" }, false},
		{"different receipt", func(_ *BaselineSourceReview, _ *time.Time, b *[]byte) { *b = []byte("different") }, false},
		{"empty receipt", func(_ *BaselineSourceReview, _ *time.Time, b *[]byte) { *b = nil }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := BaselineSourceReview{ReceiptDigest: fmt.Sprintf("sha256:%x", sha256.Sum256(raw)), KeyStatus: BaselineSourceKeyActive, NotBefore: now, ExpiresAt: now.Add(time.Hour)}
			n, b := now, raw
			if tc.edit != nil {
				tc.edit(&r, &n, &b)
			}
			if got := verifyBaselineSourceReview(r, b, n); got != tc.want {
				t.Fatalf("got %v want %v", got, tc.want)
			}
		})
	}
}
