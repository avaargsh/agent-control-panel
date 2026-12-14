package postgres

import (
	"strings"
	"testing"
	"time"
)

func TestHistoricalRunSelector(t *testing.T) {
	now := time.Unix(1800000000, 0).UTC()
	u := "11111111-1111-4111-8111-111111111111"
	ref := HistoricalRunRef{TenantID: "tenant-a", ProjectID: "project-a", SubjectID: "subject-a", RunIntentID: u, RunID: u, RequestDigest: "sha256:" + strings.Repeat("a", 64)}
	claims := HistoricalRunClaims{Issuer: "https://issuer.example.test/realms/acp", Subject: "alice", ExpiresAt: now.Add(time.Minute)}
	for _, tc := range []struct {
		name string
		edit func(*HistoricalRunRef, *HistoricalRunClaims)
		want bool
	}{
		{"exact", func(*HistoricalRunRef, *HistoricalRunClaims) {}, true},
		{"tenant-empty", func(r *HistoricalRunRef, _ *HistoricalRunClaims) { r.TenantID = "" }, false},
		{"project-control", func(r *HistoricalRunRef, _ *HistoricalRunClaims) { r.ProjectID = "p\x01" }, false},
		{"subject-whitespace", func(r *HistoricalRunRef, _ *HistoricalRunClaims) { r.SubjectID = " s" }, false},
		{"invalid-utf8", func(r *HistoricalRunRef, _ *HistoricalRunClaims) { r.SubjectID = string([]byte{255}) }, false},
		{"long-tenant", func(r *HistoricalRunRef, _ *HistoricalRunClaims) { r.TenantID = strings.Repeat("a", 256) }, false},
		{"invalid-intent", func(r *HistoricalRunRef, _ *HistoricalRunClaims) { r.RunIntentID = "not-a-uuid" }, false},
		{"invalid-run", func(r *HistoricalRunRef, _ *HistoricalRunClaims) {
			r.RunID = strings.ToUpper(r.RunID[:len(r.RunID)-1] + "a")
		}, false},
		{"invalid-digest", func(r *HistoricalRunRef, _ *HistoricalRunClaims) {
			r.RequestDigest = "sha256:" + strings.Repeat("g", 64)
		}, false},
		{"plaintext-issuer", func(_ *HistoricalRunRef, c *HistoricalRunClaims) { c.Issuer = "http://issuer.example.test" }, false},
		{"issuer-userinfo", func(_ *HistoricalRunRef, c *HistoricalRunClaims) { c.Issuer = "https://alice@issuer.example.test" }, false},
		{"issuer-query", func(_ *HistoricalRunRef, c *HistoricalRunClaims) { c.Issuer += "?other=1" }, false},
		{"empty-external-subject", func(_ *HistoricalRunRef, c *HistoricalRunClaims) { c.Subject = "" }, false},
		{"expired", func(_ *HistoricalRunRef, c *HistoricalRunClaims) { c.ExpiresAt = now }, false},
		{"zero-expiry", func(_ *HistoricalRunRef, c *HistoricalRunClaims) { c.ExpiresAt = time.Time{} }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, c := ref, claims
			tc.edit(&r, &c)
			if got := validHistoricalRunSelector(r, c, now); got != tc.want {
				t.Fatalf("valid=%v want=%v", got, tc.want)
			}
		})
	}
}
