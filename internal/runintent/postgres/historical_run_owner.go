package postgres

import (
	"net/url"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// HistoricalRunRef selects an accepted Run without claiming it is eligible
// to continue execution. It does not identify an Attempt, Turn or Event.
type HistoricalRunRef struct {
	TenantID, ProjectID, SubjectID    string
	RunIntentID, RunID, RequestDigest string
}

// HistoricalRunClaims must originate from fresh issuer authentication. The
// delegated client entitlement is checked separately, never inferred here.
type HistoricalRunClaims struct {
	Issuer, Subject string
	ExpiresAt       time.Time
}

// HistoricalRunOwner is a point-in-time identity binding, not an access grant.
type HistoricalRunOwner struct {
	Reference   HistoricalRunRef
	PrincipalID string
}

var historicalRunID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
var historicalRunDigest = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

func historicalRunValue(s string, limit int) bool {
	return s != "" && len(s) <= limit && utf8.ValidString(s) && strings.TrimSpace(s) == s && strings.IndexFunc(s, unicode.IsControl) < 0
}

func validHistoricalRunSelector(ref HistoricalRunRef, claims HistoricalRunClaims, now time.Time) bool {
	u, err := url.Parse(claims.Issuer)
	return !now.IsZero() && claims.ExpiresAt.After(now) && historicalRunValue(claims.Issuer, 2048) && err == nil && u.Scheme == "https" && u.Hostname() != "" && u.User == nil && u.Opaque == "" && u.RawQuery == "" && !u.ForceQuery && u.Fragment == "" && u.String() == claims.Issuer && historicalRunValue(claims.Subject, 255) && historicalRunValue(ref.TenantID, 255) && historicalRunValue(ref.ProjectID, 255) && historicalRunValue(ref.SubjectID, 255) && historicalRunID.MatchString(ref.RunIntentID) && historicalRunID.MatchString(ref.RunID) && historicalRunDigest.MatchString(ref.RequestDigest)
}
