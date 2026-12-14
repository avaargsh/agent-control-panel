package admission

import (
	"context"
	"errors"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

var (
	ErrFailureGrantDenied      = errors.New("failure evidence grant denied")
	ErrFailureGrantUnavailable = errors.New("failure evidence authority unavailable")
	failureGrantUUID           = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	failureGrantDigest         = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
)

// FailureEvidenceRef matches the Runtime v1 exact historical event selector.
// It is not proof that the caller owns the event.
type FailureEvidenceRef struct {
	TenantID, ProjectID, SubjectID string
	RunIntentID, RequestDigest     string
	RunID, AttemptID, TurnID       string
	EventID                        string
}

func failureGrantIdentifier(s string, limit int) bool {
	return s != "" && len(s) <= limit && utf8.ValidString(s) && strings.TrimSpace(s) == s && strings.IndexFunc(s, unicode.IsControl) < 0
}

func (r FailureEvidenceRef) valid() bool {
	return failureGrantIdentifier(r.TenantID, 255) && failureGrantIdentifier(r.ProjectID, 255) && failureGrantIdentifier(r.SubjectID, 255) && failureGrantIdentifier(r.EventID, 512) && failureGrantUUID.MatchString(r.RunIntentID) && failureGrantUUID.MatchString(r.RunID) && failureGrantUUID.MatchString(r.AttemptID) && failureGrantUUID.MatchString(r.TurnID) && failureGrantDigest.MatchString(r.RequestDigest)
}

// FailureEvidenceDecision is supplied ONLY by an independent current policy
// authority. Its exact reference must be derived from canonical principal,
// current dedicated evidence-read permission and authoritative event scope.
// RevisionDigest is an authority-owned effective grant revision, not a hash of
// caller input or a historical Run policy. No production provider exists yet.
type FailureEvidenceDecision struct {
	Reference                   FailureEvidenceRef
	Identity                    FailureDelegationIdentity
	PrincipalID, RevisionDigest string
	ExpiresAt                   time.Time
}

type FailureEvidenceGrant struct {
	Reference      FailureEvidenceRef
	RevisionDigest string
	ExpiresAt      time.Time
}

// FailureEvidencePolicy must recheck the current catalog and event authority
// on every call, without caching or recursive calls to the grant-gated Runtime
// reader. A RUNNER/VIEWER role alone does not confer this permission.
type FailureEvidencePolicy func(context.Context, FailureDelegationIdentity, FailureEvidenceRef) (FailureEvidenceDecision, error)

func composeFailureEvidenceGrant(ref FailureEvidenceRef, id FailureDelegationIdentity, d FailureEvidenceDecision, now time.Time) (FailureEvidenceGrant, error) {
	if now.IsZero() || !ref.valid() || !validHTTPS(id.Issuer) || !validIdentityValue(id.Subject) || !validIdentityValue(id.ClientID) || !failureGrantIdentifier(id.ActorURI, 512) || !id.ExpiresAt.After(now) || d.Reference != ref || d.Identity != id || !failureGrantIdentifier(d.PrincipalID, 255) || !failureGrantDigest.MatchString(d.RevisionDigest) || !d.ExpiresAt.After(now) {
		return FailureEvidenceGrant{}, ErrFailureGrantDenied
	}
	expires := d.ExpiresAt
	if id.ExpiresAt.Before(expires) {
		expires = id.ExpiresAt
	}
	return FailureEvidenceGrant{Reference: ref, RevisionDigest: d.RevisionDigest, ExpiresAt: expires.UTC()}, nil
}

// FailureEvidenceGrantResolver is an unmounted composition boundary. The
// verified peer must be derived by the authenticated transport/relay, never
// supplied by untrusted JSON. No deployed policy or relay adapter is included.
type FailureEvidenceGrantResolver struct {
	auth   *FailureDelegationIntrospector
	policy FailureEvidencePolicy
}

func NewFailureEvidenceGrantResolver(auth *FailureDelegationIntrospector, policy FailureEvidencePolicy) (*FailureEvidenceGrantResolver, error) {
	if auth == nil || auth.base == nil || policy == nil {
		return nil, ErrFailureGrantUnavailable
	}
	return &FailureEvidenceGrantResolver{auth: auth, policy: policy}, nil
}

// Resolve always obtains fresh identity and policy evidence. Runtime must
// independently repeat this check after reading; it is not an atomic lease.
func (r *FailureEvidenceGrantResolver) Resolve(ctx context.Context, token, verifiedPeer string, ref FailureEvidenceRef) (FailureEvidenceGrant, error) {
	if r == nil || r.auth == nil || r.policy == nil || ctx == nil || ctx.Err() != nil {
		return FailureEvidenceGrant{}, ErrFailureGrantUnavailable
	}
	if !ref.valid() {
		return FailureEvidenceGrant{}, ErrFailureGrantDenied
	}
	id, err := r.auth.Authenticate(ctx, token, verifiedPeer)
	if errors.Is(err, ErrUnauthenticated) {
		return FailureEvidenceGrant{}, ErrFailureGrantDenied
	}
	if err != nil || ctx.Err() != nil {
		return FailureEvidenceGrant{}, ErrFailureGrantUnavailable
	}
	d, err := r.policy(ctx, id, ref)
	if ctx.Err() != nil {
		return FailureEvidenceGrant{}, ErrFailureGrantUnavailable
	}
	if errors.Is(err, ErrFailureGrantDenied) {
		return FailureEvidenceGrant{}, ErrFailureGrantDenied
	}
	if err != nil {
		return FailureEvidenceGrant{}, ErrFailureGrantUnavailable
	}
	return composeFailureEvidenceGrant(ref, id, d, time.Now())
}
