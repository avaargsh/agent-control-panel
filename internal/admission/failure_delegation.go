package admission

import (
	"context"
	"encoding/json"
	"net/url"
	"time"
)

// FailureDelegationProfile is an opt-in candidate issuer profile. Operators
// must separately ratify the issuer's actor/client mapping and narrow audience.
// It is not a production entitlement and must not reuse the admission audience.
type FailureDelegationProfile struct {
	Audience      string
	ActorClientID string
	ActorURI      string
}

// FailureDelegationIdentity is live external identity evidence only. It does
// not establish canonical ACP identity, catalog permission or an event grant.
type FailureDelegationIdentity struct {
	Issuer, Subject, ClientID, ActorURI string
	ExpiresAt                           time.Time
}

const failureEvidenceScope = "acp:failure-evidence:read"

func (p FailureDelegationProfile) valid() bool {
	u, err := url.Parse(p.ActorURI)
	return validIdentityValue(p.Audience) && validIdentityValue(p.ActorClientID) && err == nil && u.Scheme == "spiffe" && u.Hostname() != "" && u.Port() == "" && u.Path != "" && u.Path != "/" && u.User == nil && u.Opaque == "" && u.RawPath == "" && u.RawQuery == "" && !u.ForceQuery && u.Fragment == "" && u.String() == p.ActorURI
}

// The dedicated profile allows exactly one audience and one actor. No nested
// actors, may_act, PoP or execution scope are interpreted by this slice.
func validateFailureDelegation(raw []byte, issuer string, p FailureDelegationProfile, verifiedPeer string, now time.Time) (FailureDelegationIdentity, error) {
	var empty FailureDelegationIdentity
	if !validHTTPS(issuer) || !p.valid() || verifiedPeer != p.ActorURI || now.IsZero() || len(raw) > maxIntrospectionBytes {
		return empty, ErrUnauthenticated
	}
	claims, err := uniqueClaims(raw)
	if err != nil {
		return empty, ErrUnauthenticated
	}
	var active bool
	var iss, sub, client, scope, kind string
	var expiry int64
	if json.Unmarshal(claims["active"], &active) != nil || !active || json.Unmarshal(claims["iss"], &iss) != nil || iss != issuer || json.Unmarshal(claims["sub"], &sub) != nil || !validIdentityValue(sub) || json.Unmarshal(claims["client_id"], &client) != nil || client != p.ActorClientID || json.Unmarshal(claims["scope"], &scope) != nil || scope != failureEvidenceScope || json.Unmarshal(claims["token_type"], &kind) != nil || kind != "Bearer" || json.Unmarshal(claims["exp"], &expiry) != nil || expiry <= now.Unix() || expiry > now.Add(5*time.Minute).Unix() {
		return empty, ErrUnauthenticated
	}
	var single string
	var many []string
	if !(json.Unmarshal(claims["aud"], &single) == nil && single == p.Audience) && !(json.Unmarshal(claims["aud"], &many) == nil && len(many) == 1 && many[0] == p.Audience) {
		return empty, ErrUnauthenticated
	}
	if nbf, ok := claims["nbf"]; ok {
		var n *int64
		if json.Unmarshal(nbf, &n) != nil || n == nil || *n > now.Unix() {
			return empty, ErrUnauthenticated
		}
	}
	for _, name := range []string{"cnf", "may_act"} {
		if _, ok := claims[name]; ok {
			return empty, ErrUnauthenticated
		}
	}
	actor, err := uniqueClaims(claims["act"])
	var actorIssuer, actorSub string
	if err != nil || len(actor) != 2 || json.Unmarshal(actor["iss"], &actorIssuer) != nil || actorIssuer != issuer || json.Unmarshal(actor["sub"], &actorSub) != nil || actorSub != verifiedPeer {
		return empty, ErrUnauthenticated
	}
	return FailureDelegationIdentity{Issuer: iss, Subject: sub, ClientID: client, ActorURI: actorSub, ExpiresAt: time.Unix(expiry, 0).UTC()}, nil
}

// FailureDelegationIntrospector uses the existing authenticated RFC7662 query
// layer but does not call or relax direct bearer Authenticate. A verifiedPeer
// must come from the trusted Runtime transport, never a caller header.
type FailureDelegationIntrospector struct {
	base    *Introspector
	profile FailureDelegationProfile
}

func NewFailureDelegationIntrospector(cfg IntrospectionConfig, p FailureDelegationProfile, directAudience string) (*FailureDelegationIntrospector, error) {
	if !p.valid() || !validIdentityValue(directAudience) || p.Audience == directAudience || cfg.Audience != p.Audience {
		return nil, ErrIdentityConfig
	}
	base, err := NewIntrospector(cfg)
	if err != nil {
		return nil, err
	}
	return &FailureDelegationIntrospector{base: base, profile: p}, nil
}

func (a *FailureDelegationIntrospector) Authenticate(ctx context.Context, token, verifiedPeer string) (FailureDelegationIdentity, error) {
	if a == nil || a.base == nil || ctx == nil {
		return FailureDelegationIdentity{}, ErrIdentityConfig
	}
	if verifiedPeer != a.profile.ActorURI {
		return FailureDelegationIdentity{}, ErrUnauthenticated
	}
	if err := ctx.Err(); err != nil {
		return FailureDelegationIdentity{}, ErrIdentityUnavailable
	}
	raw, err := a.base.readIntrospectionBody(ctx, token)
	if err != nil {
		return FailureDelegationIdentity{}, err
	}
	result, err := validateFailureDelegation(raw, a.base.issuer, a.profile, verifiedPeer, time.Now())
	if err != nil {
		return FailureDelegationIdentity{}, err
	}
	if ctx.Err() != nil {
		return FailureDelegationIdentity{}, ErrIdentityUnavailable
	}
	return result, nil
}
