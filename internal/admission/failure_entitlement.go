package admission

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"time"
)

// FailureEvidenceEntitlement is a proposed dedicated current permission, not
// a RUNNER/VIEWER membership. A trusted ACP provider must independently map
// issuer/subject/client to the canonical principal and project and determine
// this permission. No provider or schema activation is supplied here.
type FailureEvidenceEntitlement struct {
	Identity                                    FailureDelegationIdentity
	TenantID, ProjectID, SubjectID, PrincipalID string
	Permission, RevisionDigest                  string
	ExpiresAt                                   time.Time
}

// FailureEvidenceEventScope is an independent Runtime ownership decision.
// It must originate from authoritative event coordinates and not recursively
// invoke the grant-gated evidence reader. It contains no evidence payload.
type FailureEvidenceEventScope struct {
	Reference                   FailureEvidenceRef
	PrincipalID, RevisionDigest string
	ExpiresAt                   time.Time
}

type FailureEvidenceEntitlementReader func(context.Context, FailureDelegationIdentity, string, string) (FailureEvidenceEntitlement, error)
type FailureEvidenceEventScopeReader func(context.Context, FailureEvidenceRef, string) (FailureEvidenceEventScope, error)

func (e FailureEvidenceEntitlement) validFor(id FailureDelegationIdentity, ref FailureEvidenceRef, now time.Time) bool {
	return e.Identity == id && e.TenantID == ref.TenantID && e.ProjectID == ref.ProjectID && e.SubjectID == ref.SubjectID && failureGrantIdentifier(e.PrincipalID, 255) && e.Permission == "failure-evidence:read" && failureGrantDigest.MatchString(e.RevisionDigest) && e.ExpiresAt.After(now) && id.ExpiresAt.After(now)
}

func failureAuthorityError(ctx context.Context, err error) error {
	if ctx.Err() != nil {
		return ErrFailureGrantUnavailable
	}
	if errors.Is(err, ErrFailureGrantDenied) {
		return ErrFailureGrantDenied
	}
	if err != nil {
		return ErrFailureGrantUnavailable
	}
	return nil
}

// NewFailureEvidenceEntitlementPolicy composes two independent current
// authority observations, rechecking the entitlement after the event lookup.
// It does not create permissions or attest event existence by itself.
func NewFailureEvidenceEntitlementPolicy(entitlements FailureEvidenceEntitlementReader, events FailureEvidenceEventScopeReader) (FailureEvidencePolicy, error) {
	if entitlements == nil || events == nil {
		return nil, ErrFailureGrantUnavailable
	}
	return func(ctx context.Context, id FailureDelegationIdentity, ref FailureEvidenceRef) (FailureEvidenceDecision, error) {
		var empty FailureEvidenceDecision
		if ctx == nil || ctx.Err() != nil {
			return empty, ErrFailureGrantUnavailable
		}
		if !ref.valid() || !validHTTPS(id.Issuer) || !validIdentityValue(id.Subject) || !validIdentityValue(id.ClientID) || !failureGrantIdentifier(id.ActorURI, 512) || !id.ExpiresAt.After(time.Now()) {
			return empty, ErrFailureGrantDenied
		}
		before, err := entitlements(ctx, id, ref.TenantID, ref.ProjectID)
		if err := failureAuthorityError(ctx, err); err != nil {
			return empty, err
		}
		if !before.validFor(id, ref, time.Now()) {
			return empty, ErrFailureGrantDenied
		}
		event, err := events(ctx, ref, before.PrincipalID)
		if err := failureAuthorityError(ctx, err); err != nil {
			return empty, err
		}
		if event.Reference != ref || event.PrincipalID != before.PrincipalID || !failureGrantDigest.MatchString(event.RevisionDigest) || !event.ExpiresAt.After(time.Now()) {
			return empty, ErrFailureGrantDenied
		}
		after, err := entitlements(ctx, id, ref.TenantID, ref.ProjectID)
		if err := failureAuthorityError(ctx, err); err != nil {
			return empty, err
		}
		now := time.Now()
		if !before.validFor(id, ref, now) || !after.validFor(id, ref, now) || after.PrincipalID != before.PrincipalID || after.RevisionDigest != before.RevisionDigest || !event.ExpiresAt.After(now) {
			return empty, ErrFailureGrantDenied
		}
		// Both inputs are authority-owned revisions with fixed canonical length.
		// Never substitute a digest of request selectors for these revisions.
		sum := sha256.Sum256([]byte("acp:failure-evidence:effective-revision:v1\x00" + before.RevisionDigest + event.RevisionDigest))
		expires := id.ExpiresAt
		for _, bound := range []time.Time{before.ExpiresAt, after.ExpiresAt, event.ExpiresAt} {
			if bound.Before(expires) {
				expires = bound
			}
		}
		return FailureEvidenceDecision{Reference: event.Reference, Identity: id, PrincipalID: before.PrincipalID, RevisionDigest: "sha256:" + hex.EncodeToString(sum[:]), ExpiresAt: expires.UTC()}, nil
	}, nil
}
