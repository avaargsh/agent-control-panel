package authorityhttp

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"time"
)

const dataHubProjectionMaxBytes = 16 * 1024
const dataHubProjectionMaxLifetime = 15 * time.Minute

// dataHubEnrollmentProjection is a local, operator-provisioned projection of
// an independently resolved enrollment, not a new enrollment registry. A
// trusted producer must derive scope from Data Agent's enrolled configuration
// and bind it to the exact ACP Run. Never copy the candidate or request into
// this file. This format is unpublished and provides no execution authority.
type dataHubEnrollmentProjection struct {
	SchemaVersion     string              `json:"schema_version"`
	Authority         Snapshot            `json:"authority"`
	Enabled           bool                `json:"enabled"`
	IssuedAt          time.Time           `json:"issued_at"`
	ExpiresAt         time.Time           `json:"expires_at"`
	Scope             dataHubCaptureScope `json:"scope"`
	ToolBindingDigest string              `json:"tool_binding_digest"`
}

func dataHubEnrollmentProjectionName(a Snapshot) string {
	return sha256Hex([]byte("acp-metadata-enrollment-projection-v1\x00"+a.TenantID+"\x00"+a.ProjectID+"\x00"+a.RunID)) + ".json"
}

// dataHubFileEnrollment adapts a separate, trusted, confined filesystem to
// the existing candidate seam. Provisioner and reader permissions must be
// isolated from request handling and release files. The producer must use
// atomic replacement with regular files; remove or disable on revocation.
// No caching, fallback, or provider call. A delayed or compromised producer,
// rollback of a still-valid file, or later revocation is not fenced here.
func dataHubFileEnrollment(root fs.FS) dataHubCurrentEnrollment {
	return func(ctx context.Context, a Snapshot) (dataHubCaptureScope, string, error) {
		return readDataHubEnrollmentProjection(ctx, root, a, func() time.Time { return time.Now().UTC() })
	}
}

func readDataHubEnrollmentProjection(ctx context.Context, root fs.FS, a Snapshot, clock func() time.Time) (dataHubCaptureScope, string, error) {
	var empty dataHubCaptureScope
	if ctx == nil || ctx.Err() != nil || nilReaderInterface(root) || clock == nil {
		return empty, "", ErrPublicationUnavailable
	}
	if a.SchemaVersion != "acp.run-authority.v1" || !idPattern.MatchString(a.RunID) || !idPattern.MatchString(a.RunIntentID) ||
		!digestPattern.MatchString(a.RequestDigest) || !digestPattern.MatchString(a.ConfigDigest) || a.ActorID != a.SubjectID {
		return empty, "", ErrPublicationDenied
	}
	for _, id := range []string{a.TenantID, a.ProjectID, a.AgentID, a.AgentReleaseID, a.SessionID, a.PrincipalID, a.SubjectID, a.PolicyRevision} {
		if !publicationID.MatchString(id) {
			return empty, "", ErrPublicationDenied
		}
	}
	f, err := root.Open(dataHubEnrollmentProjectionName(a))
	if errors.Is(err, fs.ErrNotExist) {
		return empty, "", ErrPublicationDenied
	}
	if err != nil {
		return empty, "", ErrPublicationUnavailable
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() < 2 || info.Size() > dataHubProjectionMaxBytes {
		return empty, "", ErrPublicationUnavailable
	}
	raw, err := io.ReadAll(io.LimitReader(f, dataHubProjectionMaxBytes+1))
	if err != nil || ctx.Err() != nil {
		return empty, "", ErrPublicationUnavailable
	}
	var p dataHubEnrollmentProjection
	now := clock()
	if !decodeProtectedJSON(raw, dataHubProjectionMaxBytes, &p) || p.SchemaVersion != "acp.metadata-enrollment-projection.v1" ||
		p.Authority != a || !p.Enabled || !p.Scope.valid() || !dataHubBindingPattern.MatchString(p.ToolBindingDigest) ||
		now.IsZero() || p.IssuedAt.IsZero() || now.Before(p.IssuedAt) || !now.Before(p.ExpiresAt) ||
		!p.ExpiresAt.After(p.IssuedAt) || p.ExpiresAt.Sub(p.IssuedAt) > dataHubProjectionMaxLifetime {
		return empty, "", ErrPublicationDenied
	}
	if ctx.Err() != nil {
		return empty, "", ErrPublicationUnavailable
	}
	return p.Scope, p.ToolBindingDigest, nil
}
