package issuegoal

import (
	"context"
	"encoding/json"
	"net/url"
	"strings"
)

const IdentityBoundBaselineInspectionVersion = "acp.github-identity-bound-baselines-inspection/v1"

// IdentityBoundBaselineInspection preserves the existing baseline wire contract
// inside a new identity-bound evidence format. It is an observation, not an
// atomic GitHub snapshot, an attestation, or authority to execute.
type IdentityBoundBaselineInspection struct {
	Schema       string                   `json:"schema"`
	RepositoryID int64                    `json:"repository_id"`
	Baseline     PublicBaselineInspection `json:"baseline"`
}

// InspectIdentityBoundBaselines checks the independently pinned repository ID
// before and after the existing branch/commit observation. Missing pins, source
// errors and observed identity drift fail closed. The observations are not
// atomic and do not prove identity or branch freshness at effect time.
func (r *PublicIssueReader) InspectIdentityBoundBaselines(ctx context.Context, issueURL, branch, experimentSHA, integrationSHA string, repositoryID int64) (IdentityBoundBaselineInspection, error) {
	var zero IdentityBoundBaselineInspection
	if r == nil || r.client == nil || ctx == nil || repositoryID <= 0 ||
		!validGitHubIssueURL(issueURL) || !validBranch(branch) || !validHex(experimentSHA, 40) || !validHex(integrationSHA, 40) {
		return zero, ErrInvalidGoal
	}
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	parts := strings.Split(issueURL, "/")
	base := "https://api.github.com/repos/" + url.PathEscape(parts[3]) + "/" + url.PathEscape(parts[4])
	fullName := parts[3] + "/" + parts[4]
	verifyIdentity := func() error {
		raw, err := r.baselineGET(ctx, base)
		if err != nil {
			return err
		}
		var observed struct {
			ID       int64  `json:"id"`
			FullName string `json:"full_name"`
		}
		if json.Unmarshal(raw, &observed) != nil || observed.ID != repositoryID || !strings.EqualFold(observed.FullName, fullName) {
			return ErrBaselineMismatch
		}
		return ctx.Err()
	}
	if err := verifyIdentity(); err != nil {
		return zero, err
	}
	baseline, err := r.InspectBaselines(ctx, issueURL, branch, experimentSHA, integrationSHA)
	if err != nil {
		return zero, err
	}
	if err := verifyIdentity(); err != nil {
		return zero, err
	}
	return IdentityBoundBaselineInspection{Schema: IdentityBoundBaselineInspectionVersion, RepositoryID: repositoryID, Baseline: baseline}, nil
}
