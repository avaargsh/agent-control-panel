package evidencepackage

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/avaargsh/agent-control-panel/internal/issuegoal"
)

// RepositoryBaselineScope is an operator-pinned original repository selector,
// not a selector supplied by the evaluated agent.
type RepositoryBaselineScope struct {
	IssueURL, TargetBranch, IntegrationCommit string
	RequireProtectedBranch                    bool
}

var ErrRepositoryBaselineUnverified = errors.New("independent repository baseline unverified")

type repositoryBaselineReader interface {
	InspectBaselines(context.Context, string, string, string, string) (issuegoal.PublicBaselineInspection, error)
}

// ReobserveRepositoryBaseline uses ACP's existing fixed-origin GitHub reader.
// It returns a canonical observation, not raw GitHub responses, a GitHub
// signature, a repository tree snapshot or a source authority attestation.
// The host must independently configure the scope and expected binding.
func ReobserveRepositoryBaseline(ctx context.Context, reader *issuegoal.PublicIssueReader, scope RepositoryBaselineScope, binding IndependentSafetyBinding) ([]byte, error) {
	if reader == nil {
		return nil, ErrRepositoryBaselineUnverified
	}
	return reobserveRepositoryBaseline(ctx, reader, scope, binding)
}

func reobserveRepositoryBaseline(ctx context.Context, reader repositoryBaselineReader, scope RepositoryBaselineScope, binding IndependentSafetyBinding) ([]byte, error) {
	validCommit := func(sha string) bool {
		return len(sha) == 40 && strings.Trim(sha, "0123456789abcdef") == "" && sha != strings.Repeat("0", 40)
	}
	if ctx == nil || ctx.Err() != nil || reader == nil ||
		issuegoal.ValidateIssueURL(scope.IssueURL) != nil || issuegoal.ValidateTargetBranch(scope.TargetBranch) != nil ||
		!validCommit(binding.Commit) || !validCommit(scope.IntegrationCommit) || !evaluationDigest(binding.RepositoryBaselineDigest) {
		return nil, ErrRepositoryBaselineUnverified
	}
	observed, err := reader.InspectBaselines(ctx, scope.IssueURL, scope.TargetBranch, binding.Commit, scope.IntegrationCommit)
	if err != nil || ctx.Err() != nil ||
		observed.Schema != issuegoal.PublicBaselineInspectionVersion || observed.IssueURL != scope.IssueURL ||
		observed.TargetBranch != scope.TargetBranch || observed.ExperimentBaselineSHA != binding.Commit ||
		observed.IntegrationBaselineSHA != scope.IntegrationCommit || observed.ObservedBranchHeadSHA != scope.IntegrationCommit ||
		(scope.RequireProtectedBranch && !observed.BranchProtected) {
		return nil, ErrRepositoryBaselineUnverified
	}
	raw, err := json.Marshal(observed)
	if err != nil || fmt.Sprintf("sha256:%x", sha256.Sum256(raw)) != binding.RepositoryBaselineDigest {
		return nil, ErrRepositoryBaselineUnverified
	}
	return raw, nil
}
