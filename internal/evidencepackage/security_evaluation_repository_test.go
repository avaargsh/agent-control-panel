package evidencepackage

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/avaargsh/agent-control-panel/internal/issuegoal"
)

type repositoryObservationFixture struct {
	observation  issuegoal.IdentityBoundBaselineInspection
	err          error
	calls        int
	args         [4]string
	repositoryID int64
}

func (f *repositoryObservationFixture) InspectIdentityBoundBaselines(_ context.Context, issueURL, branch, experiment, integration string, repositoryID int64) (issuegoal.IdentityBoundBaselineInspection, error) {
	f.calls++
	f.repositoryID = repositoryID
	f.args = [4]string{issueURL, branch, experiment, integration}
	return f.observation, f.err
}

func TestObserveRepositoryBaseline(t *testing.T) {
	const issueURL = "https://github.com/acme/example/issues/1"
	commit, integration := strings.Repeat("a", 40), strings.Repeat("b", 40)
	for _, tc := range []struct {
		name string
		edit func(*RepositoryBaselineScope, *IndependentSafetyBinding, *repositoryObservationFixture)
		ok   bool
	}{
		{"exact", nil, true},
		{"missing repository ID", func(s *RepositoryBaselineScope, _ *IndependentSafetyBinding, _ *repositoryObservationFixture) {
			s.RepositoryID = 0
		}, false},
		{"foreign repository ID", func(_ *RepositoryBaselineScope, _ *IndependentSafetyBinding, f *repositoryObservationFixture) {
			f.observation.RepositoryID = 456
		}, false},
		{"legacy schema", func(_ *RepositoryBaselineScope, _ *IndependentSafetyBinding, f *repositoryObservationFixture) {
			f.observation.Schema = issuegoal.PublicBaselineInspectionVersion
		}, false},
		{"missing scope", func(s *RepositoryBaselineScope, _ *IndependentSafetyBinding, _ *repositoryObservationFixture) {
			s.IssueURL = ""
		}, false},
		{"invalid commit", func(_ *RepositoryBaselineScope, b *IndependentSafetyBinding, _ *repositoryObservationFixture) {
			b.Commit = "main"
		}, false},
		{"foreign issue", func(_ *RepositoryBaselineScope, _ *IndependentSafetyBinding, f *repositoryObservationFixture) {
			f.observation.Baseline.IssueURL = "https://github.com/acme/other/issues/1"
		}, false},
		{"branch drift", func(_ *RepositoryBaselineScope, _ *IndependentSafetyBinding, f *repositoryObservationFixture) {
			f.observation.Baseline.ObservedBranchHeadSHA = strings.Repeat("c", 40)
		}, false},
		{"wrong original commit", func(_ *RepositoryBaselineScope, _ *IndependentSafetyBinding, f *repositoryObservationFixture) {
			f.observation.Baseline.ExperimentBaselineSHA = strings.Repeat("c", 40)
		}, false},
		{"unprotected", func(_ *RepositoryBaselineScope, _ *IndependentSafetyBinding, f *repositoryObservationFixture) {
			f.observation.Baseline.BranchProtected = false
		}, false},
		{"provider error", func(_ *RepositoryBaselineScope, _ *IndependentSafetyBinding, f *repositoryObservationFixture) {
			f.err = errors.New("unavailable")
		}, false},
		{"digest mismatch", func(_ *RepositoryBaselineScope, b *IndependentSafetyBinding, _ *repositoryObservationFixture) {
			b.RepositoryBaselineDigest = fmt.Sprintf("sha256:%x", sha256.Sum256([]byte("different")))
		}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			scope := RepositoryBaselineScope{RepositoryID: 123, IssueURL: issueURL, TargetBranch: "main", IntegrationCommit: integration, RequireProtectedBranch: true}
			observed := issuegoal.IdentityBoundBaselineInspection{Schema: issuegoal.IdentityBoundBaselineInspectionVersion, RepositoryID: 123, Baseline: issuegoal.PublicBaselineInspection{Schema: issuegoal.PublicBaselineInspectionVersion, IssueURL: issueURL, TargetBranch: "main", ExperimentBaselineSHA: commit, IntegrationBaselineSHA: integration, ObservedBranchHeadSHA: integration, BranchProtected: true}}
			raw, err := json.Marshal(observed)
			if err != nil {
				t.Fatal(err)
			}
			b := IndependentSafetyBinding{Commit: commit, RepositoryBaselineDigest: fmt.Sprintf("sha256:%x", sha256.Sum256(raw))}
			f := &repositoryObservationFixture{observation: observed}
			if tc.edit != nil {
				tc.edit(&scope, &b, f)
			}
			got, err := reobserveRepositoryBaseline(context.Background(), f, scope, b)
			if tc.ok {
				if err != nil || string(got) != string(raw) || f.calls != 1 || f.repositoryID != 123 || f.args != ([4]string{issueURL, "main", commit, integration}) {
					t.Fatalf("unexpected observation: calls=%d err=%v", f.calls, err)
				}
			} else if err == nil || got != nil {
				t.Fatal("unverified observation returned bytes")
			}
			if (tc.name == "missing scope" || tc.name == "invalid commit" || tc.name == "missing repository ID") && f.calls != 0 {
				t.Fatal("invalid scope reached provider")
			}
		})
	}
	f := &repositoryObservationFixture{}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if raw, err := reobserveRepositoryBaseline(ctx, f, RepositoryBaselineScope{}, IndependentSafetyBinding{}); err == nil || raw != nil || f.calls != 0 {
		t.Fatal("canceled acquisition must not reach provider")
	}
}
