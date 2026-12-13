package issuegoal

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestInspectIdentityBoundBaselines(t *testing.T) {
	for _, tc := range []struct {
		name                          string
		expectedID, beforeID, afterID int64
		want                          error
		calls                         int
	}{
		{"exact", 123, 123, 123, nil, 5},
		{"missing pin", 0, 123, 123, ErrInvalidGoal, 0},
		{"wrong identity", 123, 456, 456, ErrBaselineMismatch, 1},
		{"identity changed", 123, 123, 456, ErrBaselineMismatch, 5},
		{"missing identity", 123, 0, 0, ErrBaselineMismatch, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls, identityCalls := 0, 0
			r := &PublicIssueReader{client: &http.Client{Transport: snapshotRoundTripper(func(req *http.Request) (*http.Response, error) {
				calls++
				if req.Method != http.MethodGet || req.URL.Host != "api.github.com" || req.URL.Scheme != "https" {
					t.Fatal("unexpected request origin")
				}
				var body string
				switch req.URL.Path {
				case "/repos/acme/example":
					id := tc.beforeID
					if identityCalls > 0 {
						id = tc.afterID
					}
					identityCalls++
					body = fmt.Sprintf(`{"id":%d,"full_name":"acme/example"}`, id)
				case "/repos/acme/example/branches/main":
					body = `{"name":"main","commit":{"sha":"` + testIntegrationSHA + `"},"protected":true}`
				case "/repos/acme/example/git/commits/" + testExperimentSHA, "/repos/acme/example/git/commits/" + testIntegrationSHA:
					body = `{"sha":"` + strings.TrimPrefix(req.URL.Path, "/repos/acme/example/git/commits/") + `"}`
				default:
					t.Fatalf("unexpected request: %s", req.URL.Path)
				}
				return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": []string{"application/json"}}, Body: io.NopCloser(strings.NewReader(body))}, nil
			})}}
			got, err := r.InspectIdentityBoundBaselines(context.Background(), sampleIssueURL, "main", testExperimentSHA, testIntegrationSHA, tc.expectedID)
			if !errors.Is(err, tc.want) || calls != tc.calls {
				t.Fatalf("err=%v calls=%d want %v/%d", err, calls, tc.want, tc.calls)
			}
			if tc.want == nil {
				if got.Schema != IdentityBoundBaselineInspectionVersion || got.RepositoryID != tc.expectedID || got.Baseline.Schema != PublicBaselineInspectionVersion || !got.Baseline.BranchProtected {
					t.Fatalf("unexpected identity-bound observation: %+v", got)
				}
			} else if got != (IdentityBoundBaselineInspection{}) {
				t.Fatal("unverified identity returned an observation")
			}
		})
	}
}
