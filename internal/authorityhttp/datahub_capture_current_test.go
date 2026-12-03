package authorityhttp

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/avaargsh/agent-control-panel/internal/runintent"
	runpg "github.com/avaargsh/agent-control-panel/internal/runintent/postgres"
)

type dataHubRunFixture struct {
	current runpg.ExecutionAuthority
	input   []byte
	reads   int
	mutate  func(*dataHubRunFixture)
}

func (f *dataHubRunFixture) GetGuardRunAuthority(_ context.Context, tenant, run string) (runpg.ExecutionAuthority, []byte, error) {
	if tenant != f.current.Ref.TenantID || run != f.current.Ref.RunID {
		return runpg.ExecutionAuthority{}, nil, runpg.ErrCatalogDenied
	}
	f.reads++
	if f.mutate != nil {
		f.mutate(f)
	}
	return f.current, f.input, nil
}

func TestCurrentDataHubCandidateSources(t *testing.T) {
	for _, name := range []string{"stable", "role denied", "role drift", "run drift", "input drift", "enrollment drift", "enrollment unavailable", "cancelled", "missing release", "altered release", "wrong tenant", "typed nil reader"} {
		t.Run(name, func(t *testing.T) {
			now := time.Now().UTC()
			inputSchema, outputSchema := dataHubSchemaFixture(t, "input"), dataHubSchemaFixture(t, "output")
			ref, err := dataHubCaptureCandidateReference(inputSchema, outputSchema)
			if err != nil {
				t.Fatal(err)
			}
			scope := dataHubCaptureScope{ResourceRef: "datahub-source." + strings.Repeat("a", 64), Arguments: dataHubCaptureArguments{DatasetURN: "urn:li:dataset:(销售<&>)", SnapshotDigest: "sha256:" + strings.Repeat("b", 64), CandidateDigest: "sha256:" + strings.Repeat("c", 64), EnrollmentDigest: "sha256:" + strings.Repeat("d", 64)}}
			binding := strings.Repeat("e", 64)
			release := dataHubCaptureRelease{SchemaVersion: "acp.protected-metadata-candidate.v1", TenantID: "tenant-1", ProjectID: "project-1", AgentID: "agent-1", AgentReleaseID: "release-1", PolicyRevision: "policy-1", IssuedAt: now.Add(-time.Minute), ExpiresAt: now.Add(time.Minute), Scope: scope, Capability: ref, ApprovalRequired: true, ToolBindingDigest: binding, Audience: "data-agent"}
			raw, err := json.Marshal(release)
			if err != nil {
				t.Fatal(err)
			}
			input, err := json.Marshal(dataHubCaptureIntent{Objective: "datahub_lineage_capture", Scope: scope})
			if err != nil {
				t.Fatal(err)
			}
			digest := sha256Hex(raw)
			f := &dataHubRunFixture{current: runpg.ExecutionAuthority{Ref: runpg.ExecutionAuthorityRef{TenantID: "tenant-1", RunID: "22222222-2222-4222-8222-222222222222", RunIntentID: "11111111-1111-4111-8111-111111111111", RequestDigest: "sha256:" + strings.Repeat("f", 64)}, PrincipalID: "principal-1", AgentID: "agent-1", ReleaseID: "release-1", SessionID: "session-1", Snapshot: runintent.PrincipalSnapshot{Version: runintent.PrincipalSnapshotVersion, ProjectID: "project-1", SubjectID: "subject-1", ActorID: "subject-1", PolicyRevision: "policy-1", ConfigDigest: "sha256:" + digest}}, input: input}
			dir := t.TempDir()
			if name != "missing release" {
				if name == "altered release" {
					raw = append(raw, ' ')
				}
				if err := os.WriteFile(dir+"/"+digest+".json", raw, 0600); err != nil {
					t.Fatal(err)
				}
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			roleCalls, enrollmentCalls := 0, 0
			guard := func(context.Context) error {
				roleCalls++
				if name == "role denied" || name == "role drift" && roleCalls == 2 {
					return errors.New("role denied")
				}
				return nil
			}
			resolve := func(_ context.Context, a Snapshot) (dataHubCaptureScope, string, error) {
				enrollmentCalls++
				if a.TenantID != "tenant-1" || a.ProjectID != "project-1" || a.RunID != f.current.Ref.RunID {
					t.Fatal("wrong enrollment selectors")
				}
				s := scope
				if name == "enrollment drift" && enrollmentCalls == 2 {
					s.Arguments.EnrollmentDigest = "sha256:" + strings.Repeat("0", 64)
				}
				if name == "enrollment unavailable" {
					return dataHubCaptureScope{}, "", errors.New("unavailable")
				}
				if name == "cancelled" {
					cancel()
				}
				return s, binding, nil
			}
			if name == "run drift" {
				f.mutate = func(f *dataHubRunFixture) {
					if f.reads == 2 {
						f.current.Snapshot.PolicyRevision = "policy-2"
					}
				}
			}
			if name == "input drift" {
				f.mutate = func(f *dataHubRunFixture) {
					if f.reads == 2 {
						f.input[0] = ' '
					}
				}
			}
			var reader GuardCapabilityReader = f
			if name == "typed nil reader" {
				reader = (*dataHubRunFixture)(nil)
			}
			tenant := "tenant-1"
			if name == "wrong tenant" {
				tenant = "tenant-2"
			}
			observation, err := observeCurrentDataHubCandidate(ctx, reader, guard, resolve, os.DirFS(dir), tenant, f.current.Ref.RunID, inputSchema, outputSchema)
			if name == "stable" {
				if err != nil || f.reads != 2 || enrollmentCalls != 2 || roleCalls != 4 {
					t.Fatalf("stable observations: %v %d %d %d", err, f.reads, enrollmentCalls, roleCalls)
				}
				if observation.Authority.RunID != f.current.Ref.RunID || observation.Authority.ConfigDigest != "sha256:"+digest || observation.Scope != scope || observation.Capability != ref || observation.ToolBindingDigest != binding || observation.InputDigest != "sha256:689a81e9a0f76710b326fa933da1705425a662810301eab0c48692c46c195952" {
					t.Fatalf("cross-runtime binding mismatch: %+v", observation)
				}
			} else if err == nil || observation != (dataHubCandidateObservation{}) {
				t.Fatal("failed candidate check returned observation")
			}
			if (name == "role denied" || name == "typed nil reader") && f.reads != 0 {
				t.Fatal("read before role/config check")
			}
			if name == "role drift" && enrollmentCalls != 0 {
				t.Fatal("enrollment read after failed post-read role guard")
			}
			if name == "cancelled" && f.reads != 1 {
				t.Fatal("run read after cancellation")
			}
		})
	}
}
