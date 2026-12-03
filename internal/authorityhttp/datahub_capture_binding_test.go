package authorityhttp

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestDataHubCandidateBinding(t *testing.T) {
	now := time.Date(2026, 12, 3, 0, 0, 0, 0, time.UTC)
	ref, err := dataHubCaptureCandidateReference(dataHubSchemaFixture(t, "input"), dataHubSchemaFixture(t, "output"))
	if err != nil {
		t.Fatal(err)
	}
	a := Snapshot{SchemaVersion: "acp.run-authority.v1", TenantID: "tenant-1", ProjectID: "project-1", RunID: "22222222-2222-4222-8222-222222222222", RunIntentID: "11111111-1111-4111-8111-111111111111", RequestDigest: "sha256:" + strings.Repeat("a", 64), AgentID: "agent-1", AgentReleaseID: "release-1", SessionID: "session-1", PrincipalID: "principal-1", SubjectID: "subject-1", ActorID: "subject-1", PolicyRevision: "policy-1"}
	scope := dataHubCaptureScope{ResourceRef: "datahub-source." + strings.Repeat("b", 64), Arguments: dataHubCaptureArguments{DatasetURN: "urn:li:dataset:(urn:li:dataPlatform:postgres,finance.销售,PROD)", SnapshotDigest: "sha256:" + strings.Repeat("1", 64), CandidateDigest: "sha256:" + strings.Repeat("2", 64), EnrollmentDigest: "sha256:" + strings.Repeat("c", 64)}}
	r := dataHubCaptureRelease{SchemaVersion: "acp.protected-metadata-candidate.v1", TenantID: a.TenantID, ProjectID: a.ProjectID, AgentID: a.AgentID, AgentReleaseID: a.AgentReleaseID, PolicyRevision: a.PolicyRevision, IssuedAt: now.Add(-time.Minute), ExpiresAt: now.Add(time.Minute), Scope: scope, Capability: ref, ApprovalRequired: true, ToolBindingDigest: strings.Repeat("d", 64), Audience: "data-agent"}
	in := dataHubCaptureIntent{Objective: "datahub_lineage_capture", Scope: scope}
	raw, _ := json.Marshal(r)
	input, _ := json.Marshal(in)
	a.ConfigDigest = "sha256:" + sha256Hex(raw)
	if err := checkDataHubCandidateBinding(a, input, raw, a.RunID, scope, ref, r.ToolBindingDigest, now); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		change func(*Snapshot, *dataHubCaptureRelease, *dataHubCaptureIntent, *dataHubCaptureScope, *string)
	}{
		{"foreign run", func(a *Snapshot, _ *dataHubCaptureRelease, _ *dataHubCaptureIntent, _ *dataHubCaptureScope, _ *string) {
			a.RunID = "33333333-3333-4333-8333-333333333333"
		}},
		{"foreign tenant", func(a *Snapshot, _ *dataHubCaptureRelease, _ *dataHubCaptureIntent, _ *dataHubCaptureScope, _ *string) {
			a.TenantID = "other"
		}},
		{"foreign project", func(a *Snapshot, _ *dataHubCaptureRelease, _ *dataHubCaptureIntent, _ *dataHubCaptureScope, _ *string) {
			a.ProjectID = "other"
		}},
		{"foreign release", func(a *Snapshot, _ *dataHubCaptureRelease, _ *dataHubCaptureIntent, _ *dataHubCaptureScope, _ *string) {
			a.AgentReleaseID = "other"
		}},
		{"actor mismatch", func(a *Snapshot, _ *dataHubCaptureRelease, _ *dataHubCaptureIntent, _ *dataHubCaptureScope, _ *string) {
			a.ActorID = "other"
		}},
		{"wrong policy", func(a *Snapshot, _ *dataHubCaptureRelease, _ *dataHubCaptureIntent, _ *dataHubCaptureScope, _ *string) {
			a.PolicyRevision = "other"
		}},
		{"stale enrollment", func(_ *Snapshot, _ *dataHubCaptureRelease, _ *dataHubCaptureIntent, s *dataHubCaptureScope, _ *string) {
			s.Arguments.EnrollmentDigest = "sha256:" + strings.Repeat("e", 64)
		}},
		{"wrong resource", func(_ *Snapshot, _ *dataHubCaptureRelease, i *dataHubCaptureIntent, _ *dataHubCaptureScope, _ *string) {
			i.Scope.ResourceRef = "datahub-source." + strings.Repeat("e", 64)
		}},
		{"changed dataset", func(_ *Snapshot, _ *dataHubCaptureRelease, _ *dataHubCaptureIntent, s *dataHubCaptureScope, _ *string) {
			s.Arguments.DatasetURN = "urn:li:dataset:(urn:li:dataPlatform:postgres,finance.cost,PROD)"
		}},
		{"changed snapshot", func(_ *Snapshot, _ *dataHubCaptureRelease, _ *dataHubCaptureIntent, s *dataHubCaptureScope, _ *string) {
			s.Arguments.SnapshotDigest = "sha256:" + strings.Repeat("e", 64)
		}},
		{"changed candidate", func(_ *Snapshot, _ *dataHubCaptureRelease, _ *dataHubCaptureIntent, s *dataHubCaptureScope, _ *string) {
			s.Arguments.CandidateDigest = "sha256:" + strings.Repeat("e", 64)
		}},
		{"wrong binding", func(_ *Snapshot, _ *dataHubCaptureRelease, _ *dataHubCaptureIntent, _ *dataHubCaptureScope, b *string) {
			*b = strings.Repeat("e", 64)
		}},
		{"read-only downgrade", func(_ *Snapshot, r *dataHubCaptureRelease, _ *dataHubCaptureIntent, _ *dataHubCaptureScope, _ *string) {
			r.Capability.EffectClass = "read_only"
		}},
		{"no approval", func(_ *Snapshot, r *dataHubCaptureRelease, _ *dataHubCaptureIntent, _ *dataHubCaptureScope, _ *string) {
			r.ApprovalRequired = false
		}},
		{"expired", func(_ *Snapshot, r *dataHubCaptureRelease, _ *dataHubCaptureIntent, _ *dataHubCaptureScope, _ *string) {
			r.ExpiresAt = now
		}},
		{"other audience", func(_ *Snapshot, r *dataHubCaptureRelease, _ *dataHubCaptureIntent, _ *dataHubCaptureScope, _ *string) {
			r.Audience = "other"
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			aa, rr, ii, ss, b := a, r, in, scope, r.ToolBindingDigest
			tc.change(&aa, &rr, &ii, &ss, &b)
			rb, _ := json.Marshal(rr)
			ib, _ := json.Marshal(ii)
			aa.ConfigDigest = "sha256:" + sha256Hex(rb)
			if err := checkDataHubCandidateBinding(aa, ib, rb, a.RunID, ss, ref, b, now); !errors.Is(err, ErrPublicationDenied) {
				t.Fatalf("accepted mismatch: %v", err)
			}
		})
	}
	// Even agreement among all three objects is insufficient for malformed scope.
	for _, bad := range []dataHubCaptureArguments{
		{EnrollmentDigest: scope.Arguments.EnrollmentDigest},
		{DatasetURN: "urn:li:dataset:(bad\nname)", SnapshotDigest: scope.Arguments.SnapshotDigest, CandidateDigest: scope.Arguments.CandidateDigest, EnrollmentDigest: scope.Arguments.EnrollmentDigest},
		{DatasetURN: "urn:li:dataset:(" + strings.Repeat("界", 683) + ")", SnapshotDigest: scope.Arguments.SnapshotDigest, CandidateDigest: scope.Arguments.CandidateDigest, EnrollmentDigest: scope.Arguments.EnrollmentDigest},
		{DatasetURN: "urn:li:dataset:(bad�name)", SnapshotDigest: scope.Arguments.SnapshotDigest, CandidateDigest: scope.Arguments.CandidateDigest, EnrollmentDigest: scope.Arguments.EnrollmentDigest},
		{DatasetURN: "not-a-urn", SnapshotDigest: scope.Arguments.SnapshotDigest, CandidateDigest: scope.Arguments.CandidateDigest, EnrollmentDigest: scope.Arguments.EnrollmentDigest},
		{DatasetURN: scope.Arguments.DatasetURN, SnapshotDigest: "sha256:" + strings.Repeat("A", 64), CandidateDigest: scope.Arguments.CandidateDigest, EnrollmentDigest: scope.Arguments.EnrollmentDigest},
		{DatasetURN: scope.Arguments.DatasetURN, SnapshotDigest: scope.Arguments.SnapshotDigest, CandidateDigest: "", EnrollmentDigest: scope.Arguments.EnrollmentDigest},
	} {
		ss, rr, ii, aa := scope, r, in, a
		ss.Arguments = bad
		rr.Scope, ii.Scope = ss, ss
		rb, _ := json.Marshal(rr)
		ib, _ := json.Marshal(ii)
		aa.ConfigDigest = "sha256:" + sha256Hex(rb)
		if err := checkDataHubCandidateBinding(aa, ib, rb, a.RunID, ss, ref, r.ToolBindingDigest, now); !errors.Is(err, ErrPublicationDenied) {
			t.Fatal("accepted malformed matching scope")
		}
	}
	if err := checkDataHubCandidateBinding(a, input, append(raw, ' '), a.RunID, scope, ref, r.ToolBindingDigest, now); !errors.Is(err, ErrPublicationDenied) {
		t.Fatal("accepted altered release bytes")
	}
}
