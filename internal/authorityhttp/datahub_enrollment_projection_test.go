package authorityhttp

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestDataHubEnrollmentProjectionFreshRead(t *testing.T) {
	now := time.Now().UTC()
	a := Snapshot{SchemaVersion: "acp.run-authority.v1", TenantID: "tenant-1", ProjectID: "project-1", RunID: "22222222-2222-4222-8222-222222222222", RunIntentID: "11111111-1111-4111-8111-111111111111", RequestDigest: "sha256:" + strings.Repeat("a", 64), AgentID: "agent-1", AgentReleaseID: "release-1", SessionID: "session-1", PrincipalID: "principal-1", SubjectID: "subject-1", ActorID: "subject-1", PolicyRevision: "policy-1", ConfigDigest: "sha256:" + strings.Repeat("b", 64)}
	scope := dataHubCaptureScope{ResourceRef: "datahub-source." + strings.Repeat("c", 64), Arguments: dataHubCaptureArguments{DatasetURN: "urn:li:dataset:(sales)", SnapshotDigest: "sha256:" + strings.Repeat("d", 64), CandidateDigest: "sha256:" + strings.Repeat("e", 64), EnrollmentDigest: "sha256:" + strings.Repeat("f", 64)}}
	p := dataHubEnrollmentProjection{SchemaVersion: "acp.metadata-enrollment-projection.v1", Authority: a, Enabled: true, IssuedAt: now.Add(-time.Minute), ExpiresAt: now.Add(time.Minute), Scope: scope, ToolBindingDigest: strings.Repeat("1", 64)}
	dir := t.TempDir()
	name := filepath.Join(dir, dataHubEnrollmentProjectionName(a))
	write := func(raw []byte) {
		t.Helper()
		if err := os.WriteFile(name+".tmp", raw, 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(name+".tmp", name); err != nil {
			t.Fatal(err)
		}
	}
	encode := func(p dataHubEnrollmentProjection) []byte {
		t.Helper()
		raw, err := json.Marshal(p)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	root := os.DirFS(dir)
	resolve := dataHubFileEnrollment(root)
	write(encode(p))
	got, binding, err := resolve(context.Background(), a)
	if err != nil || got != scope || binding != p.ToolBindingDigest {
		t.Fatalf("valid projection: %v", err)
	}
	for _, tc := range []struct {
		name string
		edit func(*dataHubEnrollmentProjection)
	}{
		{"disabled", func(p *dataHubEnrollmentProjection) { p.Enabled = false }},
		{"expired", func(p *dataHubEnrollmentProjection) { p.ExpiresAt = now }},
		{"future", func(p *dataHubEnrollmentProjection) { p.IssuedAt = now.Add(time.Minute) }},
		{"excessive lifetime", func(p *dataHubEnrollmentProjection) { p.ExpiresAt = now.Add(time.Hour) }},
		{"other tenant", func(p *dataHubEnrollmentProjection) { p.Authority.TenantID = "other" }},
		{"other policy", func(p *dataHubEnrollmentProjection) { p.Authority.PolicyRevision = "other" }},
		{"other subject", func(p *dataHubEnrollmentProjection) { p.Authority.SubjectID = "other" }},
		{"other run", func(p *dataHubEnrollmentProjection) { p.Authority.RunID = "33333333-3333-4333-8333-333333333333" }},
		{"invalid scope", func(p *dataHubEnrollmentProjection) { p.Scope.Arguments.EnrollmentDigest = "bad" }},
		{"invalid binding", func(p *dataHubEnrollmentProjection) { p.ToolBindingDigest = "bad" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			changed := p
			tc.edit(&changed)
			write(encode(changed))
			got, binding, err := readDataHubEnrollmentProjection(context.Background(), root, a, func() time.Time { return now })
			if !errors.Is(err, ErrPublicationDenied) || got != (dataHubCaptureScope{}) || binding != "" {
				t.Fatalf("accepted invalid replacement: %v", err)
			}
		})
	}
	for _, raw := range [][]byte{[]byte(`{"enabled":true,"enabled":false}`), append(encode(p), ' '), []byte(strings.Repeat("x", 16385))} {
		write(raw)
		if _, _, err := resolve(context.Background(), a); err == nil {
			t.Fatal("accepted malformed projection")
		}
	}
	write(encode(p))
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, _, err := resolve(ctx, a); err == nil {
		t.Fatal("accepted cancelled read")
	}
	if err := os.Remove(name); err != nil {
		t.Fatal(err)
	}
	if _, _, err := resolve(context.Background(), a); !errors.Is(err, ErrPublicationDenied) {
		t.Fatalf("deleted projection: %v", err)
	}
}
