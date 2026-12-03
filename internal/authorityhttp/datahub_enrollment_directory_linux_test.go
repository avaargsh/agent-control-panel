//go:build linux

package authorityhttp

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestDataHubEnrollmentDirectoryOwnsReadBoundary(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0750); err != nil {
		t.Fatal(err)
	}
	uid, gid := uint32(os.Geteuid()), uint32(os.Getegid())
	a := Snapshot{SchemaVersion: "acp.run-authority.v1", TenantID: "tenant-1", ProjectID: "project-1", RunID: "22222222-2222-4222-8222-222222222222", RunIntentID: "11111111-1111-4111-8111-111111111111", RequestDigest: "sha256:" + strings.Repeat("a", 64), AgentID: "agent-1", AgentReleaseID: "release-1", SessionID: "session-1", PrincipalID: "principal-1", SubjectID: "subject-1", ActorID: "subject-1", PolicyRevision: "policy-1", ConfigDigest: "sha256:" + strings.Repeat("b", 64)}
	scope := dataHubCaptureScope{ResourceRef: "datahub-source." + strings.Repeat("c", 64), Arguments: dataHubCaptureArguments{DatasetURN: "urn:li:dataset:(sales)", SnapshotDigest: "sha256:" + strings.Repeat("d", 64), CandidateDigest: "sha256:" + strings.Repeat("e", 64), EnrollmentDigest: "sha256:" + strings.Repeat("f", 64)}}
	now := time.Now().UTC()
	p := dataHubEnrollmentProjection{SchemaVersion: "acp.metadata-enrollment-projection.v1", Authority: a, Enabled: true, IssuedAt: now.Add(-time.Minute), ExpiresAt: now.Add(time.Minute), Scope: scope, ToolBindingDigest: strings.Repeat("1", 64)}
	raw, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	root, err := openDataHubEnrollmentDirectory(dir, uid, gid)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })
	resolve := dataHubFileEnrollment(root)
	name := dataHubEnrollmentProjectionName(a)
	path := filepath.Join(dir, name)
	put := func(mode os.FileMode) {
		t.Helper()
		if err := os.WriteFile(path+".tmp", raw, 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path+".tmp", mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(path+".tmp", path); err != nil {
			t.Fatal(err)
		}
	}
	valid := func() {
		t.Helper()
		got, b, err := resolve(context.Background(), a)
		if err != nil || got != scope || b != p.ToolBindingDigest {
			t.Fatalf("valid owned file: %v", err)
		}
	}
	deny := func() {
		t.Helper()
		got, b, err := resolve(context.Background(), a)
		if err == nil || got != (dataHubCaptureScope{}) || b != "" {
			t.Fatal("unsafe projection accepted")
		}
	}
	put(0640)
	valid()
	put(0660)
	deny()
	put(0644)
	deny()
	put(0600)
	deny()
	put(0640)
	valid()
	if err := os.Link(path, path+".link"); err != nil {
		t.Fatal(err)
	}
	deny()
	if err := os.Remove(path + ".link"); err != nil {
		t.Fatal(err)
	}
	valid()
	if err := os.Rename(path, path+".target"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(path+".target", path); err != nil {
		t.Fatal(err)
	}
	deny()
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(path, 0640); err != nil {
		t.Fatal(err)
	}
	deny()
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	put(0640)
	valid()
	if err := os.Chmod(dir, 0770); err != nil {
		t.Fatal(err)
	}
	deny()
	if err := os.Chmod(dir, 0750); err != nil {
		t.Fatal(err)
	}
	valid()
	if _, err := root.Open("../escape"); err == nil {
		t.Fatal("path traversal accepted")
	}
	if bad, err := openDataHubEnrollmentDirectory(dir, uid+1, gid); err == nil {
		bad.Close()
		t.Fatal("wrong producer UID accepted")
	}
	if bad, err := openDataHubEnrollmentDirectory(dir, uid, gid+1); err == nil {
		bad.Close()
		t.Fatal("wrong reader GID accepted")
	}
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(dir, link); err != nil {
		t.Fatal(err)
	}
	if bad, err := openDataHubEnrollmentDirectory(link, uid, gid); err == nil {
		bad.Close()
		t.Fatal("directory symlink accepted")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if _, _, err := resolve(context.Background(), a); !errors.Is(err, ErrPublicationDenied) {
		t.Fatalf("revoked file: %v", err)
	}
}
