package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/avaargsh/agent-control-panel/internal/admission"
)

func TestLocalReviewerConfigRejectedAmbiguousOrNonLocal(t *testing.T) {
	cfg := localReviewerGrantConfig{SchemaVersion: localReviewerGrantSchema, Schema: "public", WriterLogin: "reviewer_writer", WriterOID: 20000,
		CatalogFingerprint: strings.Repeat("a", 64), RequestID: "11111111-1111-4111-8111-111111111111",
		PolicyExpiresAt: time.Now().UTC().Add(time.Minute),
		Intent:          admission.ReviewerGrantIntent{TenantID: "tenant-a"}, Entries: []admission.ReviewerIssuerEntry{{PrincipalID: "issuer"}}}
	cfg.Issuer.Origin = "https://localhost:8443/realms/acp-ci"
	cfg.Guard.Origin = "https://127.0.0.1:8444"
	raw, _ := json.Marshal(cfg)
	if _, err := parseLocalReviewerConfig(raw); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		raw  string
	}{
		{"remote issuer", strings.Replace(string(raw), "https://localhost:8443", "https://identity.example:8443", 1)},
		{"remote Guard", strings.Replace(string(raw), "127.0.0.1:8444", "example.org:8444", 1)},
		{"user credentials", strings.Replace(string(raw), "127.0.0.1:8444", "foo@127.0.0.1:8444", 1)},
		{"duplicate", strings.Replace(string(raw), `"writer_oid":20000`, `"writer_oid":20000,"Writer_OID":20001`, 1)},
		{"nested duplicate", strings.Replace(string(raw), `"TenantID":"tenant-a"`, `"TenantID":"tenant-a","tenantid":"other"`, 1)},
		{"unknown field", strings.Replace(string(raw), "{", `{"force":true,`, 1)},
		{"trailing", string(raw) + "{}"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := parseLocalReviewerConfig([]byte(tc.raw)); err == nil {
				t.Fatal("unsafe local configuration accepted")
			}
		})
	}
}

func TestLocalReviewerPrivateFileChecks(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "config")
	if err := os.WriteFile(p, []byte("private"), 0600); err != nil {
		t.Fatal(err)
	}
	if got, err := readLocalReviewerFile(p, 20); err != nil || string(got) != "private" {
		t.Fatal(err)
	}
	if err := os.Chmod(p, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := readLocalReviewerFile(p, 20); err == nil {
		t.Fatal("public credential accepted")
	}
	if err := os.Chmod(p, 0600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "symlink")
	if err := os.Symlink(p, link); err != nil {
		t.Fatal(err)
	}
	if _, err := readLocalReviewerFile(link, 20); err == nil {
		t.Fatal("symlink accepted")
	}
	fifo := filepath.Join(dir, "fifo")
	if err := syscall.Mkfifo(fifo, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := readLocalReviewerFile(fifo, 20); err == nil {
		t.Fatal("FIFO accepted")
	}
	if _, err := readLocalReviewerFile(p, 2); err == nil {
		t.Fatal("oversized credential accepted")
	}
}

func TestInstalledReviewerDatabaseRoleSeparation(t *testing.T) {
	for _, c := range []struct {
		db, user    string
		owner, want bool
	}{
		{"acp_dev", "acp_dev", true, true},
		{"acp_dev", "postgres", true, false},
		{"acp_dev", "acp_reviewer_writer_123", true, false},
		{"acp_dev", "acp_dev", false, false},
		{"acp_dev", "postgres", false, false},
		{"acp_dev", "acp_reviewer_writer_", false, false},
		{"acp_dev", "acp_reviewer_writer_123", false, true},
		{"acp_dev_other", "acp_dev", true, false},
		{"acp_prod", "acp_reviewer_writer_123", false, false},
		{"acp_golden_bound", "postgres", true, true},
		{"acp_reviewer_ci_123", "fixture_writer", false, true},
	} {
		if got := localReviewerDatabaseAllowed(c.db, c.user, c.owner); got != c.want {
			t.Errorf("db=%s role=%s owner=%t got=%t want=%t", c.db, c.user, c.owner, got, c.want)
		}
	}
}
