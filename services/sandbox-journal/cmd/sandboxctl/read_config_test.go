package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestReadDSNCredentialSources(t *testing.T) {
	const dsn = "postgres://secret-user:secret-pass@db/sandbox?sslmode=disable"
	dir := t.TempDir()
	write := func(name, content string) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	good := write("credential", dsn+"\r\n")
	cases := []struct {
		name, env, path string
		ok              bool
	}{
		{"environment", dsn, "", true},
		{"file", "", good, true},
		{"conflict", dsn, good, false},
		{"conflict absent file", dsn, filepath.Join(dir, "missing"), false},
		{"no source", "", "", false},
		{"missing file", "", filepath.Join(dir, "missing"), false},
		{"relative file", "", "secret-relative", false},
		{"directory", "", dir, false},
		{"empty file", "", write("empty", ""), false},
		{"blank file", "", write("blank", "  \n"), false},
		{"oversized file", "", write("large", strings.Repeat("x", maxReadDSNBytes+1)), false},
		{"multiple lines", "", write("multiple", dsn+"\n\n"), false},
		{"NUL", "", write("nul", dsn+"\x00"), false},
	}
	link := filepath.Join(dir, "projected")
	if err := os.Symlink(good, link); err == nil {
		cases = append(cases, struct {
			name, env, path string
			ok              bool
		}{"projected secret", "", link, true})
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("SANDBOX_JOURNAL_READ_DSN", tc.env)
			t.Setenv("SANDBOX_JOURNAL_READ_DSN_FILE", tc.path)
			got, err := loadReadDSN()
			if tc.ok {
				if err != nil || got != dsn {
					t.Fatal("valid credential source refused or altered")
				}
				return
			}
			if err == nil || got != "" {
				t.Fatal("invalid credential source accepted")
			}
			var stdout, stderr bytes.Buffer
			code := run([]string{"inspect", "--tenant", "tenant-a", "--lease-intent", "lease-1"}, &stdout, &stderr)
			if code != 3 || stdout.Len() != 0 || !strings.Contains(stderr.String(), "READ_SOURCE_UNAVAILABLE") ||
				strings.Contains(stderr.String(), "secret-") || (tc.path != "" && strings.Contains(stderr.String(), tc.path)) {
				t.Fatal("invalid source did not fail closed without credential/path leakage")
			}
		})
	}
}
