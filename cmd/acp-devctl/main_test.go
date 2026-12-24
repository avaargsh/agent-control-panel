package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
	"testing"
)

func TestMigrateRejectsInvalidSecretBeforeConnecting(t *testing.T) {
	for _, value := range []string{"", "not-a-password", strings.Repeat("a", 65), strings.Repeat("a", 64) + "\n\n"} {
		secret := filepath.Join(t.TempDir(), "password")
		if err := os.WriteFile(secret, []byte(value), 0600); err != nil {
			t.Fatal(err)
		}
		err := migrate(context.Background(), "127.0.0.1:1", secret)
		if err == nil || !strings.Contains(err.Error(), "invalid development database password file") {
			t.Fatalf("expected rejection before connecting, got %v", err)
		}
	}
}

func TestHelpAndVersionDoNotReadDevelopmentCredentials(t *testing.T) {
	t.Setenv("ACP_DEV_ACCEPT_ENABLE", "true")
	t.Setenv("ACP_DEV_PG_PASSWORD_FILE", "/nonexistent/private-file")
	for _, args := range [][]string{{"help"}, {"--help"}, {"-h"}, {"version"}, {"--version"}} {
		var out bytes.Buffer
		if err := runWithOutput(args, &out); err != nil || !strings.Contains(out.String(), "acp-devctl") || strings.Contains(out.String(), "private-file") {
			t.Fatalf("unexpected %v: %v %q", args, err, out.String())
		}
	}
	var out bytes.Buffer
	if err := runWithOutput([]string{"version", "--json"}, &out); err != nil {
		t.Fatal(err)
	}
	var report versionReport
	if err := json.Unmarshal(out.Bytes(), &report); err != nil || report.SchemaVersion != "1.0" || report.Command != "acp-devctl" || report.SourceSHA == "" {
		t.Fatalf("bad version report: %v", err)
	}
	for _, args := range [][]string{{"version", "--invalid"}, {"--help", "status-sre"}, {"status-sre", "--help"}, {"version", "--json", "extra"}} {
		if err := runWithOutput(args, &out); err == nil {
			t.Fatalf("unexpected accepted argv: %v", args)
		}
	}
}

func TestVersionInfoDistinguishesUnstampedFromCleanBuild(t *testing.T) {
	if got := versionInfo(nil); got.SourceSHA != "unknown" || got.Modified != nil || got.Version != "devel" {
		t.Fatalf("unknown source: %+v", got)
	}
	sha := strings.Repeat("1", 40)
	info := &debug.BuildInfo{GoVersion: "go1.27.5", Main: debug.Module{Version: "(devel)"}, Settings: []debug.BuildSetting{{Key: "vcs.revision", Value: sha}, {Key: "vcs.modified", Value: "false"}}}
	got := versionInfo(info)
	if got.SourceSHA != sha || got.Modified == nil || *got.Modified || got.Version != "devel" {
		t.Fatalf("clean source: %+v", got)
	}
	info.Settings[1].Value = "true"
	if got = versionInfo(info); got.Modified == nil || !*got.Modified {
		t.Fatalf("modified source: %+v", got)
	}
}
