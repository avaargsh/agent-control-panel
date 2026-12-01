package main

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// TestDocumentedOfflineGoalDemo locks the offline demo: build ./cmd/acp-goal
// and prepare the bundled manifest without editing it.
func TestDocumentedOfflineGoalDemo(t *testing.T) {
	root := moduleRoot(t)
	bin := filepath.Join(t.TempDir(), "acp-goal")
	build := exec.Command(goTool(t), "build", "-o", bin, "./cmd/acp-goal")
	build.Dir = root
	build.Env = os.Environ()
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("documented build: %v\n%s", err, out)
	}

	cmd := exec.Command(bin, "prepare", "--file", "docs/examples/issue-goal.example.json")
	cmd.Dir = root
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("prepare bundled manifest: %v\n%s", err, stderr.String())
	}
	out := stdout.Bytes()
	var proposal map[string]any
	if err := json.Unmarshal(out, &proposal); err != nil {
		t.Fatalf("proposal JSON: %v\n%s", err, out)
	}
	if proposal["schema"] != "acp.issue-goal-submission/v1" {
		t.Fatalf("schema = %#v", proposal["schema"])
	}
	if proposal["idempotency_key"] != "issue-123" {
		t.Fatalf("idempotency_key = %#v", proposal["idempotency_key"])
	}
	digest, _ := proposal["request_digest"].(string)
	encoded, _ := proposal["execution_input_base64"].(string)
	if digest == "" || encoded == "" {
		t.Fatalf("incomplete proposal: %s", out)
	}
	if _, exists := proposal["run_id"]; exists {
		t.Fatal("offline prepare cannot claim a Runtime Run")
	}
}

func moduleRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("go.mod not found")
		}
		dir = parent
	}
}

func goTool(t *testing.T) string {
	t.Helper()
	path, err := exec.LookPath("go")
	if err != nil {
		t.Fatal(err)
	}
	return path
}
