package clidoc

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"testing"
	"time"
)

// helpAllowlist skips executing a binary. These programs have no help path:
// main always calls readConfig(os.Getenv) and, when that configuration is
// complete, opens PostgreSQL and a TLS listener. Passing -h does not print
// usage, and it is not free of those side effects if the environment is
// already configured. Flag definitions, if any are added later, are still
// required to appear in the reference via the source scan in this test.
var helpAllowlist = map[string]string{
	"acp-authority-api": "no flag parser; main always enters readConfig and serve, which opens PostgreSQL and a TLS listener when configuration is present",
	"acp-goal-api":      "no flag parser; main always enters readConfig and serve, which opens PostgreSQL, OAuth, and a TLS listener when configuration is present",
}

func TestCommandHelpIsDocumented(t *testing.T) {
	root := repoRoot(t)
	docPath := filepath.Join(root, "docs", "operations", "CLI-REFERENCE.md")
	docBytes, err := os.ReadFile(docPath)
	if err != nil {
		t.Fatalf("read reference: %v", err)
	}
	doc := string(docBytes)

	names := commandDirs(t, filepath.Join(root, "cmd"))
	for listed := range helpAllowlist {
		if !slicesContains(names, listed) {
			t.Errorf("help allowlist names unknown command %s", listed)
		}
	}

	binDir := t.TempDir()
	bins := make(map[string]string, len(names))
	for _, name := range names {
		out := filepath.Join(binDir, name)
		build(t, root, name, out)
		bins[name] = out
	}

	for _, name := range names {
		section, ok := sectionText(doc, name)
		if !ok {
			t.Errorf("docs/operations/CLI-REFERENCE.md has no section for cmd/%s", name)
			continue
		}
		scanned := sourceFlags(t, filepath.Join(root, "cmd", name))
		// acp-postfault-verify accepts -h without reading files or dialing,
		// but it discards flag usage and prints a fixed error. The source
		// scan is what fails this test when a flag is added there, or in an
		// allowlisted command, without a documentation update.
		if (name == "acp-evidence-verify" || name == "acp-postfault-verify") && len(scanned) == 0 {
			t.Fatalf("flag definition scanner found nothing in cmd/%s; a new flag would not fail this test", name)
		}
		for _, flagName := range scanned {
			if !containsToken(section, "-"+flagName) && !containsToken(section, "--"+flagName) {
				t.Errorf("cmd/%s defines flag %q, which is missing from its reference section", name, flagName)
			}
		}
		reason, skip := helpAllowlist[name]
		if skip {
			t.Logf("allowlisted %s: %s", name, reason)
			continue
		}
		reportedFlags, reportedSubs := helpReport(t, bins[name], name)
		for _, flagToken := range reportedFlags {
			if !containsToken(section, flagToken) {
				t.Errorf("cmd/%s help reports %s, which is missing from its reference section", name, flagToken)
			}
		}
		for _, sub := range reportedSubs {
			if !containsToken(section, sub) {
				t.Errorf("cmd/%s help reports subcommand %s, which is missing from its reference section", name, sub)
			}
		}
	}
}

func repoRoot(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	root := filepath.Clean(filepath.Join(filepath.Dir(file), "..", ".."))
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		t.Fatalf("repo root %s: %v", root, err)
	}
	return root
}

func commandDirs(t *testing.T, cmdRoot string) []string {
	t.Helper()
	entries, err := os.ReadDir(cmdRoot)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, entry := range entries {
		if entry.IsDir() {
			names = append(names, entry.Name())
		}
	}
	if len(names) == 0 {
		t.Fatal("cmd has no directories")
	}
	sort.Strings(names)
	return names
}

func sectionText(doc, name string) (string, bool) {
	lines := strings.Split(doc, "\n")
	start := -1
	for i, line := range lines {
		if line == "## "+name {
			start = i
			break
		}
	}
	if start < 0 {
		return "", false
	}
	end := len(lines)
	for i := start + 1; i < len(lines); i++ {
		if strings.HasPrefix(lines[i], "## ") {
			end = i
			break
		}
	}
	return strings.Join(lines[start:end], "\n"), true
}

func containsToken(section, token string) bool {
	pattern := `(?:^|[^A-Za-z0-9-])` + regexp.QuoteMeta(token) + `(?:$|[^A-Za-z0-9-])`
	return regexp.MustCompile(pattern).MatchString(section)
}

func build(t *testing.T, root, name, out string) {
	t.Helper()
	goTool, err := exec.LookPath("go")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, goTool, "build", "-o", out, "./cmd/"+name)
	cmd.Dir = root
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		if ctx.Err() == context.DeadlineExceeded {
			t.Fatalf("build %s timed out", name)
		}
		t.Fatalf("build %s: %v\n%s", name, err, stderr.String())
	}
}

func helpReport(t *testing.T, bin, name string) (flags, subs []string) {
	t.Helper()
	queue := [][]string{{"-h"}, {"--help"}, {"-help"}, {"help"}}
	seen := map[string]bool{}
	flagSet := map[string]bool{}
	subSet := map[string]bool{}
	var combined strings.Builder
	for len(queue) > 0 {
		if len(seen) > 64 {
			t.Fatalf("%s: too many help invocations", name)
		}
		args := queue[0]
		queue = queue[1:]
		key := strings.Join(args, "\x00")
		if seen[key] {
			continue
		}
		seen[key] = true
		out := runHelp(t, bin, args)
		if strings.TrimSpace(out) == "" {
			t.Errorf("%s %v: help produced no output", name, args)
			continue
		}
		combined.WriteString(out)
		combined.WriteByte('\n')
		for _, flagToken := range reportedFlagTokens(out) {
			flagSet[flagToken] = true
		}
		for _, sub := range reportedSubcommands(out) {
			if sub == name || sub == "help" {
				continue
			}
			if !subSet[sub] {
				subSet[sub] = true
				queue = append(queue,
					[]string{sub, "-h"},
					[]string{sub, "--help"},
					[]string{sub, "-help"},
				)
			}
		}
	}
	all := combined.String()
	if regexp.MustCompile(`(?m)^  -[A-Za-z]`).MatchString(all) && len(flagSet) == 0 {
		t.Fatalf("%s: help printed flag lines but none were parsed", name)
	}
	if strings.Contains(all, "\nCommands:\n") && len(subSet) == 0 {
		t.Fatalf("%s: help printed Commands but none were parsed", name)
	}
	if strings.Contains(all, "usage:") && strings.Contains(all, "|") && len(subSet) == 0 {
		t.Fatalf("%s: usage alternatives were not parsed", name)
	}
	return mapKeys(flagSet), mapKeys(subSet)
}

func runHelp(t *testing.T, bin string, args []string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Dir = t.TempDir()
	cmd.Env = []string{"PATH=" + os.Getenv("PATH")}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	if ctx.Err() == context.DeadlineExceeded {
		t.Fatalf("%s %v: help timed out", bin, args)
	}
	if err != nil {
		if _, ok := err.(*exec.ExitError); !ok {
			t.Fatalf("%s %v: %v", bin, args, err)
		}
	}
	out := stdout.String()
	if stderr.Len() > 0 {
		if out != "" && !strings.HasSuffix(out, "\n") {
			out += "\n"
		}
		out += stderr.String()
	}
	if stdout.Len()+stderr.Len() > 1<<20 {
		t.Fatalf("%s %v: help output exceeds 1 MiB", bin, args)
	}
	return out
}

var reportedFlagPattern = regexp.MustCompile(`(?:^|[\s\[,(])(-{1,2}[A-Za-z][A-Za-z0-9-]*)`)

func reportedFlagTokens(output string) []string {
	var tokens []string
	seen := map[string]bool{}
	for _, match := range reportedFlagPattern.FindAllStringSubmatch(output, -1) {
		token := match[1]
		if !seen[token] {
			seen[token] = true
			tokens = append(tokens, token)
		}
	}
	sort.Strings(tokens)
	return tokens
}

var commandNamePattern = regexp.MustCompile(`^[a-z][a-z0-9-]*$`)

func reportedSubcommands(output string) []string {
	var found []string
	seen := map[string]bool{}
	add := func(name string) {
		if commandNamePattern.MatchString(name) && !seen[name] {
			seen[name] = true
			found = append(found, name)
		}
	}
	lines := strings.Split(output, "\n")
	inCommands := false
	for _, line := range lines {
		trimmedRight := strings.TrimRight(line, "\r")
		if strings.TrimSpace(trimmedRight) == "Commands:" {
			inCommands = true
			continue
		}
		if inCommands {
			if strings.TrimSpace(trimmedRight) == "" || !strings.HasPrefix(trimmedRight, "  ") {
				inCommands = false
			} else {
				fields := strings.Fields(trimmedRight)
				if len(fields) > 0 {
					add(fields[0])
				}
				continue
			}
		}
		idx := strings.Index(trimmedRight, "usage:")
		if idx < 0 || strings.HasPrefix(trimmedRight, "\t") {
			continue
		}
		rest := strings.TrimSpace(trimmedRight[idx+len("usage:"):])
		parts := strings.Split(rest, "|")
		for i, part := range parts {
			fields := strings.Fields(strings.TrimSpace(part))
			if len(fields) == 0 {
				continue
			}
			start := 0
			if i == 0 {
				start = 1
			}
			if start < len(fields) {
				add(fields[start])
			}
		}
	}
	sort.Strings(found)
	return found
}

var flagDefPattern = regexp.MustCompile(`\.(?:String|Bool|Int|Int64|Uint|Uint64|Float64|Duration)\(\s*"([A-Za-z0-9][A-Za-z0-9-]*)"`)

func sourceFlags(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	var names []string
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".go") || strings.HasSuffix(entry.Name(), "_test.go") {
			continue
		}
		body, err := os.ReadFile(filepath.Join(dir, entry.Name()))
		if err != nil {
			t.Fatal(err)
		}
		for _, match := range flagDefPattern.FindAllSubmatch(body, -1) {
			name := string(match[1])
			if !seen[name] {
				seen[name] = true
				names = append(names, name)
			}
		}
	}
	sort.Strings(names)
	return names
}

func mapKeys(values map[string]bool) []string {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

func slicesContains(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}
