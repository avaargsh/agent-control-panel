package troubleshootingdoc

import (
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
)

// TestTroubleshootingGuide locks docs/operations/TROUBLESHOOTING.md to the
// checkout. Source-check lines are:
//
//   - **Quoted error:** `verbatim substring` in `repo/relative/file`
//   - **Quoted source:** `verbatim substring` in `repo/relative/file`
//   - **Make targets:** `lint`, `dev-up`
//   - **Paths:** `Makefile`, `deploy/dev/verify.sh`
//
// Every `make <target>` in the guide must be a Makefile target. A backtick
// or fenced shell token that is only a repo-relative path must exist.
// Environment names in the guide must occur somewhere else in the repository.
func TestTroubleshootingGuide(t *testing.T) {
	root := repoRoot(t)
	docPath := filepath.Join(root, "docs", "operations", "TROUBLESHOOTING.md")
	raw, err := os.ReadFile(docPath)
	if err != nil {
		t.Fatal(err)
	}
	doc := string(raw)
	if strings.TrimSpace(doc) == "" {
		t.Fatal("troubleshooting guide is empty")
	}
	if !strings.Contains(doc, "not a production deployment") {
		t.Fatal("guide must state that it is not a production deployment")
	}
	lower := strings.ToLower(doc)
	for _, banned := range []string{"production-ready", "production ready"} {
		if strings.Contains(lower, banned) {
			t.Fatalf("guide claims production readiness via %q", banned)
		}
	}

	t.Run("sections", func(t *testing.T) { checkSections(t, doc) })
	t.Run("quoted", func(t *testing.T) { checkQuoted(t, root, doc) })
	t.Run("make", func(t *testing.T) { checkMake(t, root, doc) })
	t.Run("paths", func(t *testing.T) { checkPaths(t, root, doc) })
	t.Run("env", func(t *testing.T) { checkEnv(t, root, doc) })
}

func repoRoot(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot locate test source")
	}
	root := filepath.Clean(filepath.Join(filepath.Dir(file), "..", ".."))
	mod, err := os.ReadFile(filepath.Join(root, "go.mod"))
	if err != nil {
		t.Fatalf("repo root %s: %v", root, err)
	}
	if !strings.Contains(string(mod), "module github.com/avaargsh/agent-control-panel\n") {
		t.Fatalf("unexpected go.mod at %s", root)
	}
	return root
}

func checkSections(t *testing.T, doc string) {
	t.Helper()
	heading := regexp.MustCompile(`(?m)^### .+$`)
	indexes := heading.FindAllStringIndex(doc, -1)
	if len(indexes) == 0 {
		t.Fatal("no ### sections")
	}
	labels := []string{"**Symptom:**", "**Likely cause:**", "**How to check:**", "**Fix:**", "- **Quoted error:**"}
	for i, idx := range indexes {
		end := len(doc)
		if i+1 < len(indexes) {
			end = indexes[i+1][0]
		}
		body := doc[idx[0]:end]
		title := strings.TrimSpace(doc[idx[0]:idx[1]])
		for _, label := range labels {
			if !strings.Contains(body, label) {
				t.Errorf("%s missing %s", title, label)
			}
		}
	}
}

func checkQuoted(t *testing.T, root, doc string) {
	t.Helper()
	line := regexp.MustCompile("(?m)^- \\*\\*(Quoted error|Quoted source):\\*\\* `([^`]+)` in `([^`]+)`$")
	matches := line.FindAllStringSubmatch(doc, -1)
	if len(matches) == 0 {
		t.Fatal("no quoted lines")
	}
	for _, kind := range []string{"Quoted error", "Quoted source"} {
		markers := strings.Count(doc, "- **"+kind+":**")
		parsed := 0
		for _, m := range matches {
			if m[1] == kind {
				parsed++
			}
		}
		if markers != parsed {
			t.Errorf("%s lines: %d markers, %d parsed; keep each on one line as `text` in `path`", kind, markers, parsed)
		}
	}
	errors := 0
	for _, m := range matches {
		kind, needle, rel := m[1], m[2], m[3]
		if kind == "Quoted error" {
			errors++
		}
		if len(needle) < 8 {
			t.Errorf("%s string too short: %q", kind, needle)
		}
		if strings.Contains(needle, "\n") || strings.Contains(rel, "\n") {
			t.Errorf("%s spans a newline: %q", kind, needle)
		}
		clean, ok := cleanRepoPath(rel, topLevelDirs(t, root))
		if !ok {
			t.Errorf("%s cites invalid path %q", kind, rel)
			continue
		}
		body, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(clean)))
		if err != nil {
			t.Errorf("%s source %s: %v", kind, clean, err)
			continue
		}
		if !strings.Contains(string(body), needle) {
			t.Errorf("%s %q not found in %s", kind, needle, clean)
		}
	}
	if errors == 0 {
		t.Fatal("no quoted errors")
	}
}

func checkMake(t *testing.T, root, doc string) {
	t.Helper()
	targets := makefileTargets(t, filepath.Join(root, "Makefile"))
	found := 0
	makeCall := regexp.MustCompile(`\bmake ([A-Za-z0-9_-]+)\b`)
	scanMake := func(text string) {
		t.Helper()
		for _, m := range makeCall.FindAllStringSubmatch(text, -1) {
			found++
			if _, ok := targets[m[1]]; !ok {
				t.Errorf("make target %q is not in the Makefile", m[1])
			}
		}
	}
	// Command references live in backticks and fenced samples. Prose such as
	// "make sure" is not a target reference.
	for _, span := range regexp.MustCompile("`([^`\n]+)`").FindAllStringSubmatch(doc, -1) {
		scanMake(span[1])
	}
	for _, body := range fenceBodies(doc) {
		scanMake(body)
	}
	row := regexp.MustCompile(`(?m)^- \*\*Make targets:\*\* (.+)$`)
	tick := regexp.MustCompile("`([^`]+)`")
	bare := regexp.MustCompile(`^[A-Za-z0-9_-]+$`)
	rows := row.FindAllStringSubmatch(doc, -1)
	if len(rows) == 0 {
		t.Fatal("no Make targets lines")
	}
	if strings.Count(doc, "- **Make targets:**") != len(rows) {
		t.Fatal("malformed Make targets line")
	}
	for _, m := range rows {
		spans := tick.FindAllStringSubmatch(m[1], -1)
		if len(spans) == 0 {
			t.Errorf("Make targets line has no targets: %s", m[0])
		}
		for _, s := range spans {
			name := s[1]
			if !bare.MatchString(name) {
				t.Errorf("Make targets entry %q is not a bare target name", name)
				continue
			}
			found++
			if _, ok := targets[name]; !ok {
				t.Errorf("make target %q is not in the Makefile", name)
			}
		}
	}
	if found == 0 {
		t.Fatal("no make targets referenced")
	}
}

func makefileTargets(t *testing.T, path string) map[string]bool {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	targets := map[string]bool{}
	rule := regexp.MustCompile(`^([A-Za-z0-9_-]+):`)
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.HasPrefix(line, ".PHONY:") {
			for _, name := range strings.Fields(strings.TrimPrefix(line, ".PHONY:")) {
				targets[name] = true
			}
			continue
		}
		if m := rule.FindStringSubmatch(line); m != nil {
			targets[m[1]] = true
		}
	}
	if len(targets) == 0 {
		t.Fatal("Makefile has no targets")
	}
	return targets
}

func checkPaths(t *testing.T, root, doc string) {
	t.Helper()
	tops := topLevelDirs(t, root)
	found := map[string]bool{}
	require := func(token string) {
		t.Helper()
		rel, ok := cleanRepoPath(token, tops)
		if !ok {
			return
		}
		found[rel] = true
		info, err := os.Stat(filepath.Join(root, filepath.FromSlash(rel)))
		if err != nil {
			t.Errorf("referenced path %q: %v", rel, err)
			return
		}
		if !info.IsDir() && !info.Mode().IsRegular() {
			t.Errorf("referenced path %q is not a file or directory", rel)
		}
	}

	tick := regexp.MustCompile("`([^`\n]+)`")
	for _, m := range tick.FindAllStringSubmatch(doc, -1) {
		for _, token := range strings.Fields(m[1]) {
			require(token)
		}
	}
	for _, body := range fenceBodies(doc) {
		for _, token := range strings.Fields(body) {
			require(strings.Trim(token, `"'`))
		}
	}

	row := regexp.MustCompile(`(?m)^- \*\*Paths:\*\* (.+)$`)
	rows := row.FindAllStringSubmatch(doc, -1)
	if len(rows) == 0 {
		t.Fatal("no Paths lines")
	}
	if strings.Count(doc, "- **Paths:**") != len(rows) {
		t.Fatal("malformed Paths line")
	}
	for _, m := range rows {
		spans := tick.FindAllStringSubmatch(m[1], -1)
		if len(spans) == 0 {
			t.Errorf("Paths line has no paths: %s", m[0])
		}
		for _, s := range spans {
			if _, ok := cleanRepoPath(s[1], tops); !ok {
				t.Errorf("Paths entry %q is not a repo-relative path", s[1])
				continue
			}
			require(s[1])
		}
	}
	if len(found) == 0 {
		t.Fatal("no paths referenced")
	}
}

// rootFiles are repo-root paths with no slash. A slash token is a repository
// path when its first component is a top-level directory, or when the final
// component has a suffix (so a typo such as depoly/file.go still fails).
// Phrases such as Linux/amd64 are not paths.
var rootFiles = map[string]bool{
	"Makefile":   true,
	"go.mod":     true,
	"go.sum":     true,
	".gitignore": true,
	"README.md":  true,
}

var pathComponent = regexp.MustCompile(`^[A-Za-z0-9_.-]+$`)

func topLevelDirs(t *testing.T, root string) map[string]bool {
	t.Helper()
	entries, err := os.ReadDir(root)
	if err != nil {
		t.Fatal(err)
	}
	dirs := map[string]bool{}
	for _, entry := range entries {
		if entry.IsDir() && entry.Name() != ".git" {
			dirs[entry.Name()] = true
		}
	}
	return dirs
}

func cleanRepoPath(token string, tops map[string]bool) (string, bool) {
	token = strings.Trim(token, `"'`)
	token = strings.TrimRight(token, ".,;:")
	for strings.HasPrefix(token, "./") {
		token = strings.TrimPrefix(token, "./")
	}
	if token == "" || strings.Contains(token, "..") {
		return "", false
	}
	parts := strings.Split(token, "/")
	for _, part := range parts {
		if part == "" || part == "." || part == ".." || !pathComponent.MatchString(part) {
			return "", false
		}
	}
	if len(parts) == 1 {
		if !rootFiles[token] {
			return "", false
		}
		return token, true
	}
	last := parts[len(parts)-1]
	if !tops[parts[0]] && !strings.Contains(last, ".") {
		return "", false
	}
	return token, true
}

func fenceBodies(doc string) []string {
	var bodies []string
	rest := doc
	for {
		start := strings.Index(rest, "```")
		if start < 0 {
			break
		}
		rest = rest[start+3:]
		nl := strings.IndexByte(rest, '\n')
		if nl < 0 {
			break
		}
		rest = rest[nl+1:]
		end := strings.Index(rest, "```")
		if end < 0 {
			break
		}
		bodies = append(bodies, rest[:end])
		rest = rest[end+3:]
	}
	return bodies
}

func checkEnv(t *testing.T, root, doc string) {
	t.Helper()
	envRe := regexp.MustCompile(`\b(?:ACP_[A-Z0-9_]+|LISTEN_ADDR|PGTEST_DSN|GOTOOLCHAIN|DOCKER_HOST|DOCKER_CONTEXT|COMPOSE_[A-Z0-9_]+|POSTGRES_[A-Z0-9_]+)\b`)
	seen := map[string]bool{}
	var names []string
	for _, m := range envRe.FindAllString(doc, -1) {
		if seen[m] {
			continue
		}
		seen[m] = true
		names = append(names, m)
	}
	if len(names) == 0 {
		t.Fatal("no environment names in the guide")
	}
	corpus := repoCorpus(t, root)
	for _, name := range names {
		if !strings.Contains(corpus, name) {
			t.Errorf("environment name %q is not in the repository outside the troubleshooting guide", name)
		}
	}
}

func repoCorpus(t *testing.T, root string) string {
	t.Helper()
	var b strings.Builder
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, relErr := filepath.Rel(root, path)
		if relErr != nil {
			return relErr
		}
		slash := filepath.ToSlash(rel)
		if d.IsDir() {
			base := d.Name()
			if base == ".git" || base == "bin" || base == ".secrets" || base == "vendor" {
				return filepath.SkipDir
			}
			if slash == "tests/troubleshootingdoc" {
				return filepath.SkipDir
			}
			return nil
		}
		if slash == "docs/operations/TROUBLESHOOTING.md" {
			return nil
		}
		if !corpusFile(path) {
			return nil
		}
		body, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		b.Write(body)
		b.WriteByte('\n')
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if b.Len() == 0 {
		t.Fatal("empty repository corpus")
	}
	return b.String()
}

func corpusFile(path string) bool {
	base := filepath.Base(path)
	if base == "Makefile" || base == "Dockerfile" {
		return true
	}
	switch filepath.Ext(path) {
	case ".go", ".sh", ".py", ".yml", ".yaml", ".md", ".sql", ".mod":
		return true
	default:
		return false
	}
}
