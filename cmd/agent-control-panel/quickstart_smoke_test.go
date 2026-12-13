package main

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"
)

// TestDocumentedOperationsQuickStart locks the README local operations
// commands: build ./cmd/agent-control-panel, honor LISTEN_ADDR, and serve the
// documented GET responses.
func TestDocumentedOperationsQuickStart(t *testing.T) {
	root := moduleRoot(t)
	bin := filepath.Join(t.TempDir(), "agent-control-panel")
	build := exec.Command(goTool(t), "build", "-o", bin, "./cmd/agent-control-panel")
	build.Dir = root
	build.Env = os.Environ()
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("documented build: %v\n%s", err, out)
	}

	t.Run("default address", func(t *testing.T) {
		requireLoopbackFree(t, "127.0.0.1:8080")
		addr := startOperations(t, bin, "")
		if addr != "127.0.0.1:8080" {
			t.Fatalf("LISTEN_ADDR default = %s, want 127.0.0.1:8080", addr)
		}
		checkDocumentedEndpoints(t, addr)
	})
	t.Run("dynamic port", func(t *testing.T) {
		addr := startOperations(t, bin, "127.0.0.1:0")
		host, port, err := net.SplitHostPort(addr)
		if err != nil || host != "127.0.0.1" || port == "" || port == "0" {
			t.Fatalf("LISTEN_ADDR=127.0.0.1:0 bound %q", addr)
		}
		checkDocumentedEndpoints(t, addr)
	})
}

func startOperations(t *testing.T, bin, listen string) string {
	t.Helper()
	cmd := exec.Command(bin)
	cmd.Dir = t.TempDir()
	cmd.Env = envWithout("LISTEN_ADDR")
	if listen != "" {
		cmd.Env = append(cmd.Env, "LISTEN_ADDR="+listen)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	var logMu sync.Mutex
	var log strings.Builder
	addrCh := make(chan string, 1)
	go func() {
		_, _ = io.Copy(io.Discard, stdout)
	}()
	go func() {
		sc := bufio.NewScanner(stderr)
		sent := false
		for sc.Scan() {
			line := sc.Text()
			logMu.Lock()
			log.WriteString(line)
			log.WriteByte('\n')
			logMu.Unlock()
			if sent || !strings.Contains(line, "control plane listening") {
				continue
			}
			m := listenAddrPattern.FindStringSubmatch(line)
			if m == nil {
				continue
			}
			addrCh <- m[1]
			sent = true
		}
	}()
	t.Cleanup(func() {
		if cmd.Process != nil {
			_ = cmd.Process.Signal(os.Interrupt)
		}
		waitErr := make(chan error, 1)
		go func() { waitErr <- cmd.Wait() }()
		select {
		case err := <-waitErr:
			if err != nil {
				t.Errorf("operations process exit: %v", err)
			}
		case <-time.After(20 * time.Second):
			if cmd.Process != nil {
				_ = cmd.Process.Kill()
			}
			<-waitErr
			t.Error("operations process did not exit after interrupt")
		}
	})

	select {
	case addr := <-addrCh:
		return addr
	case <-time.After(10 * time.Second):
		logMu.Lock()
		text := log.String()
		logMu.Unlock()
		t.Fatalf("listener did not report its bound address\n%s", text)
	}
	return ""
}

var listenAddrPattern = regexp.MustCompile(`addr=(\S+)`)

func checkDocumentedEndpoints(t *testing.T, addr string) {
	t.Helper()
	client := &http.Client{Timeout: 5 * time.Second}
	base := "http://" + addr
	for _, tc := range []struct {
		path string
		body string
	}{
		{"/livez", "ok\n"},
		{"/readyz", "ready\n"},
	} {
		resp, err := client.Get(base + tc.path)
		if err != nil {
			t.Fatalf("GET %s: %v", tc.path, err)
		}
		body, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil {
			t.Fatalf("read %s: %v", tc.path, err)
		}
		if resp.StatusCode != http.StatusOK || string(body) != tc.body {
			t.Fatalf("GET %s = %d %q, want 200 %q", tc.path, resp.StatusCode, body, tc.body)
		}
	}
	resp, err := client.Get(base + "/api/v1/meta")
	if err != nil {
		t.Fatalf("GET /api/v1/meta: %v", err)
	}
	body, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	const want = "{\"service\":\"agent-control-panel\",\"api_version\":\"v1\"}\n"
	if resp.StatusCode != http.StatusOK || string(body) != want {
		t.Fatalf("GET /api/v1/meta = %d %q, want 200 %q", resp.StatusCode, body, want)
	}
}

func requireLoopbackFree(t *testing.T, addr string) {
	t.Helper()
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatalf("documented listen address %s is not available: %v", addr, err)
	}
	if err := ln.Close(); err != nil {
		t.Fatal(err)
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

func envWithout(key string) []string {
	prefix := key + "="
	out := make([]string, 0, len(os.Environ()))
	for _, entry := range os.Environ() {
		if strings.HasPrefix(entry, prefix) {
			continue
		}
		out = append(out, entry)
	}
	return out
}
