//go:build linux

package agentdsourcee2e

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/avaargsh/agent-control-panel/internal/postfault"
)

// newInstalledCLI exercises the actual installed command, not an imported
// CLI helper. All credentials are disposable, independently provisioned
// test inputs. Never print subprocess output or credential bytes on failure.
func newInstalledCLI(t *testing.T, binding postfault.HeadAcceptanceBinding, bundle postfault.Bundle,
	keys map[string]ed25519.PublicKey, acceptor ed25519.PublicKey, endpoint string, credentials *tls.Config,
	role, password string, sourceReads *atomic.Int64) func([]byte, bool, bool, bool) {
	t.Helper()
	binary := os.Getenv("G05_INSTALLED_CLI")
	dbCA := os.Getenv("G05_ACCEPTANCE_CA")
	if !filepath.IsAbs(binary) || !filepath.IsAbs(dbCA) {
		t.Fatal("requires installed CLI and independent acceptance TLS CA")
	}
	info, err := os.Stat(binary)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0100 == 0 {
		t.Fatal("installed CLI unavailable")
	}
	root := t.TempDir()
	trust := filepath.Join(root, "trust")
	if err := os.Mkdir(trust, 0700); err != nil {
		t.Fatal(err)
	}
	write := func(path string, raw []byte) string {
		t.Helper()
		if err := os.WriteFile(path, raw, 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	writeJSON := func(path string, v any) string {
		t.Helper()
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return write(path, raw)
	}
	for role, key := range keys {
		write(filepath.Join(trust, role+".pub"), []byte(hex.EncodeToString(key)))
	}
	write(filepath.Join(trust, "head-acceptor.pub"), []byte(hex.EncodeToString(acceptor)))
	bundleFile := writeJSON(filepath.Join(root, "bundle.json"), bundle)
	bindingFile := writeJSON(filepath.Join(root, "expected.json"), binding)
	acceptanceFile := filepath.Join(root, "acceptance.json")
	if credentials.ServerName != "127.0.0.1" {
		t.Fatal("installed CLI fixture lacks the explicit issued server IP identity")
	}
	cert := credentials.Certificates[0]
	if len(cert.Certificate) != 2 {
		t.Fatal("expected independent AgentD leaf and CA")
	}
	clientPEM := append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]}),
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[1]})...)
	clientCert := write(filepath.Join(root, "client.pem"), clientPEM)
	pkcs8, err := x509.MarshalPKCS8PrivateKey(cert.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	clientKey := write(filepath.Join(root, "client.key"), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8}))
	agentdCA := write(filepath.Join(root, "agentd-ca.pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[1]}))
	config := func(name, ca string) string {
		t.Helper()
		return writeJSON(filepath.Join(root, name), map[string]any{
			"schema": "acp.g05-head-reader-config/v1", "host": "127.0.0.1", "port": 5433,
			"database": "g05_acceptance", "user": role, "password": password, "server_ca": ca,
		})
	}
	correctConfig := config("reader.json", dbCA)
	foreignConfig := config("foreign-reader.json", agentdCA)
	return func(raw []byte, success, configured, foreignCA bool) {
		t.Helper()
		write(acceptanceFile, raw)
		args := []string{
			"--bundle", bundleFile, "--expected", bindingFile,
			"--head-acceptance", acceptanceFile, "--trust-dir", trust,
			"--agentd-evidence-endpoint", endpoint,
			"--agentd-client-cert", clientCert, "--agentd-client-key", clientKey,
			"--agentd-server-ca", agentdCA, "--agentd-server-name", credentials.ServerName,
		}
		if configured {
			path := correctConfig
			if foreignCA {
				path = foreignConfig
			}
			args = append(args, "--head-reader-config", path)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		before := sourceReads.Load()
		cmd := exec.CommandContext(ctx, binary, args...)
		cmd.Dir = root
		cmd.Env = []string{"PATH=/usr/bin:/bin", "HOME=" + root, "LANG=C"}
		out, err := cmd.CombinedOutput()
		if ctx.Err() != nil || strings.Contains(string(out), password) {
			t.Fatal("installed CLI timed out or leaked credentials")
		}
		if success {
			if err != nil || !strings.Contains(string(out), "POSTFAULT RECOVERY VERIFIED:") || sourceReads.Load() != before+1 {
				t.Fatalf("installed CLI positive proof failed (exit=%v, source requests=%d, stage=%s)", err, sourceReads.Load()-before, installedCLIFailureStage(out))
			}
		} else if err == nil || !strings.Contains(string(out), "POSTFAULT RECOVERY BLOCKED:") ||
			strings.Contains(string(out), "POSTFAULT RECOVERY VERIFIED:") || sourceReads.Load() != before {
			t.Fatal("installed CLI accepted invalid evidence or contacted source")
		}
	}
}

// Never print arbitrary subprocess output. Report only constant diagnostic
// categories recognized from the CLI's redacted error contract.
func installedCLIFailureStage(out []byte) string {
	switch {
	case bytesContainsCLIError(out, "independent Head reader configuration or connection unavailable"):
		return "independent-reader-config-or-connection"
	case bytesContainsCLIError(out, "independent signed AgentD Head acceptance unavailable or untrusted"):
		return "signed-acceptance-or-current-checkpoint"
	case bytesContainsCLIError(out, "per-tenant AgentD mTLS client configuration unavailable"):
		return "agentd-client-tls-config"
	case bytesContainsCLIError(out, "untrusted AgentD evidence endpoint"):
		return "agentd-endpoint"
	case bytesContainsCLIError(out, "postfault recovery proof unavailable or invalid"):
		return "source-or-bundle-proof"
	default:
		return "unclassified-redacted"
	}
}

func bytesContainsCLIError(out []byte, reason string) bool {
	return strings.Contains(string(out), "POSTFAULT RECOVERY BLOCKED: "+reason)
}
