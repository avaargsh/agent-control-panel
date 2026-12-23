package runtimeinspect

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"encoding/pem"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	runpg "github.com/avaargsh/agent-control-panel/internal/runintent/postgres"
	"github.com/jackc/pgx/v5"
)

// Isolated fixture only: provision an exact read-only role on the Runtime
// database. No production credentials, role or permission are modified.
func provisionRuntimeAuthorityReader(t *testing.T, dsn, kind, relations string) (string, string) {
	t.Helper()
	ctx := context.Background()
	admin, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal("Runtime isolated authority provisioning failed")
	}
	t.Cleanup(func() { _ = admin.Close(context.Background()) })
	var random [16]byte
	if _, err := rand.Read(random[:]); err != nil {
		t.Fatal(err)
	}
	password := hex.EncodeToString(random[:])
	role := "runtime_" + kind + "_read_" + password[:16]
	quoted := pgx.Identifier{role}.Sanitize()
	if _, err := admin.Exec(ctx, "CREATE ROLE "+quoted+" LOGIN PASSWORD '"+password+"'"); err != nil {
		t.Fatal("Runtime isolated LOGIN provisioning failed")
	}
	t.Cleanup(func() {
		if _, err := admin.Exec(context.Background(), "DROP OWNED BY "+quoted); err != nil {
			t.Error("Runtime authority role grant cleanup failed")
		}
		if _, err := admin.Exec(context.Background(), "DROP ROLE "+quoted); err != nil {
			t.Error("Runtime authority LOGIN cleanup failed")
		}
	})
	for _, grant := range []string{"GRANT USAGE ON SCHEMA public TO " + quoted, "GRANT SELECT ON " + relations + " TO " + quoted} {
		if _, err := admin.Exec(ctx, grant); err != nil {
			t.Fatal("Runtime isolated LOGIN grant failed")
		}
	}
	u, err := url.Parse(dsn)
	if err != nil || u.Host == "" {
		t.Fatal("isolated Runtime PostgreSQL URL required")
	}
	u.User = url.UserPassword(role, password)
	readConn, err := pgx.Connect(ctx, u.String())
	if err != nil {
		t.Fatal("Runtime isolated read-only LOGIN unavailable")
	}
	if _, err := readConn.Exec(ctx, "UPDATE runs SET updated_at=clock_timestamp() WHERE false"); err == nil {
		_ = readConn.Close(ctx)
		t.Fatal("Runtime authority read-only role obtained write permission")
	}
	_ = readConn.Close(ctx)
	return u.String(), quoted
}

func startRuntimeReadAuthority(t *testing.T, dir, binary, kind, prefix, readDSN, clientCA, peer, tenant string, cert tls.Certificate) string {
	t.Helper()
	if binary == "" {
		t.Fatal("missing independent Runtime authority executable")
	}
	certFile, keyFile := filepath.Join(dir, "runtime-"+kind+".pem"), filepath.Join(dir, "runtime-"+kind+".key")
	writeProcessCertificate(t, certFile, keyFile, cert)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := listener.Addr().String()
	_ = listener.Close()
	proc := exec.Command(binary)
	proc.Env = append(goldenPathChildEnvironment(), prefix+"_DATABASE_URL="+readDSN, prefix+"_TLS_CERT="+certFile, prefix+"_TLS_KEY="+keyFile, prefix+"_CLIENT_CA="+clientCA, prefix+"_TENANT="+tenant, prefix+"_PEER_SPIFFE_ID="+peer, prefix+"_LISTEN_ADDR="+addr)
	logFile, err := os.CreateTemp(dir, "runtime-"+kind+"-start-*.log")
	if err != nil {
		t.Fatal(err)
	}
	proc.Stdout, proc.Stderr = logFile, logFile
	if err := proc.Start(); err != nil {
		_ = logFile.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = proc.Process.Kill(); _ = proc.Wait(); _ = logFile.Close() })
	deadline := time.Now().Add(10 * time.Second)
	for {
		conn, e := net.DialTimeout("tcp", addr, 250*time.Millisecond)
		if e == nil {
			_ = conn.Close()
			break
		}
		if time.Now().After(deadline) {
			b, _ := os.ReadFile(logFile.Name())
			t.Fatalf("Runtime %s authority did not listen with restricted role: %s", kind, b)
		}
		time.Sleep(100 * time.Millisecond)
	}
	return "https://" + addr
}

// Runtime v24 Decision requires current attempt, not just the historical row.
func startLiveRuntimeDecisionAuthority(t *testing.T, dsn, dir, clientCA string, ref runpg.ExecutionAuthorityRef) (string, []byte) {
	t.Helper()
	relations := "runs,runtime_run_principal_snapshots,runtime_run_attempts,runtime_current_attempts,runtime_decision_turns,runtime_decision_checkpoints,runtime_circuit_breakers"
	// The independently pinned protected-workspace historical fixture is
	// still Runtime v12, before current_attempts existed. This is only its
	// test role; if pointed at current Runtime its strict startup will fail.
	if os.Getenv("ACP_LIVE_GUARD_PROTECTED") == "1" {
		relations = "runs,runtime_run_principal_snapshots,runtime_run_attempts,runtime_decision_turns,runtime_decision_checkpoints,runtime_circuit_breakers"
	}
	reader, _ := provisionRuntimeAuthorityReader(t, dsn, "decision", relations)
	_, cert, _ := testSPIFFECertificatesFor(t, "spiffe://example.org/runtime-decision", "spiffe://example.org/unused-client")
	origin := startRuntimeReadAuthority(t, dir, os.Getenv("ACP_RUNTIME_DECISION_AUTHORITY_BIN"), "decision", "RUNTIME_DECISION", reader, clientCA, "spiffe://example.org/decision", ref.TenantID, cert)
	return origin, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[1]})
}

// The fourth independent Guard source uses its own constrained LOGIN,
// listener and mTLS credential. The test controller alone owns its ACL.
func startLiveRuntimeGuardExecutionAuthority(t *testing.T, dsn, dir, tenant string) ([]string, string) {
	t.Helper()
	reader, quotedRole := provisionRuntimeAuthorityReader(t, dsn, "guard_execution", "runs,runtime_run_principal_snapshots,runtime_run_attempts,runtime_current_attempts,runtime_decision_turns,runtime_circuit_breakers")
	const peer = "spiffe://example.org/ns/runtime/sa/guard-execution-authority"
	const guard = "spiffe://example.org/ns/guard/sa/engageguard"
	_, server, client := testSPIFFECertificatesFor(t, peer, guard)
	caFile := filepath.Join(dir, "guard-execution-roots.pem")
	if err := os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate[1]}), 0600); err != nil {
		t.Fatal(err)
	}
	certFile, keyFile := filepath.Join(dir, "guard-execution-client.pem"), filepath.Join(dir, "guard-execution-client.key")
	writeProcessCertificate(t, certFile, keyFile, client)
	origin := startRuntimeReadAuthority(t, dir, os.Getenv("ACP_RUNTIME_GUARD_AUTHORITY_BIN"), "guard-execution", "RUNTIME_GUARD_AUTHORITY", reader, caFile, guard, tenant, server)
	return []string{"DECISION_LIVE_GUARD_COMPOSED_EXECUTION_ORIGIN=" + origin, "DECISION_LIVE_GUARD_COMPOSED_EXECUTION_PEER=" + peer, "DECISION_LIVE_GUARD_COMPOSED_EXECUTION_ROOTS=" + caFile, "DECISION_LIVE_GUARD_COMPOSED_EXECUTION_CERT=" + certFile, "DECISION_LIVE_GUARD_COMPOSED_EXECUTION_KEY=" + keyFile}, quotedRole
}
