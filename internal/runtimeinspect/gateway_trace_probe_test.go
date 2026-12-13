package runtimeinspect

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The integration harness derives a diagnostic trace ID from the same
// persisted Run returned by authenticated Runtime Inspect and replay.
// This is not a routine Runtime transport, a credential, or Run authority.
func probeGatewayTraceForRecoveredRun(t *testing.T, ctx context.Context, persisted, inspected, replayed string) {
	t.Helper()
	if !canonicalUUID.MatchString(persisted) || persisted != inspected || persisted != replayed {
		t.Fatal("Gateway trace probe requires the exact recovered Runtime Run")
	}
	digest := sha256.Sum256([]byte("acp-gateway-trace-probe/v1\x00" + persisted))
	traceID := hex.EncodeToString(digest[:16])
	gateway, llama, weights := os.Getenv("ACP_GATEWAY_BIN"), os.Getenv("ACP_LLAMA_SERVER_BIN"), os.Getenv("ACP_GGUF_WEIGHTS")
	if !filepath.IsAbs(gateway) || !filepath.IsAbs(llama) || !filepath.IsAbs(weights) {
		t.Fatal("Gateway trace probe requires absolute paths to local binaries and GGUF weights")
	}
	probe := exec.CommandContext(ctx, "python3", "../../experiments/agentgateway-standalone/model_mcp_smoke.py",
		"--gateway", gateway, "--llama-server", llama, "--weights", weights, "--trace-id", traceID)
	// Do not forward ACP/Runtime database DSNs, bearer tokens, or TLS keys.
	probe.Env = []string{
		"PATH=" + os.Getenv("PATH"),
		"PYTHONPATH=" + os.Getenv("ACP_GATEWAY_PYTHONPATH"),
		"LANG=C.UTF-8",
	}
	output, err := probe.CombinedOutput()
	if err != nil {
		t.Fatalf("real Gateway trace probe failed: %v\n%s", err, output)
	}
	if !strings.Contains(string(output), "Verified exported trace_id="+traceID+"\n") {
		t.Fatal("OTLP export did not attest the trace for the recovered Run")
	}
	t.Logf("Recovered Runtime Run %s correlated to exported model and MCP trace %s.", persisted, traceID)
}
