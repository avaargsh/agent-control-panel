package runtimeinspect

import (
	"crypto/sha256"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// Verify the disposable Worker readback against the independently queried
// receipt. This is evidence of observation only, never a business outcome.
func verifySameRunReceiptEvidence(output []byte, runID, digest string, tokens int, synthetic bool) error {
	if !regexp.MustCompile(`^[0-9a-f]{64}$`).MatchString(digest) || tokens < 1 || tokens > 24 {
		return fmt.Errorf("invalid persisted model receipt")
	}
	if !regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`).MatchString(runID) {
		return fmt.Errorf("invalid expected Runtime Run identity")
	}
	bindings := regexp.MustCompile(`(?m)^[ \t]*(?:[A-Za-z0-9_]+_test\.go:[0-9]+: )?RUNTIME_MODEL_RECEIPT_BOUND:([^\r\n]*)\r?$`).FindAllSubmatch(output, -1)
	if len(bindings) != 1 || strings.TrimSpace(string(bindings[0][1])) != "run_id="+runID+" output_sha256="+digest {
		return fmt.Errorf("missing, conflicting or mismatched same-Run model receipt binding")
	}
	observations := regexp.MustCompile(`(?m)^[ \t]*(?:[A-Za-z0-9_]+_test\.go:[0-9]+: )?RUNTIME_MODEL_OBSERVATION_RECOVERY_PASS: ([A-Z_]+)[ \t]*$`).FindAllSubmatch(output, -1)
	if len(observations) != 1 || string(observations[0][1]) != "RECORDED" {
		return fmt.Errorf("missing or conflicting Runtime observation")
	}
	counts := regexp.MustCompile(`(?m)^[ \t]*(?:[A-Za-z0-9_]+_test\.go:[0-9]+: )?Replacement Worker reused one durable v20 model receipt \(([1-9][0-9]?) generated tokens\); business Run remains QUEUED\.[ \t]*$`).FindAllSubmatch(output, -1)
	if len(counts) != 1 {
		return fmt.Errorf("missing or conflicting Worker receipt evidence")
	}
	got, err := strconv.Atoi(string(counts[0][1]))
	if err != nil || got != tokens {
		return fmt.Errorf("Worker and PostgreSQL token counts differ")
	}
	if synthetic && (tokens != 3 || digest != fmt.Sprintf("%x", sha256.Sum256([]byte("Hello!")))) {
		return fmt.Errorf("synthetic model receipt differs from fixed output")
	}
	return nil
}

func TestSameRunReceiptEvidence(t *testing.T) {
	const committed = "    coding_worker_model_integration_test.go:224: Replacement Worker reused one durable v20 model receipt (19 generated tokens); business Run remains QUEUED.\n"
	const observed = "    coding_worker_model_integration_test.go:309: RUNTIME_MODEL_OBSERVATION_RECOVERY_PASS: RECORDED\n"
	digest := fmt.Sprintf("%x", sha256.Sum256([]byte("Hello!")))
	const runID = "a1275acb-0955-4a31-83ab-69cb51bc2187"
	const otherRun = "fafdcf3e-8539-450f-9f45-003301bc72a3"
	attested := fmt.Sprintf("    coding_worker_model_integration_test.go:356: RUNTIME_MODEL_RECEIPT_BOUND: run_id=%s output_sha256=%s\n", runID, digest)
	good := committed + observed + attested
	for _, tc := range []struct {
		name, output, digest string
		tokens               int
		synthetic, wantOK    bool
	}{
		{"real", good, digest, 19, false, true},
		{"missing binding", committed + observed, digest, 19, false, false},
		{"different same-count run", strings.Replace(good, runID, otherRun, 1), digest, 19, false, false},
		{"different same-count output", good, strings.Repeat("b", 64), 19, false, false},
		{"duplicate binding", good + attested, digest, 19, false, false},
		{"malformed second binding", good + "RUNTIME_MODEL_RECEIPT_BOUND: malformed\n", digest, 19, false, false},
		{"synthetic", strings.Replace(good, "(19 ", "(3 ", 1), digest, 3, true, true},
		{"missing observation", committed, digest, 19, false, false},
		{"wrong observation", committed + strings.Replace(observed, "RECORDED", "UNKNOWN", 1), digest, 19, false, false},
		{"conflicting observation", good + strings.Replace(observed, "RECORDED", "UNKNOWN", 1), digest, 19, false, false},
		{"duplicate receipt", good + committed, digest, 19, false, false},
		{"token mismatch", good, digest, 18, false, false},
		{"invalid digest", good, "not-a-digest", 19, false, false},
		{"synthetic digest mismatch", strings.Replace(good, "(19 ", "(3 ", 1), strings.Repeat("a", 64), 3, true, false},
		{"out of bounds", strings.Replace(good, "(19 ", "(25 ", 1), digest, 25, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := verifySameRunReceiptEvidence([]byte(tc.output), runID, tc.digest, tc.tokens, tc.synthetic)
			if (err == nil) != tc.wantOK {
				t.Fatalf("error = %v, want success %t", err, tc.wantOK)
			}
		})
	}
}
