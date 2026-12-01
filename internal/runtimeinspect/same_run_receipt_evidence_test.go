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
func verifySameRunReceiptEvidence(output []byte, digest string, tokens int, synthetic bool) error {
	if !regexp.MustCompile(`^[0-9a-f]{64}$`).MatchString(digest) || tokens < 1 || tokens > 24 {
		return fmt.Errorf("invalid persisted model receipt")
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
	good := committed + observed
	digest := fmt.Sprintf("%x", sha256.Sum256([]byte("Hello!")))
	for _, tc := range []struct {
		name, output, digest string
		tokens               int
		synthetic, wantOK    bool
	}{
		{"real", good, digest, 19, false, true},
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
			err := verifySameRunReceiptEvidence([]byte(tc.output), tc.digest, tc.tokens, tc.synthetic)
			if (err == nil) != tc.wantOK {
				t.Fatalf("error = %v, want success %t", err, tc.wantOK)
			}
		})
	}
}
