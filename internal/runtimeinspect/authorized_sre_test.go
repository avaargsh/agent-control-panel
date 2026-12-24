package runtimeinspect

import (
	"strings"
	"testing"
)

func TestSREManifestTypedCanonicalInput(t *testing.T) {
	good := `{"tenant_id":"tenant-dev","project_id":"project-dev","agent_id":"agent-dev","release_id":"release-dev","session_id":"session-dev","idempotency_key":"sre-reference-1","input":{"objective":"sre_incident_triage","service":"api-payments","signal":"latency"}}`
	p, err := parseSREManifest([]byte(good))
	if err != nil {
		t.Fatal(err)
	}
	reorder := strings.Replace(good, `"objective":"sre_incident_triage","service":"api-payments","signal":"latency"`, `"signal":"latency","service":"api-payments","objective":"sre_incident_triage"`, 1)
	q, err := parseSREManifest([]byte(reorder))
	if err != nil || q.selector.RequestDigest != p.selector.RequestDigest || string(q.input) != string(p.input) {
		t.Fatal("canonical typed input changed on field order")
	}
	for _, raw := range []string{
		strings.Replace(good, `"signal":"latency"`, `"signal":"latency","signal":"errors"`, 1),
		strings.Replace(good, `"signal":"latency"`, `"signal":"free-text"`, 1),
		strings.Replace(good, "api-payments", "http://external.test", 1),
		strings.Replace(good, `"objective":"sre_incident_triage"`, `"objective":"arbitrary_tool"`, 1),
		strings.Replace(good, `"signal":"latency"`, `"signal":"latency","token":"secret"`, 1),
		good + ` {}`,
		strings.Repeat("a", MaxSREManifestBytes+1),
	} {
		if ValidateSREManifest([]byte(raw)) == nil {
			t.Fatal("invalid typed input permitted")
		}
	}
}
