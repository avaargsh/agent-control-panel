package authorityhttp

import (
	"bytes"
	"encoding/json"
)

// Pin the compact bytes of the two reviewed v0.1 candidate schemas. This
// permits insignificant whitespace changes, not schema or member-order drift.
const (
	dataHubCaptureInputSHA256  = "02625c915559bf2baa519eac89b9d8d8726ab5944f85c2bdc6115b7f29483248"
	dataHubCaptureOutputSHA256 = "b9c722a1a5025e5be4873e28ddaf910255d8095d7cb6a8a1ced54590e0a2574a"
)

// dataHubCaptureCandidateReference constructs an unpublished, review-only
// contract reference using the existing ACP digest convention. It is not a
// catalog observation, enrollment, approval, Permit, or dispatch grant.
// protected_write and guard_permit_once are proposed governance labels;
// actual publication and effect-specific approval remain separate gates.
func dataHubCaptureCandidateReference(input, output []byte) (CapabilityRef, error) {
	compact := func(raw []byte, expected string) ([]byte, bool) {
		if len(raw) == 0 || len(raw) > 16384 {
			return nil, false
		}
		var result bytes.Buffer
		if err := json.Compact(&result, raw); err != nil || sha256Hex(result.Bytes()) != expected {
			return nil, false
		}
		return result.Bytes(), true
	}
	in, ok := compact(input, dataHubCaptureInputSHA256)
	if !ok {
		return CapabilityRef{}, ErrPublicationDenied
	}
	out, ok := compact(output, dataHubCaptureOutputSHA256)
	if !ok {
		return CapabilityRef{}, ErrPublicationDenied
	}
	return capabilityReference(CapabilityContract{
		ID: "data.metadata.lineage.capture", Version: "0.1.0",
		InputSchema: in, OutputSchema: out,
		EffectClass: "protected_write", Idempotency: "guard_permit_once", TenantScoped: true,
	})
}
