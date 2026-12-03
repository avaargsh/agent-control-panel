package authorityhttp

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func dataHubSchemaFixture(t *testing.T, kind string) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "contracts", "datahub", "v0.1", "lineage-capture."+kind+".schema.json"))
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestDataHubProtectedCandidateContract(t *testing.T) {
	input, output := dataHubSchemaFixture(t, "input"), dataHubSchemaFixture(t, "output")
	got, err := dataHubCaptureCandidateReference(input, output)
	if err != nil {
		t.Fatal(err)
	}
	if got.ID != "data.metadata.lineage.capture" || got.Version != "0.1.0" || got.EffectClass != "protected_write" || got.Idempotency != "guard_permit_once" || !got.TenantScoped {
		t.Fatalf("unexpected candidate: %+v", got)
	}
	var in, out bytes.Buffer
	if err := json.Compact(&in, input); err != nil {
		t.Fatal(err)
	}
	if err := json.Compact(&out, output); err != nil {
		t.Fatal(err)
	}
	compact, err := dataHubCaptureCandidateReference(in.Bytes(), out.Bytes())
	if err != nil || compact != got {
		t.Fatalf("format changed candidate reference: %+v %v", compact, err)
	}
	if got.InputSchemaRef != "sha256:"+sha256Hex(in.Bytes()) || got.OutputSchemaRef != "sha256:"+sha256Hex(out.Bytes()) {
		t.Fatal("incorrect schema references")
	}
	if got.ContractSHA256 == sha256Hex(in.Bytes()) || got.ContractSHA256 == sha256Hex(out.Bytes()) {
		t.Fatal("schema hash substituted for full contract digest")
	}
}

func TestDataHubProtectedCandidateRejectsSchemaDrift(t *testing.T) {
	input, output := dataHubSchemaFixture(t, "input"), dataHubSchemaFixture(t, "output")
	for _, tc := range []struct {
		name    string
		in, out []byte
	}{
		{"weakened input", bytes.Replace(input, []byte(`"additionalProperties": false`), []byte(`"additionalProperties": true`), 1), output},
		{"weakened output", input, bytes.Replace(output, []byte(`"additionalProperties": false`), []byte(`"additionalProperties": true`), 1)},
		{"duplicate key", bytes.Replace(input, []byte(`"type": "object"`), []byte(`"type": "object", "type": "object"`), 1), output},
		{"swapped schemas", output, input},
		{"trailing value", append(bytes.Clone(input), []byte(`{}`)...), output},
		{"empty", nil, output},
		{"oversize", bytes.Repeat([]byte(" "), 16385), output},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := dataHubCaptureCandidateReference(tc.in, tc.out)
			if !errors.Is(err, ErrPublicationDenied) || got != (CapabilityRef{}) {
				t.Fatalf("schema drift accepted: %+v %v", got, err)
			}
		})
	}
}
