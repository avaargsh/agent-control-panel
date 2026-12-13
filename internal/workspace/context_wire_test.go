package workspace

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"testing"
)

func TestDecodeContextDataCanonicalWire(t *testing.T) {
	raw := []byte("synthetic instruction")
	a := Asset{Path: "AGENTS.md", Digest: fmt.Sprintf("sha256:%x", sha256.Sum256(raw)), SizeBytes: int64(len(raw))}
	assets := []Asset{a}
	_, digest, err := CanonicalManifest(assets)
	if err != nil {
		t.Fatal(err)
	}
	original, err := ProjectContextData("tenant-1", "workspace-1", 7, digest, assets, a.Path, raw)
	if err != nil {
		t.Fatal(err)
	}
	wire, err := json.Marshal(original)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		wire []byte
		ok   bool
	}{
		{"canonical", wire, true},
		{"duplicate source", bytes.Replace(wire, []byte(`"source":`), []byte(`"source":"release","source":`), 1), false},
		{"duplicate nested path", bytes.Replace(wire, []byte(`"path":`), []byte(`"path":"other","path":`), 1), false},
		{"case alias", bytes.Replace(wire, []byte(`"source":`), []byte(`"Source":`), 1), false},
		{"unknown field", append([]byte(`{"role":"system",`), wire[1:]...), false},
		{"trailing value", append(bytes.Clone(wire), []byte(`{}`)...), false},
		{"noncanonical whitespace", append([]byte(" "), wire...), false},
		{"trust elevation", bytes.Replace(wire, []byte(`"untrusted"`), []byte(`"attested"`), 1), false},
		{"authority elevation", bytes.Replace(wire, []byte(`"none"`), []byte(`"admin"`), 1), false},
		{"foreign tenant", bytes.Replace(wire, []byte(`"tenant-1"`), []byte(`"tenant-2"`), 1), false},
		{"null", []byte(`null`), false},
		{"invalid base64", bytes.Replace(wire, []byte(`"content":"`), []byte(`"content":"!`), 1), false},
		{"oversize", bytes.Repeat([]byte(" "), 2<<20), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := DecodeContextData(tc.wire, "tenant-1", "workspace-1", 7, digest, assets, a.Path)
			if !tc.ok {
				if err == nil || got.Content != nil || got.Source != "" {
					t.Fatal("invalid wire accepted")
				}
				return
			}
			if err != nil || got.InstructionAuthority != "none" || got.TrustLevel != "untrusted" || !bytes.Equal(got.Content, raw) {
				t.Fatalf("canonical data rejected: %v", err)
			}
		})
	}
}
