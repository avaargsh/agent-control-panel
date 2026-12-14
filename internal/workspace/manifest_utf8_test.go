package workspace

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func TestCanonicalManifestRejectsInvalidUTF8Path(t *testing.T) {
	for _, tc := range []struct{ name, path string }{
		{"invalid_byte_ff", "reports/\xff.txt"},
		{"invalid_byte_fe", "reports/\xfe.txt"},
		{"truncated_sequence", "reports/\xe4\xb8.txt"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := Asset{Path: tc.path, Digest: "sha256:" + strings.Repeat("a", 64), SizeBytes: 0}
			wire, digest, err := CanonicalManifest([]Asset{a})
			if !errors.Is(err, ErrInvalidManifest) || wire != nil || digest != "" {
				t.Fatalf("invalid UTF-8 path produced manifest: %q %q %v", wire, digest, err)
			}
		})
	}
}

func TestCanonicalManifestPreservesValidUnicodePath(t *testing.T) {
	a := Asset{Path: "reports/\u62a5\u544a-\ufffd.txt", Digest: "sha256:" + strings.Repeat("a", 64), SizeBytes: 0}
	wire, digest, err := CanonicalManifest([]Asset{a})
	var decoded []Asset
	if err != nil || digest == "" || json.Unmarshal(wire, &decoded) != nil || len(decoded) != 1 || decoded[0] != a {
		t.Fatalf("valid Unicode path did not round-trip: %q %v", wire, err)
	}
}
