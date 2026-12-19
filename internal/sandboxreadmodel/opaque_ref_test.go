package sandboxreadmodel

import (
	"strings"
	"testing"
)

func TestOpaqueRefUTF8Boundary(t *testing.T) {
	for _, tc := range []struct {
		name string
		ref  string
		want bool
	}{
		{"canonical ASCII", "sandbox-uid-1", true},
		{"valid Unicode", "sandbox-设备", true},
		{"valid replacement character", "sandbox-\uFFFD", true},
		{"128 bytes", strings.Repeat("a", 128), true},
		{"129 bytes", strings.Repeat("a", 129), false},
		{"empty", "", false},
		{"space", "sandbox uid", false},
		{"control", "sandbox\x00uid", false},
		{"invalid byte", "sandbox-\xff", false},
		{"truncated sequence", "sandbox-\xe2\x82", false},
		{"overlong encoding", "sandbox-\xc0\xaf", false},
		{"encoded surrogate", "sandbox-\xed\xa0\x80", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := validOpaqueRef(tc.ref); got != tc.want {
				t.Fatalf("validOpaqueRef(%q) = %t, want %t", tc.ref, got, tc.want)
			}
		})
	}
}
