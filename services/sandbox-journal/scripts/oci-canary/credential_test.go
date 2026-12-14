package main

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestSyntheticOwnerEnvAbsent(t *testing.T) {
	t.Setenv("ACP_OCI_SYNTHETIC_OWNER_TOKEN", "synthetic-only")
	if syntheticOwnerEnvAbsent() {
		t.Fatal("present synthetic owner environment accepted")
	}
	if err := os.Setenv("ACP_OCI_SYNTHETIC_OWNER_TOKEN", ""); err != nil {
		t.Fatal(err)
	}
	if syntheticOwnerEnvAbsent() {
		t.Fatal("empty but present synthetic owner environment accepted")
	}
	if err := os.Unsetenv("ACP_OCI_SYNTHETIC_OWNER_TOKEN"); err != nil {
		t.Fatal(err)
	}
	if !syntheticOwnerEnvAbsent() {
		t.Fatal("absent synthetic owner environment rejected")
	}
}

func TestSyntheticPrivateReadDenial(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
		want bool
	}{
		{"absent", syscall.ENOENT, true},
		{"permission", syscall.EACCES, true},
		{"operation-not-permitted", syscall.EPERM, true},
		{"io-failure", syscall.EIO, false},
		{"invalid-path", syscall.ENOTDIR, false},
		{"success", nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.err
			if err != nil {
				err = &os.PathError{Op: "open", Path: "/synthetic", Err: err}
			}
			if got := privateReadDenied(err); got != tc.want {
				t.Fatalf("denial classification = %t, want %t", got, tc.want)
			}
		})
	}
}

func TestSyntheticPrivateOpenProbe(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "owner-fixture")
	if err := os.WriteFile(path, []byte("synthetic-only"), 0600); err != nil {
		t.Fatal(err)
	}
	if probePrivateReadDenied(path) {
		t.Fatal("readable synthetic fixture accepted as isolated")
	}
	if !probePrivateReadDenied(filepath.Join(dir, "absent")) {
		t.Fatal("absent synthetic fixture rejected")
	}
}
