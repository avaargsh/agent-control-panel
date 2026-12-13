package main

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestDeniedCreateClassification(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
		want bool
	}{
		{"read-only", syscall.EROFS, true},
		{"permission", syscall.EACCES, true},
		{"operation-not-permitted", syscall.EPERM, true},
		{"missing-parent", syscall.ENOENT, false},
		{"existing-file", syscall.EEXIST, false},
		{"io-failure", syscall.EIO, false},
		{"unexpected-success", nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.err
			if err != nil {
				err = &os.PathError{Op: "open", Path: "/synthetic", Err: err}
			}
			if got := deniedCreateError(err); got != tc.want {
				t.Fatalf("deniedCreateError(%v) = %v, want %v", err, got, tc.want)
			}
		})
	}
}

func TestProbeDeniedCreateRejectsWritableAndMissingPaths(t *testing.T) {
	dir := t.TempDir()
	for _, path := range []string{filepath.Join(dir, "probe"), filepath.Join(dir, "missing", "probe")} {
		t.Run(fmt.Sprintf("path-%s", filepath.Base(filepath.Dir(path))), func(t *testing.T) {
			if probeDeniedCreate(path) {
				t.Fatal("unexpected denial acceptance")
			}
		})
	}
	if _, err := os.Stat(filepath.Join(dir, "probe")); !os.IsNotExist(err) {
		t.Fatalf("unexpected probe residue: %v", err)
	}
}
