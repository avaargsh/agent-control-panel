package main

import (
	"errors"
	"os"
	"syscall"
)

// Only explicit filesystem or permission denial counts as a negative probe.
func deniedCreateError(err error) bool {
	return errors.Is(err, syscall.EROFS) || errors.Is(err, syscall.EACCES) || errors.Is(err, syscall.EPERM)
}

// Probe only a new, fixed synthetic filename; never truncate existing data.
func probeDeniedCreate(path string) bool {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return deniedCreateError(err)
	}
	// A writable target is a failed isolation check, even if cleanup succeeds.
	_ = f.Close()
	_ = os.Remove(path)
	return false
}
