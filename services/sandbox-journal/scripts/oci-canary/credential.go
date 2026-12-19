package main

import (
	"errors"
	"os"
	"syscall"
)

// Inspect only the name of the synthetic owner fixture, never its value.
func syntheticOwnerEnvAbsent() bool {
	_, present := os.LookupEnv("ACP_OCI_SYNTHETIC_OWNER_TOKEN")
	return !present
}

func privateReadDenied(err error) bool {
	return errors.Is(err, syscall.ENOENT) || errors.Is(err, syscall.EACCES) || errors.Is(err, syscall.EPERM)
}

// Opening is the probe. Do not read or report even synthetic fixture bytes.
func probePrivateReadDenied(path string) bool {
	f, err := os.Open(path)
	if err != nil {
		return privateReadDenied(err)
	}
	_ = f.Close()
	return false
}
