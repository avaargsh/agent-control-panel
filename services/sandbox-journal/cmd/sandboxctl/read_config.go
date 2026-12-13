package main

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
)

const maxReadDSNBytes = 16 * 1024

// loadReadDSN accepts exactly one operator-controlled credential source.
// File paths are trusted deployment configuration (including projected secret
// symlinks), not user input. Never include the path or credential in errors.
func loadReadDSN() (string, error) {
	dsn, path := os.Getenv("SANDBOX_JOURNAL_READ_DSN"), os.Getenv("SANDBOX_JOURNAL_READ_DSN_FILE")
	if path == "" {
		if dsn == "" {
			return "", errors.New("configure SANDBOX_JOURNAL_READ_DSN or SANDBOX_JOURNAL_READ_DSN_FILE (separate sandbox DB)")
		}
		return dsn, nil
	}
	if dsn != "" {
		return "", errors.New("configure only one sandbox read database credential source")
	}
	invalid := errors.New("invalid sandbox read database credential file")
	if !filepath.IsAbs(path) {
		return "", invalid
	}
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxReadDSNBytes {
		return "", invalid
	}
	f, err := os.Open(path)
	if err != nil {
		return "", invalid
	}
	defer f.Close()
	info, err = f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxReadDSNBytes {
		return "", invalid
	}
	data, err := io.ReadAll(io.LimitReader(f, maxReadDSNBytes+1))
	if err != nil || len(data) > maxReadDSNBytes {
		return "", invalid
	}
	// Secret writers commonly append one newline. Do not silently accept
	// multiple lines, NULs, or a second configuration.
	dsn = strings.TrimSuffix(strings.TrimSuffix(string(data), "\n"), "\r")
	if strings.TrimSpace(dsn) == "" || strings.ContainsAny(dsn, "\r\n\x00") {
		return "", invalid
	}
	return dsn, nil
}
