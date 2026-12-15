package s3blob

import (
	"fmt"
	"net/http"
)

// A denied GET is inconclusive: S3 hides missing keys from principals without
// ListBucket. Only a successful conditional creation and a fresh verified read
// complete this test-only proof of a previously absent current key.
func probeFreshCopyDestination(readStatus int, create func() int, verify func() error) error {
	if readStatus != http.StatusNotFound && readStatus != http.StatusForbidden {
		return fmt.Errorf("unexpected GET after denied COPY: HTTP %d", readStatus)
	}
	if status := create(); status != http.StatusOK {
		return fmt.Errorf("conditional first PUT after denied COPY: HTTP %d, want 200", status)
	}
	if err := verify(); err != nil {
		return fmt.Errorf("independent byte verification after conditional creation: %w", err)
	}
	return nil
}
