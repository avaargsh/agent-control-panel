package s3blob

import (
	"errors"
	"net/http"
	"testing"
)

func TestFreshCopyDestinationProbe(t *testing.T) {
	for _, tc := range []struct {
		name                     string
		readStatus, createStatus int
		verifyErr                error
		wantCreate, wantVerify   bool
		wantError                bool
	}{
		{"no-list-permission", http.StatusForbidden, http.StatusOK, nil, true, true, false},
		{"not-found", http.StatusNotFound, http.StatusOK, nil, true, true, false},
		{"unexpected-object", http.StatusOK, http.StatusOK, nil, false, false, true},
		{"provider-unavailable", http.StatusServiceUnavailable, http.StatusOK, nil, false, false, true},
		{"conditional-collision", http.StatusForbidden, http.StatusPreconditionFailed, nil, true, false, true},
		{"conditional-denial", http.StatusForbidden, http.StatusForbidden, nil, true, false, true},
		{"byte-verification-failure", http.StatusNotFound, http.StatusOK, errors.New("wrong bytes"), true, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			created, verified := false, false
			err := probeFreshCopyDestination(tc.readStatus, func() int {
				created = true
				return tc.createStatus
			}, func() error {
				verified = true
				return tc.verifyErr
			})
			if (err != nil) != tc.wantError || created != tc.wantCreate || verified != tc.wantVerify {
				t.Fatalf("err=%v created=%v verified=%v", err, created, verified)
			}
		})
	}
}
