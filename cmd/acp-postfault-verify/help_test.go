package main

import (
	"strings"
	"testing"
)

func TestStandaloneHelpIsNotVerification(t *testing.T) {
	for _, arg := range []string{"--help", "-h"} {
		t.Run(arg, func(t *testing.T) {
			err := run([]string{arg})
			if err == nil {
				t.Fatal("help unexpectedly returned a verification success")
			}
			for _, field := range []string{
				"Usage of acp-postfault-verify",
				"-bundle",
				"-expected",
				"-head-acceptance",
				"-head-reader-config",
				"-trust-dir",
				"-agentd-evidence-endpoint",
				"-agentd-client-cert",
				"-agentd-client-key",
				"-agentd-server-ca",
				"-agentd-server-name",
			} {
				if !strings.Contains(err.Error(), field) {
					t.Errorf("expected help to include %q: %v", field, err)
				}
			}
		})
	}
}

func TestNonStandaloneHelpFailsClosed(t *testing.T) {
	for _, args := range [][]string{
		{"--help", "extra"},
		{"-bundle", "foo", "--help"},
	} {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			if err := run(args); err == nil {
				t.Fatalf("non-standalone help unexpectedly returned a verification success: %v", args)
			}
		})
	}
}
