package main

import (
	"net"
	"os"
	"strconv"
	"syscall"
	"testing"
)

func TestLoopbackRefusalClassification(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
		want bool
	}{
		{"refused", syscall.ECONNREFUSED, true},
		{"timeout", syscall.ETIMEDOUT, false},
		{"unreachable", syscall.ENETUNREACH, false},
		{"permission", syscall.EACCES, false},
		{"success", nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.err
			if err != nil {
				err = &net.OpError{Op: "dial", Net: "tcp4", Err: &os.SyscallError{Syscall: "connect", Err: err}}
			}
			if got := connectionRefused(err); got != tc.want {
				t.Fatalf("classification = %t, want %t", got, tc.want)
			}
		})
	}
}

func TestLoopbackProbeRejectsInvalidPort(t *testing.T) {
	for _, port := range []string{"", "0", "65536", "-1", "01", "+80", "localhost:80"} {
		if probeLoopbackRefused(port) {
			t.Fatalf("invalid port accepted: %q", port)
		}
	}
}

func TestLoopbackProbeRejectsReachableListener(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	port := strconv.Itoa(listener.Addr().(*net.TCPAddr).Port)
	if probeLoopbackRefused(port) {
		t.Fatal("reachable listener accepted as isolated")
	}
}
