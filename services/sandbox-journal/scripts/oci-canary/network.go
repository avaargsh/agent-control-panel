package main

import (
	"errors"
	"net"
	"strconv"
	"syscall"
	"time"
)

// Only an explicit TCP refusal is accepted for this loopback-only fixture.
func connectionRefused(err error) bool {
	return errors.Is(err, syscall.ECONNREFUSED)
}

// Never contact a supplied hostname or external address.
func probeLoopbackRefused(port string) bool {
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 || strconv.Itoa(n) != port {
		return false
	}
	conn, err := net.DialTimeout("tcp4", net.JoinHostPort("127.0.0.1", port), time.Second)
	if err != nil {
		return connectionRefused(err)
	}
	_ = conn.Close()
	return false
}
