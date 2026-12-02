package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strconv"
	"testing"
	"time"

	"github.com/avaargsh/agent-control-panel/internal/postfault"
	"github.com/jackc/pgx/v5/pgxpool"
)

// dropCommitACK forwards the actual PostgreSQL protocol on a disposable
// loopback database. It suppresses a real backend CommandComplete COMMIT
// frame and closes both connections. No production proxy or behavior change.
func dropCommitACK(t *testing.T, upstream string) (string, <-chan struct{}) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	dropped := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		client, err := listener.Accept()
		if err != nil {
			return
		}
		defer client.Close()
		server, err := net.DialTimeout("tcp", upstream, 5*time.Second)
		if err != nil {
			return
		}
		defer server.Close()
		deadline := time.Now().Add(20 * time.Second)
		_ = client.SetDeadline(deadline)
		_ = server.SetDeadline(deadline)
		forwardDone := make(chan struct{})
		go func() {
			defer close(forwardDone)
			_, _ = io.Copy(server, client)
		}()
		defer func() {
			_ = server.Close()
			_ = client.Close()
			<-forwardDone
		}()
		// TLS is disabled in this disposable test only. Startup responses
		// and subsequent backend messages use type + 32-bit length.
		for {
			var header [5]byte
			if _, err := io.ReadFull(server, header[:]); err != nil {
				return
			}
			length := binary.BigEndian.Uint32(header[1:])
			if length < 4 || length > 16<<20 {
				return
			}
			body := make([]byte, int(length)-4)
			if _, err := io.ReadFull(server, body); err != nil {
				return
			}
			if header[0] == 'C' && bytes.Equal(body, []byte("COMMIT\x00")) {
				close(dropped)
				return
			}
			if _, err := io.Copy(client, bytes.NewReader(header[:])); err != nil {
				return
			}
			if _, err := io.Copy(client, bytes.NewReader(body)); err != nil {
				return
			}
		}
	}()
	t.Cleanup(func() {
		_ = listener.Close()
		select {
		case <-done:
		case <-time.After(22 * time.Second):
			t.Error("COMMIT ACK proxy did not stop")
		}
	})
	return listener.Addr().String(), dropped
}

func verifyLostCommitACK(t *testing.T, ctx context.Context, original *pgxpool.Config, database string,
	owner *postfault.HeadAcceptanceLedger, reader *postfault.HeadAcceptanceReader,
	binding postfault.HeadAcceptanceBinding, public ed25519.PublicKey, private ed25519.PrivateKey,
	keys map[string]ed25519.PublicKey, now time.Time) {
	t.Helper()
	// A separate original fault scope keeps earlier CAS/revocation tests
	// intact. Refuse to proxy an external database or TLS-enabled session.
	cfg := original.Copy()
	cfg.ConnConfig.Database = database
	host := cfg.ConnConfig.Host
	if ip := net.ParseIP(host); host != "localhost" && (ip == nil || !ip.IsLoopback()) {
		t.Fatal("ACK injection requires disposable loopback PostgreSQL")
	}
	if cfg.ConnConfig.TLSConfig != nil || len(cfg.ConnConfig.Fallbacks) != 0 {
		t.Fatal("ACK injection requires explicit disposable plaintext DSN")
	}
	upstream := net.JoinHostPort(host, strconv.Itoa(int(cfg.ConnConfig.Port)))
	address, dropped := dropCommitACK(t, upstream)
	cfg.ConnConfig.DialFunc = func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", address)
	}
	cfg.MaxConns = 1
	broken, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer broken.Close()
	faulty, err := postfault.NewHeadAcceptanceLedger(broken, public, keys)
	if err != nil {
		t.Fatal(err)
	}
	binding.FaultID = "lost-commit-ack-test"
	var empty postfault.HeadAcceptanceCheckpoint
	operation, err := postfault.NewHeadAcceptanceOperation("ack-loss-operation", binding, empty, postfault.Bundle{}, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	statement := headAcceptanceStatement{
		Schema: headAcceptanceSchema, Binding: binding, Revision: 1,
		AcceptedAt: now.Add(-time.Minute), ExpiresAt: now.Add(time.Minute),
		Operation: &operation,
	}
	raw := signAcceptedHead(t, statement, private)
	want, err := postfault.VerifyHeadAcceptance(raw, binding, public, keys, now)
	if err != nil {
		t.Fatal(err)
	}
	candidate, err := faulty.Append(ctx, binding, raw, empty, now)
	if !errors.Is(err, postfault.ErrHeadAcceptanceCommitUnknown) || candidate != want {
		t.Fatalf("actual lost COMMIT ACK must return unknown and candidate: %v", err)
	}
	select {
	case <-dropped:
	default:
		t.Fatal("no real PostgreSQL COMMIT completion was suppressed")
	}
	broken.Close()
	// Reconcile without using the return ticket, through the independent
	// Reader LOGIN and actual committed operation identity.
	recovered, checkpoint, err := reader.RecoverOperation(ctx, binding, operation, public, keys, now)
	if err != nil || checkpoint != want || !bytes.Equal(recovered, raw) {
		t.Fatalf("committed operation not recovered after ACK loss: %v", err)
	}
	statement.Revision = 2
	reused, err := postfault.NewHeadAcceptanceOperation(operation.ID, binding, checkpoint, postfault.Bundle{}, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	statement.Operation = &reused
	if _, err := owner.Append(ctx, binding, signAcceptedHead(t, statement, private), checkpoint, now); err == nil {
		t.Fatal("database allowed a used operation ID at the next revision")
	}
	if got, err := owner.Current(ctx, binding); err != nil || got != checkpoint {
		t.Fatalf("duplicate operation changed committed checkpoint: %v", err)
	}
	t.Log("ACP_G05_HEAD_REAL_COMMIT_ACK_LOSS_PASS: backend COMMIT suppressed, unknown result, exact independent operation recovery, duplicate insert denied")
}
