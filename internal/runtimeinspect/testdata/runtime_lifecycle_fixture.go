// Copied into the exact Runtime checkout by the non-production CI job.
// This is a loopback-only, read-only fixture, not an installable service.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"log"
	"net"
	"net/http"
	"os"
	"time"

	"github.com/avaargsh/agent-runtime/internal/acphttp"
	"github.com/avaargsh/agent-runtime/internal/store/postgres"
	"github.com/jackc/pgx/v5/pgxpool"
)

func main() {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	if os.Getenv("ACP_LIFECYCLE_FIXTURE") != "1" {
		log.Fatal("explicit CI fixture opt-in required")
	}
	cfg, err := pgxpool.ParseConfig(os.Getenv("RUNTIME_DATABASE_URL"))
	if err != nil || cfg.ConnConfig.Host != "127.0.0.1" || cfg.ConnConfig.Database != "runtime_recovery" {
		log.Fatal("disposable local database required")
	}
	cfg.ConnConfig.RuntimeParams["default_transaction_read_only"] = "on"
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		log.Fatal("fixture database unavailable")
	}
	defer pool.Close()
	if err := pool.Ping(ctx); err != nil {
		log.Fatal("fixture database unavailable")
	}
	handler, err := acphttp.NewRunLifecycleInspectionHandler(postgres.New(pool), "spiffe://example.org/acp", os.Getenv("RUNTIME_LIFECYCLE_TENANT"))
	if err != nil {
		log.Fatal("invalid lifecycle fixture configuration")
	}
	cert, err := tls.LoadX509KeyPair(os.Getenv("RUNTIME_TLS_CERT"), os.Getenv("RUNTIME_TLS_KEY"))
	if err != nil {
		log.Fatal("invalid fixture key pair")
	}
	pem, err := os.ReadFile(os.Getenv("RUNTIME_CLIENT_CA"))
	roots := x509.NewCertPool()
	if err != nil || !roots.AppendCertsFromPEM(pem) {
		log.Fatal("invalid fixture trust roots")
	}
	addr := os.Getenv("RUNTIME_ACP_LISTEN_ADDR")
	host, _, err := net.SplitHostPort(addr)
	if err != nil || host != "127.0.0.1" {
		log.Fatal("loopback fixture listener required")
	}
	server := &http.Server{
		Addr: addr, Handler: handler,
		TLSConfig: &tls.Config{
			MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert,
			ClientCAs: roots, Certificates: []tls.Certificate{cert},
		},
		ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second,
		WriteTimeout: 10 * time.Second, IdleTimeout: 10 * time.Second,
	}
	go func() {
		<-ctx.Done()
		_ = server.Close()
	}()
	if err := server.ListenAndServeTLS("", ""); err != nil && err != http.ErrServerClosed {
		log.Fatal("lifecycle fixture listener failed")
	}
}
