// Command acp-authority-api serves the bounded internal execution authority.
// The migration job owns DDL; this executable must use a dedicated read-only
// data-access role and never receives OAuth access tokens or agent credentials.
// The explicit local reviewer-grant subcommand is a separate one-shot process.
package main

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/avaargsh/agent-control-panel/internal/authorityhttp"
	runpg "github.com/avaargsh/agent-control-panel/internal/runintent/postgres"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

type config struct {
	dsn, cert, key, ca, peer, tenant, address  string
	releaseDirectory, publicationKey           string
	guardPeer, guardAddress                    string
	localBoundReview                           bool
	reviewerDSN, reviewerSchema, reviewerLogin string
	localExecutorRegistryFile                  string
}

func readConfig(getenv func(string) string) (config, error) {
	c := config{
		dsn: getenv("ACP_AUTHORITY_DATABASE_URL"), cert: getenv("ACP_AUTHORITY_TLS_CERT"),
		key: getenv("ACP_AUTHORITY_TLS_KEY"), ca: getenv("ACP_AUTHORITY_CLIENT_CA"),
		peer: getenv("ACP_AUTHORITY_PEER_SPIFFE_ID"), tenant: getenv("ACP_AUTHORITY_TENANT"),
		address:          getenv("ACP_AUTHORITY_LISTEN_ADDR"),
		releaseDirectory: getenv("ACP_AUTHORITY_RELEASE_DIRECTORY"), publicationKey: getenv("ACP_AUTHORITY_PUBLICATION_KEY"),
		guardPeer:                 getenv("ACP_AUTHORITY_GUARD_PEER_SPIFFE_ID"),
		guardAddress:              getenv("ACP_AUTHORITY_GUARD_LISTEN_ADDR"),
		reviewerDSN:               getenv("ACP_REVIEWER_DATABASE_URL"),
		reviewerSchema:            getenv("ACP_REVIEWER_SCHEMA"),
		reviewerLogin:             getenv("ACP_REVIEWER_LOGIN"),
		localExecutorRegistryFile: getenv("ACP_LOCAL_EXECUTOR_REGISTRY_FILE"),
	}
	if c.dsn == "" || c.cert == "" || c.key == "" || c.ca == "" || c.peer == "" || c.tenant == "" {
		return config{}, errors.New("database, mTLS trust and tenant configuration required")
	}
	if (c.releaseDirectory == "") != (c.publicationKey == "") {
		return config{}, errors.New("publication requires both release artifacts and signing key")
	}
	if c.address == "" {
		c.address = "127.0.0.1:8444"
	}
	if (c.guardPeer == "") != (c.guardAddress == "") ||
		c.guardPeer != "" && (c.publicationKey == "" ||
			c.guardAddress == c.address || c.guardPeer == c.peer) {
		return config{}, errors.New("Guard requires a distinct mTLS workload listener and current release publication")
	}
	switch getenv("ACP_AUTHORITY_LOCAL_BOUND_REVIEW_CANDIDATE") {
	case "":
	case "1":
		// The candidate review projection is explicitly limited to the
		// disposable Golden Path, not the default/deployed listener.
		c.localBoundReview = true
		if !localBoundReviewConfig(c) {
			return config{}, errors.New("bound review candidate requires isolated numeric-loopback development reader and distinct Guard listener")
		}
	default:
		return config{}, errors.New("invalid local bound review candidate setting")
	}
	reviewerConfigured := c.reviewerDSN != "" || c.reviewerSchema != "" || c.reviewerLogin != ""
	if reviewerConfigured && (c.reviewerDSN == "" || c.reviewerSchema == "" || c.reviewerLogin == "" || c.guardPeer == "" || c.guardAddress == "") {
		return config{}, errors.New("reviewer permission requires a separate database LOGIN and the dedicated Guard mTLS listener")
	}
	if c.reviewerDSN != "" && (!reviewerMutationSchema.MatchString(c.reviewerSchema) || strings.HasPrefix(c.reviewerSchema, "pg_") || c.reviewerSchema == "information_schema") {
		return config{}, errors.New("invalid reviewer database schema")
	}
	return c, nil
}

func localBoundReviewConfig(c config) bool {
	loopback := func(addr string) bool {
		host, port, err := net.SplitHostPort(addr)
		n, parseErr := strconv.Atoi(port)
		return err == nil && host == "127.0.0.1" && parseErr == nil && n > 0 && n <= 65535 && strconv.Itoa(n) == port
	}
	if c.guardPeer == "" || c.guardAddress == "" || c.guardPeer == c.peer || c.guardAddress == c.address ||
		c.publicationKey == "" || c.releaseDirectory == "" || !loopback(c.address) || !loopback(c.guardAddress) {
		return false
	}
	db, err := pgxpool.ParseConfig(c.dsn)
	return err == nil && db.ConnConfig.Host == "127.0.0.1" && db.ConnConfig.TLSConfig == nil &&
		len(db.ConnConfig.Fallbacks) == 0 && (db.ConnConfig.Database == "acp_dev" || strings.HasPrefix(db.ConnConfig.Database, "acp_golden_bound")) &&
		strings.HasPrefix(db.ConnConfig.User, "acp_authority_")
}

func serve(ctx context.Context, c config) error {
	if (c.localBoundReview || c.localExecutorRegistryFile != "") && (!c.localBoundReview || !localBoundReviewConfig(c)) {
		return errors.New("bound review candidate configuration rejected")
	}
	certificate, err := tls.LoadX509KeyPair(c.cert, c.key)
	if err != nil {
		return errors.New("authority server key pair unavailable")
	}
	pem, err := os.ReadFile(c.ca)
	if err != nil {
		return errors.New("authority client CA unavailable")
	}
	cas := x509.NewCertPool()
	if !cas.AppendCertsFromPEM(pem) {
		return errors.New("invalid authority client CA")
	}
	cfg, err := pgxpool.ParseConfig(c.dsn)
	if err != nil {
		return errors.New("invalid authority database configuration")
	}
	// Defense in depth; production must also enforce DB role restrictions.
	cfg.ConnConfig.RuntimeParams["default_transaction_read_only"] = "on"
	cfg.MaxConns = 8
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return errors.New("authority database unavailable")
	}
	defer pool.Close()
	var reviewerPool *pgxpool.Pool
	if c.reviewerDSN != "" {
		reviewerCfg, err := pgxpool.ParseConfig(c.reviewerDSN)
		if err != nil || reviewerCfg.ConnConfig.User == "" || reviewerCfg.ConnConfig.User != c.reviewerLogin || reviewerCfg.ConnConfig.User == cfg.ConnConfig.User {
			return errors.New("reviewer database must use its separately pinned LOGIN")
		}
		reviewerCfg.ConnConfig.RuntimeParams["default_transaction_read_only"] = "on"
		reviewerCfg.ConnConfig.RuntimeParams["search_path"] = c.reviewerSchema
		reviewerCfg.MaxConns = 4
		reviewerPool, err = pgxpool.NewWithConfig(ctx, reviewerCfg)
		if err != nil {
			return errors.New("reviewer authority database unavailable")
		}
		defer reviewerPool.Close()
		reviewerPing, cancelReviewer := context.WithTimeout(ctx, 5*time.Second)
		err = reviewerPool.Ping(reviewerPing)
		cancelReviewer()
		if err != nil || verifyReviewerDatabaseRole(ctx, reviewerPool, c.reviewerSchema, c.reviewerLogin) != nil {
			return errors.New("reviewer authority database role rejected")
		}
	}
	pingCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	err = pool.Ping(pingCtx)
	cancel()
	if err != nil {
		return errors.New("authority database unavailable")
	}
	// Fail closed before startup and every authenticated read, including
	// both Guard-only catalog observation endpoints.
	if err := verifyAuthorityDatabaseRole(ctx, pool); err != nil {
		return err
	}
	readGuard := func(requestCtx context.Context) error {
		return verifyAuthorityDatabaseRole(requestCtx, pool)
	}
	repo := runpg.New(pool)
	var handler http.Handler
	var guardHandler http.Handler
	if c.publicationKey != "" {
		file, err := os.Open(c.publicationKey)
		if err != nil {
			return errors.New("publication signing key unavailable")
		}
		seed, err := io.ReadAll(io.LimitReader(file, ed25519.SeedSize+1))
		_ = file.Close()
		if err != nil || len(seed) != ed25519.SeedSize {
			return errors.New("invalid publication signing seed")
		}
		privateKey := ed25519.NewKeyFromSeed(seed)
		clear(seed)
		publisher, err := authorityhttp.NewPublisher(c.releaseDirectory, privateKey)
		clear(privateKey)
		if err != nil {
			return err
		}
		defer publisher.Close()
		handler, err = authorityhttp.NewGuardedPublicationHandler(repo, publisher, c.peer, c.tenant, readGuard)
		if err != nil {
			return err
		}
		if c.guardPeer != "" {
			readOnlyGuard, err := authorityhttp.NewGuardCapabilityHandler(repo, publisher, c.guardPeer, c.tenant)
			if err != nil {
				return err
			}
			protectedGuard, err := authorityhttp.NewGuardProtectedWorkspaceHandler(repo, publisher, c.guardPeer, c.tenant)
			if err != nil {
				return err
			}
			// Two independent, mutually exclusive read-only observation
			// protocols share the already isolated Guard-only mTLS listener.
			// Neither handler exposes or issues a protected-action Permit.
			mux := http.NewServeMux()
			mux.Handle(authorityhttp.GuardCapabilityPath, readOnlyGuard)
			mux.Handle(authorityhttp.GuardProtectedWorkspacePath, protectedGuard)
			if c.localBoundReview {
				review, err := authorityhttp.NewGuardReviewCapabilityCandidateHandler(repo, publisher, c.guardPeer, c.tenant)
				if err != nil {
					return err
				}
				bound, err := authorityhttp.NewGuardBoundReviewCapabilityCandidateHandler(repo, publisher, c.guardPeer, c.tenant)
				if err != nil {
					return err
				}
				mux.Handle(authorityhttp.GuardReviewCapabilityPath, review)
				mux.Handle(authorityhttp.GuardBoundReviewCapabilityPath, bound)
				if c.localExecutorRegistryFile != "" {
					loader := func() (authorityhttp.LocalExecutorRegistrySnapshot, error) {
						var snapshot authorityhttp.LocalExecutorRegistrySnapshot
						raw, err := readLocalReviewerFile(c.localExecutorRegistryFile, 1<<20)
						if err != nil || !decodeLocalReviewerConfig(raw, &snapshot) {
							return snapshot, errLocalReviewerConfig
						}
						return snapshot, nil
					}
					registry, err := authorityhttp.NewLocalExecutorCredentialHandler(loader, c.guardPeer, c.tenant)
					if err != nil {
						return errors.New("local executor credential registry rejected")
					}
					mux.Handle(authorityhttp.LocalExecutorCredentialPath, registry)
				}
			}
			if reviewerPool != nil {
				reviewerReader, err := authorityhttp.NewPostgresReviewerReader(reviewerPool, c.reviewerSchema,
					func(requestCtx context.Context, tx pgx.Tx) error {
						return verifyReviewerRoleOnConnection(requestCtx, tx, c.reviewerSchema, c.reviewerLogin)
					})
				if err != nil {
					return errors.New("reviewer permission reader unavailable")
				}
				reviewerPermission, err := authorityhttp.NewGuardReviewerPermissionHandler(
					reviewerReader, c.guardPeer, c.tenant,
					func(requestCtx context.Context) error {
						return verifyReviewerDatabaseRole(requestCtx, reviewerPool, c.reviewerSchema, c.reviewerLogin)
					},
				)
				if err != nil {
					return errors.New("reviewer permission handler unavailable")
				}
				mux.Handle(authorityhttp.GuardReviewerPermissionPath, reviewerPermission)
			}
			guardHandler = requireAuthorityReadRole(mux, readGuard)
		}
	} else {
		handler, err = authorityhttp.NewGuardedHandler(repo, c.peer, c.tenant, readGuard)
		if err != nil {
			return err
		}
	}
	// Two distinct TLS listeners, with separate exact client SPIFFE peers:
	// a Decision/Runtime publication listener and an optional Guard-only
	// read-only capability listener. No forwarded user identity is trusted.
	newServer := func(addr string, h http.Handler) *http.Server {
		return &http.Server{
			Addr: addr, Handler: h,
			TLSConfig: &tls.Config{
				MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert,
				ClientCAs: cas, Certificates: []tls.Certificate{certificate},
			},
			ReadHeaderTimeout: 3 * time.Second, ReadTimeout: 5 * time.Second,
			WriteTimeout: 5 * time.Second, IdleTimeout: 15 * time.Second, MaxHeaderBytes: 8192,
		}
	}
	servers := []*http.Server{newServer(c.address, handler)}
	if guardHandler != nil {
		servers = append(servers, newServer(c.guardAddress, guardHandler))
	}
	errs := make(chan error, len(servers))
	for _, server := range servers {
		go func(s *http.Server) { errs <- s.ListenAndServeTLS("", "") }(server)
	}
	shutdown := func() error {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		for _, s := range servers {
			if err := s.Shutdown(ctx); err != nil {
				_ = s.Close()
				return err
			}
		}
		return nil
	}
	select {
	case err := <-errs:
		_ = shutdown()
		return err
	case <-ctx.Done():
		if err := shutdown(); err != nil {
			return err
		}
		for range servers {
			if err := <-errs; err != nil && !errors.Is(err, http.ErrServerClosed) {
				return err
			}
		}
		return nil
	}
}

// requireAuthorityReadRole prevents a new Guard route from bypassing
// the already-required fresh dedicated PostgreSQL reader-role check.
func requireAuthorityReadRole(next http.Handler, check func(context.Context) error) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if next == nil || check == nil || check(r.Context()) != nil {
			w.Header().Set("Cache-Control", "no-store")
			http.Error(w, "authority database role unavailable", http.StatusServiceUnavailable)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer cancel()
	if len(os.Args) > 1 {
		if len(os.Args) != 3 {
			log.Fatal("unknown ACP authority operator option")
		}
		var err error
		switch os.Args[1] {
		case "--local-reviewer-grant-config":
			err = runLocalReviewerGrant(ctx, os.Args[2], os.Stdout)
		case "--local-reviewer-profile-config":
			err = runLocalReviewerProfile(ctx, os.Args[2], os.Stdout)
		default:
			log.Fatal("unknown ACP authority operator option")
		}
		if err != nil {
			log.Fatal(err)
		}
		return
	}
	c, err := readConfig(os.Getenv)
	if err != nil {
		log.Fatal(err)
	}
	if err := serve(ctx, c); err != nil {
		log.Fatal("ACP authority service stopped")
	}
}
