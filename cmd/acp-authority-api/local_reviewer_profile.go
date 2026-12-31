// Explicit owner-side local maintenance cutover. Never run migrations as
// the grant writer or automatically from the read-only authority listener.
package main

import (
	"context"
	"encoding/json"
	"io"
	"strings"
	"time"

	runpg "github.com/avaargsh/agent-control-panel/internal/runintent/postgres"
	"github.com/jackc/pgx/v5/pgxpool"
)

type localReviewerProfileConfig struct {
	SchemaVersion   string                              `json:"schema_version"`
	DatabaseURLFile string                              `json:"database_url_file"`
	Schema          string                              `json:"schema"`
	Bindings        []runpg.ReviewerTenantPolicyBinding `json:"bindings"`
	WriterLogin     string                              `json:"writer_login"`
}
type localReviewerProfileReceipt struct {
	SchemaVersion      string `json:"schema_version"`
	Schema             string `json:"schema"`
	WriterLogin        string `json:"writer_login"`
	WriterOID          uint32 `json:"writer_oid"`
	CatalogFingerprint string `json:"catalog_fingerprint"`
	Version            int    `json:"migration_version"`
}

func runLocalReviewerProfile(ctx context.Context, path string, out io.Writer) error {
	if ctx == nil || out == nil || ctx.Err() != nil {
		return errLocalReviewerConfig
	}
	raw, err := readLocalReviewerFile(path, 1<<20)
	if err != nil {
		return err
	}
	var c localReviewerProfileConfig
	if !decodeLocalReviewerConfig(raw, &c) || c.SchemaVersion != "acp.local-reviewer-profile.v1" ||
		!reviewerMutationSchema.MatchString(c.Schema) || strings.HasPrefix(c.Schema, "pg_") || c.Schema == "information_schema" ||
		len(c.Bindings) == 0 || len(c.Bindings) > 64 || c.WriterLogin == "" {
		return errLocalReviewerConfig
	}
	var writerOID uint32
	for _, b := range c.Bindings {
		if b.Login == c.WriterLogin && b.Writer && !b.CatalogOnly {
			writerOID = b.RoleOID
		}
	}
	if writerOID == 0 {
		return errLocalReviewerConfig
	}
	dsn, err := localReviewerSecret(c.DatabaseURLFile)
	if err != nil {
		return err
	}
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil || cfg.ConnConfig.Host != "127.0.0.1" || cfg.ConnConfig.Port == 0 || cfg.ConnConfig.TLSConfig != nil ||
		len(cfg.ConnConfig.Fallbacks) != 0 || cfg.ConnConfig.User == "" || cfg.ConnConfig.User == c.WriterLogin ||
		!localReviewerDatabaseAllowed(cfg.ConnConfig.Database, cfg.ConnConfig.User, true) {
		return errLocalReviewerConfig
	}
	cfg.ConnConfig.RuntimeParams = map[string]string{"search_path": c.Schema, "default_transaction_read_only": "off"}
	cfg.MaxConns = 1
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return errLocalReviewerDenied
	}
	defer pool.Close()
	if cfg.ConnConfig.Database == "acp_dev" {
		var restricted bool
		if e := pool.QueryRow(ctx, `SELECT NOT (rolsuper OR rolcreaterole OR rolcreatedb OR rolbypassrls) FROM pg_roles WHERE rolname=session_user`).Scan(&restricted); e != nil || !restricted {
			return errLocalReviewerDenied
		}
	}
	// The schema and base ledger must already belong to the configured local
	// owner. Do not create a blank database or self-attest a writer.
	var owner bool
	var version int
	if err = pool.QueryRow(ctx, `SELECT EXISTS(
	 SELECT 1 FROM pg_catalog.pg_namespace n JOIN pg_catalog.pg_class c ON c.relnamespace=n.oid
	 WHERE n.nspname=$1 AND (n.nspowner=(SELECT oid FROM pg_catalog.pg_roles WHERE rolname=session_user)
	 OR (pg_catalog.pg_get_userbyid(n.nspowner)='pg_database_owner' AND EXISTS(SELECT 1 FROM pg_catalog.pg_database d WHERE d.datname=current_database() AND pg_catalog.pg_get_userbyid(d.datdba)=session_user)))
	 AND current_user=session_user AND c.relname='schema_migrations' AND pg_catalog.pg_get_userbyid(c.relowner)=session_user
	 )`, c.Schema).Scan(&owner); err != nil || !owner {
		return errLocalReviewerDenied
	}
	// DAS v21 is an explicitly independent migration: ordinary startup
	// installs it before the optional reviewer 17–20 owner cutover.
	// Exclude only that reviewed version when finding the reviewer prefix.
	// Every migration call below still validates the entire ledger (including
	// v21 checksum, gaps and schema); unknown future versions remain denied.
	if err = pool.QueryRow(ctx, "SELECT coalesce(max(version) FILTER (WHERE version<>21),0) FROM schema_migrations").Scan(&version); err != nil || version < 16 || version > 20 {
		return errLocalReviewerDenied
	}
	// Reuse the explicit, versioned migration functions and their catalog
	// attestation; each step is atomic and safely rerunnable on interruption.
	for version < 20 {
		switch version {
		case 16:
			err = runpg.MigrateWithReviewerTenantPolicies(ctx, pool, c.Schema, c.Bindings)
		case 17:
			err = runpg.MigrateWithReviewerCatalogLocks(ctx, pool, c.Schema, c.Bindings)
		case 18:
			err = runpg.MigrateWithReviewerAuditLedger(ctx, pool, c.Schema, c.Bindings)
		case 19:
			err = runpg.MigrateWithReviewerAuditWriter(ctx, pool, c.Schema, c.Bindings)
		}
		if err != nil {
			return errLocalReviewerDenied
		}
		version++
	}
	// Full owner-led attestation, not merely the caller-supplied version.
	if err = runpg.MigrateWithReviewerAuditWriter(ctx, pool, c.Schema, c.Bindings); err != nil {
		return errLocalReviewerDenied
	}
	pin, err := reviewerAuditRuntimeFingerprint(ctx, pool, c.Schema)
	if err != nil {
		return errLocalReviewerDenied
	}
	return json.NewEncoder(out).Encode(localReviewerProfileReceipt{
		SchemaVersion: "acp.local-reviewer-profile-receipt.v1", Schema: c.Schema, WriterLogin: c.WriterLogin, WriterOID: writerOID, CatalogFingerprint: pin, Version: 20,
	})
}
