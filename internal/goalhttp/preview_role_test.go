package goalhttp

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Exercise the exact development ACL against a disposable schema. Neither
// the role nor the schema is reused by other tests or external services.
func previewGoalRoleDSN(t *testing.T, ctx context.Context, adminDSN, schema string) string {
	t.Helper()
	config, err := pgx.ParseConfig(adminDSN)
	if err != nil || config.Host != "127.0.0.1" || config.TLSConfig != nil {
		t.Fatal("restricted Goal preview role requires an isolated loopback PostgreSQL fixture")
	}
	parsed, err := url.Parse(adminDSN)
	if err != nil || parsed.Scheme != "postgres" || parsed.User == nil {
		t.Fatal("restricted Goal role requires a disposable PostgreSQL URL")
	}
	var nonce [16]byte
	var secret [32]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		t.Fatal("could not generate fixture role identity")
	}
	if _, err := rand.Read(secret[:]); err != nil {
		t.Fatal("could not generate fixture role credential")
	}
	role, password := fmt.Sprintf("acp_goal_%x", nonce), fmt.Sprintf("%x", secret)
	acl, err := filepath.Abs("../../deploy/dev/goal-db-role.sql")
	if err != nil {
		t.Fatal("could not resolve development ACL")
	}
	cmd := exec.CommandContext(ctx, "psql", "-XqAt", "-h", config.Host, "-p", strconv.Itoa(int(config.Port)),
		"-U", config.User, "-d", config.Database, "-v", "ON_ERROR_STOP=1",
		"-v", "goal_schema="+schema, "-v", "goal_role="+role, "-f", acl)
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "PGSSLMODE=disable",
		"PGPASSWORD=" + config.Password, "ACP_PREVIEW_DB_ROLE_PASSWORD=" + password}
	if err := cmd.Run(); err != nil {
		t.Fatal("could not provision disposable restricted Goal role")
	}
	t.Cleanup(func() {
		// Existing schema cleanup defers execute before t.Cleanup, releasing
		// policies and grants that depend on the role.
		cleanupCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		conn, err := pgx.Connect(cleanupCtx, adminDSN)
		if err != nil {
			t.Error("could not reconnect to disposable owner for role cleanup")
			return
		}
		defer conn.Close(cleanupCtx)
		if _, err := conn.Exec(cleanupCtx, "DROP ROLE "+pgx.Identifier{role}.Sanitize()); err != nil {
			t.Error("could not remove disposable Goal role")
		}
	})
	parsed.User = url.UserPassword(role, password)
	query := parsed.Query()
	query.Set("search_path", schema)
	parsed.RawQuery = query.Encode()
	return parsed.String()
}

func assertPreviewGoalRoleDenials(t *testing.T, ctx context.Context, pool, admin *pgxpool.Pool) {
	t.Helper()
	var roleOK bool
	if err := pool.QueryRow(ctx, `SELECT NOT rolsuper AND NOT rolcreaterole AND NOT rolcreatedb
		AND NOT rolbypassrls AND NOT rolreplication AND NOT rolinherit
		AND NOT EXISTS (SELECT 1 FROM pg_auth_members WHERE member = pg_roles.oid)
		AND NOT has_schema_privilege(current_user, current_schema(), 'CREATE')
		AND row_security_active('admission_memberships') AND row_security_active('run_intents')
		AND row_security_active('outbox_events')
		FROM pg_roles WHERE rolname=current_user`).Scan(&roleOK); err != nil || !roleOK {
		t.Fatal("Goal service did not use a restricted non-owner role")
	}
	for _, stmt := range []string{
		"UPDATE admission_memberships SET enabled=false WHERE enabled",
		"UPDATE admission_memberships SET role='VIEWER'",
		"DELETE FROM admission_tenants",
		"INSERT INTO admission_tenants VALUES ('unauthorized',true)",
		"CREATE TABLE unauthorized_table(id int)",
		"UPDATE run_intents SET version=version+1",
		"DELETE FROM run_intents",
		"SELECT * FROM outbox_events",
		"SELECT * FROM schema_migrations",
		"UPDATE goal_migration_receipt SET checksum=repeat('0',64)",
		"UPDATE outbox_events SET delivery_state='PUBLISHED'",
		`INSERT INTO run_intents SELECT (jsonb_populate_record(NULL::run_intents,
			to_jsonb(r)||jsonb_build_object('id',gen_random_uuid(),'idempotency_key','forged-preview',
				'status','MANUAL_REVIEW','manual_review_code','FORGED','version',2))).*
			FROM run_intents r`,
		`INSERT INTO outbox_events(event_id,producer,event_type,schema_version,tenant_id,
			aggregate_type,aggregate_id,aggregate_version,occurred_at,correlation_id,payload)
			SELECT gen_random_uuid(),'agent-control-panel','agent.run-intent.accepted',1,
			tenant_id,'run_intent',id::text,2,now(),'forged','{}'::jsonb FROM run_intents`,
	} {
		tx, err := pool.Begin(ctx)
		if err != nil {
			t.Fatal("restricted role transaction unavailable")
		}
		_, err = tx.Exec(ctx, stmt)
		_ = tx.Rollback(ctx)
		var pgErr *pgconn.PgError
		if !errors.As(err, &pgErr) || pgErr.Code != "42501" {
			t.Fatalf("restricted role did not deny %s (expected insufficient privilege)", strings.Fields(stmt)[0])
		}
	}
	// The service still needs the real row lock to serialize admission
	// with an administrator's concurrent revocation.
	locked, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal("restricted catalog lock transaction unavailable")
	}
	defer locked.Rollback(ctx)
	var enabled bool
	if err := locked.QueryRow(ctx, "SELECT enabled FROM admission_memberships WHERE enabled FOR SHARE LIMIT 1").Scan(&enabled); err != nil || !enabled {
		t.Fatal("restricted role could not hold the catalog row lock")
	}
	revoke, err := admin.Begin(ctx)
	if err != nil {
		t.Fatal("disposable administrator transaction unavailable")
	}
	defer revoke.Rollback(ctx)
	if _, err := revoke.Exec(ctx, "SET LOCAL lock_timeout='100ms'"); err != nil {
		t.Fatal("could not set bounded revocation lock timeout")
	}
	_, err = revoke.Exec(ctx, "UPDATE admission_memberships SET enabled=false WHERE enabled")
	var blocked *pgconn.PgError
	if !errors.As(err, &blocked) || blocked.Code != "55P03" {
		t.Fatal("catalog lock did not block concurrent administrator revocation")
	}
	t.Log("ACP_GOAL_RESTRICTED_DB_ROLE_PASS: Catalog mutation, DDL, Run transition and forged event rejected")
	t.Log("ACP_GOAL_RESTRICTED_CATALOG_LOCK_PASS: administrator revocation serialized by Goal row lock")
}
