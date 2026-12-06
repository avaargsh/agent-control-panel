package postgres

import (
	"context"
	"fmt"
	"strings"

	"github.com/avaargsh/agent-control-panel/migrations"
	"github.com/jackc/pgx/v5"
)

func ensureReviewerRevocationMigration(ctx context.Context, tx pgx.Tx, applied bool, source []byte, checksum string) error {
	sql := strings.TrimSpace(string(source))
	parts := strings.Split(sql, "$reviewer$")
	if len(parts) != 3 || !strings.HasPrefix(sql, "BEGIN;") || !strings.HasSuffix(sql, "COMMIT;") {
		return ErrSchemaDrift
	}
	if !applied {
		var clean bool
		if err := tx.QueryRow(ctx, `
			SELECT to_regprocedure('guard_reviewer_grant_mutation()') IS NULL
			  AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_trigger
				WHERE tgrelid=to_regclass('admission_reviewer_grants') AND NOT tgisinternal)
			  AND NOT EXISTS (SELECT 1 FROM admission_reviewer_grants
				WHERE NOT isfinite(expires_at) OR (revoked_at IS NOT NULL AND NOT isfinite(revoked_at)))
		`).Scan(&clean); err != nil || !clean {
			return fmt.Errorf("%w: preexisting reviewer mutation authority: %v", ErrSchemaDrift, err)
		}
		sql = strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(sql, "BEGIN;"), "COMMIT;"))
		if _, err := tx.Exec(ctx, sql, pgx.QueryExecModeSimpleProtocol); err != nil {
			return fmt.Errorf("apply reviewer revocation v16: %w", err)
		}
		if _, err := tx.Exec(ctx, "INSERT INTO schema_migrations(version,name,checksum) VALUES($1,$2,$3)",
			reviewerRevocationMigrationVersion, reviewerRevocationMigrationName, checksum); err != nil {
			return fmt.Errorf("record reviewer revocation v16: %w", err)
		}
	}
	return verifyReviewerTerminalAuthority(ctx, tx, pgx.Identifier{"admission_reviewer_grants"}.Sanitize(), parts[1])
}

// VerifyReviewerTerminalAuthority verifies the embedded v16 source and
// trigger semantics on an explicitly schema-bound serving transaction.
// It performs no DDL and does not require an owner or temporary tables.
func VerifyReviewerTerminalAuthority(ctx context.Context, tx pgx.Tx, schema string) error {
	if ctx == nil || tx == nil || !reviewerPolicyName.MatchString(schema) || strings.HasPrefix(schema, "pg_") || schema == "information_schema" {
		return ErrSchemaDrift
	}
	source, err := migrations.FS.ReadFile(reviewerRevocationMigrationName)
	if err != nil {
		return err
	}
	parts := strings.Split(strings.TrimSpace(string(source)), "$reviewer$")
	if len(parts) != 3 {
		return ErrSchemaDrift
	}
	return verifyReviewerTerminalAuthority(ctx, tx, pgx.Identifier{schema, "admission_reviewer_grants"}.Sanitize(), parts[1])
}

func verifyReviewerTerminalAuthority(ctx context.Context, tx pgx.Tx, relation, body string) error {
	var safe bool
	if err := tx.QueryRow(ctx, `
		WITH relation AS (
			SELECT oid, relowner, relnamespace FROM pg_catalog.pg_class
			WHERE oid=pg_catalog.to_regclass($2) AND relkind='r' AND relpersistence='p'
		), fn AS (
			SELECT p.oid FROM pg_catalog.pg_proc p
			JOIN relation r ON p.pronamespace=r.relnamespace AND p.proowner=r.relowner
			JOIN pg_catalog.pg_language l ON l.oid=p.prolang
			WHERE p.proname='guard_reviewer_grant_mutation' AND p.pronargs=0
			  AND p.prorettype='pg_catalog.trigger'::regtype AND l.lanname='plpgsql'
			  AND NOT p.prosecdef AND p.provolatile='v' AND p.prokind='f'
			  AND p.proconfig=ARRAY['search_path=pg_catalog'] AND p.prosrc=$1
			  AND NOT EXISTS (
				SELECT 1 FROM pg_catalog.aclexplode(coalesce(p.proacl,pg_catalog.acldefault('f',p.proowner))) a
				WHERE a.grantee<>p.proowner
			  )
		), expected(name,kind) AS (
			VALUES ('reviewer_grant_row_guard',31), ('reviewer_grant_truncate_guard',34)
		)
		SELECT (SELECT count(*) FROM fn)=1
		  AND (SELECT count(*) FROM pg_catalog.pg_trigger t JOIN relation r ON r.oid=t.tgrelid WHERE NOT t.tgisinternal)=2
		  AND (SELECT count(*) FROM expected e
			JOIN pg_catalog.pg_trigger t ON t.tgname=e.name AND t.tgtype=e.kind
			JOIN relation r ON r.oid=t.tgrelid
			JOIN fn f ON f.oid=t.tgfoid
			WHERE NOT t.tgisinternal AND t.tgenabled='A' AND t.tgnargs=0
			  AND t.tgqual IS NULL AND t.tgconstraint=0 AND NOT t.tgdeferrable
			  AND NOT t.tginitdeferred AND t.tgoldtable IS NULL AND t.tgnewtable IS NULL)=2
	`, body, relation).Scan(&safe); err != nil || !safe {
		return fmt.Errorf("%w: reviewer revocation catalog drift: %v", ErrSchemaDrift, err)
	}
	return nil
}
