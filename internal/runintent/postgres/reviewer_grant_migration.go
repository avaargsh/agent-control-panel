package postgres

import (
	"context"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5"
)

// ensureReviewerGrantMigration is additive only. It seeds no reviewer grant
// and installs no service role or grant writer. The earlier catalog verifier
// has already compiled the expected v11 membership table in pg_temp.
func ensureReviewerGrantMigration(ctx context.Context, tx pgx.Tx, applied bool, source []byte, checksum string) error {
	sql := strings.TrimSpace(string(source))
	if !strings.HasPrefix(sql, "BEGIN;") || !strings.HasSuffix(sql, "COMMIT;") {
		return ErrSchemaDrift
	}
	sql = strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(sql, "BEGIN;"), "COMMIT;"))
	if !applied {
		var exists bool
		if err := tx.QueryRow(ctx, "SELECT to_regclass('admission_reviewer_grants') IS NOT NULL").Scan(&exists); err != nil {
			return err
		}
		if exists {
			return ErrSchemaDrift
		}
		if _, err := tx.Exec(ctx, sql, pgx.QueryExecModeSimpleProtocol); err != nil {
			return fmt.Errorf("apply reviewer grants v15: %w", err)
		}
		if _, err := tx.Exec(ctx, "INSERT INTO schema_migrations(version,name,checksum) VALUES($1,$2,$3)",
			reviewerGrantMigrationVersion, reviewerGrantMigrationName, checksum); err != nil {
			return fmt.Errorf("record reviewer grants v15: %w", err)
		}
	}
	expected := strings.ReplaceAll(sql, "admission_reviewer_grants", "acp_expected_admission_reviewer_grants")
	expected = strings.ReplaceAll(expected, "REFERENCES admission_memberships", "REFERENCES pg_temp.acp_expected_admission_memberships")
	expected = strings.ReplaceAll(expected, "CREATE TABLE ", "CREATE TEMP TABLE ")
	expected = strings.ReplaceAll(expected, "\n);", "\n) ON COMMIT DROP;")
	if _, err := tx.Exec(ctx, expected, pgx.QueryExecModeSimpleProtocol); err != nil {
		return fmt.Errorf("compile expected reviewer grants v15: %w", err)
	}
	if err := verifyAdmissionRelation(ctx, tx, "admission_reviewer_grants", "pg_temp.acp_expected_admission_reviewer_grants"); err != nil {
		return err
	}
	var safe bool
	if err := tx.QueryRow(ctx, `
		SELECT EXISTS (
			SELECT 1 FROM pg_catalog.pg_class c
			JOIN pg_catalog.pg_class m ON m.oid=pg_catalog.to_regclass('schema_migrations')
			WHERE c.oid=pg_catalog.to_regclass('admission_reviewer_grants')
			  AND c.relowner=m.relowner AND c.relnamespace=m.relnamespace
			  AND NOT c.relrowsecurity AND NOT c.relforcerowsecurity
			  AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_trigger t WHERE t.tgrelid=c.oid AND NOT t.tgisinternal)
			  AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_rewrite r WHERE r.ev_class=c.oid)
		)
	`).Scan(&safe); err != nil || !safe {
		return fmt.Errorf("%w: reviewer grant relation ownership or behavior: %v", ErrSchemaDrift, err)
	}
	return nil
}
