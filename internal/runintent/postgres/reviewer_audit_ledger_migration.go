package postgres

import (
	"context"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5"
)

// ensureReviewerAuditLedger installs a schema-only, owner-only ledger.
// No serving role may read or append until a later qualified activation.
func ensureReviewerAuditLedger(ctx context.Context, tx pgx.Tx, applied, requested bool, source []byte, checksum string, writerApplied bool) error {
	if !applied {
		var clean bool
		if err := tx.QueryRow(ctx, "SELECT pg_catalog.to_regclass('reviewer_grant_audit') IS NULL AND pg_catalog.to_regprocedure('guard_reviewer_audit_mutation()') IS NULL").Scan(&clean); err != nil || !clean {
			return fmt.Errorf("%w: unversioned reviewer audit ledger: %v", ErrSchemaDrift, err)
		}
		if !requested {
			return nil
		}
	}
	if !requested {
		return ErrSchemaDrift
	}
	sql := strings.TrimSpace(string(source))
	if !strings.HasPrefix(sql, "BEGIN;") || !strings.HasSuffix(sql, "COMMIT;") {
		return ErrSchemaDrift
	}
	sql = strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(sql, "BEGIN;"), "COMMIT;"))
	parts := strings.Split(sql, "$audit$")
	tableSQL, _, found := strings.Cut(sql, "CREATE FUNCTION ")
	if len(parts) != 3 || !found {
		return ErrSchemaDrift
	}
	if !applied {
		if _, err := tx.Exec(ctx, sql, pgx.QueryExecModeSimpleProtocol); err != nil {
			return fmt.Errorf("apply reviewer audit v19: %w", err)
		}
		if _, err := tx.Exec(ctx, "INSERT INTO schema_migrations(version,name,checksum) VALUES($1,$2,$3)", reviewerAuditMigrationVersion, reviewerAuditMigrationName, checksum); err != nil {
			return err
		}
	}
	expected := strings.ReplaceAll(tableSQL, "reviewer_grant_audit", "acp_expected_reviewer_grant_audit")
	expected = strings.ReplaceAll(expected, "REFERENCES admission_reviewer_grants", "REFERENCES pg_temp.acp_expected_admission_reviewer_grants")
	expected = strings.ReplaceAll(expected, "REFERENCES admission_memberships", "REFERENCES pg_temp.acp_expected_admission_memberships")
	expected = strings.ReplaceAll(expected, "CREATE TABLE ", "CREATE TEMP TABLE ")
	expected = strings.ReplaceAll(expected, "\n);", "\n) ON COMMIT DROP;")
	if _, err := tx.Exec(ctx, expected, pgx.QueryExecModeSimpleProtocol); err != nil {
		return fmt.Errorf("compile expected reviewer audit v19: %w", err)
	}
	if err := verifyAdmissionRelation(ctx, tx, "reviewer_grant_audit", "pg_temp.acp_expected_reviewer_grant_audit"); err != nil {
		return err
	}
	var safe bool
	err := tx.QueryRow(ctx, `
		WITH relation AS (
		  SELECT c.oid,c.relowner,c.relnamespace FROM pg_catalog.pg_class c
		  JOIN pg_catalog.pg_class m ON m.oid=pg_catalog.to_regclass('schema_migrations')
		  WHERE c.oid=pg_catalog.to_regclass('reviewer_grant_audit')
		    AND c.relowner=m.relowner AND c.relnamespace=m.relnamespace
		    AND c.relrowsecurity=$2 AND NOT c.relforcerowsecurity
		    AND ($2 OR NOT EXISTS (SELECT 1 FROM pg_catalog.pg_policy p WHERE p.polrelid=c.oid))
		    AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_rewrite r WHERE r.ev_class=c.oid)
		    AND ($2 OR NOT EXISTS (
		      SELECT 1 FROM pg_catalog.aclexplode(coalesce(c.relacl,pg_catalog.acldefault('r',c.relowner))) a WHERE a.grantee<>c.relowner
		    ))
		    AND NOT EXISTS (
		      SELECT 1 FROM pg_catalog.pg_attribute ca
		      CROSS JOIN LATERAL pg_catalog.aclexplode(CASE WHEN pg_catalog.array_ndims(ca.attacl)=1 THEN ca.attacl ELSE NULL::pg_catalog.aclitem[] END) a
		      WHERE ca.attrelid=c.oid AND ca.attnum>0 AND NOT ca.attisdropped AND a.grantee<>c.relowner
		    )
		), actual_defaults AS (
		  SELECT d.adnum,pg_catalog.pg_get_expr(d.adbin,d.adrelid,false) AS expr
		  FROM pg_catalog.pg_attrdef d JOIN relation r ON r.oid=d.adrelid
		), expected_defaults AS (
		  SELECT d.adnum,pg_catalog.pg_get_expr(d.adbin,d.adrelid,false) AS expr
		  FROM pg_catalog.pg_attrdef d WHERE d.adrelid=pg_catalog.to_regclass('pg_temp.acp_expected_reviewer_grant_audit')
		), fn AS (
		  SELECT p.oid FROM pg_catalog.pg_proc p
		  JOIN relation r ON p.pronamespace=r.relnamespace AND p.proowner=r.relowner
		  JOIN pg_catalog.pg_language l ON l.oid=p.prolang
		  WHERE p.proname='guard_reviewer_audit_mutation' AND p.pronargs=0
		    AND p.prorettype='pg_catalog.trigger'::regtype AND l.lanname='plpgsql'
		    AND NOT p.prosecdef AND p.provolatile='v' AND p.prokind='f'
		    AND p.proconfig=ARRAY['search_path=pg_catalog'] AND p.prosrc=$1
		    AND NOT EXISTS (
		      SELECT 1 FROM pg_catalog.aclexplode(coalesce(p.proacl,pg_catalog.acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner
		    )
		), expected(name,kind) AS (
		  VALUES ('reviewer_audit_row_guard',27),('reviewer_audit_truncate_guard',34)
		)
		SELECT (SELECT count(*) FROM relation)=1
		  AND NOT EXISTS (SELECT * FROM actual_defaults EXCEPT ALL SELECT * FROM expected_defaults)
		  AND NOT EXISTS (SELECT * FROM expected_defaults EXCEPT ALL SELECT * FROM actual_defaults)
		  AND (SELECT count(*) FROM fn)=1
		  AND (SELECT count(*) FROM pg_catalog.pg_trigger t JOIN relation r ON r.oid=t.tgrelid WHERE NOT t.tgisinternal)=2
		  AND (SELECT count(*) FROM expected e
		    JOIN pg_catalog.pg_trigger t ON t.tgname=e.name AND t.tgtype=e.kind
		    JOIN relation r ON r.oid=t.tgrelid JOIN fn f ON f.oid=t.tgfoid
		    WHERE NOT t.tgisinternal AND t.tgenabled='A' AND t.tgnargs=0
		      AND t.tgqual IS NULL AND t.tgconstraint=0 AND NOT t.tgdeferrable
		      AND NOT t.tginitdeferred AND t.tgoldtable IS NULL AND t.tgnewtable IS NULL)=2
	`, parts[1], writerApplied).Scan(&safe)
	if err != nil || !safe {
		return fmt.Errorf("%w: reviewer audit ledger authority drift: %v", ErrSchemaDrift, err)
	}
	return nil
}
