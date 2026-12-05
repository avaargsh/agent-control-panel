package postgres

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5"
)

func ensureDASEntitlementMigration(ctx context.Context, tx pgx.Tx, applied bool, source []byte, checksum string) error {
	sql := strings.TrimSpace(string(source))
	if !strings.HasPrefix(sql, "BEGIN;") || !strings.HasSuffix(sql, "COMMIT;") {
		return ErrSchemaDrift
	}
	sql = strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(sql, "BEGIN;"), "COMMIT;"))
	if !applied {
		var partial bool
		if err := tx.QueryRow(ctx, `SELECT to_regclass('das_entitlements') IS NOT NULL
			OR to_regclass('das_entitlement_revocations') IS NOT NULL
			OR to_regprocedure('reject_das_entitlement_mutation()') IS NOT NULL`).Scan(&partial); err != nil {
			return err
		}
		if partial {
			return ErrSchemaDrift
		}
		if _, err := tx.Exec(ctx, sql, pgx.QueryExecModeSimpleProtocol); err != nil {
			return fmt.Errorf("apply DAS entitlement migration v15: %w", err)
		}
		if _, err := tx.Exec(ctx, "INSERT INTO schema_migrations(version,name,checksum) VALUES($1,$2,$3)",
			dasEntitlementMigrationVersion, dasEntitlementMigrationName, checksum); err != nil {
			return fmt.Errorf("record DAS entitlement migration v15: %w", err)
		}
	}
	return verifyDASEntitlementSchema(ctx, tx, sql)
}

// Compare catalog semantics against the reviewed DDL compiled on the same
// server, including defaults, exact FK targets, primary indexes, grants,
// forced tenant RLS and durable immutable revocation history.
func verifyDASEntitlementSchema(ctx context.Context, tx pgx.Tx, sql string) error {
	tables := []string{"das_entitlements", "das_entitlement_revocations"}
	split := strings.Index(sql, "ALTER TABLE das_entitlements ENABLE")
	if split < 0 {
		return ErrSchemaDrift
	}
	expected := sql[:split]
	for _, name := range append(append([]string{}, tables...), "admission_principals") {
		expected = strings.ReplaceAll(expected, name, "acp_expected_"+name)
	}
	expected = strings.ReplaceAll(expected, "CREATE TABLE ", "CREATE TEMP TABLE ")
	expected = strings.ReplaceAll(expected, ");", ") ON COMMIT DROP;")
	// The v11 verifier has already compiled acp_expected_admission_principals
	// in this same transaction. Reuse its exact tenant+principal FK target.

	if _, err := tx.Exec(ctx, expected, pgx.QueryExecModeSimpleProtocol); err != nil {
		return fmt.Errorf("compile expected DAS entitlement schema: %w", err)
	}
	for _, name := range tables {
		expectedName := "pg_temp.acp_expected_" + name
		// Names come from the fixed migration table list, not callers.
		policy := "CREATE POLICY " + name + "_tenant ON " + expectedName +
			" FOR ALL USING (tenant_id=current_setting('app.tenant_id',true)) WITH CHECK (tenant_id=current_setting('app.tenant_id',true))"
		if _, err := tx.Exec(ctx, policy); err != nil {
			return err
		}
		var valid bool
		err := tx.QueryRow(ctx, `
			WITH pair AS (
				SELECT c.oid AS actual, e.oid AS expected,c.relnamespace AS actual_ns,e.relnamespace AS expected_ns
				FROM pg_class c,pg_class e
				WHERE c.oid=to_regclass($1) AND e.oid=to_regclass($2)
				  AND c.relkind='r' AND c.relpersistence='p' AND c.relnamespace=current_schema()::regnamespace
				  AND c.relowner=(SELECT relowner FROM pg_class WHERE oid=to_regclass('schema_migrations'))
				  AND c.relrowsecurity AND c.relforcerowsecurity AND e.relpersistence='t'
			),
			columns AS (
				SELECT a.attrelid,a.attnum,a.attname,a.atttypid,a.atttypmod,a.attnotnull,a.attidentity,a.attgenerated,a.attcollation,
				       pg_get_expr(d.adbin,d.adrelid,false) AS default_expr
				FROM pair JOIN pg_attribute a ON a.attrelid IN (pair.actual,pair.expected)
				LEFT JOIN pg_attrdef d ON d.adrelid=a.attrelid AND d.adnum=a.attnum
				WHERE a.attnum>0 AND NOT a.attisdropped
			),
			ac AS (SELECT attnum,attname,atttypid,atttypmod,attnotnull,attidentity,attgenerated,attcollation,default_expr
			       FROM columns,pair WHERE attrelid=pair.actual),
			ec AS (SELECT attnum,attname,atttypid,atttypmod,attnotnull,attidentity,attgenerated,attcollation,default_expr
			       FROM columns,pair WHERE attrelid=pair.expected),
			cons AS (
				SELECT c.conrelid,c.contype,c.conkey,c.confkey,c.convalidated,c.condeferrable,c.condeferred,
				       c.confupdtype,c.confdeltype,c.confmatchtype,c.connoinherit,pg_get_expr(c.conbin,c.conrelid,false) AS predicate,
				       CASE WHEN c.conrelid=pair.expected THEN replace(ref.relname::text,'acp_expected_','') ELSE ref.relname::text END AS target,
				       coalesce(ref.relnamespace=CASE WHEN c.conrelid=pair.expected THEN pair.expected_ns ELSE pair.actual_ns END,true) AS target_local
				FROM pair JOIN pg_constraint c ON c.conrelid IN (pair.actual,pair.expected)
				LEFT JOIN pg_class ref ON ref.oid=c.confrelid
			),
			ak AS (SELECT contype,conkey,confkey,convalidated,condeferrable,condeferred,confupdtype,confdeltype,confmatchtype,connoinherit,predicate,target,target_local
			       FROM cons,pair WHERE conrelid=pair.actual),
			ek AS (SELECT contype,conkey,confkey,convalidated,condeferrable,condeferred,confupdtype,confdeltype,confmatchtype,connoinherit,predicate,target,target_local
			       FROM cons,pair WHERE conrelid=pair.expected)
			SELECT EXISTS(SELECT 1 FROM pair)
			   AND NOT EXISTS(SELECT * FROM ac EXCEPT ALL SELECT * FROM ec)
			   AND NOT EXISTS(SELECT * FROM ec EXCEPT ALL SELECT * FROM ac)
			   AND NOT EXISTS(SELECT * FROM ak EXCEPT ALL SELECT * FROM ek)
			   AND NOT EXISTS(SELECT * FROM ek EXCEPT ALL SELECT * FROM ak)
			   AND NOT EXISTS(SELECT 1 FROM pair JOIN pg_constraint c ON c.conrelid=pair.actual
			                  LEFT JOIN pg_index i ON i.indexrelid=c.conindid
			                  WHERE c.contype='p' AND (i.indexrelid IS NULL OR NOT i.indisvalid OR NOT i.indisready OR NOT i.indislive OR NOT i.indisunique))
			   AND NOT EXISTS(SELECT 1 FROM pair JOIN pg_class c ON c.oid=pair.actual
			                  CROSS JOIN LATERAL aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) a WHERE a.grantee=0)
			   AND NOT EXISTS(SELECT 1 FROM pair JOIN pg_attribute c ON c.attrelid=pair.actual
			                  CROSS JOIN LATERAL aclexplode(c.attacl) a WHERE c.attnum>0 AND NOT c.attisdropped AND a.grantee=0)
			   AND (SELECT count(*) FROM pair JOIN pg_policy p ON p.polrelid=pair.actual)=1
			   AND EXISTS(SELECT 1 FROM pair JOIN pg_policy a ON a.polrelid=pair.actual
			              JOIN pg_policy e ON e.polrelid=pair.expected AND e.polname=a.polname
			              WHERE a.polcmd=e.polcmd AND a.polpermissive=e.polpermissive AND a.polroles=e.polroles
			                AND pg_get_expr(a.polqual,a.polrelid,false)=pg_get_expr(e.polqual,e.polrelid,false)
			                AND pg_get_expr(a.polwithcheck,a.polrelid,false)=pg_get_expr(e.polwithcheck,e.polrelid,false))
			   AND (SELECT count(*) FROM pair JOIN pg_trigger t ON t.tgrelid=pair.actual WHERE NOT t.tgisinternal)=2
			   AND (SELECT count(*) FROM pair JOIN pg_trigger t ON t.tgrelid=pair.actual
			        WHERE NOT t.tgisinternal AND t.tgenabled='O' AND t.tgfoid=to_regprocedure('reject_das_entitlement_mutation()')
			          AND t.tgqual IS NULL AND t.tgnargs=0 AND t.tgconstraint=0
			          AND ((t.tgname=$1||'_no_update_delete' AND t.tgtype=27) OR (t.tgname=$1||'_no_truncate' AND t.tgtype=34)))=2
		`, name, expectedName).Scan(&valid)
		if err != nil {
			return fmt.Errorf("verify DAS entitlement table %s: %w", name, err)
		}
		if !valid {
			return ErrSchemaDrift
		}
	}
	var body string
	err := tx.QueryRow(ctx, `
		SELECT p.prosrc FROM pg_proc p
		WHERE p.oid=to_regprocedure('reject_das_entitlement_mutation()')
		  AND p.pronamespace=current_schema()::regnamespace
		  AND p.proowner=(SELECT relowner FROM pg_class WHERE oid=to_regclass('schema_migrations'))
		  AND p.pronargs=0 AND p.prokind='f' AND p.prorettype='trigger'::regtype
		  AND p.prolang=(SELECT oid FROM pg_language WHERE lanname='plpgsql')
		  AND p.provolatile='v' AND NOT p.prosecdef AND p.proconfig IS NULL
		  AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee=0)
	`).Scan(&body)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrSchemaDrift
	}
	if err != nil {
		return err
	}
	if strings.TrimSpace(body) != "BEGIN\n    RAISE EXCEPTION 'DAS entitlement history is immutable';\nEND;" {
		return ErrSchemaDrift
	}
	return nil
}
