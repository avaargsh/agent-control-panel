package postgres

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
)

// InstallReviewerAuditWriterCandidate is an unversioned maintenance trial.
// The operator must first verify the owner-only v19 ledger and must roll back
// the whole transaction on failure. No serving authorization is created.
func InstallReviewerAuditWriterCandidate(ctx context.Context, tx pgx.Tx, schema string, bindings []ReviewerTenantPolicyBinding) error {
	if err := VerifyReviewerCatalogLockCandidate(ctx, tx, schema, bindings); err != nil {
		return err
	}
	if err := reviewerAuditWriterProfile(ctx, tx, schema, bindings, false); err != nil {
		return err
	}
	rel := pgx.Identifier{schema, "reviewer_grant_audit"}.Sanitize()
	for _, b := range bindings {
		if !b.Writer {
			continue
		}
		if _, err := tx.Exec(ctx, "GRANT SELECT,INSERT ON "+rel+" TO "+pgx.Identifier{b.Login}.Sanitize()); err != nil {
			return err
		}
		for _, stmt := range reviewerAuditWriterPolicies(rel, b) {
			if _, err := tx.Exec(ctx, stmt); err != nil {
				return err
			}
		}
	}
	if _, err := tx.Exec(ctx, "ALTER TABLE "+rel+" ENABLE ROW LEVEL SECURITY"); err != nil {
		return err
	}
	return reviewerAuditWriterProfile(ctx, tx, schema, bindings, true)
}

// VerifyReviewerAuditWriterCandidate attests the trial ACL and policy set,
// including the existing v18 profile. It is not a v19 migration replay or
// runtime DDL fence. The full ledger schema must be verified separately.
func VerifyReviewerAuditWriterCandidate(ctx context.Context, tx pgx.Tx, schema string, bindings []ReviewerTenantPolicyBinding) error {
	if err := VerifyReviewerCatalogLockCandidate(ctx, tx, schema, bindings); err != nil {
		return err
	}
	return reviewerAuditWriterProfile(ctx, tx, schema, bindings, true)
}

func reviewerAuditWriterPolicies(rel string, b ReviewerTenantPolicyBinding) []string {
	prefix := fmt.Sprintf("reviewer_audit_%d", b.RoleOID)
	role := pgx.Identifier{b.Login}.Sanitize()
	predicate := reviewerTenantPredicate(b)
	return []string{
		"CREATE POLICY " + prefix + "_select ON " + rel + " FOR SELECT TO " + role + " USING (" + predicate + ")",
		"CREATE POLICY " + prefix + "_insert ON " + rel + " FOR INSERT TO " + role + " WITH CHECK (" + predicate + ")",
	}
}

func reviewerAuditWriterProfile(ctx context.Context, tx pgx.Tx, schema string, bindings []ReviewerTenantPolicyBinding, active bool) error {
	writers := make([]uint32, 0, len(bindings))
	for _, b := range bindings {
		if b.Writer {
			writers = append(writers, b.RoleOID)
		}
	}
	if len(writers) == 0 {
		return errors.New("audit profile requires a Writer")
	}
	allowed := writers
	if !active {
		allowed = []uint32{}
	}
	rel := pgx.Identifier{schema, "reviewer_grant_audit"}.Sanitize()
	if _, err := tx.Exec(ctx, "LOCK TABLE "+rel+" IN ACCESS EXCLUSIVE MODE"); err != nil {
		return err
	}
	var safe bool
	err := tx.QueryRow(ctx, `
		SELECT EXISTS (
		  SELECT 1 FROM pg_catalog.pg_class c
		  JOIN pg_catalog.pg_class m ON m.oid=pg_catalog.to_regclass('schema_migrations')
		  JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
		  JOIN pg_catalog.pg_roles o ON o.oid=c.relowner
		  WHERE c.oid=pg_catalog.to_regclass($1) AND n.nspname=$2 AND current_schema()=$2
		    AND current_user=session_user AND o.rolname=current_user
		    AND c.relowner=m.relowner AND c.relnamespace=m.relnamespace
		    AND c.relkind='r' AND c.relpersistence='p'
		    AND c.relrowsecurity=$3 AND NOT c.relforcerowsecurity
		    AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_rewrite r WHERE r.ev_class=c.oid)
		    AND NOT EXISTS (
		      SELECT 1 FROM pg_catalog.aclexplode(coalesce(c.relacl,pg_catalog.acldefault('r',c.relowner))) a
		      WHERE a.grantee<>c.relowner AND
		        (NOT (a.grantee=ANY($4::oid[])) OR a.grantor<>c.relowner OR a.is_grantable OR a.privilege_type NOT IN ('SELECT','INSERT'))
		    )
		    AND NOT EXISTS (
		      SELECT 1 FROM pg_catalog.unnest($4::oid[]) w(oid)
		      WHERE NOT pg_catalog.has_table_privilege(w.oid,c.oid,'SELECT')
		         OR NOT pg_catalog.has_table_privilege(w.oid,c.oid,'INSERT')
		    )
		    AND NOT EXISTS (
		      SELECT 1 FROM pg_catalog.pg_attribute ca
		      CROSS JOIN LATERAL pg_catalog.aclexplode(CASE WHEN pg_catalog.array_ndims(ca.attacl)=1 THEN ca.attacl ELSE NULL::pg_catalog.aclitem[] END) a
		      WHERE ca.attrelid=c.oid AND ca.attnum>0 AND NOT ca.attisdropped AND a.grantee<>c.relowner
		    )
		    AND ($3 OR NOT EXISTS (SELECT 1 FROM pg_catalog.pg_policy p WHERE p.polrelid=c.oid))
		)
	`, rel, schema, active, allowed).Scan(&safe)
	if err != nil || !safe {
		return fmt.Errorf("reviewer audit Writer ACL or owner drift: %v", err)
	}
	if !active {
		return nil
	}
	const expected = "pg_temp.acp_expected_reviewer_audit_policy"
	if _, err := tx.Exec(ctx, "CREATE TEMP TABLE acp_expected_reviewer_audit_policy (tenant_id text) ON COMMIT DROP"); err != nil {
		return err
	}
	for _, b := range bindings {
		if !b.Writer {
			continue
		}
		for _, stmt := range reviewerAuditWriterPolicies(expected, b) {
			if _, err := tx.Exec(ctx, stmt); err != nil {
				return err
			}
		}
	}
	err = tx.QueryRow(ctx, `
		WITH actual AS (
		  SELECT polname,polcmd,polpermissive,polroles,
		    pg_catalog.pg_get_expr(polqual,polrelid,false) AS qual,
		    pg_catalog.pg_get_expr(polwithcheck,polrelid,false) AS chk
		  FROM pg_catalog.pg_policy WHERE polrelid=pg_catalog.to_regclass($1)
		), expected AS (
		  SELECT polname,polcmd,polpermissive,polroles,
		    pg_catalog.pg_get_expr(polqual,polrelid,false) AS qual,
		    pg_catalog.pg_get_expr(polwithcheck,polrelid,false) AS chk
		  FROM pg_catalog.pg_policy WHERE polrelid=pg_catalog.to_regclass($2)
		)
		SELECT NOT EXISTS (SELECT * FROM actual EXCEPT ALL SELECT * FROM expected)
		   AND NOT EXISTS (SELECT * FROM expected EXCEPT ALL SELECT * FROM actual)
	`, rel, expected).Scan(&safe)
	if err != nil || !safe {
		return fmt.Errorf("reviewer audit Writer policy drift: %v", err)
	}
	_, err = tx.Exec(ctx, "DROP TABLE "+expected)
	return err
}
