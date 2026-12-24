package postgres

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/jackc/pgx/v5"
)

// ReviewerTenantPolicyBinding is an explicit operator-supplied LOGIN and
// role OID binding. A catalog-only LOGIN cannot access reviewer grants.
type ReviewerTenantPolicyBinding struct {
	Login       string
	RoleOID     uint32
	Tenant      string
	CatalogOnly bool
	Writer      bool
}

var reviewerPolicyName = regexp.MustCompile(`^[a-z][a-z0-9_]{0,62}$`)
var reviewerPolicyTenant = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$`)

// InstallReviewerTenantPolicyCandidate is an opt-in maintenance/test helper,
// not a registered migration. The caller must own the five relations, use
// a dedicated transaction and roll it back on error. It grants no privileges.
// Unknown ACL principals or existing RLS policies are rejected.
func InstallReviewerTenantPolicyCandidate(ctx context.Context, tx pgx.Tx, schema string, bindings []ReviewerTenantPolicyBinding) error {
	return reviewerTenantPolicyCandidate(ctx, tx, schema, bindings, false, false)
}

// VerifyReviewerTenantPolicyCandidate re-attests a trusted operator-supplied
// binding set against installed policies and ACLs. It requires the migration
// owner and temporary-table privileges, not a serving Writer or Reader.
// This is a point-in-time maintenance check, not a per-request DCL fence.
func VerifyReviewerTenantPolicyCandidate(ctx context.Context, tx pgx.Tx, schema string, bindings []ReviewerTenantPolicyBinding) error {
	return reviewerTenantPolicyCandidate(ctx, tx, schema, bindings, true, false)
}

// InstallReviewerCatalogLockCandidate is an owner-side trial upgrade from
// the exact v17 profile. The caller must roll back the entire transaction
// on error. It is not a registered migration or a serving authorization.
func InstallReviewerCatalogLockCandidate(ctx context.Context, tx pgx.Tx, schema string, bindings []ReviewerTenantPolicyBinding) error {
	if err := VerifyReviewerTenantPolicyCandidate(ctx, tx, schema, bindings); err != nil {
		return err
	}
	hasWriter := false
	for _, b := range bindings {
		if !b.Writer {
			continue
		}
		hasWriter = true
		role := pgx.Identifier{b.Login}.Sanitize()
		for _, table := range []string{"admission_tenants", "admission_projects", "admission_principals", "admission_memberships"} {
			relation := pgx.Identifier{schema, table}.Sanitize()
			if _, err := tx.Exec(ctx, "GRANT UPDATE(enabled) ON "+relation+" TO "+role); err != nil {
				return err
			}
			for _, stmt := range reviewerCatalogLockStatements(relation, b) {
				if _, err := tx.Exec(ctx, stmt); err != nil {
					return err
				}
			}
		}
	}
	if !hasWriter {
		return errors.New("catalog lock candidate requires a dedicated Writer")
	}
	return VerifyReviewerCatalogLockCandidate(ctx, tx, schema, bindings)
}

// VerifyReviewerCatalogLockCandidate attests the exact trial profile.
// Ordinary v17 replay deliberately rejects this unversioned upgrade.
func VerifyReviewerCatalogLockCandidate(ctx context.Context, tx pgx.Tx, schema string, bindings []ReviewerTenantPolicyBinding) error {
	return reviewerTenantPolicyCandidate(ctx, tx, schema, bindings, true, true)
}

func reviewerTenantPredicate(b ReviewerTenantPolicyBinding) string {
	return fmt.Sprintf("tenant_id='%s' AND session_user='%s'::name AND current_user=session_user AND EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname=session_user AND oid=%d::oid AND rolcanlogin AND NOT rolsuper AND NOT rolbypassrls)", b.Tenant, b.Login, b.RoleOID)
}

func reviewerCatalogLockStatements(target string, b ReviewerTenantPolicyBinding) []string {
	role := pgx.Identifier{b.Login}.Sanitize()
	prefix := fmt.Sprintf("reviewer_tenant_%d", b.RoleOID)
	predicate := reviewerTenantPredicate(b)
	return []string{
		"CREATE POLICY " + prefix + "_catalog_lock ON " + target + " FOR UPDATE TO " + role + " USING (" + predicate + ") WITH CHECK (false)",
		"CREATE POLICY " + prefix + "_catalog_no_write ON " + target + " AS RESTRICTIVE FOR UPDATE TO " + role + " USING (" + predicate + ") WITH CHECK (false)",
	}
}

func reviewerTenantPolicyCandidate(ctx context.Context, tx pgx.Tx, schema string, bindings []ReviewerTenantPolicyBinding, verify, catalogLock bool) error {
	if ctx == nil || tx == nil || !reviewerPolicyName.MatchString(schema) || strings.HasPrefix(schema, "pg_") || schema == "information_schema" || len(bindings) == 0 || len(bindings) > 64 {
		return errors.New("invalid reviewer policy installation input")
	}
	tables := []string{"admission_tenants", "admission_projects", "admission_principals", "admission_memberships", "admission_reviewer_grants"}
	seen := map[string]bool{}
	all := make([]uint32, 0, len(bindings))
	review := make([]uint32, 0, len(bindings))
	writers := make([]uint32, 0, len(bindings))
	for _, b := range bindings {
		if !reviewerPolicyName.MatchString(b.Login) || !reviewerPolicyTenant.MatchString(b.Tenant) || b.RoleOID == 0 || seen[b.Login] || (b.CatalogOnly && b.Writer) {
			return errors.New("invalid or duplicate reviewer LOGIN binding")
		}
		seen[b.Login] = true
		all = append(all, b.RoleOID)
		if !b.CatalogOnly {
			review = append(review, b.RoleOID)
		}
		if b.Writer {
			writers = append(writers, b.RoleOID)
		}
		var safe bool
		if err := tx.QueryRow(ctx, `
			SELECT EXISTS (SELECT 1 FROM pg_catalog.pg_roles r
			 WHERE r.rolname=$1 AND r.oid=$2::oid AND r.rolcanlogin
			   AND NOT (r.rolsuper OR r.rolbypassrls OR r.rolcreaterole OR r.rolcreatedb OR r.rolreplication)
			   AND r.rolname<>session_user
			   AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_auth_members m WHERE m.member=r.oid OR m.roleid=r.oid))
		`, b.Login, b.RoleOID).Scan(&safe); err != nil || !safe {
			return fmt.Errorf("reviewer LOGIN/OID binding unavailable: %v", err)
		}
	}
	relations := make([]string, 0, len(tables))
	for _, table := range tables {
		relations = append(relations, pgx.Identifier{schema, table}.Sanitize())
	}
	if _, err := tx.Exec(ctx, "LOCK TABLE "+strings.Join(relations, ", ")+" IN ACCESS EXCLUSIVE MODE"); err != nil {
		return err
	}
	for i, relation := range relations {
		allowed := all
		allowedWriters := []uint32{}
		allowedColumnWriters := []uint32{}
		updateColumn := "revoked_at"
		if i == len(relations)-1 {
			allowed = review
			allowedWriters = writers
			allowedColumnWriters = writers
		} else if catalogLock {
			allowedColumnWriters = writers
			updateColumn = "enabled"
		}
		var safe bool
		if err := tx.QueryRow(ctx, `
			SELECT EXISTS (
			  SELECT 1 FROM pg_catalog.pg_class c
			  JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
			  JOIN pg_catalog.pg_roles o ON o.oid=c.relowner
			  WHERE n.nspname=$1 AND c.relname=$2 AND c.relkind='r'
			    AND c.relpersistence='p' AND o.rolname=current_user AND current_user=session_user
			    AND c.relrowsecurity=$5 AND NOT c.relforcerowsecurity
			    AND ($5 OR NOT EXISTS (SELECT 1 FROM pg_catalog.pg_policy p WHERE p.polrelid=c.oid))
			    AND NOT EXISTS (
			      SELECT 1 FROM pg_catalog.aclexplode(coalesce(c.relacl,pg_catalog.acldefault('r',c.relowner))) acl
			       WHERE acl.grantee<>c.relowner AND (
			         NOT (acl.grantee=ANY($3::oid[])) OR acl.is_grantable
			         OR NOT (acl.privilege_type='SELECT' OR
			                 (acl.privilege_type='INSERT' AND acl.grantee=ANY($4::oid[])))
			       )
			    )
			    AND NOT EXISTS (
			      SELECT 1 FROM pg_catalog.pg_attribute a
			      CROSS JOIN LATERAL pg_catalog.aclexplode(CASE WHEN pg_catalog.array_ndims(a.attacl)=1 THEN a.attacl ELSE NULL::pg_catalog.aclitem[] END) acl
			      WHERE a.attrelid=c.oid AND a.attnum>0 AND NOT a.attisdropped
			        AND acl.grantee<>c.relowner AND (
			          NOT (acl.grantee=ANY($6::oid[])) OR acl.is_grantable
			          OR a.attname<>$7 OR acl.privilege_type<>'UPDATE'
			        )
			    )
			    AND NOT EXISTS (
			      SELECT 1 FROM pg_catalog.unnest($3::oid[]) AS login(oid)
			       WHERE NOT pg_catalog.has_table_privilege(login.oid,c.oid,'SELECT')
			    )
			    AND NOT EXISTS (
			      SELECT 1 FROM pg_catalog.unnest($4::oid[]) AS login(oid)
			       WHERE NOT pg_catalog.has_table_privilege(login.oid,c.oid,'INSERT')
			    )
			    AND NOT EXISTS (
			      SELECT 1 FROM pg_catalog.unnest($6::oid[]) AS login(oid)
			       WHERE NOT EXISTS (
			            SELECT 1 FROM pg_catalog.pg_attribute a
			             WHERE a.attrelid=c.oid AND a.attnum>0 AND NOT a.attisdropped
			               AND a.attname=$7
			               AND pg_catalog.has_column_privilege(login.oid,c.oid,a.attnum,'UPDATE')
			          )
			    )
			)
		`, schema, tables[i], allowed, allowedWriters, verify, allowedColumnWriters, updateColumn).Scan(&safe); err != nil || !safe {
			return fmt.Errorf("reviewer policy preflight rejected %s: %v", relation, err)
		}
	}
	for i, relation := range relations {
		target := relation
		if verify {
			// Compile the expected policy expressions on the same PostgreSQL
			// server. A temporary table is sufficient because every predicate
			// references only the identically typed tenant_id column.
			if _, err := tx.Exec(ctx, "CREATE TEMP TABLE reviewer_policy_expected (tenant_id text NOT NULL) ON COMMIT DROP"); err != nil {
				return err
			}
			target = "pg_temp.reviewer_policy_expected"
		}
		for _, b := range bindings {
			isGrant := i == len(relations)-1
			if isGrant && b.CatalogOnly {
				continue
			}
			role := pgx.Identifier{b.Login}.Sanitize()
			prefix := fmt.Sprintf("reviewer_tenant_%d", b.RoleOID)
			predicate := reviewerTenantPredicate(b)
			stmts := []string{"CREATE POLICY " + prefix + "_select ON " + target + " FOR SELECT TO " + role + " USING (" + predicate + ")"}
			if isGrant && b.Writer {
				stmts = append(stmts,
					"CREATE POLICY "+prefix+"_insert ON "+target+" FOR INSERT TO "+role+" WITH CHECK ("+predicate+")",
					"CREATE POLICY "+prefix+"_update ON "+target+" FOR UPDATE TO "+role+" USING ("+predicate+") WITH CHECK ("+predicate+")")
			}
			if !isGrant && catalogLock && b.Writer {
				stmts = append(stmts, reviewerCatalogLockStatements(target, b)...)
			}
			for _, stmt := range stmts {
				if _, err := tx.Exec(ctx, stmt); err != nil {
					return err
				}
			}
		}
		if verify {
			var matches bool
			if err := tx.QueryRow(ctx, `
				WITH policies AS (
				  SELECT polrelid, polname, polcmd, polpermissive, polroles,
				         pg_catalog.pg_get_expr(polqual,polrelid,false) AS using_expr,
				         pg_catalog.pg_get_expr(polwithcheck,polrelid,false) AS check_expr
				  FROM pg_catalog.pg_policy
				  WHERE polrelid IN (pg_catalog.to_regclass($1),pg_catalog.to_regclass($2))
				), actual AS (
				  SELECT polname,polcmd,polpermissive,polroles,using_expr,check_expr
				  FROM policies WHERE polrelid=pg_catalog.to_regclass($1)
				), expected AS (
				  SELECT polname,polcmd,polpermissive,polroles,using_expr,check_expr
				  FROM policies WHERE polrelid=pg_catalog.to_regclass($2)
				)
				SELECT NOT EXISTS(SELECT * FROM actual EXCEPT ALL SELECT * FROM expected)
				   AND NOT EXISTS(SELECT * FROM expected EXCEPT ALL SELECT * FROM actual)
			`, relation, target).Scan(&matches); err != nil || !matches {
				return fmt.Errorf("reviewer policy catalog drift on %s: %v", relation, err)
			}
			if _, err := tx.Exec(ctx, "DROP TABLE "+target); err != nil {
				return err
			}
		} else {
			if _, err := tx.Exec(ctx, "ALTER TABLE "+relation+" ENABLE ROW LEVEL SECURITY"); err != nil {
				return err
			}
		}
	}
	return nil
}
