package postgres

import (
	"context"

	"github.com/jackc/pgx/v5"
)

// verifyLegacyGoalCatalogPolicies recognizes only the existing disposable
// acp_goal_dev catalog profile from deploy/dev/goal-db-role.sql. It never
// installs policies, authorizes reviewer access, or permits v17 activation.
// This is an owner-side compatibility check, not a production RLS cutover.
func verifyLegacyGoalCatalogPolicies(ctx context.Context, tx pgx.Tx) error {
	var safe bool
	if err := tx.QueryRow(ctx, `
		WITH goal AS (
		  SELECT oid FROM pg_catalog.pg_roles
		  WHERE rolname='acp_goal_dev' AND rolcanlogin AND NOT
		    (rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls OR rolinherit)
		    AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_auth_members m
		      WHERE m.member=pg_roles.oid OR m.roleid=pg_roles.oid)
		), ledger AS (
		  SELECT relowner, relnamespace FROM pg_catalog.pg_class
		  WHERE oid=pg_catalog.to_regclass('schema_migrations')
		), relations AS (
		  SELECT c.oid,c.relowner,c.relname,c.relacl,c.relrowsecurity,c.relforcerowsecurity
		  FROM pg_catalog.pg_class c JOIN ledger l ON c.relnamespace=l.relnamespace
		  WHERE c.relowner=l.relowner AND c.relkind='r' AND c.relpersistence='p'
		    AND c.relname IN ('admission_tenants','admission_projects','admission_principals',
		      'admission_memberships','admission_releases','admission_sessions')
		), expected(name,command,permissive,using_expr,check_expr) AS (
		  VALUES ('preview_goal_catalog_read','r',true,'true',NULL::text),
		         ('preview_goal_catalog_lock','w',true,'true','false'),
		         ('preview_goal_catalog_no_write','w',false,'true','false')
		)
		SELECT (SELECT count(*) FROM goal)=1
		  AND (SELECT count(*) FROM relations)=6
		  AND pg_catalog.to_regclass('reviewer_tenant_policy_activation') IS NULL
		  AND EXISTS (
		    SELECT 1 FROM pg_catalog.pg_class c JOIN ledger l
		      ON c.relnamespace=l.relnamespace AND c.relowner=l.relowner
		    WHERE c.relname='admission_reviewer_grants' AND c.relkind='r'
		      AND NOT c.relrowsecurity AND NOT c.relforcerowsecurity
		      AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_policy p WHERE p.polrelid=c.oid)
		      AND NOT EXISTS (
		        SELECT 1 FROM goal g WHERE
		          pg_catalog.has_table_privilege(g.oid,c.oid,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')
		          OR pg_catalog.has_any_column_privilege(g.oid,c.oid,'SELECT,INSERT,UPDATE,REFERENCES')
		      )
		  )
		  AND NOT EXISTS (
		    SELECT 1 FROM relations r CROSS JOIN goal g
		    WHERE NOT r.relrowsecurity OR r.relforcerowsecurity
		      OR (SELECT count(*) FROM pg_catalog.pg_policy p WHERE p.polrelid=r.oid)<>3
		      OR EXISTS (
		        SELECT 1 FROM expected e WHERE NOT EXISTS (
		          SELECT 1 FROM pg_catalog.pg_policy p
		          WHERE p.polrelid=r.oid AND p.polname=e.name AND p.polcmd::text=e.command
		            AND p.polpermissive=e.permissive AND p.polroles=ARRAY[g.oid]
		            AND pg_catalog.pg_get_expr(p.polqual,p.polrelid,false)=e.using_expr
		            AND pg_catalog.pg_get_expr(p.polwithcheck,p.polrelid,false) IS NOT DISTINCT FROM e.check_expr
		        )
		      )
		      OR NOT pg_catalog.has_table_privilege(g.oid,r.oid,'SELECT')
		      OR NOT EXISTS (
		        SELECT 1 FROM pg_catalog.pg_attribute a WHERE a.attrelid=r.oid
		          AND a.attname='enabled' AND NOT a.attisdropped
		          AND pg_catalog.has_column_privilege(g.oid,r.oid,a.attnum,'UPDATE')
		      )
		      OR EXISTS (
		        SELECT 1 FROM pg_catalog.aclexplode(coalesce(r.relacl,pg_catalog.acldefault('r',r.relowner))) a
		        WHERE a.grantee<>r.relowner AND
		          (a.grantee<>g.oid OR a.privilege_type<>'SELECT' OR a.is_grantable)
		      )
		      OR EXISTS (
		        SELECT 1 FROM pg_catalog.pg_attribute c
		        CROSS JOIN LATERAL pg_catalog.aclexplode(
		          CASE WHEN pg_catalog.array_ndims(c.attacl)=1 THEN c.attacl ELSE NULL::pg_catalog.aclitem[] END) a
		        WHERE c.attrelid=r.oid AND c.attnum>0 AND NOT c.attisdropped
		          AND a.grantee<>r.relowner AND
		            (a.grantee<>g.oid OR c.attname<>'enabled' OR a.privilege_type<>'UPDATE' OR a.is_grantable)
		      )
		  )
	`).Scan(&safe); err != nil || !safe {
		return ErrSchemaDrift
	}
	return nil
}
