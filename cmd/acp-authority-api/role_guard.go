package main

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// verifyAuthorityDatabaseRole is a deployment gate, not a tenant
// authenticator. The mTLS service already binds one tenant out of band.
// Reject shared/migrator credentials even when default_transaction_read_only
// is configured: that session parameter is not an actual privilege boundary.
//
// Inspect the effective LOGIN principal on the live connection and the exact
// relations used by GetExecutionAuthorityInput. No schema ownership, DDL,
// table mutation, extra application-table SELECT or RLS bypass is permitted.
func verifyAuthorityDatabaseRole(ctx context.Context, pool *pgxpool.Pool) error {
	if pool == nil {
		return errors.New("ACP authority database role unavailable")
	}
	return verifyBoundAuthorityRole(ctx, pool, "", "", []string{
		"run_intents", "admission_tenants", "admission_projects",
		"admission_principals", "admission_memberships",
		"admission_releases", "admission_sessions",
	}, "")
}

// Reviewer authorization needs a distinct login and a different exact
// relation allowlist. It must never broaden the existing authority reader.
func verifyReviewerDatabaseRole(ctx context.Context, pool *pgxpool.Pool, schema, login string) error {
	if pool == nil {
		return errors.New("reviewer database role unavailable")
	}
	return verifyReviewerRoleOnConnection(ctx, pool, schema, login)
}

type authorityRoleQuery interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}

func verifyReviewerRoleOnConnection(ctx context.Context, query authorityRoleQuery, schema, login string) error {
	if schema == "" || login == "" {
		return errors.New("reviewer schema and login pins required")
	}
	return verifyBoundAuthorityRole(ctx, query, schema, login, []string{
		"admission_tenants", "admission_projects", "admission_principals",
		"admission_memberships", "admission_reviewer_grants",
	}, "")
}

// verifyReviewerWriterDatabaseRole is for a distinct non-owner login. It may
// create reviewer grants and perform only the single terminal revoked_at
// update. It cannot mutate the admission catalog or grant history.
func verifyReviewerWriterDatabaseRole(ctx context.Context, pool *pgxpool.Pool, schema, login string) error {
	if pool == nil {
		return errors.New("reviewer writer database role unavailable")
	}
	return verifyReviewerWriterRoleOnConnection(ctx, pool, schema, login)
}

func verifyReviewerWriterRoleOnConnection(ctx context.Context, query authorityRoleQuery, schema, login string) error {
	if schema == "" || login == "" {
		return errors.New("reviewer writer schema and login pins required")
	}
	return verifyBoundAuthorityRole(ctx, query, schema, login, []string{
		"admission_tenants", "admission_projects", "admission_principals",
		"admission_memberships", "admission_reviewer_grants",
	}, "admission_reviewer_grants")
}

func verifyBoundAuthorityRole(ctx context.Context, query authorityRoleQuery, schema, login string, required []string, writerTable string) error {
	return verifyBoundAuthorityRoleProfile(ctx, query, schema, login, required, writerTable, false)
}

func verifyBoundAuthorityRoleProfile(ctx context.Context, query authorityRoleQuery, schema, login string, required []string, writerTable string, catalogLock bool) error {
	return verifyBoundAuthorityRoleProfileWithAudit(ctx, query, schema, login, required, writerTable, catalogLock, false)
}

func verifyBoundAuthorityRoleProfileWithAudit(ctx context.Context, query authorityRoleQuery, schema, login string, required []string, writerTable string, catalogLock, auditWriter bool) error {
	if query == nil {
		return errors.New("ACP authority database role unavailable")
	}

	const check = `
WITH actor AS (
    SELECT oid, rolsuper, rolbypassrls, rolcreaterole, rolcreatedb, rolreplication
      FROM pg_catalog.pg_roles
     WHERE rolname = current_user AND current_user = session_user
       AND ($2::text = '' OR rolname = $2::text)
),
namespace AS (
    SELECT oid, nspowner FROM pg_catalog.pg_namespace
     WHERE nspname = current_schema()
       AND ($3::text = '' OR nspname = $3::text)
),
required AS (
    SELECT unnest($1::text[]) AS name
),
writer AS (
    SELECT $4::text AS name
)
SELECT COALESCE((
    SELECT NOT (a.rolsuper OR a.rolbypassrls OR a.rolcreaterole
                 OR a.rolcreatedb OR a.rolreplication)
       AND has_schema_privilege(n.oid, 'USAGE')
       AND NOT has_schema_privilege(n.oid, 'CREATE')
       -- CREATE at database scope permits making an entirely new schema;
       -- checking grants on the configured schema alone is insufficient.
       AND NOT has_database_privilege(current_database(), 'CREATE')
       -- A default PUBLIC TEMP grant lets a LOGIN create pg_temp.run_intents.
       -- PostgreSQL resolves temp relations ahead of ordinary search_path,
       -- so raw unqualified catalog reads can be shadowed despite table ACLs.
       -- Require an isolated authority DB with TEMP revoked from PUBLIC.
       AND NOT has_database_privilege(current_database(), 'TEMP')
       -- A foreign application schema may grant DDL without granting
       -- SELECT or other privileges on any existing relations. Reject
       -- effective CREATE anywhere outside PostgreSQL system namespaces.
       AND NOT EXISTS (
           SELECT 1 FROM pg_catalog.pg_namespace s
            WHERE s.nspname NOT IN ('pg_catalog', 'information_schema')
              AND s.nspname NOT LIKE 'pg_toast%'
              AND s.nspname NOT LIKE 'pg_temp_%'
              AND has_schema_privilege(s.oid, 'CREATE')
       )
       -- PostgreSQL grants EXECUTE on new functions to PUBLIC by default.
       -- A LOGIN without SELECT on foreign business tables can still call an
       -- owner-privileged SECURITY DEFINER routine and read or write through
       -- that owner's privileges. A dedicated reader may not execute any
       -- reachable non-system SECURITY DEFINER function or procedure.
       -- Both effective schema USAGE and effective routine EXECUTE matter.
       AND NOT EXISTS (
           SELECT 1 FROM pg_catalog.pg_proc f
             JOIN pg_catalog.pg_namespace s ON s.oid = f.pronamespace
            WHERE f.prosecdef
              AND s.nspname NOT IN ('pg_catalog', 'information_schema')
              AND s.nspname NOT LIKE 'pg_toast%'
              AND s.nspname NOT LIKE 'pg_temp_%'
              AND has_schema_privilege(s.oid, 'USAGE')
              AND has_function_privilege(f.oid, 'EXECUTE')
       )
       -- Sequence ACLs are independent of table/column privileges.
       -- USAGE or UPDATE permits nextval() to advance persisted state;
       -- SELECT permits inspecting sequence state outside this reader's
       -- exact seven-table allowlist. Reject effective rights anywhere
       -- in non-system namespaces, including grants through PUBLIC.
       AND NOT EXISTS (
           SELECT 1
             FROM pg_catalog.pg_class c
             JOIN pg_catalog.pg_namespace s ON s.oid = c.relnamespace
            WHERE c.relkind = 'S'
              AND s.nspname NOT IN ('pg_catalog', 'information_schema')
              AND s.nspname NOT LIKE 'pg_toast%'
              AND s.nspname NOT LIKE 'pg_temp_%'
              -- SQL planner may reorder AND predicates: protect the
              -- sequence-only ACL function from non-sequence relkinds.
              AND CASE WHEN c.relkind = 'S'
                       THEN has_sequence_privilege(c.oid, 'SELECT,USAGE,UPDATE')
                       ELSE false END
       )
       AND NOT pg_has_role(a.oid, n.nspowner, 'MEMBER')
       -- Even NOINHERIT memberships may permit SET ROLE to a privileged
       -- identity after startup. This dedicated service login must belong
       -- to no other database role, including group/NOLOGIN roles.
       AND NOT EXISTS (
           SELECT 1 FROM pg_catalog.pg_auth_members m WHERE m.member=a.oid
       )
       AND (
           SELECT count(*) = (SELECT count(*) FROM required)
              AND COALESCE(bool_and(
                  c.relkind IN ('r', 'p')
                  AND has_table_privilege(c.oid, 'SELECT')
                  AND CASE WHEN (SELECT name FROM writer) <> '' AND c.relname=(SELECT name FROM writer)
                    THEN
                      -- Writer is INSERT-only plus UPDATE(revoked_at). The
                      -- v16 trigger enforces the single terminal transition.
                      has_table_privilege(c.oid, 'INSERT')
                      AND NOT (has_table_privilege(c.oid, 'UPDATE') OR has_table_privilege(c.oid, 'DELETE') OR has_table_privilege(c.oid, 'TRUNCATE') OR has_table_privilege(c.oid, 'REFERENCES') OR has_table_privilege(c.oid, 'TRIGGER'))
                      AND EXISTS (
                        SELECT 1 FROM pg_catalog.pg_attribute ca
                         WHERE ca.attrelid=c.oid AND ca.attnum>0 AND NOT ca.attisdropped
                           AND ca.attname='revoked_at'
                           AND has_column_privilege(c.oid, ca.attnum, 'UPDATE')
                           AND NOT has_column_privilege(c.oid, ca.attnum, 'UPDATE WITH GRANT OPTION')
                      )
                      AND NOT has_table_privilege(c.oid, 'INSERT WITH GRANT OPTION')
                      AND NOT has_table_privilege(c.oid, 'SELECT WITH GRANT OPTION')
                      AND NOT EXISTS (
                        SELECT 1 FROM pg_catalog.pg_attribute ca
                        -- A NULL or zero-dimensional empty column ACL has
                        -- no explicit entries. aclexplode('{}') raises 22023.
                        CROSS JOIN LATERAL pg_catalog.aclexplode(
                          CASE WHEN pg_catalog.array_ndims(ca.attacl)=1
                               THEN ca.attacl ELSE NULL::pg_catalog.aclitem[] END
                        ) acl
                         WHERE ca.attrelid=c.oid AND ca.attnum>0 AND NOT ca.attisdropped
                           AND acl.grantee IN (0::oid, a.oid)
                           AND acl.privilege_type IN ('INSERT','REFERENCES')
                      )
                      AND NOT EXISTS (
                        SELECT 1 FROM pg_catalog.pg_attribute ca
                         WHERE ca.attrelid=c.oid AND ca.attnum>0 AND NOT ca.attisdropped
                           AND ca.attname <> 'revoked_at'
                           AND has_column_privilege(c.oid, ca.attnum, 'UPDATE')
                      )
                    WHEN $6::boolean AND c.relname='reviewer_grant_audit'
                    THEN
                      has_table_privilege(c.oid, 'INSERT')
                      AND NOT has_table_privilege(c.oid, 'UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')
                      AND NOT has_table_privilege(c.oid, 'SELECT WITH GRANT OPTION')
                      AND NOT has_table_privilege(c.oid, 'INSERT WITH GRANT OPTION')
                      AND NOT has_any_column_privilege(c.oid, 'UPDATE,REFERENCES')
                      AND NOT EXISTS (
                        SELECT 1 FROM pg_catalog.pg_attribute ca
                        CROSS JOIN LATERAL pg_catalog.aclexplode(
                          CASE WHEN pg_catalog.array_ndims(ca.attacl)=1
                               THEN ca.attacl ELSE NULL::pg_catalog.aclitem[] END
                        ) acl
                        WHERE ca.attrelid=c.oid AND ca.attnum>0 AND NOT ca.attisdropped
                          AND acl.grantee IN (0::oid,a.oid)
                      )
                    WHEN $5::boolean AND c.relname IN ('admission_tenants','admission_projects','admission_principals','admission_memberships')
                    THEN
                      NOT has_table_privilege(c.oid, 'INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')
                      AND NOT has_table_privilege(c.oid, 'SELECT WITH GRANT OPTION')
                      AND NOT has_any_column_privilege(c.oid, 'INSERT,REFERENCES')
                      AND EXISTS (
                        SELECT 1 FROM pg_catalog.pg_attribute ca
                        WHERE ca.attrelid=c.oid AND ca.attnum>0 AND NOT ca.attisdropped
                          AND ca.attname='enabled'
                          AND has_column_privilege(c.oid,ca.attnum,'UPDATE')
                          AND NOT has_column_privilege(c.oid,ca.attnum,'UPDATE WITH GRANT OPTION')
                      )
                      AND NOT EXISTS (
                        SELECT 1 FROM pg_catalog.pg_attribute ca
                        WHERE ca.attrelid=c.oid AND ca.attnum>0 AND NOT ca.attisdropped
                          AND ((ca.attname<>'enabled' AND has_column_privilege(c.oid,ca.attnum,'UPDATE'))
                            OR has_column_privilege(c.oid,ca.attnum,'SELECT WITH GRANT OPTION'))
                      )
                    ELSE
                      NOT (has_table_privilege(c.oid, 'INSERT') OR has_table_privilege(c.oid, 'UPDATE') OR has_table_privilege(c.oid, 'DELETE') OR has_table_privilege(c.oid, 'TRUNCATE') OR has_table_privilege(c.oid, 'REFERENCES') OR has_table_privilege(c.oid, 'TRIGGER'))
                      AND NOT (has_any_column_privilege(c.oid, 'INSERT') OR has_any_column_privilege(c.oid, 'UPDATE') OR has_any_column_privilege(c.oid, 'REFERENCES'))
                  END
                  AND NOT pg_has_role(a.oid, c.relowner, 'MEMBER')
              ), false)
             FROM pg_catalog.pg_class c
            WHERE c.relnamespace = n.oid
              AND c.relname IN (SELECT name FROM required)
       )
       -- Reject effective grants on application relations outside the
       -- configured catalog schema as well. Checking current_schema()
       -- alone lets a read-only login keep unrelated cross-schema access.
       -- Built-in catalog and ephemeral PostgreSQL namespaces are not
       -- business data schemas and have their own system ACL semantics.
       AND NOT EXISTS (
           SELECT 1
             FROM pg_catalog.pg_class c
             JOIN pg_catalog.pg_namespace s ON s.oid = c.relnamespace
            WHERE s.oid <> n.oid
              AND s.nspname NOT IN ('pg_catalog', 'information_schema')
              AND s.nspname NOT LIKE 'pg_toast%'
              AND s.nspname NOT LIKE 'pg_temp_%'
              AND c.relkind IN ('r','p','v','m','f')
              AND (
                  has_table_privilege(c.oid, 'SELECT')
                  OR has_table_privilege(c.oid, 'INSERT') OR has_table_privilege(c.oid, 'UPDATE') OR has_table_privilege(c.oid, 'DELETE') OR has_table_privilege(c.oid, 'TRUNCATE') OR has_table_privilege(c.oid, 'REFERENCES') OR has_table_privilege(c.oid, 'TRIGGER')
                  OR has_any_column_privilege(c.oid, 'SELECT') OR has_any_column_privilege(c.oid, 'INSERT') OR has_any_column_privilege(c.oid, 'UPDATE') OR has_any_column_privilege(c.oid, 'REFERENCES')
              )
       )
       AND NOT EXISTS (
           SELECT 1 FROM pg_catalog.pg_class c
            WHERE c.relnamespace = n.oid
              AND c.relkind IN ('r','p','v','m','f')
              AND c.relname NOT IN (SELECT name FROM required)
              AND (
                  has_table_privilege(c.oid, 'SELECT')
                  OR has_table_privilege(c.oid,
                      'INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')
                  OR has_any_column_privilege(c.oid, 'SELECT,INSERT,UPDATE,REFERENCES')
              )
       )
      FROM actor a CROSS JOIN namespace n
), false)
`
	var allowed bool
	if err := query.QueryRow(ctx, check, required, login, schema, writerTable, catalogLock, auditWriter).Scan(&allowed); err != nil {
		return fmt.Errorf("ACP authority database role attestation query failed: %w", err)
	}
	if !allowed {
		return errors.New("ACP authority database role is not least-privilege for the requested profile")
	}
	return nil
}
