package main

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"regexp"

	runpg "github.com/avaargsh/agent-control-panel/internal/runintent/postgres"
	"github.com/jackc/pgx/v5"
)

var reviewerRuntimeDigest = regexp.MustCompile(`^[0-9a-f]{64}$`)

// reviewerCatalogProfileFingerprint measures the exact installed profile,
// not its safety. The expected value must be provisioned out of band from
// a trusted owner-side v18 attestation, never learned from the serving DB
// connection itself. It is deployment- and PostgreSQL-version-specific.
func reviewerCatalogProfileFingerprint(ctx context.Context, query authorityRoleQuery, schema string) (string, error) {
	if ctx == nil || query == nil || schema == "" {
		return "", errors.New("reviewer profile fingerprint unavailable")
	}
	var canonical string
	err := query.QueryRow(ctx, `
		WITH relations AS (
		  SELECT c.oid,c.relname,c.relowner,c.relrowsecurity,c.relforcerowsecurity,c.relkind,c.relpersistence
		  FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
		  WHERE n.nspname=$1 AND c.relname IN ('admission_tenants','admission_projects','admission_principals','admission_memberships','admission_reviewer_grants')
		), measured AS (
		  SELECT r.relname, jsonb_build_object(
		    'oid',r.oid,'owner',r.relowner,'rls',r.relrowsecurity,'force',r.relforcerowsecurity,
		    'kind',r.relkind,'persistence',r.relpersistence,
		    'table_acl',(SELECT coalesce(jsonb_agg(jsonb_build_array(a.grantor,a.grantee,a.privilege_type,a.is_grantable)
		       ORDER BY a.grantor,a.grantee,a.privilege_type,a.is_grantable),'[]'::jsonb)
		       FROM pg_catalog.pg_class c CROSS JOIN LATERAL pg_catalog.aclexplode(coalesce(c.relacl,pg_catalog.acldefault('r',c.relowner))) a WHERE c.oid=r.oid),
		    'column_acl',(SELECT coalesce(jsonb_agg(jsonb_build_array(ca.attnum,ca.attname,a.grantor,a.grantee,a.privilege_type,a.is_grantable)
		       ORDER BY ca.attnum,a.grantor,a.grantee,a.privilege_type,a.is_grantable),'[]'::jsonb)
		       FROM pg_catalog.pg_attribute ca CROSS JOIN LATERAL pg_catalog.aclexplode(
		         CASE WHEN pg_catalog.array_ndims(ca.attacl)=1 THEN ca.attacl ELSE NULL::pg_catalog.aclitem[] END) a
		       WHERE ca.attrelid=r.oid AND ca.attnum>0 AND NOT ca.attisdropped),
		    'policies',(SELECT coalesce(jsonb_agg(jsonb_build_array(p.polname,p.polcmd,p.polpermissive,p.polroles,
		       pg_catalog.pg_get_expr(p.polqual,p.polrelid,false),pg_catalog.pg_get_expr(p.polwithcheck,p.polrelid,false)) ORDER BY p.polname),'[]'::jsonb)
		       FROM pg_catalog.pg_policy p WHERE p.polrelid=r.oid)
		  ) AS profile FROM relations r
		)
		SELECT CASE WHEN count(*)=5 THEN jsonb_agg(jsonb_build_array(relname,profile) ORDER BY relname)::text ELSE NULL END FROM measured
	`, schema).Scan(&canonical)
	if err != nil {
		return "", fmt.Errorf("measure reviewer catalog profile: %w", err)
	}
	return fmt.Sprintf("%x", sha256.Sum256([]byte("acp-reviewer-runtime-profile-v18\x00"+canonical))), nil
}

// verifyReviewerLockWriterOnTransaction checks the exact runtime identity,
// effective ACLs and pinned catalog profile on one transaction. No owner
// privileges, TEMP relation or runtime migration is used. The caller must
// repeat this at the write boundary. This is a point-in-time check, not an
// atomic defense against privileged concurrent DDL or external revocation.
func verifyReviewerLockWriterOnTransaction(ctx context.Context, tx pgx.Tx, schema, login string, roleOID uint32, expected string) error {
	return verifyReviewerWriterProfileTransaction(ctx, tx, schema, login, roleOID, expected, false)
}

// verifyReviewerAuditWriterOnTransaction is a separate v20 profile; v18
// callers cannot implicitly gain access to the new audit relation.
func verifyReviewerAuditWriterOnTransaction(ctx context.Context, tx pgx.Tx, schema, login string, roleOID uint32, expected string) error {
	return verifyReviewerWriterProfileTransaction(ctx, tx, schema, login, roleOID, expected, true)
}

func verifyReviewerWriterProfileTransaction(ctx context.Context, tx pgx.Tx, schema, login string, roleOID uint32, expected string, auditWriter bool) error {
	if ctx == nil || tx == nil || schema == "" || login == "" || roleOID == 0 || !reviewerRuntimeDigest.MatchString(expected) {
		return errors.New("reviewer runtime profile pins required")
	}
	var exact bool
	if err := tx.QueryRow(ctx, `
		SELECT pg_catalog.current_setting('transaction_isolation')='serializable'
		  AND pg_catalog.current_setting('transaction_read_only')='off'
		  AND EXISTS (
		    SELECT 1 FROM pg_catalog.pg_roles r
		    WHERE r.rolname=current_user AND current_user=session_user AND r.rolname=$1 AND r.oid=$2::oid
		      AND r.rolcanlogin AND NOT (r.rolsuper OR r.rolbypassrls OR r.rolcreatedb OR r.rolcreaterole OR r.rolreplication)
		      AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_auth_members m WHERE m.member=r.oid OR m.roleid=r.oid)
		  )
	`, login, roleOID).Scan(&exact); err != nil || !exact {
		return errors.New("reviewer runtime identity or transaction rejected")
	}
	required := []string{
		"admission_tenants", "admission_projects", "admission_principals",
		"admission_memberships", "admission_reviewer_grants",
	}
	if auditWriter {
		required = append(required, "reviewer_grant_audit")
	}
	if err := verifyBoundAuthorityRoleProfileWithAudit(ctx, tx, schema, login, required, "admission_reviewer_grants", true, auditWriter); err != nil {
		return err
	}
	fingerprint := reviewerCatalogProfileFingerprint
	if auditWriter {
		fingerprint = reviewerAuditRuntimeFingerprint
	}
	actual, err := fingerprint(ctx, tx, schema)
	if err != nil {
		return err
	}
	if actual != expected {
		return errors.New("reviewer runtime catalog profile drift")
	}
	if err := runpg.VerifyReviewerTerminalAuthority(ctx, tx, schema); err != nil {
		return err
	}
	return nil
}
