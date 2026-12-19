package main

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
)

// reviewerAuditRuntimeFingerprint binds the v18 profile to the formal
// v20 audit relation metadata, including structural and terminal guards.
// Only a separately owner-attested out-of-band pin may be trusted. It
// does not read ledger rows, establish issuer authenticity, or fence DDL.
func reviewerAuditRuntimeFingerprint(ctx context.Context, query authorityRoleQuery, schema string) (string, error) {
	if ctx == nil || query == nil || schema == "" {
		return "", errors.New("reviewer audit runtime profile unavailable")
	}
	base, err := reviewerCatalogProfileFingerprint(ctx, query, schema)
	if err != nil {
		return "", err
	}
	var canonical string
	err = query.QueryRow(ctx, `
		SELECT pg_catalog.jsonb_build_object(
		  'database',(SELECT oid FROM pg_catalog.pg_database WHERE datname=pg_catalog.current_database()),
		  'namespace',n.oid,'owner',c.relowner,'oid',c.oid,'kind',c.relkind,
		  'persistence',c.relpersistence,'rls',c.relrowsecurity,'force',c.relforcerowsecurity,
		  'acl',(SELECT coalesce(pg_catalog.jsonb_agg(pg_catalog.jsonb_build_array(a.grantor,a.grantee,a.privilege_type,a.is_grantable)
		    ORDER BY a.grantor,a.grantee,a.privilege_type,a.is_grantable),'[]'::jsonb)
		    FROM pg_catalog.aclexplode(coalesce(c.relacl,pg_catalog.acldefault('r',c.relowner))) a),
		  'columns',(SELECT coalesce(pg_catalog.jsonb_agg(pg_catalog.jsonb_build_array(a.attnum,a.attname,a.atttypid,a.atttypmod,a.attnotnull,
		    a.attidentity,a.attgenerated,a.attcollation,a.attisdropped,
		    pg_catalog.pg_get_expr(d.adbin,d.adrelid,false),a.attacl) ORDER BY a.attnum),'[]'::jsonb)
		    FROM pg_catalog.pg_attribute a LEFT JOIN pg_catalog.pg_attrdef d ON d.adrelid=a.attrelid AND d.adnum=a.attnum
		    WHERE a.attrelid=c.oid AND a.attnum>0),
		  'policies',(SELECT coalesce(pg_catalog.jsonb_agg(pg_catalog.jsonb_build_array(p.polname,p.polcmd,p.polpermissive,p.polroles,
		    pg_catalog.pg_get_expr(p.polqual,p.polrelid,false),pg_catalog.pg_get_expr(p.polwithcheck,p.polrelid,false))
		    ORDER BY p.polname),'[]'::jsonb) FROM pg_catalog.pg_policy p WHERE p.polrelid=c.oid),
		  'constraints',(SELECT coalesce(pg_catalog.jsonb_agg(pg_catalog.jsonb_build_array(k.oid,k.conname,k.contype,k.confrelid,k.conindid,
		    k.convalidated,k.condeferrable,k.condeferred,pg_catalog.pg_get_constraintdef(k.oid,false))
		    ORDER BY k.oid),'[]'::jsonb) FROM pg_catalog.pg_constraint k WHERE k.conrelid=c.oid),
		  'indexes',(SELECT coalesce(pg_catalog.jsonb_agg(pg_catalog.jsonb_build_array(i.indexrelid,i.indisvalid,i.indisready,i.indislive,
		    i.indisunique,pg_catalog.pg_get_indexdef(i.indexrelid)) ORDER BY i.indexrelid),'[]'::jsonb)
		    FROM pg_catalog.pg_index i WHERE i.indrelid=c.oid),
		  'rules',(SELECT coalesce(pg_catalog.jsonb_agg(pg_catalog.jsonb_build_array(r.oid,r.rulename,r.ev_enabled,pg_catalog.pg_get_ruledef(r.oid,false))
		    ORDER BY r.oid),'[]'::jsonb) FROM pg_catalog.pg_rewrite r WHERE r.ev_class=c.oid),
		  'triggers',(SELECT coalesce(pg_catalog.jsonb_agg(pg_catalog.jsonb_build_array(t.oid,t.tgname,t.tgenabled,t.tgisinternal,
		    pg_catalog.pg_get_triggerdef(t.oid,false),f.oid,f.proowner,f.pronamespace,f.prolang,f.prorettype,f.prosecdef,f.provolatile,
		    f.proconfig,f.prosrc,f.proacl) ORDER BY t.oid),'[]'::jsonb)
		    FROM pg_catalog.pg_trigger t JOIN pg_catalog.pg_proc f ON f.oid=t.tgfoid WHERE t.tgrelid=c.oid)
		)::text
		FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
		WHERE n.nspname=$1 AND c.relname='reviewer_grant_audit'
	`, schema).Scan(&canonical)
	if err != nil {
		return "", fmt.Errorf("measure reviewer audit profile: %w", err)
	}
	return fmt.Sprintf("%x", sha256.Sum256([]byte("acp-reviewer-runtime-profile-v20\x00"+base+"\x00"+canonical))), nil
}
