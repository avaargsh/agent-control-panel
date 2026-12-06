package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/avaargsh/agent-control-panel/internal/admission"
	"github.com/jackc/pgx/v5"
)

var reviewerAuditTenant = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$`)

const reviewerAuditTerminalBody = `
BEGIN
    RAISE EXCEPTION 'reviewer grant audit history is append-only' USING ERRCODE = '23514';
END;
`

type reviewerAuditEvidenceCandidate struct {
	RequestID       string
	IssuerPrincipal string
	AuthorityDigest string
}

// installReviewerGrantAuditCandidate installs a disposable, owner-managed
// trial relation. It is intentionally not a versioned migration or a
// serving-role profile. Only the explicitly pinned LOGIN receives rights.
func installReviewerGrantAuditCandidate(ctx context.Context, tx pgx.Tx, schema, login string, oid uint32, tenant string) error {
	if ctx == nil || tx == nil || !reviewerMutationSchema.MatchString(schema) ||
		strings.HasPrefix(schema, "pg_") || schema == "information_schema" ||
		!reviewerMutationSchema.MatchString(login) || oid == 0 || !reviewerAuditTenant.MatchString(tenant) {
		return errors.New("invalid reviewer audit trial binding")
	}
	var safe bool
	if err := tx.QueryRow(ctx, `
		SELECT current_user=session_user AND EXISTS (
		  SELECT 1 FROM pg_catalog.pg_namespace n JOIN pg_catalog.pg_roles o ON o.oid=n.nspowner
		  WHERE n.nspname=$1 AND o.rolname=current_user
		) AND EXISTS (
		  SELECT 1 FROM pg_catalog.pg_roles r WHERE r.rolname=$2 AND r.oid=$3::oid
		    AND r.rolcanlogin AND r.rolname<>session_user
		    AND NOT (r.rolsuper OR r.rolbypassrls OR r.rolcreatedb OR r.rolcreaterole OR r.rolreplication)
		    AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_auth_members m WHERE m.member=r.oid OR m.roleid=r.oid)
		)
	`, schema, login, oid).Scan(&safe); err != nil || !safe {
		return errors.New("reviewer audit trial owner or LOGIN rejected")
	}
	rel := pgx.Identifier{schema, "reviewer_grant_audit_candidate"}.Sanitize()
	grant := pgx.Identifier{schema, "admission_reviewer_grants"}.Sanitize()
	guard := pgx.Identifier{schema, "guard_reviewer_audit_candidate_mutation"}.Sanitize()
	role := pgx.Identifier{login}.Sanitize()
	predicate := fmt.Sprintf("tenant_id='%s' AND session_user='%s'::name AND current_user=session_user AND EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname=session_user AND oid=%d::oid AND rolcanlogin AND NOT rolsuper AND NOT rolbypassrls)", tenant, login, oid)
	stmts := []string{
		"CREATE TABLE " + rel + ` (
			tenant_id text NOT NULL,
			request_id uuid NOT NULL,
			principal_id text NOT NULL,
			operation_id uuid NOT NULL,
			action_hash text NOT NULL CHECK (action_hash ~ '^[0-9a-f]{64}$'),
			permission text NOT NULL,
			command text NOT NULL CHECK (command IN ('issue','revoke')),
			issuer_principal text NOT NULL CHECK (length(issuer_principal) BETWEEN 1 AND 128),
			authority_digest text NOT NULL CHECK (authority_digest ~ '^[0-9a-f]{64}$'),
			request_digest text NOT NULL CHECK (request_digest ~ '^[0-9a-f]{64}$'),
			changed boolean NOT NULL,
			revoked_at timestamptz,
			recorded_at timestamptz NOT NULL DEFAULT pg_catalog.clock_timestamp(),
			PRIMARY KEY (tenant_id,request_id),
			CHECK ((command='issue' AND revoked_at IS NULL) OR (command='revoke' AND revoked_at IS NOT NULL)),
			FOREIGN KEY (tenant_id,principal_id,operation_id,action_hash,permission)
				REFERENCES ` + grant + `(tenant_id,principal_id,operation_id,action_hash,permission)
		)`,
		"CREATE FUNCTION " + guard + "() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $audit$" + reviewerAuditTerminalBody + "$audit$",
		"REVOKE ALL ON FUNCTION " + guard + "() FROM PUBLIC",
		"CREATE TRIGGER reviewer_audit_candidate_row_guard BEFORE UPDATE OR DELETE ON " + rel + " FOR EACH ROW EXECUTE FUNCTION " + guard + "()",
		"CREATE TRIGGER reviewer_audit_candidate_truncate_guard BEFORE TRUNCATE ON " + rel + " FOR EACH STATEMENT EXECUTE FUNCTION " + guard + "()",
		"ALTER TABLE " + rel + " ENABLE ALWAYS TRIGGER reviewer_audit_candidate_row_guard",
		"ALTER TABLE " + rel + " ENABLE ALWAYS TRIGGER reviewer_audit_candidate_truncate_guard",
		"REVOKE ALL ON " + rel + " FROM PUBLIC",
		"GRANT SELECT,INSERT ON " + rel + " TO " + role,
		"ALTER TABLE " + rel + " ENABLE ROW LEVEL SECURITY",
		"CREATE POLICY audit_candidate_read ON " + rel + " FOR SELECT TO " + role + " USING (" + predicate + ")",
		"CREATE POLICY audit_candidate_append ON " + rel + " FOR INSERT TO " + role + " WITH CHECK (" + predicate + ")",
	}
	for _, stmt := range stmts {
		if _, err := tx.Exec(ctx, stmt); err != nil {
			return err
		}
	}
	return verifyReviewerAuditTerminalCandidate(ctx, tx, schema)
}

// verifyReviewerAuditTerminalCandidate is a point-in-time catalog check.
// It shares the installed function source; it does not authorize a Writer
// or fence privileged concurrent DDL.
func verifyReviewerAuditTerminalCandidate(ctx context.Context, tx pgx.Tx, schema string) error {
	if ctx == nil || tx == nil || !reviewerMutationSchema.MatchString(schema) ||
		strings.HasPrefix(schema, "pg_") || schema == "information_schema" {
		return errors.New("invalid reviewer audit schema")
	}
	rel := pgx.Identifier{schema, "reviewer_grant_audit_candidate"}.Sanitize()
	var safe bool
	err := tx.QueryRow(ctx, `
		WITH relation AS (
		  SELECT oid,relowner,relnamespace FROM pg_catalog.pg_class
		  WHERE oid=pg_catalog.to_regclass($1) AND relkind='r' AND relpersistence='p'
		), fn AS (
		  SELECT p.oid FROM pg_catalog.pg_proc p
		  JOIN relation r ON p.pronamespace=r.relnamespace AND p.proowner=r.relowner
		  JOIN pg_catalog.pg_language l ON l.oid=p.prolang
		  WHERE p.proname='guard_reviewer_audit_candidate_mutation' AND p.pronargs=0
		    AND p.prorettype='pg_catalog.trigger'::regtype AND l.lanname='plpgsql'
		    AND NOT p.prosecdef AND p.provolatile='v' AND p.prokind='f'
		    AND p.proconfig=ARRAY['search_path=pg_catalog'] AND p.prosrc=$2
		    AND NOT EXISTS (
		      SELECT 1 FROM pg_catalog.aclexplode(coalesce(p.proacl,pg_catalog.acldefault('f',p.proowner))) a
		      WHERE a.grantee<>p.proowner
		    )
		), expected(name,kind) AS (
		  VALUES ('reviewer_audit_candidate_row_guard',27),('reviewer_audit_candidate_truncate_guard',34)
		)
		SELECT (SELECT count(*) FROM fn)=1
		  AND (SELECT count(*) FROM pg_catalog.pg_trigger t JOIN relation r ON r.oid=t.tgrelid WHERE NOT t.tgisinternal)=2
		  AND (SELECT count(*) FROM expected e
		    JOIN pg_catalog.pg_trigger t ON t.tgname=e.name AND t.tgtype=e.kind
		    JOIN relation r ON r.oid=t.tgrelid JOIN fn f ON f.oid=t.tgfoid
		    WHERE NOT t.tgisinternal AND t.tgenabled='A' AND t.tgnargs=0
		      AND t.tgqual IS NULL AND t.tgconstraint=0 AND NOT t.tgdeferrable
		      AND NOT t.tginitdeferred AND t.tgoldtable IS NULL AND t.tgnewtable IS NULL)=2
	`, rel, reviewerAuditTerminalBody).Scan(&safe)
	if err != nil || !safe {
		return fmt.Errorf("reviewer audit terminal authority drift: %v", err)
	}
	return nil
}

// applyReviewerGrantAuditCandidate is an unmounted storage prototype.
// Evidence is a fixture input until a trusted issuer/action attestation
// supplies it. A historical replay is NOT a current authorization. The
// outer transaction must still commit; no ACK-loss recovery is claimed.
func applyReviewerGrantAuditCandidate(ctx context.Context, tx pgx.Tx, schema string, q admission.ReviewerGrantIntent, e reviewerAuditEvidenceCandidate) (reviewerGrantMutationResult, error) {
	var out reviewerGrantMutationResult
	if ctx == nil || tx == nil || !reviewerMutationSchema.MatchString(schema) ||
		strings.HasPrefix(schema, "pg_") || schema == "information_schema" ||
		!reviewerMutationUUID.MatchString(e.RequestID) || !reviewerAuditTenant.MatchString(e.IssuerPrincipal) ||
		!reviewerMutationDigest.MatchString(e.AuthorityDigest) || e.IssuerPrincipal == q.PrincipalID {
		return out, errors.New("invalid reviewer audit evidence")
	}
	var serializable bool
	if err := tx.QueryRow(ctx, "SELECT pg_catalog.current_setting('transaction_isolation')='serializable' AND pg_catalog.current_setting('transaction_read_only')='off'").Scan(&serializable); err != nil || !serializable {
		return out, errors.New("reviewer audit operation requires a writable serializable transaction")
	}
	if err := verifyReviewerAuditTerminalCandidate(ctx, tx, schema); err != nil {
		return out, err
	}
	q.ExpiresAt = q.ExpiresAt.UTC()
	raw, err := json.Marshal(struct {
		Intent   admission.ReviewerGrantIntent
		Evidence reviewerAuditEvidenceCandidate
	}{q, e})
	if err != nil {
		return out, err
	}
	digest := fmt.Sprintf("%x", sha256.Sum256(append([]byte("acp-reviewer-grant-audit-candidate-v1\x00"), raw...)))
	nested, err := tx.Begin(ctx)
	if err != nil {
		return out, err
	}
	defer func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = nested.Rollback(cleanup)
	}()
	rel := pgx.Identifier{schema, "reviewer_grant_audit_candidate"}.Sanitize()
	var stored string
	var revoked *time.Time
	err = nested.QueryRow(ctx, "SELECT request_digest,changed,revoked_at FROM "+rel+" WHERE tenant_id=$1 AND request_id=$2::uuid", q.TenantID, e.RequestID).Scan(&stored, &out.Changed, &revoked)
	if err == nil {
		if stored != digest {
			return reviewerGrantMutationResult{}, errReviewerGrantBindingConflict
		}
		if revoked != nil {
			out.RevokedAt = *revoked
		}
		if err := nested.Commit(ctx); err != nil {
			return reviewerGrantMutationResult{}, err
		}
		return out, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return reviewerGrantMutationResult{}, err
	}
	out, err = applyReviewerGrantMutationCandidate(ctx, nested, schema, q)
	if err != nil {
		return reviewerGrantMutationResult{}, err
	}
	var revokedValue any
	if !out.RevokedAt.IsZero() {
		revokedValue = out.RevokedAt
	}
	_, err = nested.Exec(ctx, "INSERT INTO "+rel+" (tenant_id,request_id,principal_id,operation_id,action_hash,permission,command,issuer_principal,authority_digest,request_digest,changed,revoked_at) VALUES ($1,$2::uuid,$3,$4::uuid,$5,$6,$7,$8,$9,$10,$11,$12)", q.TenantID, e.RequestID, q.PrincipalID, q.OperationID, q.ActionHash, q.Permission, q.Command, e.IssuerPrincipal, e.AuthorityDigest, digest, out.Changed, revokedValue)
	if err != nil {
		return reviewerGrantMutationResult{}, fmt.Errorf("append reviewer grant audit: %w", err)
	}
	if err := nested.Commit(ctx); err != nil {
		return reviewerGrantMutationResult{}, err
	}
	return out, nil
}
