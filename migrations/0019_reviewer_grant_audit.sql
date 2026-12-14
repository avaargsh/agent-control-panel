BEGIN;

-- Owner-only v19 audit ledger. No serving roles, grants, or rows are seeded.
CREATE TABLE reviewer_grant_audit (
    tenant_id text NOT NULL,
    request_id uuid NOT NULL,
    project_id text NOT NULL,
    principal_id text NOT NULL,
    client_id text NOT NULL,
    operation_id uuid NOT NULL,
    action_hash text NOT NULL CHECK (action_hash ~ '^[0-9a-f]{64}$'),
    permission text NOT NULL CHECK (permission IN ('approval.query','approval.decide','approval.revoke')),
    policy_revision text NOT NULL,
    command text NOT NULL CHECK (command IN ('issue','revoke')),
    requested_expires_at timestamptz,
    issuer_principal text NOT NULL CHECK (length(issuer_principal) BETWEEN 1 AND 128 AND issuer_principal <> principal_id),
    authority_digest text NOT NULL CHECK (authority_digest ~ '^[0-9a-f]{64}$'),
    request_digest text NOT NULL CHECK (request_digest ~ '^[0-9a-f]{64}$'),
    changed boolean NOT NULL,
    revoked_at timestamptz,
    recorded_at timestamptz NOT NULL DEFAULT pg_catalog.clock_timestamp(),
    PRIMARY KEY (tenant_id,request_id),
    CHECK (isfinite(recorded_at)),
    CHECK ((command='issue' AND requested_expires_at IS NOT NULL AND isfinite(requested_expires_at) AND revoked_at IS NULL)
        OR (command='revoke' AND requested_expires_at IS NULL AND revoked_at IS NOT NULL AND isfinite(revoked_at))),
    FOREIGN KEY (tenant_id,principal_id,operation_id,action_hash,permission)
        REFERENCES admission_reviewer_grants(tenant_id,principal_id,operation_id,action_hash,permission),
    FOREIGN KEY (tenant_id,project_id,principal_id,client_id)
        REFERENCES admission_memberships(tenant_id,project_id,principal_id,client_id)
);
REVOKE ALL ON reviewer_grant_audit FROM PUBLIC;

CREATE FUNCTION guard_reviewer_audit_mutation() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog AS $audit$
BEGIN
    RAISE EXCEPTION 'reviewer grant audit history is append-only' USING ERRCODE = '23514';
END;
$audit$;
REVOKE ALL ON FUNCTION guard_reviewer_audit_mutation() FROM PUBLIC;
CREATE TRIGGER reviewer_audit_row_guard BEFORE UPDATE OR DELETE
    ON reviewer_grant_audit FOR EACH ROW EXECUTE FUNCTION guard_reviewer_audit_mutation();
CREATE TRIGGER reviewer_audit_truncate_guard BEFORE TRUNCATE
    ON reviewer_grant_audit FOR EACH STATEMENT EXECUTE FUNCTION guard_reviewer_audit_mutation();
ALTER TABLE reviewer_grant_audit ENABLE ALWAYS TRIGGER reviewer_audit_row_guard;
ALTER TABLE reviewer_grant_audit ENABLE ALWAYS TRIGGER reviewer_audit_truncate_guard;

COMMIT;
