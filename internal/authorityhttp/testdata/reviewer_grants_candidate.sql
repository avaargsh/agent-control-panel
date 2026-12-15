-- Disposable acceptance fixture only; not a registered production migration.
-- An empty table grants nothing. The trusted grant writer is not implemented.
CREATE TABLE __SCHEMA__.admission_reviewer_grants (
    tenant_id text NOT NULL,
    project_id text NOT NULL,
    principal_id text NOT NULL,
    client_id text NOT NULL,
    operation_id uuid NOT NULL,
    action_hash text NOT NULL CHECK (action_hash ~ '^[0-9a-f]{64}$'),
    permission text NOT NULL CHECK (permission IN ('approval.query','approval.decide','approval.revoke')),
    policy_revision text NOT NULL,
    expires_at timestamptz NOT NULL,
    revoked_at timestamptz,
    PRIMARY KEY (tenant_id, principal_id, operation_id, action_hash, permission),
    FOREIGN KEY (tenant_id, project_id, principal_id, client_id)
        REFERENCES __SCHEMA__.admission_memberships(tenant_id, project_id, principal_id, client_id)
);
REVOKE ALL ON __SCHEMA__.admission_reviewer_grants FROM PUBLIC;
