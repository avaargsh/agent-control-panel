BEGIN;

-- Empty authority by default. Only explicitly trusted provisioning roles
-- may INSERT grant and revocation records; evidence readers need SELECT
-- only. The immutable subscription identity cannot be renewed or restored
-- in place. A replacement entitlement needs a new subscription ID.
CREATE TABLE das_entitlements (
    tenant_id text NOT NULL,
    subscription_id text NOT NULL CHECK (length(subscription_id) BETWEEN 1 AND 128),
    principal_id text NOT NULL,
    package_id text NOT NULL CHECK (length(package_id) BETWEEN 1 AND 128),
    policy_revision text NOT NULL CHECK (length(policy_revision) BETWEEN 1 AND 128),
    valid_from timestamptz NOT NULL,
    valid_until timestamptz NOT NULL,
    CHECK (isfinite(valid_from) AND isfinite(valid_until) AND valid_from < valid_until),
    PRIMARY KEY (tenant_id, subscription_id),
    FOREIGN KEY (tenant_id, principal_id)
        REFERENCES admission_principals (tenant_id, principal_id)
        ON UPDATE RESTRICT ON DELETE RESTRICT
);

CREATE TABLE das_entitlement_revocations (
    tenant_id text NOT NULL,
    subscription_id text NOT NULL,
    revoked_at timestamptz NOT NULL DEFAULT clock_timestamp() CHECK (isfinite(revoked_at)),
    PRIMARY KEY (tenant_id, subscription_id),
    FOREIGN KEY (tenant_id, subscription_id)
        REFERENCES das_entitlements (tenant_id, subscription_id)
        ON UPDATE RESTRICT ON DELETE RESTRICT
);

ALTER TABLE das_entitlements ENABLE ROW LEVEL SECURITY;
ALTER TABLE das_entitlements FORCE ROW LEVEL SECURITY;
ALTER TABLE das_entitlement_revocations ENABLE ROW LEVEL SECURITY;
ALTER TABLE das_entitlement_revocations FORCE ROW LEVEL SECURITY;

CREATE POLICY das_entitlements_tenant ON das_entitlements
    FOR ALL
    USING (tenant_id = current_setting('app.tenant_id', true))
    WITH CHECK (tenant_id = current_setting('app.tenant_id', true));
CREATE POLICY das_entitlement_revocations_tenant ON das_entitlement_revocations
    FOR ALL
    USING (tenant_id = current_setting('app.tenant_id', true))
    WITH CHECK (tenant_id = current_setting('app.tenant_id', true));

CREATE FUNCTION reject_das_entitlement_mutation()
RETURNS trigger LANGUAGE plpgsql AS $das$
BEGIN
    RAISE EXCEPTION 'DAS entitlement history is immutable';
END;
$das$;

CREATE TRIGGER das_entitlements_no_update_delete
BEFORE UPDATE OR DELETE ON das_entitlements
FOR EACH ROW EXECUTE FUNCTION reject_das_entitlement_mutation();
CREATE TRIGGER das_entitlements_no_truncate
BEFORE TRUNCATE ON das_entitlements
FOR EACH STATEMENT EXECUTE FUNCTION reject_das_entitlement_mutation();
CREATE TRIGGER das_entitlement_revocations_no_update_delete
BEFORE UPDATE OR DELETE ON das_entitlement_revocations
FOR EACH ROW EXECUTE FUNCTION reject_das_entitlement_mutation();
CREATE TRIGGER das_entitlement_revocations_no_truncate
BEFORE TRUNCATE ON das_entitlement_revocations
FOR EACH STATEMENT EXECUTE FUNCTION reject_das_entitlement_mutation();

REVOKE ALL ON TABLE das_entitlements, das_entitlement_revocations FROM PUBLIC;
REVOKE ALL ON FUNCTION reject_das_entitlement_mutation() FROM PUBLIC;

COMMIT;
