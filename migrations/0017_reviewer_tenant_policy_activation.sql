BEGIN;

-- Explicit v17 operator cutover marker. The checksum ledger binds this
-- source; the singleton binds the trusted, deployment-specific LOGIN set.
-- No tenant, role, credential, permission or grant is seeded.
CREATE TABLE reviewer_tenant_policy_activation (
    singleton boolean PRIMARY KEY CHECK (singleton),
    binding_sha256 text NOT NULL CHECK (binding_sha256 ~ '^[0-9a-f]{64}$')
);
REVOKE ALL ON reviewer_tenant_policy_activation FROM PUBLIC;

COMMIT;
