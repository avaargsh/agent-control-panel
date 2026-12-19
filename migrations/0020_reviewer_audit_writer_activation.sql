BEGIN;

-- Explicit owner-only receipt for the v20 trial Writer profile.
CREATE TABLE reviewer_audit_writer_activation (
    singleton boolean PRIMARY KEY CHECK (singleton),
    binding_sha256 text NOT NULL CHECK (binding_sha256 ~ '^[0-9a-f]{64}$')
);
REVOKE ALL ON reviewer_audit_writer_activation FROM PUBLIC;

COMMIT;
