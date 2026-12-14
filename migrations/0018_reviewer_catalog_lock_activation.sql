BEGIN;

-- Explicit owner-only v18 cutover. No role or grant is seeded by this SQL.
-- The migration runner installs and verifies the bound lock-only profile.
CREATE TABLE reviewer_catalog_lock_activation (
    singleton boolean PRIMARY KEY CHECK (singleton),
    binding_sha256 text NOT NULL CHECK (binding_sha256 ~ '^[0-9a-f]{64}$')
);
REVOKE ALL ON reviewer_catalog_lock_activation FROM PUBLIC;

COMMIT;
