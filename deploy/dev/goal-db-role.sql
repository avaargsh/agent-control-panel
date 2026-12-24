-- Disposable ACP Goal API service role. Run once as the isolated migration
-- owner, after all migrations. Role/schema names come from psql variables;
-- the random login password comes from the private process environment.
\set ON_ERROR_STOP on
\getenv goal_password ACP_PREVIEW_DB_ROLE_PASSWORD
BEGIN;
CREATE ROLE :"goal_role" LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS PASSWORD :'goal_password';
-- The installed preview separates bootstrap administration from the durable
-- migration owner. Keep the view and the ACL definitions owned by the latter.
\if :{?goal_owner}
SET LOCAL ROLE :"goal_owner";
\endif
GRANT USAGE ON SCHEMA :"goal_schema" TO :"goal_role";
GRANT SELECT ON :"goal_schema".run_capability_locks TO :"goal_role";

-- Preserve the migration verifier's owner-only checksum ledger contract.
-- A fixed, owner-executed read-only view exposes only the required receipt.
CREATE VIEW :"goal_schema".goal_migration_receipt AS
    SELECT version, name, checksum FROM :"goal_schema".schema_migrations;
REVOKE ALL ON :"goal_schema".goal_migration_receipt FROM PUBLIC;
GRANT SELECT ON :"goal_schema".goal_migration_receipt TO :"goal_role";

-- PostgreSQL FOR SHARE requires UPDATE privilege on at least one column per
-- locked table. Allow the lock's UPDATE USING predicate but reject every
-- resulting row with a restrictive WITH CHECK. The owner remains the only
-- local catalog administrator. No INSERT/DELETE/TRUNCATE grant is given.
SELECT format('ALTER TABLE %I.%I ENABLE ROW LEVEL SECURITY', :'goal_schema', name)
FROM unnest(ARRAY['admission_tenants','admission_projects','admission_principals',
                  'admission_memberships','admission_releases','admission_sessions']) AS t(name)
\gexec
SELECT format('GRANT SELECT, UPDATE(enabled) ON %I.%I TO %I', :'goal_schema', name, :'goal_role')
FROM unnest(ARRAY['admission_tenants','admission_projects','admission_principals',
                  'admission_memberships','admission_releases','admission_sessions']) AS t(name)
\gexec
SELECT format('CREATE POLICY preview_goal_catalog_read ON %I.%I FOR SELECT TO %I USING (true)',
              :'goal_schema', name, :'goal_role')
FROM unnest(ARRAY['admission_tenants','admission_projects','admission_principals',
                  'admission_memberships','admission_releases','admission_sessions']) AS t(name)
\gexec
SELECT format('CREATE POLICY preview_goal_catalog_lock ON %I.%I FOR UPDATE TO %I USING (true) WITH CHECK (false)',
              :'goal_schema', name, :'goal_role')
FROM unnest(ARRAY['admission_tenants','admission_projects','admission_principals',
                  'admission_memberships','admission_releases','admission_sessions']) AS t(name)
\gexec
SELECT format('CREATE POLICY preview_goal_catalog_no_write ON %I.%I AS RESTRICTIVE FOR UPDATE TO %I USING (true) WITH CHECK (false)',
              :'goal_schema', name, :'goal_role')
FROM unnest(ARRAY['admission_tenants','admission_projects','admission_principals',
                  'admission_memberships','admission_releases','admission_sessions']) AS t(name)
\gexec

-- Admit only a new authenticated PENDING intent, not a dispatch transition.
ALTER TABLE :"goal_schema".run_intents ENABLE ROW LEVEL SECURITY;
GRANT SELECT, INSERT ON :"goal_schema".run_intents TO :"goal_role";
CREATE POLICY preview_goal_intent_read ON :"goal_schema".run_intents
    FOR SELECT TO :"goal_role" USING (true);
CREATE POLICY preview_goal_intent_create ON :"goal_schema".run_intents
    FOR INSERT TO :"goal_role" WITH CHECK (
        status = 'PENDING' AND version = 1 AND fence_token = 0
        AND admission_issuer IS NOT NULL
        AND admission_external_subject IS NOT NULL
        AND admission_client_id IS NOT NULL
    );

-- Append only the initial creation event for a matching PENDING intent.
-- The Goal process cannot read, publish, update, delete or truncate outbox.
ALTER TABLE :"goal_schema".outbox_events ENABLE ROW LEVEL SECURITY;
GRANT INSERT ON :"goal_schema".outbox_events TO :"goal_role";
CREATE POLICY preview_goal_outbox_create ON :"goal_schema".outbox_events
    FOR INSERT TO :"goal_role" WITH CHECK (
        producer = 'agent-control-panel' AND event_type = 'agent.run-intent.created'
        AND schema_version = 1 AND aggregate_type = 'run_intent'
        AND aggregate_version = 1 AND delivery_state = 'PENDING' AND attempts = 0
        AND published_at IS NULL AND last_error_code IS NULL
        AND EXISTS (
            SELECT 1 FROM :"goal_schema".run_intents i
            WHERE i.id::text = aggregate_id AND i.tenant_id = outbox_events.tenant_id
              AND i.status = 'PENDING' AND i.version = 1 AND i.fence_token = 0
              AND i.admission_issuer IS NOT NULL
        )
    );
COMMIT;
