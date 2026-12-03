-- Dedicated acceptance DB only. Legacy digest-only rows remain readable
-- as checkpoints but cannot be recovered as signed envelopes. No backfill.
BEGIN;

ALTER TABLE public.acp_g05_head_acceptance_ledger
    ADD COLUMN envelope bytea,
    ADD CONSTRAINT acp_g05_head_envelope_bound CHECK (
        envelope IS NULL OR (NOT revoked AND octet_length(envelope) BETWEEN 1 AND 8192)
    );

COMMIT;
