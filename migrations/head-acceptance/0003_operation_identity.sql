-- Dedicated acceptance DB only; prior receipts have no operation identity.
BEGIN;

ALTER TABLE public.acp_g05_head_acceptance_ledger
    ADD COLUMN operation_id text,
    ADD CONSTRAINT acp_g05_head_operation_bound CHECK (
        operation_id IS NULL OR
        (NOT revoked AND envelope IS NOT NULL AND length(operation_id) BETWEEN 1 AND 256)
    );

CREATE UNIQUE INDEX acp_g05_head_operation_once
    ON public.acp_g05_head_acceptance_ledger (scope_digest, operation_id)
    WHERE operation_id IS NOT NULL;

COMMIT;
