-- Candidate for a separately provisioned, independent Head acceptance DB.
-- Not a root ACP migration; never apply to the source AgentD database.
-- No service login, signer, reader grant or deployment is provisioned.
BEGIN;

CREATE TABLE public.acp_g05_head_acceptance_ledger (
    scope_digest text NOT NULL CHECK (scope_digest ~ '^sha256:[0-9a-f]{64}$'),
    revision bigint NOT NULL CHECK (revision > 0),
    payload_digest text NOT NULL CHECK (payload_digest ~ '^sha256:[0-9a-f]{64}$'),
    inspect_count bigint NOT NULL CHECK (inspect_count BETWEEN 1 AND 256),
    head_digest text NOT NULL CHECK (head_digest ~ '^sha256:[0-9a-f]{64}$'),
    revoked boolean NOT NULL,
    PRIMARY KEY (scope_digest, revision)
);

REVOKE ALL ON public.acp_g05_head_acceptance_ledger FROM PUBLIC;

COMMIT;
