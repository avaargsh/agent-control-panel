# Agent task boundaries

- Derive the requested outcome, permitted files, invariants, and acceptance checks before editing. Search narrowly when paths are unknown.
- Read-only review/diagnosis means report only; do not modify files or run active probes unless requested.
- Make the smallest sufficient change using existing contracts, dependencies, tests, and CI. Do not add frameworks, compatibility layers, feature flags, or generic abstractions without a demonstrated requirement.
- Fix failures caused by the requested change and rerun affected checks. Expand validation only for a concrete risk or failure; never treat an older commit's CI as exact-head evidence.
- Preserve security, authorization, durable state, idempotency, and recovery invariants; these require risk-appropriate regression evidence.
- Finding an unrelated defect does not authorize fixing it. Report nonblocking findings separately.
- Do not create a new Draft PR, stacked branch, or governance document when an existing PR or artifact can carry the change.
- Within the authorized scope, proceed without repeated approvals. Stop when acceptance is met; report changed files, evidence, and unknowns. Do not deploy or change production resources without explicit authorization.

## Repository-specific invariants

- ACP owns Tenant/Project, Agent/Release, SessionIdentity and RunIntent authority only. Runtime execution, EngageGuard approvals/protected effects, and external query execution retain separate authority.

## Development baseline convergence

- Use the current approved architecture, one owner per capability and one canonical contract. Verify exact main, candidate HEAD, integration dependencies and test evidence before editing. Reuse the existing candidate.
- Replace obsolete internal interfaces in one change: inventory all callers, migrate producers and consumers together, then delete the old path and its tests. Keep required external protocol boundaries, fail-closed safety, and recovery; never reclassify them as compatibility debt.
- Pin only supported toolchains, lockfiles and image digests. Remove a test-matrix entry only when it is outside the agreed support scope and no required gate relies on it.
- Schema resets are limited to proven disposable fixtures. Before changing migration lineage or persistent state, identify deployed schemas, verify backup and rollback, and obtain required approval. Never infer disposability from a development label.
- Validate a clean local build and fresh database, then run applicable real integration, cross-project, end-to-end and security gates, on exact revisions. Record commands, environment, outcomes and skipped checks. Report HOLD when necessary evidence is unavailable; no bypass or unverified publication.
- Close superseded PRs only after checking preserved behavior, source coverage and downstream references. Preserve recovery refs. Keep existing repository-specific authority and release constraints in force.
