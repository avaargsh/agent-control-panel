# Sandbox-owned Command Journal — pre-Permit, non-dispatch candidate

Status: **draft, non-production**. Tracked by [ACP #70](https://github.com/avaargsh/agent-control-panel/issues/70). This is an independent Go module + independent PostgreSQL database, located within this repository for review. It is NOT compiled into the ACP API module. Sandbox Service is sole writer for this database; do not run its migration against ACP's RunIntent DB.

The only callable mutation is `RecordPermitUnavailable` for a fully bound tenant/Run/RuntimeAttempt/SandboxUID/CommandID/request-digest identity. It writes one durable `PERMIT_UNAVAILABLE` row and one immutable Outbox fact **atomically**. Same identity+digest replays the record without a second event. Different digest, Run or Runtime Attempt conflicts. No executor attempt ID is created until an authorized dispatch actually exists. PostgreSQL unique constraints fence concurrent writers and deny immutable command rebinding. Reopening a fresh DB pool recovers the same record. The module deliberately has **no** command start, PREPARED/DISPATCHING/UNKNOWN transition, Permit claim, AgentD client, provider calls, credential access, or Sandbox Lease writer.

The separate database is not a production permit ledger; the module doesn't authenticate user-facing API calls. It is not wired to ACP, Runtime, Guard or an external sandbox process. Its opaque identifiers confer no authorization.

## Quickstart: disposable local demo

**One command from the repository root** (requires Docker Compose v2 and Go 1.27.4):

```bash
bash services/sandbox-journal/scripts/demo.sh
```

The script starts a disposable PostgreSQL 16 container bound **only to 127.0.0.1:55439**, applies Sandbox-only SQL migrations, creates a separate **SELECT-only demo reader**, inserts synthetic pre-Permit fixtures and runs the real `sandboxctl inspect` in its non-root, read-only OCI container against that database. It confirms the demo reader cannot UPDATE a lease row, asserts that dispatch, retry, business success and resource release are all denied or unverified, and also confirms a missing lease fails closed. The demo checks the container configuration (CPU 0.5, memory 128 MiB, 64 PIDs, all capabilities dropped, no-new-privileges, read-only secret mount and internal DB network), and rejects conflicting credential sources. These are configuration and real read-path checks, not kernel resource stress tests. It prints JSON + text and **automatically stops the containers and deletes the database and temporary credential file** even on error. To avoid a local port conflict, set `SANDBOX_DEMO_PORT=55539`.

A separate fixed synthetic OCI acceptance uses the same CI job and trusted Linux cgroup-v2 Docker target:

```bash
bash services/sandbox-journal/scripts/verify-oci-isolation.sh
```

It builds a temporary static canary image, checks the live kernel UID mapping, capabilities, no-new-privileges, seccomp, mount and network namespace profile and cgroup limits, then observes a kernel CPU throttle counter increase, a PID limit rejection (bounded child processes) and Docker-reported cgroup OOM termination of a bounded memory workload. All inputs are synthetic; no database credentials, provider, external network, Permit or arbitrary command are passed into these containers. Setup refusal or any failed observation is nonzero, not a fallback. A successful run is a disposable target's fixed-workload enforcement result, not production workload isolation, independently provisioned service identity or resource release authority.

The same disposable OCI acceptance also exercises controller SIGKILL recovery. It durably writes the full original container identity before start and an exact live-incarnation receipt before crashing the attached Docker client. The daemon-owned init and detached child must survive client death; a new recovery process validates the bounded private receipt, engine, exact full object ID, image, scope label, restart policy and original start identity before signaling. It observes real wait exit 137, crashes again before removal, then a fresh process reuses the exact stopped incarnation (no second kill), performs non-force removal, and independently observes both original processes exit via live-acquired pidfds. Tampered receipts, a different live incarnation and a same-name replacement must fail closed. This checks synthetic fixture recovery without an actual Guard Permit or release authorization; it does not implement a production Sandbox provider.

This demo uses a fixed public test password. Never use it with production data or expose the port outside loopback. The demo is deliberately **read-only at the CLI layer**; it does not provision a Sandbox, execute AgentD, issue Guard Permit or prove provider recovery. See PR #84 for scope and CI evidence.

## Verification

GitHub Actions `Sandbox-owned Command Journal (non-dispatch)` provisions an isolated `sandbox_journal_ci` PostgreSQL 16 database and executes:

````
cd services/sandbox-journal
go mod verify
go test -race -count=1 ./...
go vet ./...
```

Tests cover 20 concurrent duplicate submissions, immutable digest and original Run conflict, foreign tenant denial, separate DB-pool read after reconnect, single Outbox insertion, and injected Outbox insert failure causing full journal rollback. `go test` skips database cases if `SANDBOX_JOURNAL_TEST_DSN` is absent; **only the actual hosted PostgreSQL job counts as database evidence**.

## Command commit integrity (candidate migration 0012, non-dispatch)

`migrations/0012_command_commit_integrity.sql` is an additive **owner-only** migration after 0011 in the standalone Sandbox PostgreSQL database. It locks Command and original Outbox tables while auditing all committed history, and refuses installation if a command has no exact original Outbox or its JSONB binding contains mismatched/extra fields. It installs `DEFERRABLE INITIALLY DEFERRED` constraint triggers on **both** Command and Outbox INSERTs, so an independent Command Writer cannot commit a Command alone or a forged Outbox even when bypassing the Go repository's atomic write method. The valid two-statement `RecordPermitUnavailable` transaction and identical replay must remain accepted.

Real PostgreSQL integration tests must prove direct SQL orphan/forged commits fail with SQLSTATE `23514` and roll back without source evidence; a previously consistent history must survive migration replay. The demo migration order is now 0001–0012 before test fixtures. Database table owners and superusers can still alter triggers, so this is **local commit integrity**, not signed evidence or authorization for actual AgentD execution. No trusted Guard Permit/PEP, external effect `UNKNOWN` reconciliation or physical release is claimed.

## Blockers and next work

1. EngageGuard #34: independently reviewed trusted Scoped Permit issuer, atomic claim, revocation and executor PEP.
2. Sandbox source-owned and owner-reviewed CommandJournal protocol, separate deployment principal, lease generation CAS and least-privilege schema role.
3. Implement real `UNKNOWN → inspect authoritative provider attempt → reconcile` only after a legitimately dispatched attempt exists; never infer failed/no-effect from a missing ACK or missing journal row.
4. ACP #71 credential broker and network egress deny-by-default; ACP #72 independent evidence, actual sandbox UID absence and cost finalization.

This standalone migration is a candidate internal service schema, not the ratified cross-service wire format. No real commands are authorized or executed by it.

## Pre-Permit lease-intent CAS (candidate migration 0002)

`lease.Intent` is a **logical intent to request a sandbox after authorization**, not a claimed SandboxLease or a provider resource. It has a stable `tenant_id / lease_intent_id / Run / RuntimeAttempt / request_digest` and deliberately has **no sandbox UID or executor attempt**.

The Sandbox-owned PostgreSQL database accepts only two versioned states: `WAITING_FOR_PERMIT` at generation 1 and `CANCELLED_BEFORE_PROVISION` at generation 2. The first create and the one winning generation-CAS cancel each write exactly one Outbox event in their own local transaction. Same identity replays its latest state, including cancellation; different request digests or attempt bindings fail closed. Cancellation is **not resource deletion** and may not be interpreted as provider UID absence. No attempt may be dispatched by this module.

The candidate `migrations/0002_lease_intents.sql` and additive `0003_lease_outbox_immutable.sql` run **only in the independent Sandbox Service database**, in numeric order after 0001. Migration 0003 locks the lease state/event tables while verifying all existing one-or-two-event histories against original Run, RuntimeAttempt and RequestDigest; inconsistent histories abort the migration, not silently seal them. PostgreSQL rejects ordinary UPDATE/DELETE (including a no-op update) and TRUNCATE of the lease event table, in addition to the existing unique Generation constraint. The real PostgreSQL suite tests committed waiting/cancelled rows, migration replays and deliberately injected pre-existing corruption under a disposable database-owner-only fixture transaction. A production role must never have schema ownership or permission to disable those triggers; PostgreSQL superusers and table owners can still bypass this barrier. Database append-only policy is **not** cryptographic authenticity, provider state, or Guard authorization. `lease` integration tests use PostgreSQL 16 to check concurrent CAS (one winner), stale-generation refusal, cross-tenant reads, new-pool restart, and injected Outbox failure rollback with a safe reattempt. No external SandboxProvider, Guard Permit, PEP, AgentD or long-running command is exercised; this candidate does not complete ACP #70.

## Pre-Permit CommandJournal immutable source receipts (candidate migration 0004)

The original `PERMIT_UNAVAILABLE` **command row and its atomic Outbox event are append-only facts**. `migrations/0005_command_journal_outbox_immutable.sql` is applied **only in the independent Sandbox Service DB**, after 0004; it is never applied to the ACP RunIntent database.

Before installing UPDATE/DELETE/TRUNCATE barriers, the migration takes a PostgreSQL lock and checks every original command's bound Outbox event, generation and **exact three-field JSONB** (`run_id`, `runtime_attempt_id`, `request_digest`). Any orphan, substituted digest or unexpected payload field causes the migration to fail without sealing corrupted data. Once installed, ordinary UPDATE/DELETE and TRUNCATE (including CASCADE) cannot rewrite the command or its Outbox. Idempotent INSERT/replay and fresh-process PostgreSQL readback remain supported.

Real PostgreSQL negative tests first demonstrate that ordinary SQL could mutate these facts before migration. Post-migration tests assert that no-op UPDATE, DELETE and TRUNCATE are rejected, that valid history survives an idempotent migration rerun, and that a historical corruption injection causes the migration preflight to fail. Only isolated database-owner test transactions temporarily disable the mutation triggers to model past compromise; this is **not** an application repair method.

**Security boundary:** an actual table owner/superuser can disable or replace database triggers. Production requires a separate least-privilege Sandbox writer role without DDL/table-owner privileges, source-minted signing keys and an independent audit stream. This migration proves only local DB DML immutability, **not** real Guard Permit, AgentD dispatch, UNKNOWN Inspect, physical release or independent evidence provenance.

## Database runtime roles (candidate 0004, independent Sandbox DB only)

After `0001`–`0003`, a **DBA or migration owner**, never a Sandbox runtime credential, runs `migrations/0004_lease_runtime_roles.sql`. It creates or validates two **NOLOGIN, non-owner** group roles:

- `acp_sandbox_lease_writer`: schema USAGE; `SELECT, INSERT` on lease-intent and lease-event tables; `UPDATE` only on the intent's `state`, `generation`, `updated_at` columns
- `acp_sandbox_lease_reader`: `SELECT` on those two lease tables only

The script withdraws any broader table grants from these group roles before applying the explicit allowlist. It rejects existing login/superuser/CREATEROLE/owner/member-role escalation and a database where `PUBLIC` can CREATE in the shared `public` schema. **An operator provisions an independent LOGIN and securely grants only the intended group role**; the database role script intentionally includes no LOGIN, passwords, connection string or live credential.

The hosted PostgreSQL 16 regression opens **separate authenticated LOGIN connections** and proves the writer can create/replay/cancel and the reader can inspect, while attempting direct event UPDATE/DELETE/TRUNCATE, identity rewrite, cross-module journal inspection, table creation, trigger disable and role escalation. A reader's write attempts must fail. This is **not** an authentication or authorization boundary for tenant identifiers: the Sandbox API must independently authenticate the caller, bind tenant/Run to trusted identity, and prevent cross-tenant SQL access. A compromised authorized writer still has narrowly scoped INSERT/UPDATE rights; these grants and append-only triggers alone do **not** make source facts cryptographically immutable or prove Permit/PEP authority.

Operational constraints: never run migrations with a runtime LOGIN; never share a table-owner or superuser credential with the app. Review existing role memberships and `PUBLIC`/default privileges separately before deploying. This is a candidate privilege contract in a disposable CI database, not evidence of a production service principal or real AgentD commands.


## Lease transaction commit barrier (candidate migration 0006)

`migrations/0006_lease_commit_integrity.sql` follows **0005** in the independent Sandbox DB migration order. It locks lease tables while auditing existing state/event history; a missing original event, premature cancellation event, forged Run/digest, or extra event fields abort the migration. It installs two **DEFERRABLE INITIALLY DEFERRED constraint triggers**, covering state INSERT/UPDATE and Outbox INSERT. At COMMIT, the database requires exactly one bound event for `WAITING_FOR_PERMIT / generation=1` or exactly the two original creation/cancellation events for `CANCELLED_BEFORE_PROVISION / generation=2`. This preserves the repository's atomic `Create` and generation-fenced `CancelBeforeProvision` transactions while rejecting direct SQL that writes only one side of the aggregate.

The independent PostgreSQL CI includes negative commit tests for orphaned state, cancellation without an Outbox, future event, wrong Run and unexpected sensitive payload fields, plus positive complete-history replay, CAS and SIGKILL-after-commit non-dispatch checks. This is **database integrity of pre-Permit lease intents only**. It does not authenticate callers or prove cross-tenant RLS: the shared Sandbox Writer credential must not be exposed to tenants or untrusted clients. Owner/DBA accounts can still alter triggers or history. No real sandbox provisioning, protected dispatch, AgentD provider receipt, Guard Permit, external UNKNOWN reconciliation or physical cleanup is enabled. A production roll-out requires independent owner review, controlled migration credentials, complete role grants and source-authenticated tenant binding.


## Tenant-bound PostgreSQL login RLS (candidate 0007, not production tenancy)

`migrations/0007_tenant_login_rls.sql` extends the **independent Sandbox database only**, after 0004 (DB role groups) and 0006 (COMMIT integrity). A trusted DBA provisions a separate authenticated `LOGIN NOBYPASSRLS NOSUPERUSER` for each tenant-scoped connection pool, grants only the approved NOLOGIN writer/reader group, and inserts its `login_name → tenant_id` binding in `sandbox_lease_db_principals`. Application identities cannot read or change the binding table. The SECURITY DEFINER lookup uses PostgreSQL `session_user` (the authenticated login), not `current_user` or a caller-controlled `SET LOCAL app.tenant` variable. RLS policies restrict SELECT/INSERT/UPDATE on both lease-intent and original Outbox tables to the bound tenant. Missing login bindings yield zero accessible rows and reject writes.

Use separate connections for different tenants. **A single shared writer login for every tenant defeats this architecture** and is not allowed as a production proof. Even with RLS, a service layer must authenticate callers and bind Run, Project and Tenant before choosing credentials. The table owner and DB superuser can bypass ordinary RLS, while cross-service authorization, tenant onboarding/revocation, pool lifecycle, production secret isolation and audit remain unverified. These tests do not authorize a Sandbox resource, a Guard Permit, AgentD command execution, provider UNKNOWN reconciliation, or physical release.


## PostgreSQL tenant LOGIN recycling fence (candidate 0008)

`migrations/0008_tenant_login_oid_fence.sql` adds a durable `login_role_oid` column to the DBA-owned `sandbox_lease_db_principals` binding and changes RLS lookup to require **both authenticated `session_user` name and PostgreSQL role OID**. `DROP ROLE` followed by `CREATE ROLE` with the same name creates a different OID and **must not** inherit the deleted principal's Tenant. The migration deliberately does **not** backfill old name-only bindings: their OID remains NULL, so all historical name-only authorizations fail closed until DBA verification and explicit deletion/re-insertion of each mapping. New bindings pin the current real, unprivileged LOGIN OID in an owner-only INSERT trigger. Binding UPDATE is prohibited; intentional rotation uses deletion and re-enrollment under DBA control.

Hosted PG16 tests prove the vulnerability before this migration (recreated LOGIN read the old tenant), then prove read/write denial for the replacement, migration replay without unintended rebinding, and successful new access **only after explicit DBA re-enrollment**. This is a database-local safety barrier, not an IAM identity attestation. To revoke a principal, the operator must withdraw credentials/role grants and remove its owner-owned binding; for strict immediate revocation, also terminate active sessions and reconcile in-flight transactions. A long-lived transaction snapshot is not an instant revocation guarantee. The CI role passwords are disposable test fixtures, never production credentials. Independent security review and authenticated service identity→tenant→Run binding remain mandatory before rollout.

## Read-only operator CLI (candidate): `sandboxctl inspect`

This is a **local developer tool for a separate Sandbox database**, not a public endpoint or authentication system. It does not request Permit, execute commands, allocate a Sandbox, or update journal/lease state. Create a SELECT-only PostgreSQL role before using it outside the isolated test database. The CLI additionally sets PostgreSQL `default_transaction_read_only=on`; a caller-supplied tenant identifier **is not authentication**.

```bash
cd services/sandbox-journal
export SANDBOX_JOURNAL_READ_DSN='postgres://sandbox_reader:REDACTED@127.0.0.1:5432/sandbox_journal_ci?sslmode=disable'
go run ./cmd/sandboxctl inspect --tenant tenant-a --lease-intent sandbox-intent-1 --format text
go run ./cmd/sandboxctl inspect --tenant tenant-a --sandbox-uid sandbox-uid-1 --command-id command-1 --format json
```

To view *both* records, supply `--lease-intent`, `--sandbox-uid` and `--command-id`. Their tenant, canonical Run and Runtime Attempt must match. If any source is missing/unreadable/mismatched, the CLI exits nonzero and never claims a positive conclusion. `WAITING_FOR_PERMIT` and `PERMIT_UNAVAILABLE` mean `HOLD`; `CANCELLED_BEFORE_PROVISION` means `STOP_NO_PROVIDER_ACTION`, **not** confirmed RELEASED. All output has `can_dispatch=false`, `can_retry=false`, `can_declare_success=false`, `can_declare_released=false`, and `source=UNATTESTED_DB_SNAPSHOT`. Credentials and request digests are not printed.

The [isolated CI workflow](../../.github/workflows/sandbox-journal.yml) seeds a synthetic pre-Permit record and denied command into PostgreSQL 16, executes the real CLI in read-only mode and checks JSON/text safety fields. It does not inspect a live SandboxProvider or claim a production command worked. Credentials are provided using exactly one of `SANDBOX_JOURNAL_READ_DSN` (legacy environment alternative) or `SANDBOX_JOURNAL_READ_DSN_FILE` (absolute path to a trusted, regular, readable file, at most 16 KiB, one nonempty DSN line). Both configured, missing, invalid, or unreadable sources fail closed without printing the credential or file path. Do not put a credential in arguments, image layers, or the build context.

### Containerized read-only inspection

Build the operator image from this module:

```bash
docker build -t sandboxctl:local services/sandbox-journal
```

The final image contains the static CLI and system CA bundle, runs as UID/GID 65532, and has no shell. Use the existing disposable Compose demo to exercise the complete image and database reader. For an independently provisioned database, mount a trusted secret file readable by the container UID, configure its absolute in-container path, and connect only to the intended DB network. Use a dedicated SELECT-only tenant-scoped PostgreSQL LOGIN and TLS appropriate for the deployment. For example, with an already-provisioned internal Docker network and secret file:

```bash
docker run --rm --read-only --cap-drop ALL --security-opt no-new-privileges:true \
  --cpus 0.5 --memory 128m --pids-limit 64 --network sandbox-reader-db \
  --mount type=bind,src=/secure/sandbox-reader-dsn,dst=/run/secrets/sandbox_reader,readonly \
  -e SANDBOX_JOURNAL_READ_DSN_FILE=/run/secrets/sandbox_reader \
  sandboxctl:local inspect --tenant tenant-a --lease-intent sandbox-intent-1 --format json
```

The image and deployment profile package a **read-only operator inspector**, not a Sandbox provider or untrusted workload runner. The profile is a candidate pending actual OCI target acceptance; configured limits are not evidence of production cgroup enforcement. No Permit, execution, retry or release authority is granted.

## Sandbox inspector PostgreSQL role gate (2026-11-22)

`sandboxctl inspect` refuses database credentials with elevated server-side authority **before** consulting lease or command rows. Its least-privilege preflight requires the authenticated PostgreSQL session identity to be the effective user, with SELECT on the four verified read surfaces (lease, command and their original Outbox records), and denies administrator / role-management flags, broad predefined data roles, database/schema CREATE, table- or column-level mutation grants on the Sandbox journal/lease and outbox tables, or membership that could recover any of those privileges. A connection-level `default_transaction_read_only=on` remains a defense in depth, **not** a substitute for the dedicated PostgreSQL role.

The preflight also fails closed on membership in **any PostgreSQL predefined `pg_*` capability role**, not just broad data-access groups. Such roles can grant server-program execution, server file read/write or backend signaling independently of ordinary table ACLs. Real PostgreSQL 16 regression tests grant each of these capabilities to a disposable authenticated read LOGIN, confirm the role is actually inherited and requires inspection to reject it, then revoke it and confirm the reader is accepted again. No server command or backend signal is executed by the tests. This check is a point-in-time local credential guard, not a replacement for privilege review or database hardening.

**Foreign-schema DDL is also authority.** A read LOGIN can have no database CREATE, no public-schema CREATE, and no table/sequence mutation rights, yet retain `CREATE` on an application-owned schema. That permits creating durable tables or functions in that schema from an independently authenticated connection. The preflight now enumerates **all non-system PostgreSQL schemas**, rejects effective `CREATE` for the LOGIN **and its member roles** (including `NOINHERIT + SET ROLE` helpers), and excludes only internal/temporary namespaces. Real PG16 regression tests first reproduced both direct and delegated `CREATE TABLE` effects on an otherwise SELECT-only credential, then proved fail-closed refusal and recovery after removing each grant. The client-side default transaction read-only flag alone is not a credential security control. This is a startup-time credential check, not a distributed authorization decision or a guarantee against subsequent DBA grant changes.

PostgreSQL `NOINHERIT` does **not** mean that a login cannot obtain additional privileges through `SET ROLE`: a role membership granted with `INHERIT FALSE, SET TRUE` can be activated on the same authenticated LOGIN even when `has_table_privilege(current_user, ...)` reports no direct foreign-table rights. The `sandboxctl` preflight therefore examines **both the authenticated LOGIN and every member role** when checking non-system table/column ACLs, Sequence mutability and callable `SECURITY DEFINER` routines. This is intentionally fail-closed even for some memberships whose privilege is not currently inherited. The isolated PostgreSQL test demonstrates real `SET ROLE` foreign-table INSERT, Sequence `nextval()`, and owner-only canary retrieval, then verifies denial and recovery after each grant is revoked. This is only a *startup-time* database credential check; it does not authenticate the requested tenant or guarantee privilege revocation during an already-running inspection.

A SELECT-only reader must have no effective table or column rights on any other non-system relation, including foreign-schema tables and views; merely having the four required SELECT grants is insufficient. The real PostgreSQL negative test verifies that extra foreign-table INSERT, table-wide SELECT, and column-only SELECT are each refused, while independent revocation restores the same reader. This remains a startup snapshot of privileges rather than continuous role management.

The preflight also rejects effective Sequence `SELECT/USAGE/UPDATE` grants in non-system schemas (including via `PUBLIC`): Sequence `USAGE/UPDATE` can mutate persisted state through `nextval()` independently of table writes. It additionally denies reachable, callable `SECURITY DEFINER` functions or procedures with effective Schema `USAGE` and routine `EXECUTE`, which otherwise allow a SELECT-only login to execute under an owner's privileges. Non-callable `RETURNS trigger` / `event_trigger` routines are excluded: the Sandbox migration's integrity constraint trigger must not be confused with a directly invocable privilege-escalation surface. These are **startup-time** protections only; revoked or newly granted ACLs after the preflight require revalidation.

The test suite uses a real isolated PostgreSQL login and creates a foreign-schema owner-private canary table, a PUBLIC-executable SECURITY DEFINER function, direct EXECUTE grants, and a separate trigger-only function. It requires actual canary access under the owner context, explicit denial while callable, restoration following REVOKE, and acceptance for a non-callable trigger-only routine. This is a scoped security regression, not independent service attestation.

The hosted Sandbox PostgreSQL 16 CI uses three disposable roles to exercise the boundary: an ordinary SELECT-only reader (allowed), a writer with SELECT+UPDATE (denied), and a reader with a delegated writer role (denied); the migration owner/superuser must also be denied. The one-command disposable demo retains its own SELECT-only role and explicit denied UPDATE assertion. Failure is reported without exposing database credentials.

**Scope limitation:** this is a local operator CLI check for accidentally overprivileged credentials, **not** an authenticated multi-tenant API. The `--tenant` flag is still a caller-supplied query scope, not a proof of Tenant identity. Nor does any of this authorize AgentD commands, Guard Permits, SandboxProvider provisioning, or release verification. A production inspection endpoint needs separately authenticated tenant/Run identity and server-enforced authorization before deployment.


## Active tenant LOGIN revocation and long-lived sessions (candidate 0009)

`migrations/0009_tenant_login_revoke_evict.sql` adds a DBA-only `sandbox_revoke_lease_login(exact_login_name, expected_role_oid)` operation to the **independent Sandbox database**, not the ACP API. An authenticated PostgreSQL `REPEATABLE READ` transaction can continue seeing an old tenant mapping under its MVCC snapshot even after an administrator deletes the mapping. The hosted test reproduced this bug before the fix. Therefore a mapping deletion alone **is not a complete credential revocation**.

The owner-only operation refuses stale or missing role OIDs, disables new logins, removes lease Writer/Reader group membership, deletes the exact OID-pinned tenant binding, and terminates all currently identified authenticated sessions of the role using PostgreSQL's timed `pg_terminate_backend`. It inserts a local, append-only `sandbox_lease_login_revocations` fact containing the exact role OID, tenant, operator login, number of terminated backends and time. Calls by runtime Writer/Reader roles are denied; repeated revocation without a current authorized binding fails instead of fabricating another receipt. An operator needs ALTER ROLE/role-membership and backend termination privileges. If those capabilities are missing, the operation errors: **the system must not claim that access was revoked**.

**Security limitation:** this is an isolated database-local candidate, not a linearizable end-to-end revocation guarantee. Account disablement, binding deletion, and session termination occur inside a PostgreSQL transaction; a racing new connection or external service request can still exist before that transaction commits. The revocation fact is not a signed authority or proof about external tools. An independent production workflow must first block new Run/Tool dispatch at the real IAM/Guard boundary, close or rotate affected pools, call the DBA operation, verify no matching PostgreSQL backend remains and reconcile any in-flight effects. Failures must retain the external deny gate. Owner/superuser authority can alter this schema, so it requires independent audit and operational acceptance. This module still cannot dispatch AgentD commands or prove provider UNKNOWN reconciliation, G01–G05, Sandbox UID absence or physical release.

## Upstream committed-state revocation verifier (migration 0010)

PR #83 now owns `migrations/0010_tenant_revoke_postcommit_verify.sql`, a separate owner-authorized and **read-only** post-COMMIT check of exact LOGIN/OID revocation. PR #102 includes the same upstream candidate migration and its real PostgreSQL negative tests in its stacked integration snapshot, rather than claiming that its earlier isolated-green `0010_command_tenant_login_rls.sql` was compatible. The verifier requires an independently committed exact-OID receipt, non-LOGIN/no-escalation role, no remaining role membership or direct Lease-table ACLs, no RLS tenant binding, and zero authenticated backends. This is a local database observation only; it is **not** a distributed Guard/AgentD authorization or an execution receipt. It must be executed on an independent connection after the revocation transaction commits.

The single monotonically numbered Sandbox migration stack is now upstream **0010** (revocation verification), child **0011** (Command RLS and four-group revocation), and child **0012** (deferred Command/Outbox commit integrity). Do not apply the superseded child migration names `0010_command_tenant_login_rls.sql` or `0011_command_commit_integrity.sql`. The draft stack still needs upstream ancestry reconciliation and independent owner/security review before merging.

## CommandJournal tenant-bound database RLS (candidate migration 0011)

`migrations/0011_command_tenant_login_rls.sql` extends **only the independent Sandbox database** after upstream 0010 post-commit revocation verification and the 0008 OID fence. An actual authenticated PostgreSQL `LOGIN` must have a trusted DBA-owned `login_name → tenant_id + role OID` binding; the same 0008-fenced `public.sandbox_bound_lease_tenant()` function supplies the Sandbox database tenant authority to both lease and command policies. Its historical name does not create a second tenant registry. A caller-supplied `tenant_id`, `SET LOCAL app.tenant_id`, or arbitrary workspace path is **not** authorization.

The migration creates separate `NOLOGIN` **Command Writer** and **Command Reader** groups; the writer can `SELECT + INSERT` only the original `PERMIT_UNAVAILABLE` command row and Outbox, while the reader can only `SELECT`. Neither may `UPDATE`, `DELETE`, `TRUNCATE`, create schema objects, or own the source relations. Both command and command-Outbox tables enforce row-level SELECT policies for the bound tenant; each INSERT is checked against the same authenticated tenant. Unknown or revoked logins receive no tenant rows and cannot append facts. Role-group membership alone never creates a tenant binding. The source-owned DB owner remains outside this unprivileged service model and may bypass ordinary RLS.

The 0011 migration also **extends the existing owner-only 0009 login-revocation function**, rather than altering an already-applied 0009 migration. In the same revocation transaction it removes both Command group memberships in addition to the existing Lease groups, deletes the exact OID-fenced binding, disables LOGIN and evicts authenticated sessions. A real PostgreSQL negative test confirms that neither Command Reader nor Command Writer membership remains and that committed immutable Journal/Outbox history is unchanged. The owner-only revoker additionally checks **effective role membership after all direct grants are removed**. If an intermediary NOLOGIN group still conveys a Lease or Command service role, the function raises SQLSTATE `23514` and the transaction creates **no successful revocation receipt**; a DBA must remove the unexpected delegation and retry. Because this rolls back the attempted NOLOGIN and binding changes too, the external Guard/IAM deny gate must remain enforced on failure. The regression uses an actual nested PostgreSQL role, asserts no partial receipt, then proves ordinary revocation succeeds after removing the delegation. This remains database-local revocation, not a claim of linearizable enterprise-wide Guard/IAM revocation.

PostgreSQL `SELECT ... FOR SHARE` demands additional privileges even though it sounds read-only. To preserve a **SELECT + INSERT-only** Command Writer, idempotent conflict replay verifies the committed original command and Outbox without taking a row lock. The unique conflict synchronizes against the concurrent creator transaction; `0005` append-only triggers prevent unprivileged alteration of these original facts. The existing source-owned concurrent duplicate, SIGKILL/reconnect, immutable digest and atomic Outbox tests must continue to pass.

### Combined Command LOGIN revocation verification (source-owned 0011)

After the Command roles are added, the upstream 0010 Lease-only verifier is **necessary but not sufficient**: it deliberately audits Lease tables, not the two Command/Outbox relations. A revoked PostgreSQL LOGIN can retain a direct `SELECT` on `sandbox_journal_commands` or a column-level `UPDATE` on `sandbox_journal_outbox` after all four service role memberships and the exact-OID tenant binding have been removed. The upstream verifier can still return true in that situation. A later DBA re-enrolment could make those forgotten privileges relevant.

The child `0011_command_tenant_login_rls.sql` now adds owner-authorized, **SECURITY INVOKER** function `sandbox_verify_command_login_revocation(exact_login_name, expected_role_oid)`. On a **separate connection after the revocation transaction commits**, operators must use this *combined* check: it calls the unchanged upstream Lease verification first, then refuses all effective table-level and column-level grants on both Command and Command Outbox, as well as any direct/PUBLIC EXECUTE grant on its own verifier. It raises SQLSTATE `23514` for residual authority; **a lease-only success is never a complete Command revocation proof**. The function is not executable by the four service groups or PUBLIC. This strengthens a local, point-in-time database credential check only; it does not withdraw Guard Permits, reconcile in-flight AgentD effects or certify external resource release.

The real PG16 negative tests revoke an exact LOGIN/OID and then inject Command table `SELECT`, Outbox column `UPDATE(payload)` and verifier `EXECUTE` grants, checking each is rejected before the anomaly is removed; each clean state must verify again. The disposable demo also ensures its unprivileged reader cannot execute either owner-only verifier. No production authentication, distributed revocation, signed effect evidence, or execution authority is claimed.

Disposable CI uses two independently authenticated tenant logins, and requires own-tenant read/write, cross-tenant direct SQL and repository rejection, immutable replay, and refusal of unbound logins and SELECT-only writers. The single-command Docker demo applies 0009 (tenant-login revocation), upstream 0010 (post-commit verification), 0011 (Command RLS) and 0012 (commit integrity) before loading synthetic fixtures and grants its inspector the Command Reader group bound to exactly one fixture tenant. None of this provisions a Sandbox UID, creates a Guard Permit, executes an AgentD command, inspects an UNKNOWN external effect, issues a signed receipt or confirms physical resource release. **Do not merge for production tenancy before independent principal/role review and cross-service end-to-end evidence.**


## Independent post-commit lease LOGIN revocation verification (candidate 0010)

`migrations/0010_tenant_revoke_postcommit_verify.sql` adds the DBA-only **read-only** `sandbox_verify_lease_login_revocation(login_name, expected_role_oid)`. The operator runs it through a **fresh, independent database connection after `sandbox_revoke_lease_login` has committed**. A boolean `true` only means the verifier observed all of the following at that moment: the exact source-owned local revocation fact exists; the original role is absent or `NOLOGIN` and unprivileged; neither Writer nor Reader membership remains, including indirect membership; no owner-managed Tenant binding remains for that LOGIN name or OID; and `pg_stat_activity` reports no authenticated backend for the revoked OID. A recreated LOGIN name with another OID invalidates verification of the old generation. Missing data, stale IDs, restored privilege or an existing backend raise an error: **never mark revocation complete on an error or a timeout**. Runtime Writer/Reader do not have EXECUTE permission.

The PostgreSQL integration tests prove an independent connection refuses an uncommitted revocation and accepts it after commit, then refuses a re-enabled LOGIN, re-granted Writer membership or re-enrolled tenant mapping. A separate negative fixture simulates a DBA who inserted an unsigned receipt but failed to terminate a preexisting session: verification refuses that state until the backend is terminated. This prevents treating a local receipt, role-change statement or presumed session termination as authoritative proof by itself.

This remains a **point-in-time, database-local observation**, not an atomic distributed revoke and not a signed authority receipt. PostgreSQL catalog/MVCC and connection admission still have race windows; an already connected client can race with state changes, and an external Agent/Tool call may be in flight. Production acceptance requires upfront IAM/Guard deny-new-work, separately terminated application connection pools, controlled DBA revoke, independent post-commit verification, raw evidence retention and reconciliation of external effects. Any failure stays BLOCKED; do not enable protected AgentD commands, provider actions or a G01–G05 release based only on this test.


### Revocation proof must detect residual database authority

The **candidate 0010** read-only verifier also rejects *any* remaining PostgreSQL role membership for the revoked OID (not just the expected Lease Writer/Reader memberships), and any effective table-level or column-level grant on the four source-owned tables: lease-intent state, original Outbox, DBA tenant bindings, and the local revocation facts. This deliberately treats post-revocation grants, including an unrelated group role or a direct `UPDATE(state)` column grant, as verification failures even when the account is `NOLOGIN`: they may become dangerous if a privileged operator later re-enables the role. Never silently fix or ignore them to produce a green receipt.

The hosted RED cases demonstrate that earlier 0010 verification incorrectly accepted an unexpected group membership and a direct `SELECT` grant after a local revoke receipt. The corrected tests additionally exercise residual column-level grants and governance-receipt access. This is a **fail-closed verification policy**, not automatic revocation of all unrelated PostgreSQL grants. Operators must review and remove unexpected grants independently, and rerun verification through an independent connection after each cleanup. These database-local tests do not prove service/IAM authorizations, app connection-pool draining or external AgentD/Guard release. Since 0010 is still only in the unmerged Draft PR, its candidate migration definition is being refined before release; never mutate an already deployed migration checksum without a separate versioned migration.


### Revocation proof: privileged functions and DDL grants

The still-unmerged candidate `0010` post-commit verifier also fails closed when a revoked role OID retains `EXECUTE` on the privileged `sandbox_revoke_lease_login(name, oid)` or `sandbox_verify_lease_login_revocation(name, oid)` functions, or `CREATE` on the `public` schema. PostgreSQL role-membership and table/column ACL checks **do not** cover these separate privilege classes. In a real DB, the previous verifier accepted both grants after a committed revoke; regression tests first proved this failure (RED), then the corrected SQL rejected both (GREEN). A further negative test covers direct execute on the verifier itself.

These checks prevent a previously revoked `NOLOGIN` principal from being certified as clean while retaining dangerous authority that might become usable after re-enrollment. They are a point-in-time *negative gate*, **not** an IAM fence, an exhaustive audit of unrelated database schemas, an automatic permissions cleanup or proof of cross-service revocation. Any unexpected grants require separate DBA investigation and removal followed by fresh, independent verification. Do not merge or enable protected AgentD/Guard execution based on this database-only result.
