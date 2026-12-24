# ACP / Runtime native application install preview (Linux/amd64)

This archive contains the prebuilt Operations, migration tool, Runtime API,
Runtime Worker and Goal API/CLI, read-only Postfault CLI, the native launcher,
the development Goal database ACL, an example manifest, the independent ACP authority, Runtime authority, Decision, Guard local reference and Risk Authority binaries plus their configuration guides, and the separate
Head Acceptance database migrations and configuration guide. No Git checkout or Go SDK is needed
to run the installed applications. It is **not** a self-contained OS image,
production deployment, signed release, or business execution/dispatch stack.

## Prerequisites

- Trusted, non-root Linux/amd64 workstation, Python 3.11+, OpenSSL.
- Local PostgreSQL 16 or 17 server/client tools (including `initdb`,
  `postgres`, `psql`) available on PATH.
- Temporal CLI 1.10.0 Linux/amd64 on PATH. Verify the
  [upstream archive](https://github.com/temporalio/cli/releases/download/v1.10.0/temporal_cli_1.10.0_linux_amd64.tar.gz)
  against SHA-256 `521f461f3d108902763bb71e85cd0fd382dc9357b59604ae03da6ae734d16890`
  before extracting. Temporal starts its unauthenticated local development
  server. Do not use this preview on a shared/multi-user host.

## Verify, extract, and run

Download the accepted CI artifact ZIP from the ACP development Compose
workflow. Check its GitHub artifact SHA-256 against the recorded digest
before extracting the two payload files. From their directory:

```sh
sha256sum --check --strict execution-install.tar.gz.sha256
mkdir -m 700 acp-execution-install
tar --no-same-owner -C acp-execution-install -xzf execution-install.tar.gz
cd acp-execution-install
sha256sum --check --strict SHA256SUMS
cat BUILD-INFO.txt
```

Before starting, inspect the installed operator without using any credentials:

```sh
bin/acp-devctl --help
bin/acp-devctl version --json
```

`source_sha` must equal `acp_commit` in BUILD-INFO and `modified` must be false.
A `devel` binary version is not a signed release. The native package is built
and independently consumed on eligible main push runs of the same workflow;
source-pin or artifact expiry requires a fresh verified build, not a stale link.

Check the ACP commit/tree and pinned Runtime, Decision and Guard commits in BUILD-INFO against
the accepted CI checkout. Keep this directory unchanged; the launcher
checks the exact file layout, inner digests, platform and metadata before
starting anything. Neither checksum is an independent signature.

Choose a **new** state directory outside the install directory. This v25
Runtime preview does not automatically upgrade state from a different preview
commit. Ensure the
PostgreSQL and Temporal executables are on PATH; then run (without sudo):

```sh
python3 -I -B deploy/dev/execution-preview.py --installed \
  --state "$HOME/acp-execution-preview"
```

Wait for `ACP_EXECUTION_INSTALL_VERIFIED` and
`ACP_EXECUTION_PREVIEW_READY`. Open the printed Operations URL in a browser.
The launcher checks real PostgreSQL/Temporal, Runtime mTLS rejection,
current Worker polling both task queue types, Operations readiness and
the exact Runtime v25 migration ledger. It does not issue Runtime client credentials, dispatch
RunIntents, call models/tools, provision an OIDC provider or enable
protected writes. Ctrl-C stops its processes while preserving the state.
Use `--check` to verify startup and stop; two consecutive successful checks
of the same state must produce the same ledger fingerprint. The preview
persists its five numeric loopback ports so independently provisioned peers
keep their endpoint identities after restart. If a port is occupied, stop
the conflicting local process rather than silently rebinding a peer.
The bootstrap database administrator has a separate private credential.
The `acp_dev` and `runtime_dev` owners are separate logins without elevated
cluster privileges. State from earlier previews where ACP was the bootstrap
superuser is not silently upgraded; keep that directory and use a new
private development state.

The Goal API is disabled by default. To enable its non-dispatch loopback
endpoint, supply the existing OAuth, source and scope environment variables
from `docs/implementation/ISSUE-GOAL-TLS-HOST.md` in the
ACP commit listed in BUILD-INFO (not an unrelated main revision), then add `--enable-goal`. The launcher uses
a restricted development database login and creates no catalog grants. The
separate administrator is responsible for trusted issuer and catalog setup.
Use the installed `bin/acp-goal` CLI with the printed Goal CA and a private
bearer file. The database login is not a process sandbox; the same trusted
local OS user owns the state and development credentials.

State is owner-private. No test token, TLS key, database password, previous
state or source checkout is shipped. Credentials and TLS files are created
locally; development TLS certificates expire after 30 days. For states created by older
previews with certificates missing key-usage extensions, strict TLS clients
may require a fresh state; existing certificates are not silently rewritten. The preview
does not auto-repair partial initialization or expired certificates. Choose
a new state directory rather than deleting or reusing shared/production data.

## Explicit local acceptance

The included `bin/acp-devctl` can explicitly ask an independently configured
local Runtime to accept or reconcile an already admitted Issue Goal. This
is a development operator action, not a scheduler or a model/tool execution.
It remains disabled by default. The default native launcher still issues no
Runtime client certificate and the separate Goal API login still cannot
mutate or dispatch RunIntents.

Prerequisites: use only a trusted, non-root operator and disposable local
`acp_dev` PostgreSQL database owned by `acp_dev`. The Goal must already have
been admitted under the original OAuth client with an immutable execution
input and catalog snapshot. Provision a local TLS OAuth issuer that grants the
original client both `acp:run-intent:create` and the distinct
`acp:run-intent:dispatch` scope to an active RUNNER. A create-only or
dispatch-only token is rejected. Do not grant these scopes in a production
issuer for this preview. Configure a separate local Runtime API with its
server DNS/IP and exact SPIFFE URI SAN, trusted client CA and expected ACP
client SPIFFE identity; a local operator supplies the client certificate and
private key. The launcher does not provision or grant them.

Set explicit local configuration (all addresses must be numeric loopback
with exact ports; file paths refer to operator-owned regular files):

```sh
export ACP_DEV_ACCEPT_ENABLE=true
export ACP_DEV_PG_ADDRESS=127.0.0.1:15432
export ACP_DEV_PG_PASSWORD_FILE=/private/dev/acp-password
export ACP_DEV_OAUTH_ISSUER=https://127.0.0.1:8443/realms/acp-ci
export ACP_DEV_OAUTH_ENDPOINT="$ACP_DEV_OAUTH_ISSUER/protocol/openid-connect/token/introspect"
export ACP_DEV_OAUTH_AUDIENCE=acp-control-plane
export ACP_DEV_OAUTH_CLIENT_ID=acp-control-plane
export ACP_DEV_OAUTH_CLIENT_SECRET_FILE=/private/dev/oauth-secret
export ACP_DEV_OAUTH_CA_FILE=/private/dev/issuer-ca.pem
export ACP_DEV_RUNTIME_ORIGIN=https://127.0.0.1:18443
export ACP_DEV_RUNTIME_SPIFFE_ID=spiffe://acp-preview.local/runtime
export ACP_DEV_RUNTIME_CA_FILE=/private/dev/runtime-ca.pem
export ACP_DEV_RUNTIME_CLIENT_CERT_FILE=/private/dev/acp-client.pem
export ACP_DEV_RUNTIME_CLIENT_KEY_FILE=/private/dev/acp-client.key
bin/acp-devctl accept /private/dev/prepared-goal.json /private/dev/bearer
```

These are examples, not a configuration automatically provisioned by the
launcher. The addresses, CA, keys, SPIFFE IDs, bearer and prepared Goal must
match the actual independently authorized local fixture. Password, token and
private key files must be owner-private. The operator uses the development
database owner locally; a dedicated production dispatcher role and production
issuer are out of scope. Never point this command at shared or deployed
resources. It accepts only a fixed local database name and loopback issuer
and Runtime.

The command atomically claims a PENDING intent with current original OAuth
origin, live catalog grant and the exact immutable release/policy snapshot;
it reauthenticates and checks the active claim just before remote acceptance.
These are bounded checks, not an atomic cross-service revocation barrier or
a permit to execute a model/tool. Runtime owns its canonical Run and Workflow
IDs. The output is a current authorized receipt; no credential or input is
returned. A successful repeated acceptance returns the same record without
another Runtime acceptance. An uncertain response persists UNKNOWN. Query
the authorized status and explicitly reconcile:

```sh
bin/acp-devctl reconcile /private/dev/prepared-goal.json /private/dev/bearer
```

Reconciliation uses exact-bound mTLS inspection and cannot promote uncertain
absence to a new acceptance. The requestor must still have current
authorization; a later revocation hides the receipt from the caller, while
the journal preserves the actual outcome. Normal Runtime Worker model
egress remains fail-closed without its independent data protection and
authorization adapters.

For the exact non-production process acceptance test, provision fresh named
loopback databases acp_dev and runtime_dev with separate database-owner
logins, the private 64-hex acp_dev password file, and the actual installed
acp-devctl / Runtime API binaries. The existing test driver
`scripts/test-real-oidc-admission.sh local-acceptance` takes
`ACP_LOCAL_ACCEPT_DB`, `ACP_LOCAL_RUNTIME_DB`,
`ACP_LOCAL_ACCEPT_PASSWORD_FILE`, `ACP_LOCAL_DEVCTL` and
`ACP_LOCAL_RUNTIME_API`; it starts the isolated issuer fixture and exercises
the actual command with a synthetic admitted source. The native install
workflow runs that acceptance as part of the extended reference-only SRE test. No public Issue source
acceptance, model dispatch, MCP or protected effects are claimed.

## Optional Postfault verifier (separate authority boundary)

The archive includes `bin/acp-postfault-verify`,
`docs/implementation/G05-AGENTD-MTLS-CLIENT.md`, and the three SQL files
under `migrations/head-acceptance/`. They are included in the exact
SHA256SUMS allowlist. The native launcher does not create the separate
acceptance database, apply these migrations, start an issuer, grant roles
or invoke Postfault. An independently trusted operator must provision that
database, apply 0001, 0002 and 0003 exactly once in order with its owner,
and configure TLS and the restricted reader LOGIN as documented in the
included guide. Do not run these files against the preview's ACP, Runtime
or AgentD source databases. Store all private configuration and keys
outside the verified install tree; none are bundled.

An invocation without external inputs must fail closed:

```sh
if bin/acp-postfault-verify; then
  echo 'unexpected recovery verification' >&2
  exit 1
fi
```

Actual verification requires independent signed binding, current acceptance
checkpoint, original evidence, configured trust keys, authenticated
TLS PostgreSQL reader and AgentD mTLS source. This package is not a live
Guard authorization or a production deployment, and its verification
success cannot authorize a protected effect or physical release.

## Reference-only SRE execution preview

The isolated native installation additionally supports an explicit reference
mode. The trusted local operator must provision a separate client CA and client
certificate with URI SAN `spiffe://acp-preview.local/acp` and clientAuth EKU.
For a disposable fixture (not production credentials), run outside the install:

```sh
umask 077
mkdir -m 700 "$HOME/acp-local-client"
cd "$HOME/acp-local-client"
openssl req -x509 -newkey rsa:2048 -nodes -days 7 -subj /CN=ACP-local-client-CA \
  -addext basicConstraints=critical,CA:TRUE \
  -addext keyUsage=critical,keyCertSign,cRLSign -keyout ca.key -out ca.pem
openssl req -new -newkey rsa:2048 -nodes -subj /CN=ACP-local-client \
  -keyout client.key -out client.csr
printf '%s\n' 'basicConstraints=critical,CA:FALSE' 'keyUsage=critical,digitalSignature' \
  'extendedKeyUsage=clientAuth' 'subjectAltName=URI:spiffe://acp-preview.local/acp' > client.ext
openssl x509 -req -in client.csr -CA ca.pem -CAkey ca.key -CAcreateserial \
  -days 7 -extfile client.ext -out client.pem
```

From the verified installation directory, select a new owner-private state
and the independently configured local tenant:

```sh
python3 -I -B deploy/dev/execution-preview.py --installed \
  --state "$HOME/acp-reference-state" --reference-sre-tenant tenant-dev \
  --reference-client-ca "$HOME/acp-local-client/ca.pem"
```

Retain the same tenant/mode and client CA on restart. The launcher selects the
dedicated reference-only Runtime Worker, trusts only the specified client CA
and exact ACP SPIFFE identity, and issues a server certificate with URI SAN
`spiffe://acp-preview.local/runtime`. It prints the actual loopback Runtime and
Temporal addresses. Use the actual database address and owner password file
from the private state, `state/ca.crt` for the Runtime server CA, and the
operator's client.pem/client.key in the configuration above. The launcher's
server CA key is deleted; no client credentials are generated by the launcher.
The issuer and catalog remain independently provisioned. For a disposable
catalog, use the six admission table inserts in the local process acceptance
test as a schema-aligned example, substituting the actual introspected client
issuer/subject/client ID. Do not grant production access via this fixture.

Create a private manifest for the existing authorized catalog target, for example:

```json
{"tenant_id":"tenant-dev","project_id":"project-dev","agent_id":"agent-dev","release_id":"release-dev","session_id":"session-dev","idempotency_key":"sre-demo-1","input":{"objective":"sre_incident_triage","service":"example-api","signal":"latency"}}
```

With the preceding local configuration and an owner-private OAuth bearer file:

```sh
bin/acp-devctl admit-sre /private/dev/sre.json /private/dev/bearer
bin/acp-devctl accept-sre /private/dev/sre.json /private/dev/bearer
bin/acp-devctl start-sre /private/dev/sre.json /private/dev/bearer
bin/acp-devctl status-sre /private/dev/sre.json /private/dev/bearer
```

Use `reconcile-sre` after an uncertain acceptance response. Admission requires
create scope; acceptance, reconciliation and status require create and dispatch.
Start separately requires `acp:run-intent:start` as well. Current catalog
authorization is independently rechecked before and after remote calls.
If the start acknowledgement is lost, repeat the same explicit start with
the unchanged manifest and current authorization; exact Runtime outbox and
Temporal history are verified instead of creating a second Workflow.

By default this demonstrates a real persisted SRE Run and reference-only
Temporal preparation. The Run remains waiting for authority, not a completed
diagnosis. For a separately provisioned, isolated Decision and Guard deployment,
the literal installed Worker additionally accepts an owner-private JSON
configuration. It is not inherited from environment or task payloads:

```json
{
  "schema": "runtime.reference-authority.v1",
  "decision": {
    "origin": "https://127.0.0.1:18443",
    "peer": "spiffe://local.example/decision",
    "ca_file": "/private/dev/decision-ca.pem",
    "cert_file": "/private/dev/runtime-decision.pem",
    "key_file": "/private/dev/runtime-decision.key"
  },
  "guard": {
    "origin": "https://127.0.0.1:18444",
    "peer": "spiffe://local.example/guard",
    "ca_file": "/private/dev/guard-ca.pem",
    "cert_file": "/private/dev/runtime-guard.pem",
    "key_file": "/private/dev/runtime-guard.key"
  },
  "metrics": {
    "agent_release_id": "release-dev",
    "config_digest": "<actual sha256: release config digest>",
    "policy_revision": "policy-dev",
    "resource_ref": "example-api",
    "policy_digest": "<actual sha256: trusted policy digest>",
    "approval_policy_ref": "local-metrics-review"
  }
}
```

This is a template for actual independently provisioned endpoints and
credentials, not a ready policy. Both endpoints must be numeric loopback HTTPS,
with distinct client certificates and pinned server SPIFFE identities. Set
actual digest values, exact release, policy revision, and service scope.
Store the JSON and keys mode 0600. The Guard and metrics fields may both be
omitted to enable Decision continuation alone. On a new private state use:

```sh
python3 -I -B deploy/dev/execution-preview.py --installed \
  --state "$HOME/acp-reference-authority-state" \
  --reference-sre-tenant tenant-dev --reference-client-ca /private/dev/acp-ca.pem \
  --reference-authority-config /private/dev/reference-authority.json
```

The launcher snapshots the private config and refuses changed opt-in or bytes on
restart. Existing identity, role and credential providers remain independently
provisioned. Start the Run as above. From the isolated Temporal CLI, after the
independent Decision has committed that exact invocation, signal its Workflow
ID `agent-run/v1/<run-id>` (no payload is required):

```sh
temporal --address 127.0.0.1:<temporal-port> workflow signal \
  --workflow-id 'agent-run/v1/<run-id>' --name decision-continuation-ready-v1
temporal --address 127.0.0.1:<temporal-port> workflow query \
  --workflow-id 'agent-run/v1/<run-id>' --type decision-checkpoint
temporal --address 127.0.0.1:<temporal-port> workflow signal \
  --workflow-id 'agent-run/v1/<run-id>' --name guard-admission-ready-v1
temporal --address 127.0.0.1:<temporal-port> workflow query \
  --workflow-id 'agent-run/v1/<run-id>' --type guard-admission-checkpoint
```

These signals are wake hints, not permissions. The Worker verifies current
Decision and the exact immutable record digest, selects the unique metrics
read-only Step, and submits through the existing durable Runtime Proposal and
Guard admission boundary. A linked operation is historical admission evidence,
not a business result. An unavailable or denied authority leaves the stage
blocked; re-wake the same Workflow only after restoring the authoritative
dependency. No model, MCP, external tool, production permit or protected effect
is enabled by this configuration.
Use synthetic service identifiers only. The process acceptance test
`scripts/test-real-oidc-admission.sh local-reference-sre` additionally needs
`ACP_LOCAL_RUNTIME_WORKER` and `ACP_LOCAL_TEMPORAL_BIN` pointing at the actual
verified executables; it exercises real OAuth, PostgreSQL, mTLS and Temporal.

### Reference SRE known read result

The local reference Worker accepts the versioned `guard-known-read-ready-v1`
signal only as a wake hint, just like the existing Decision and Guard admission
signals. Its authenticated Guard client must be configured against the
independently provisioned local result handler. No signal carries a metric
value or authorization. After a known acknowledged read, Runtime commits the
verified result digest, value, exact Run/Turn/Guard attempt and terminal status
in one transaction; an Activity retry inspects that committed fact instead of
redispatching. An unresolved or revoked result does not produce success.

`acp-devctl status-sre` can include `known_read_result` only for a successful
Run with the receipt persisted in Runtime and the original ACP catalog scope
still authorized before and after the read. The field reports the local
metric datum, observed time, Guard attempt and evidence digest. It does not
contain raw provider receipt bytes, production credentials or a permission to
execute another tool. Deployment and physical production validation remain
separate from the isolated development acceptance.

## Explicit independent Guard service assembly

The archive contains `bin/guard-local-reference`, `bin/guard-risk-authority`
and `docs/guard/local-reference-install.md`. Their exact source commit and
tree are listed in BUILD-INFO and checked with the installation allowlist.
They are **not** started by the native launcher and do not acquire operator
credentials or automatically issue a Permit. The local-reference command
requires an explicitly initialized fresh Guard v21 owner profile and distinct
service roles and mTLS identities. Follow the included Guard guide for the
fixed local read, independent current review/risk, one-time claim, protected
provider read, and result inspection. Only after those endpoints and credentials
are actually configured should the installed Runtime Worker be opted into
the matching Decision/Guard authority configuration. No production issuer,
model, arbitrary tool, or production deployment is enabled.

## Independent reviewer and source authority services

The archive includes `bin/acp-authority-api`,
`bin/runtime-decision-authority-api`, `bin/runtime-guard-authority-api`,
`bin/agent-decision`, `bin/guard-local-reference`, and
`bin/guard-risk-authority`. They require independently provisioned trust,
role credentials, signed records and bounded local policy. The launcher
does not create them, approve actions, or start these authority services.
The Decision PostgreSQL runbook is under `docs/decision/postgres-runbook.md`;
the Guard command guide is under `docs/guard/local-reference-install.md`.
Use each program's existing explicit configuration interface, not credentials
from a running Agent task.

For a dedicated SRE reference state (not the optional Issue Goal state),
first start the preview normally. The private state supplies `acp-owner-dsn`
for the exact local non-superuser owner and `bootstrap-password` solely for
local role provisioning by the trusted operator. The owner DSN is not the
authority reader or reviewer-writer DSN. Provision separate
`acp_authority_…` reader, reviewer reader and
`acp_reviewer_writer_…` logins with the exact restricted bindings required
by the ACP reviewer owner profile. The operator prepares the existing
`acp.local-reviewer-profile.v1` JSON envelope (mode 0600), using
`database_url_file` set to the absolute state `acp-owner-dsn`, schema
`public`, and actual role OIDs. Stop the preview, then restart with its
same reference flags and `--reviewer-profile-config /private/dev/profile.json`.
The owner profile verifies or explicitly advances v16 through v20, preserving
the actual catalog and ACL checks; it does not issue a reviewer grant.
Subsequent launches must provide the unchanged profile envelope and the
same state. The default v16 migration command must not be used to bypass
the v20 attestation. A partially initialized or drifted profile fails closed.
Use a distinct state for the optional Goal API, whose legacy catalog policy
is not the reviewer profile.
