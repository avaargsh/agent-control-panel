# ACP local development stack

This is a loopback-only bootstrap for the read-only Operations HTTP service and
a disposable PostgreSQL 16.16 database. It is not a Runtime or production deployment.
There is no task admission, model call, IdP, approval, or external tool execution.

On Linux, install Docker Engine with Compose v2, OpenSSL, and curl. Use a
local Unix Docker socket, including a rootless socket if configured. Then run:

```sh
./deploy/dev/verify.sh
```

The script creates a local random database password on first use, builds the
Go 1.27.4 binaries, waits for PostgreSQL, applies the existing checksum-ledger
migrations with the one-shot migration container, and exposes Operations on
`127.0.0.1:18080` after migrations succeed. It checks the HTTP endpoints
and reruns migrations to check idempotency.
Open `http://127.0.0.1:18080/operations` (or your selected port) to view
live Operations process readiness and links to the existing health and metadata
endpoints. The read-only page does not imply database, Runtime or Gateway
health, and offers no task execution or configuration writes. The Operations container has no
database credentials or route to the internal database network. Choose another
port with `ACP_DEV_HTTP_PORT=18081 ./deploy/dev/verify.sh`. Each checkout
gets its own persistent Compose project name in the private `.secrets/`
directory so a second checkout cannot take over the first one's services or
volume. The wrapper explicitly selects this checkout's Compose file and project
directory (without an implicit `.env` file), and discards inherited Compose
file/profile/project selectors. Set `ACP_DEV_HTTP_PORT` in the shell instead
of `.env`. These defaults prevent accidental environment interference; this
is not a security boundary against a caller supplying arbitrary Compose flags.
Use the wrapper for all Compose commands:

```sh
./deploy/dev/compose.sh ps
./deploy/dev/compose.sh down
```

### Verified first run

Checked on 2026-12-08 from a fresh clone of
`f6b45d2588ebde88a9c8fb73d77496c69c72a7fd` as a non-root user in the
`docker` group.

- OS: Ubuntu 24.04.5 LTS, Linux 6.12.115+ x86_64
- Docker Engine 29.10.1, Docker Compose v5.8.1
- OpenSSL 3.0.13, curl 8.5.0, GNU Make 4.3

`make dev-up` exited 0 and printed `ACP_COMPOSE_SMOKE_PASS`.
`make dev-status` exited 0. This checkout's project was
`acp-dev-7ec08c592c952ab5` (each checkout gets its own suffix):

```text
NAME                             IMAGE                                                                                             COMMAND                  SERVICE   CREATED         STATUS                   PORTS
acp-dev-7ec08c592c952ab5-db-1    postgres:16.16-bookworm@sha256:1cc14a4b410cff12cedfc872f94682860aa9ce4482723df399f738f9d5caa0e9   "docker-entrypoint.s…"   db        6 seconds ago   Up 6 seconds (healthy)   5432/tcp
acp-dev-7ec08c592c952ab5-ops-1   acp-dev-7ec08c592c952ab5-ops                                                                      "/acp-operations"        ops       6 seconds ago   Up 3 seconds (healthy)   127.0.0.1:18080->8080/tcp
```

Operations was bound to `127.0.0.1:18080`. The database row is `5432/tcp`
with no host address, so the port is not published on the host.

```sh
curl --fail --silent --show-error http://127.0.0.1:18080/api/v1/meta
```

exited 0 and printed `{"service":"agent-control-panel","api_version":"v1"}`.

`make dev-down` exited 0. Containers and networks were removed. Volume
`acp-dev-7ec08c592c952ab5_postgres` was still present.

Without Make, `./deploy/dev/verify.sh` exited 0 and printed
`ACP_COMPOSE_SMOKE_PASS`. `./deploy/dev/compose.sh ps` exited 0 with
Operations on `127.0.0.1:18080`. `./deploy/dev/compose.sh down` exited 0.

`ACP_DEV_HTTP_PORT=18081 make dev-up` exited 0 and printed
`ACP_COMPOSE_SMOKE_PASS`. Status showed `127.0.0.1:18081->8080/tcp`.
The same curl against port 18081 exited 0 with the same JSON body.
`ACP_DEV_HTTP_PORT=18081 make dev-down` exited 0.

With the stack on port 18080, `sh ./deploy/dev/verify-restart.sh` exited 0
and printed `ACP_COMPOSE_PERSISTENCE_PASS`.

### Diagnose a failed first run

Run from the checkout root. Keep the same `ACP_DEV_HTTP_PORT` setting for
startup, status, diagnostics and shutdown.

```sh
./deploy/dev/compose.sh ps -a
./deploy/dev/compose.sh logs --tail=80 db migrate ops
```

- If the wrapper rejects the Docker endpoint, check the selected local
  Docker context and socket access. This stack requires a local Unix socket.
- If PostgreSQL is unhealthy, inspect the database service log before
  attempting migrations. If PostgreSQL is healthy but migration fails,
  inspect the one-shot `migrate` service log. Operations starts only after
  that service exits successfully.
- If migration reports a connection timeout, check the host's container
  networking and firewall configuration with the host administrator.
  Do not disable host firewall protection or publish the database port
  as a workaround.
- If the Operations port is already occupied, choose an unused loopback
  port (for example, export `ACP_DEV_HTTP_PORT=18081`) and rerun the smoke
  check. If a local HTTP proxy interferes, use the direct probes below.

```sh
base="http://127.0.0.1:${ACP_DEV_HTTP_PORT:-18080}"
curl --noproxy '*' --fail --silent --show-error --max-time 5 "$base/livez"
curl --noproxy '*' --fail --silent --show-error --max-time 5 "$base/readyz"
curl --noproxy '*' --fail --silent --show-error --max-time 5 "$base/api/v1/meta"
```

The expected responses are `ok`, `ready` and
`{"service":"agent-control-panel","api_version":"v1"}`, respectively.
These probes establish Operations process readiness only; they do not prove
Runtime execution or application-level admission. A complete first-run
check still requires `./deploy/dev/verify.sh` to exit successfully and print
`ACP_COMPOSE_SMOKE_PASS`.

Preserve the existing database volume and private `deploy/dev/.secrets/`
directory when diagnosing failures. Do not delete or recreate them as a
routine retry. If reporting an issue, include the exact checkout commit,
Docker Engine/Compose versions, selected port, service states and relevant
redacted log lines; do not share passwords, private files or credentials.

### Reproduce the restart acceptance check

In a disposable checkout with the development stack running, use the same
port for startup and restart. For example:

```sh
export ACP_DEV_HTTP_PORT=18081  # optional; the default is 18080
./deploy/dev/verify.sh
sh ./deploy/dev/verify-restart.sh
```

The restart check stops and starts this checkout's services without removing
the database volume. It compares migration ledger count, version, and checksum
fingerprint before and after restart and checks Operations readiness. Success
prints `ACP_COMPOSE_PERSISTENCE_PASS`. A missing or empty ledger, changed
ledger, or failed readiness check is a failure. Use only on the disposable
local development stack; do not use it to restart a shared deployment.
For independent-host evidence, record the checkout commit, Docker Engine and
Compose versions, and both smoke and persistence results.

The shell contract regression can run without Docker:

```sh
sh ./deploy/dev/test-verify-restart.sh
```

This offline regression does not replace the real Docker restart check.

To intentionally delete this development database, add `--volumes` to the
`down` command. Keep the private `deploy/dev/.secrets/` directory while
keeping the volume: the stored project name selects that volume, and deleting
the password file does not rotate an initialized database password.

The database role is the isolated development bootstrap owner, not a production
service role. The development stack uses immutable image index references.
The exact references are defined in [Dockerfile](Dockerfile) and
[compose.yaml](compose.yaml), respectively:

- Go builder: `golang:1.27.4-bookworm@sha256:ce59b41415e2524ae99926fe1f37ce48ba8c194dcbd2a56a65436cdcefa2bd34`
- PostgreSQL: `postgres:16.16-bookworm@sha256:1cc14a4b410cff12cedfc872f94682860aa9ce4482723df399f738f9d5caa0e9`

When updating an image, synchronize the tag, digest, documented reference and
version assertion, then rerun the smoke. A multi-platform image reference does
not by itself establish acceptance on every supported architecture. Runtime/Temporal are not
part of this slice. The HTTP readiness check covers the Operations process only. The path-filtered
[development Compose workflow](../../.github/workflows/acp-dev-compose.yml)
runs the documented smoke and restart commands on real Docker runners for
ports 18080 and 18081, with conflicting inherited Compose selectors. It also
checks the actual Operations host binding and absence of published database
ports, then verifies checkout-scoped cleanup. It is not a production check.

## Native execution infrastructure preview

The opt-in native preview uses **real** PostgreSQL, Temporal, Runtime mTLS API,
Runtime Worker and ACP Operations processes on a local Linux/amd64 host.
It supports both source-built operation and a separate prebuilt Linux/amd64
application install preview, neither intended for production. For the
prebuilt archive, see the [execution installation guide](EXECUTION-INSTALL.md).
The archive includes ACP/Runtime applications, not PostgreSQL or Temporal;
those remain verified local prerequisites. Run the installed launcher with
`--installed` instead of `--runtime-source`. By default no ACP client
certificate, Goal API, OIDC provider, dispatcher, Decision adapter, Guard or
business MCP is provisioned. In particular, no workload or model request is
submitted.
Temporal's development server is unauthenticated; run only on a trusted
local workstation, not on a multi-user or shared host.

Prerequisites: a non-root Linux user, Python 3.11+, Git, Go 1.27.4, OpenSSL,
PostgreSQL server/client tools (16 or 17, including `initdb`, `postgres`,
`psql` on PATH), and the Linux/amd64 Temporal CLI 1.10.0 on PATH. Verify the
Temporal archive against SHA-256
`521f461f3d108902763bb71e85cd0fd382dc9357b59604ae03da6ae734d16890`
([release archive](https://github.com/temporalio/cli/releases/download/v1.10.0/temporal_cli_1.10.0_linux_amd64.tar.gz)).
Go module download may require network access. Run from the ACP checkout:

```sh
git clone https://github.com/avaargsh/agent-runtime.git ../runtime-source
git -C ../runtime-source checkout --detach b5e2a7473189c7be5f27ccd6a17642c5b75e2459

python3 deploy/dev/execution-preview.py \
  --runtime-source ../runtime-source \
  --state "$HOME/acp-execution-preview"
```

Choose a unique nonexistent state directory, outside either repository.
This v22 Runtime preview requires a new directory; older preview state is
not automatically upgraded or deleted. The
launcher refuses a dirty or mismatched Runtime checkout, creates an
owner-private development directory, generates isolated database credentials
and a Runtime server certificate, and binds listeners only to loopback.
The printed `ACP_EXECUTION_PREVIEW_READY` line contains the Operations URL.
Startup requires Temporal health, a current Worker polling both task queue
types, Runtime TLS rejection of an unauthenticated request, Operations
readiness and both migration ledgers. Operations remains read-only; its
individual readiness endpoint is not a whole-stack health endpoint.

Keep the foreground terminal open while using Operations. Ctrl-C stops only
the launched processes; the state directory, private logs, PostgreSQL data
and Temporal history file remain. Rerun the same command to reuse the state.
Use `--check` to start, verify and stop instead of leaving processes running.
The development certificates are valid for 30 days; the preview does not
implement certificate renewal or recovery of partially initialized directories.
Use a fresh state directory if initialization fails or certificates expire;
do not repurpose a shared/production database or delete existing state
automatically. Two consecutive successful `--check` invocations on an
unchanged checkout should print identical `ACP_EXECUTION_PREVIEW_LEDGER`
fingerprints (PostgreSQL cluster identity and both migration ledgers).
This is startup and storage-continuity evidence, not workflow execution or
business completion evidence.

### Optional non-dispatch Goal API with an existing OAuth issuer

Keep the default above for infrastructure-only operation. To enable the
existing Goal API on the **same** migrated development database, set the
OAuth, catalog target, source and budget variables documented in the
[Goal TLS host guide](../../docs/implementation/ISSUE-GOAL-TLS-HOST.md#run-in-an-isolated-development-environment).
Use absolute paths for the issuer CA and the private resource-client secret.
The launcher selects the numeric-loopback listener, its own separate
Goal TLS key/certificate, and its own development database. It ignores
inherited database DSN, listener, TLS files, test GitHub tokens and production
environment settings; branch protection is required by default.

```sh
python3 deploy/dev/execution-preview.py \
  --runtime-source ../runtime-source \
  --state "$HOME/acp-execution-preview" \
  --enable-goal
```

Wait for both `ACP_GOAL_PREVIEW_READY` and `ACP_EXECUTION_PREVIEW_READY`.
The first reports the actual HTTPS URL, the trusted Goal server certificate
and the local PostgreSQL address. The launcher builds `bin/acp-goal-api`
and `bin/acp-goal` under the private state directory in source mode, or uses
the verified installation binaries in installed mode, and checks a direct TLS
request without a bearer receives HTTP 401. This is listener/negative-auth
readiness, not evidence of successful OAuth introspection or admission.

An administrator must independently configure the trusted issuer, client
audience/scope, and the ACP catalog (tenant, project, issuer subject,
principal, client membership, release and session). The preview never
creates or enables those grants and does not mint credentials. Without a
matching catalog grant, a real scoped token is denied. The Goal API uses
a distinct `acp_goal_dev` login, provisioned once by the isolated migration
owner with a private random password. Its credential is reused on restart;
a partially initialized or invalid role fails startup rather than being
automatically repaired. The readiness line reports `db_role=acp_goal_dev`.

The [development ACL](goal-db-role.sql) permits catalog reads and the row
locks needed to serialize admission with revocation, but rejects actual
catalog mutations using row-level security. An owner-bound read-only view exposes
the migration receipt without granting access to the migration ledger itself.
It permits initial PENDING
RunIntent and creation-outbox inserts, not state transitions, outbox delivery
or schema administration. Catalog reads are not tenant-isolated by this
database role; application authorization remains required. This disposable
role assumes a trusted database administrator and is not a production IAM
or separately reviewed production database policy.
For an authorized local catalog administrator, connect while the stack is
running using the printed PostgreSQL port (replace `PORT`):

```sh
STATE="$HOME/acp-execution-preview"
PGPASSWORD="$(cat "$STATE/acp-password")" psql -X -h 127.0.0.1 -p PORT -U acp_dev -d acp_dev
```

Use the existing [catalog schema](../../migrations/0011_admission_catalog.sql)
and trusted issuer subject; do not grant permissions based on unverified
token payloads or enable a revoked row merely because the preview restarted.
The existing CLI accepts a private bearer file and the printed Goal CA; use
the preparation/submission commands in the Goal TLS host guide with the
state directory's `bin/acp-goal` executable (source mode) or the installed
`bin/acp-goal` executable (installed mode).

Hosted CI additionally starts the real disposable Keycloak issuer using the
existing fixture and exercises the actual co-started Goal API: no token and
invalid token yield 401, selected scoped token with no catalog grant yields
403, and PostgreSQL retains zero grants, intents and outbox events. The
separate live Goal provider/installation gate covers authenticated acceptance,
recovery and direct database privilege denials under the same restricted role. This native preview does not dispatch accepted RunIntents to
Runtime or enable model/tool execution.
