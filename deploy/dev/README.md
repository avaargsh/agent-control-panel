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
