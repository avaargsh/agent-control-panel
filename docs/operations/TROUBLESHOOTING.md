# Local install and run troubleshooting

Use this guide to recover a local checkout when `make`, the development Compose
scripts, or the native execution preview stop. The commands below are the
local development paths in `README.md`, `Makefile`, `deploy/dev/README.md`,
and `deploy/dev/EXECUTION-INSTALL.md`. They are local development only. They
are not a production deployment, and they do not enable Runtime dispatch,
protected effects, or provider mutations.

Each section ends with source-check lines. A quoted error is copied from the
cited file. `tests/troubleshootingdoc` fails if a quoted string, a referenced
`make` target, or a repo-relative path in this guide drifts. Make prints
`$$` as a single `$`, so a terminal line can show a version number where the
Makefile source still contains `$$have` or `$$need`.

Success lines worth recognizing:

- Compose smoke prints `ACP_COMPOSE_SMOKE_PASS` (`deploy/dev/verify.sh`).
- Compose restart prints `ACP_COMPOSE_PERSISTENCE_PASS` (`deploy/dev/verify-restart.sh`).
- The operations process logs `control plane listening` (`cmd/agent-control-panel/main.go`).
- The native preview prints `ACP_EXECUTION_PREVIEW_READY` (`deploy/dev/execution-preview.py`).

- **Quoted source:** `ACP_COMPOSE_SMOKE_PASS` in `deploy/dev/verify.sh`
- **Quoted source:** `ACP_COMPOSE_PERSISTENCE_PASS` in `deploy/dev/verify-restart.sh`
- **Quoted source:** `control plane listening` in `cmd/agent-control-panel/main.go`
- **Quoted source:** `ACP_EXECUTION_PREVIEW_READY` in `deploy/dev/execution-preview.py`

## Which section to open

| What you ran | Open |
|---|---|
| `make lint`, `make test`, `make build`, `make run` | Go toolchain, unformatted files, or the operations binary |
| `make dev-up`, `./deploy/dev/verify.sh` | Docker, secrets, smoke, ports, or migrate |
| `sh ./deploy/dev/verify-restart.sh` | Restart check |
| `python3 deploy/dev/execution-preview.py` | Native execution preview |
| A binary produced by `make build`, with no arguments | Other built commands |

`make help` lists the targets. `make dev-up` runs `./deploy/dev/verify.sh`.
`make dev-status` runs `./deploy/dev/compose.sh ps`. `make dev-down` runs
`./deploy/dev/compose.sh down` and keeps the database volume.

- **Make targets:** `help`, `lint`, `test`, `build`, `run`, `dev-up`, `dev-status`, `dev-down`
- **Paths:** `README.md`, `Makefile`, `deploy/dev/README.md`, `deploy/dev/EXECUTION-INSTALL.md`, `deploy/dev/verify.sh`, `deploy/dev/compose.sh`

## Go toolchain

`go.mod` declares the minimum language version. The Makefile accepts that
version or a newer stable local toolchain and exports `GOTOOLCHAIN=local`, so
it does not download a toolchain. The development image, the Go workflow, and
the native preview pin a newer patch: `go1.27.5`.

- **Quoted source:** `go 1.27.0` in `go.mod`
- **Quoted source:** `override export GOTOOLCHAIN := local` in `Makefile`
- **Quoted source:** `test "$(go env GOVERSION)" = "go1.27.5"` in `.github/workflows/go.yml`
- **Quoted source:** `GO_VERSION = "go1.27.5"` in `deploy/dev/execution-preview.py`

### make stops because Go or gofmt is missing or too old

**Symptom:** `make lint`, `make test`, `make build`, or `make run` exits
before it formats, vets, tests, or compiles, and prints one of:

- `error: go is not installed or not on PATH. Install the Go version required by go.mod or a newer version. This Makefile sets GOTOOLCHAIN=local and does not download a toolchain.`
- `error: gofmt is not installed or not on PATH. It ships with the Go toolchain. This Makefile sets GOTOOLCHAIN=local and does not download a toolchain.`
- `error: could not read the required Go version from go.mod.`
- `error: a stable local Go release is required; unexpected 'go env GOVERSION' (got: …). This Makefile sets GOTOOLCHAIN=local and does not download a toolchain.`
- `error: local Go <installed> is older than go.mod requires Go <minimum>. Install Go <minimum> or newer. This Makefile sets GOTOOLCHAIN=local and does not download a toolchain.`

The last two lines are expanded by Make and the shell. The Makefile source
contains `$${raw:-empty}`, `$$have`, and `$$need`. An empty `go env GOVERSION`
prints as `empty`. A version such as a release candidate fails the stable
`go1.2.3` parse and takes the "stable local Go release" line.

**Likely cause:** `go` or `gofmt` is absent from `PATH`, `go.mod` has no `go`
version line the Makefile can read, or the installed release is older than
that line. `make dev-up` does not run this check. Compose builds inside the
image instead.

**How to check:**

```sh
command -v go
command -v gofmt
go version
go env GOVERSION
go env GOTOOLCHAIN
```

`make lint` also runs `go vet ./...` and `go mod verify` after `gofmt -l .`.
Output from those two tools is theirs; the Makefile adds a sentence only for
the unformatted-file case in the next section.

**Fix:** Install Go `1.27.5` (the workflow and image pin) so `go env GOVERSION`
prints `go1.27.5`, and make sure both `go` and `gofmt` are on `PATH`. That
release also satisfies the `go 1.27.0` minimum. Export `GOTOOLCHAIN=local`
when you invoke `go` yourself if you want the same "do not download" behavior
the Makefile forces. A newer stable release can pass the Makefile comparison
and still be rejected by the native preview and the image `RUN` test, which
require `go1.27.5` exactly.

- **Quoted error:** `error: go is not installed or not on PATH. Install the Go version required by go.mod or a newer version. This Makefile sets GOTOOLCHAIN=local and does not download a toolchain.` in `Makefile`
- **Quoted error:** `error: gofmt is not installed or not on PATH. It ships with the Go toolchain. This Makefile sets GOTOOLCHAIN=local and does not download a toolchain.` in `Makefile`
- **Quoted error:** `error: could not read the required Go version from go.mod.` in `Makefile`
- **Quoted error:** `error: a stable local Go release is required; unexpected 'go env GOVERSION' (got: $${raw:-empty}). This Makefile sets GOTOOLCHAIN=local and does not download a toolchain.` in `Makefile`
- **Quoted error:** `error: local Go $$have is older than go.mod requires Go $$need. Install Go $$need or newer. This Makefile sets GOTOOLCHAIN=local and does not download a toolchain.` in `Makefile`
- **Make targets:** `lint`, `test`, `build`, `run`, `require-go`, `dev-up`
- **Paths:** `Makefile`, `go.mod`, `.github/workflows/go.yml`

### make lint reports unformatted Go files

**Symptom:** `make lint` prints `Unformatted Go files:` followed by paths, then
exits 1.

**Likely cause:** A `.go` file in the checkout differs from `gofmt -l .`.

**How to check:** Run `gofmt -l .` from the checkout root. The same list is
what `make lint` prints.

**Fix:** Format those files with `gofmt -w` on the paths it listed, then run
`make lint` again. `make lint` still runs `go vet ./...` and `go mod verify`
after the format check passes.

- **Quoted error:** `Unformatted Go files:` in `Makefile`
- **Make targets:** `lint`
- **Paths:** `Makefile`

### The image build or native preview rejects the toolchain

**Symptom:** `make dev-up` fails while `./deploy/dev/compose.sh up --build --wait --wait-timeout 120`
is building, and the image log stops at the Go version test. Or
`python3 deploy/dev/execution-preview.py` prints
`execution preview failed: preview requires the pinned Go toolchain`.

**Likely cause:** The dev image is `golang:1.27.5-bookworm` and its build
runs `test "$(go env GOVERSION)" = go1.27.5`. The native preview compares
`go env GOVERSION` with `GO_VERSION = "go1.27.5"` after it sets
`GOTOOLCHAIN=local`. A host toolchain of `go1.27.0` can pass `make build`
and still fail the preview. Host Go is not the compiler for `make dev-up`.

**How to check:**

```sh
go env GOVERSION
```

For the preview, that value must be `go1.27.5`. For Compose, confirm the
Dockerfile `FROM` line is still the `golang:1.27.5-bookworm` image cited in
`deploy/dev/README.md`. The workflow step "Assert patched Go toolchain" runs
the quoted `go env GOVERSION` test on `go1.27.5`.

**Fix:** Install Go `1.27.5` on `PATH` before the native preview. For Compose,
use the image pin already in `deploy/dev/Dockerfile`; a local edit that
changes the toolchain makes that `RUN` test fail the image build. The first
image build also runs `go mod download`, so the Docker build needs network
access to the module proxy. This guide does not add a toolchain download to
the Makefile.

- **Quoted error:** `test "$(go env GOVERSION)" = go1.27.5` in `deploy/dev/Dockerfile`
- **Quoted error:** `preview requires the pinned Go toolchain` in `deploy/dev/execution-preview.py`
- **Quoted source:** `golang:1.27.5-bookworm` in `deploy/dev/Dockerfile`
- **Make targets:** `dev-up`, `build`
- **Paths:** `deploy/dev/Dockerfile`, `deploy/dev/execution-preview.py`, `deploy/dev/README.md`, `.github/workflows/go.yml`

## Docker Compose

Prerequisites on Linux are Docker Engine with Compose v2, OpenSSL, and curl.
`make dev-up` does not install them. The wrapper is `deploy/dev/compose.sh`.
Use it for Compose commands so the checkout's project name and file stay pinned.

### Docker is missing, the daemon is down, or the endpoint is not local

**Symptom:** `make dev-up`, `./deploy/dev/compose.sh ps`, or `make dev-down`
stops in `deploy/dev/compose.sh`. Either the shell reports that `docker`
cannot be run, or the script prints
`ACP dev stack requires a local Unix Docker socket`.

**Likely cause:**

- `DOCKER_HOST` is unset (the usual case) or `DOCKER_CONTEXT` is set, so the
  script runs `docker context show` and `docker context inspect`. `set -eu`
  aborts on a missing `docker` binary or a failing Docker client. The script
  has no sentence of its own for that case.
- The resolved endpoint does not start with `unix:///`. A TCP `DOCKER_HOST`,
  or a context that points at a remote engine, takes the `printf` that prints
  `ACP dev stack requires a local Unix Docker socket` and exits 1.
- The socket is local, but the daemon is down or the Compose v2 plugin is
  missing. The script then reaches `exec docker --host "$endpoint" compose`.
  The failure text is the Docker client's, and `set -eu` ends the script.

The wrapper unsets `COMPOSE_FILE`, `COMPOSE_ENV_FILES`, `COMPOSE_PROFILES`,
and `COMPOSE_PROJECT_NAME` before it selects `deploy/dev/compose.yaml` and
the checkout project. An inherited Compose selector does not switch this
stack to another file. Set `ACP_DEV_HTTP_PORT` in the shell. The wrapper
passes `--env-file /dev/null`, so a checkout `.env` is not loaded.

**How to check:**

```sh
command -v docker
docker version
docker compose version
```

`.github/workflows/acp-dev-compose.yml` runs `docker version` and
`docker compose version` before `make dev-up`. A client-only `docker version`
that cannot reach a server matches a daemon that is not running. The offline
scope check does not need a daemon:

```sh
sh ./deploy/dev/test-compose-scope.sh
```

It prints `ACP_COMPOSE_SCOPE_CONTRACT_PASS` when the wrapper contract holds.

**Fix:** Install Docker Engine and the Compose v2 plugin, start the local
daemon, and use a Unix socket endpoint (`unix:///...`). Unset a TCP
`DOCKER_HOST` or switch the current context back to the local socket, then
rerun `make dev-up`. Leave `COMPOSE_FILE` unset when you call the wrapper;
the script clears it anyway.

- **Quoted error:** `ACP dev stack requires a local Unix Docker socket` in `deploy/dev/compose.sh`
- **Quoted source:** `unset COMPOSE_FILE COMPOSE_ENV_FILES COMPOSE_PROFILES COMPOSE_PROJECT_NAME` in `deploy/dev/compose.sh`
- **Quoted source:** `exec docker --host "$endpoint" compose -p "$ACP_DEV_PROJECT_NAME"` in `deploy/dev/compose.sh`
- **Quoted source:** `--env-file /dev/null` in `deploy/dev/compose.sh`
- **Quoted source:** `ACP_COMPOSE_SCOPE_CONTRACT_PASS` in `deploy/dev/test-compose-scope.sh`
- **Make targets:** `dev-up`, `dev-status`, `dev-down`
- **Paths:** `deploy/dev/compose.sh`, `deploy/dev/compose.yaml`, `deploy/dev/test-compose-scope.sh`, `.github/workflows/acp-dev-compose.yml`

### The project name or the secrets directory is rejected

**Symptom:** `deploy/dev/compose.sh` prints `invalid local Compose project name`,
or `deploy/dev/init.sh` prints `refusing symlinked .secrets directory`.

**Likely cause:** `init.sh` writes a private directory named `.secrets` next
to itself. The project name file must match `acp-dev-` plus 16 hex digits,
which `openssl rand -hex 8` produces. A hand-edited name fails the check in
`compose.sh` before Docker runs, so `./deploy/dev/compose.sh down` fails the
same way until the name matches again. A symlink at that `.secrets` path is
refused. `init.sh` creates the password file only when it is absent
(`write_once`). The database volume keeps the password from the first
initialization; replacing the password file does not change the password
inside the volume. Deleting the project-name file causes the next run to
generate a new name, which selects a different volume.

**How to check:** From `deploy/dev`, confirm `.secrets` is a real directory
you can create (mode `0700` after `init.sh`), and that the project-name file
matches the pattern above. Confirm `openssl` is on `PATH`. `init.sh` runs
`openssl rand -hex 32` for the password and `openssl rand -hex 8` for the
project suffix, under `set -eu`. A missing `openssl` stops there with the
shell's message; `init.sh` does not add one.

**Fix:** Install OpenSSL, remove a symlink at the `.secrets` path, and let
`init.sh` create the directory. Keep the existing project-name and password
files while you still want that database volume. If you edited the project
name, restore the previous `acp-dev-` plus 16 hex digits so the wrapper can
select the same project. To discard a disposable database on purpose, run
`./deploy/dev/compose.sh down --volumes` while the name file is still valid.
`make dev-down` does not pass `--volumes`.

- **Quoted error:** `invalid local Compose project name` in `deploy/dev/compose.sh`
- **Quoted error:** `refusing symlinked .secrets directory` in `deploy/dev/init.sh`
- **Quoted source:** `^acp-dev-[a-f0-9]{16}$` in `deploy/dev/compose.sh`
- **Quoted source:** `printf 'acp-dev-%s\n' "$suffix"` in `deploy/dev/init.sh`
- **Quoted source:** `openssl rand -hex 32` in `deploy/dev/init.sh`
- **Paths:** `deploy/dev/compose.sh`, `deploy/dev/init.sh`, `deploy/dev`

### verify.sh stops before ACP_COMPOSE_SMOKE_PASS

**Symptom:** `make dev-up` or `./deploy/dev/verify.sh` exits nonzero and never
prints `ACP_COMPOSE_SMOKE_PASS`.

**Likely cause:** `deploy/dev/verify.sh` uses `set -eu` and stops at the first
failing command. In order, that command is:

1. `./init.sh`
2. `./compose.sh config --quiet`
3. `./compose.sh up --build --wait --wait-timeout 120`
4. `SHOW server_version_num` compared with `160016`
5. `curl` of `/livez`, which must print `ok`
6. `curl` of `/readyz`, which must print `ready`
7. `./compose.sh run --rm --no-deps migrate` (the idempotent second apply)
8. `curl` of `/api/v1/meta`, which must print `{"service":"agent-control-panel","api_version":"v1"}`

`test` prints nothing, so a silent nonzero exit is the version, live body,
ready body, or meta comparison. `curl` uses
`--noproxy '*' --fail --silent --show-error --max-time 5` and prints its own
error. Docker and `acp-devctl` print theirs. The database image in
`deploy/dev/compose.yaml` is `postgres:16.16-bookworm`; `160016` is the
`server_version_num` for 16.16. The `db` service has no host `ports:` entry.
Migrate waits until `pg_isready` succeeds (`depends_on` with
`service_healthy`). Operations starts only after that one-shot migrate
exits 0 (`service_completed_successfully`).

The operations container listens on `LISTEN_ADDR` `0.0.0.0:8080` inside the
network namespace. The host port is `ACP_DEV_HTTP_PORT` (default `18080`),
published as `127.0.0.1:${ACP_DEV_HTTP_PORT:-18080}:8080`. Probing host port
`8080` does not reach this Compose service.

**How to check:**

```sh
ACP_DEV_HTTP_PORT=18080 ./deploy/dev/compose.sh ps
curl --noproxy '*' --fail --silent --show-error --max-time 5 http://127.0.0.1:18080/livez
curl --noproxy '*' --fail --silent --show-error --max-time 5 http://127.0.0.1:18080/readyz
curl --noproxy '*' --fail --silent --show-error --max-time 5 http://127.0.0.1:18080/api/v1/meta
```

Use the same `ACP_DEV_HTTP_PORT` you started with. `/readyz` returning `ready`
means the operations process answered. It does not mean the operations
container can reach PostgreSQL: that container has no database secret. The
migration container does.

These offline checks do not start Docker. CI runs them with `sh` because the
files are not invoked as executables:

```sh
sh ./deploy/dev/test-verify-port.sh
sh ./deploy/dev/test-verify-restart.sh
```

They print `ACP_COMPOSE_PORT_CONTRACT_PASS` and
`ACP_COMPOSE_RESTART_CONTRACT_PASS` when the shell contract holds.

**Fix:** Read the last command's diagnostics, then use the Docker, port, or
migrate section that matches it. Install `curl` if the probe line cannot find
it. After a real stack is healthy, `./deploy/dev/verify.sh` prints
`ACP_COMPOSE_SMOKE_PASS`. The workflow
`.github/workflows/acp-dev-compose.yml` runs this path for host ports `18080`
and `18081`.

- **Quoted error:** `operations service is not ready` in `cmd/acp-devctl/main.go`
- **Quoted source:** `test "$db_version" = 160016` in `deploy/dev/verify.sh`
- **Quoted source:** `{"service":"agent-control-panel","api_version":"v1"}` in `deploy/dev/verify.sh`
- **Quoted source:** `127.0.0.1:${ACP_DEV_HTTP_PORT:-18080}:8080` in `deploy/dev/compose.yaml`
- **Quoted source:** `postgres:16.16-bookworm` in `deploy/dev/compose.yaml`
- **Quoted source:** `pg_isready` in `deploy/dev/compose.yaml`
- **Quoted source:** `ACP_DEV_PG_ADDRESS: db:5432` in `deploy/dev/compose.yaml`
- **Quoted source:** `ACP_COMPOSE_PORT_CONTRACT_PASS` in `deploy/dev/test-verify-port.sh`
- **Quoted source:** `ACP_COMPOSE_RESTART_CONTRACT_PASS` in `deploy/dev/test-verify-restart.sh`
- **Make targets:** `dev-up`, `dev-status`
- **Paths:** `deploy/dev/verify.sh`, `deploy/dev/compose.yaml`, `deploy/dev/test-verify-port.sh`, `deploy/dev/test-verify-restart.sh`, `cmd/acp-devctl/main.go`, `.github/workflows/acp-dev-compose.yml`

### The restart check fails

**Symptom:** `sh ./deploy/dev/verify-restart.sh` prints
`invalid or empty development migration ledger`, or it exits at a later
`test` and never prints `ACP_COMPOSE_PERSISTENCE_PASS`.

**Likely cause:** The script reads `schema_migrations` through
`./compose.sh exec` before it restarts. Zero rows, or more than one output
line, or a line that is not `count|version|32-hex-md5`, prints
`invalid or empty development migration ledger`. After `compose.sh down` and
`compose.sh up --wait --wait-timeout 120` (the volume is kept), the same
query must be byte-for-byte equal. `/readyz` must still be `ready`. A changed
checksum or applied time fails the equality `test` with no extra sentence.
Run it only against this disposable checkout, with the same
`ACP_DEV_HTTP_PORT` used to start the stack. The documented invocation is
`sh`, not a direct execute bit.

**How to check:** `./deploy/dev/compose.sh ps` shows the `db` service up.
Then rerun the restart script with the port you already chose:

```sh
ACP_DEV_HTTP_PORT=18080 sh ./deploy/dev/verify-restart.sh
```

**Fix:** Get a passing `./deploy/dev/verify.sh` first so the ledger exists.
Keep the volume (`make dev-down` without `--volumes`) between the smoke and
the restart. A ledger that changed means the second boot applied different
migration rows; treat that as a failed persistence check, not as a healthy
restart. `deploy/dev/README.md` documents this script for the disposable
development stack.

- **Quoted error:** `invalid or empty development migration ledger` in `deploy/dev/verify-restart.sh`
- **Quoted source:** `curl --noproxy '*' -fsS --max-time 5` in `deploy/dev/verify-restart.sh`
- **Make targets:** `dev-down`
- **Paths:** `deploy/dev/verify-restart.sh`, `deploy/dev/README.md`, `deploy/dev/verify.sh`

### A port is already in use

**Symptom:** Compose `up` fails while publishing the host port, and
`ACP_COMPOSE_SMOKE_PASS` is absent. Or the operations binary logs
`control plane stopped` and exits 1 as soon as it should listen.

**Likely cause:** Compose publishes
`127.0.0.1:${ACP_DEV_HTTP_PORT:-18080}:8080`. The default host port is
`18080`. Another checkout, or a previous stack that is still up, can already
hold that port. The repository does not add its own "port in use" sentence;
Docker prints the bind failure, and `verify.sh` stops because of `set -eu`.
`make run` and a direct operations process use `LISTEN_ADDR`, default
`127.0.0.1:8080`, which is a different port from Compose's `18080`.
`net.Listen` failure is returned to `main`, which logs `control plane stopped`.

**How to check:** Probe the port you intended:

```sh
curl --noproxy '*' --fail --silent --show-error --max-time 5 http://127.0.0.1:18080/api/v1/meta
curl --noproxy '*' --fail --silent --show-error --max-time 5 http://127.0.0.1:8080/livez
```

A connection that already returns the meta JSON or `ok` means a listener is
there. `./deploy/dev/compose.sh ps` shows whether this checkout's project
owns the Compose port. The workflow also checks the published binding with
`./deploy/dev/compose.sh port ops 8080`, which should print
`127.0.0.1:` plus `ACP_DEV_HTTP_PORT`.

**Fix:** For Compose, pick the other documented port and use it for every
later probe and for the restart script:

```sh
ACP_DEV_HTTP_PORT=18081 make dev-up
```

`18081` is the second port in `.github/workflows/acp-dev-compose.yml`. If this
checkout already holds `18080`, `make dev-down` releases it without deleting
the volume. For the operations binary, either stop the process on
`127.0.0.1:8080` or choose an address explicitly. `LISTEN_ADDR=127.0.0.1:0`
asks the OS for a free loopback port; the log line `control plane listening`
includes `addr=`. An empty `LISTEN_ADDR` means `127.0.0.1:8080`.

- **Quoted error:** `control plane stopped` in `cmd/agent-control-panel/main.go`
- **Quoted source:** `With no flags, the process listens on LISTEN_ADDR (default 127.0.0.1:8080).` in `cmd/agent-control-panel/main.go`
- **Quoted source:** `http-port: ['18080', '18081']` in `.github/workflows/acp-dev-compose.yml`
- **Make targets:** `dev-up`, `dev-down`, `run`
- **Paths:** `deploy/dev/compose.yaml`, `cmd/agent-control-panel/main.go`, `.github/workflows/acp-dev-compose.yml`, `deploy/dev/verify.sh`

## Database migrate and probe

The Compose migrate container runs `/acp-devctl migrate`. Its environment in
`deploy/dev/compose.yaml` is `ACP_DEV_PG_ADDRESS` `db:5432` and
`ACP_DEV_PG_PASSWORD_FILE` pointing at the mounted password. The database
role and name are `acp_dev` (`POSTGRES_USER` and `POSTGRES_DB`). The password
comes from `POSTGRES_PASSWORD_FILE`, not from a `POSTGRES_PASSWORD` variable
on this stack. stderr from the tool is prefixed with `acp-devctl:`.

### acp-devctl cannot migrate or reach PostgreSQL

**Symptom:** The migrate container exits, `up --wait` times out after 120
seconds, or a manual `acp-devctl` prints `acp-devctl:` and one of:

- `usage: acp-devctl help | version [--json] | migrate | probe | accept PREPARED_GOAL BEARER_FILE | reconcile PREPARED_GOAL BEARER_FILE`
- `development database address and password file required`
- `development database password file unavailable`
- `invalid development database password file; run deploy/dev/init.sh`
- `invalid development database configuration`
- `development database unavailable`
- `acquire connection for migrations:` followed by the driver error
- `RunIntent schema migration checksum or relation drift`
- `RunIntent schema exists without migration history`
- `operations service is not ready`

**Likely cause:**

- The argument is missing or is not `migrate` or `probe`.
- `ACP_DEV_PG_ADDRESS` is empty or not `host:port`, or
  `ACP_DEV_PG_PASSWORD_FILE` is empty. The file must contain 64 hex
  characters, optional single trailing newline. Anything else tells you to
  run `deploy/dev/init.sh`.
- PostgreSQL is not accepting connections yet, or the password in the file
  does not match the volume. Pool creation reports
  `development database unavailable`. A later connection error from the
  migration runner is wrapped as `acquire connection for migrations:`.
- The volume's `schema_migrations` ledger does not match the embedded
  checksums, or relations exist without that ledger. Those two sentences
  come from `internal/runintent/postgres/migrate.go`. The second migrate in
  `verify.sh` is what notices a non-idempotent apply.
- `probe` is the operations healthcheck. It GETs `http://127.0.0.1:8080/readyz`
  inside the operations container and requires the body `ready`. Until the
  process answers, the healthcheck fails with `operations service is not ready`.

**How to check:** `./deploy/dev/compose.sh ps` shows whether `db` is healthy
and whether `migrate` exited 0. The `db` healthcheck is `pg_isready` against
`127.0.0.1` as `acp_dev`. Host port `5432` is not published by
`deploy/dev/compose.yaml`. The Go workflow's PostgreSQL service is a
different database (`postgres:16-alpine` in `.github/workflows/go.yml`) and
is not this volume.

**Fix:** Let `init.sh` create the password, and keep that file together with
the volume. Run `deploy/dev/init.sh` when the password-file sentence says to.
Wait until `db` is healthy before treating migrate as a schema bug; the
compose `depends_on` condition already does that during `up --wait`. A
checksum or unversioned-schema error means this volume does not match the
embedded migrations. For a disposable stack, `./deploy/dev/compose.sh down --volumes`
removes that volume so the next `make dev-up` initializes a new one. Do that
only when you intend to delete the development database. `make dev-down`
keeps it.

- **Quoted error:** `usage: acp-devctl help | version [--json] | migrate | probe | accept PREPARED_GOAL BEARER_FILE | reconcile PREPARED_GOAL BEARER_FILE` in `cmd/acp-devctl/main.go`
- **Quoted error:** `development database address and password file required` in `cmd/acp-devctl/main.go`
- **Quoted error:** `development database password file unavailable` in `cmd/acp-devctl/main.go`
- **Quoted error:** `invalid development database password file; run deploy/dev/init.sh` in `cmd/acp-devctl/main.go`
- **Quoted error:** `invalid development database configuration` in `cmd/acp-devctl/main.go`
- **Quoted error:** `development database unavailable` in `cmd/acp-devctl/main.go`
- **Quoted error:** `acquire connection for migrations:` in `internal/runintent/postgres/migrate.go`
- **Quoted error:** `RunIntent schema migration checksum or relation drift` in `internal/runintent/postgres/migrate.go`
- **Quoted error:** `RunIntent schema exists without migration history` in `internal/runintent/postgres/migrate.go`
- **Quoted error:** `acp-devctl:` in `cmd/acp-devctl/main.go`
- **Quoted source:** `POSTGRES_USER: acp_dev` in `deploy/dev/compose.yaml`
- **Quoted source:** `POSTGRES_PASSWORD_FILE: /run/secrets/dev_postgres` in `deploy/dev/compose.yaml`
- **Make targets:** `dev-up`, `dev-down`
- **Paths:** `cmd/acp-devctl/main.go`, `internal/runintent/postgres/migrate.go`, `deploy/dev/compose.yaml`, `deploy/dev/init.sh`, `deploy/dev/verify.sh`, `migrations/0001_run_intents_outbox_inbox.sql`, `.github/workflows/go.yml`

### make test skips PostgreSQL

**Symptom:** `make test` passes, and a PostgreSQL test prints
`PGTEST_DSN is not set; PostgreSQL integration test skipped`.

**Likely cause:** `make test` runs `go test -race -count=1 ./...` and does
not start PostgreSQL or JetStream. `PGTEST_DSN` is unset, so integration
tests that require it skip. One of those sentences is in
`internal/runintent/postgres/repository_integration_test.go`. Other packages
use their own skip text when the same variable is empty. The Compose
database is not published on a host port, so it is not automatically that
DSN. A green `make test` is not the full Go and PostgreSQL workflow.

**How to check:**

```sh
go env GOVERSION
```

Then run `make test` and search the output for `PGTEST_DSN`. The workflow
file `.github/workflows/go.yml` is what sets `PGTEST_DSN` for its own
service. This guide does not turn the Compose volume into that service.

**Fix:** For a local compile and unit test, a skip of that sentence is the
documented outcome when `PGTEST_DSN` is unset. To run the integration tests,
point `PGTEST_DSN` at an isolated disposable database you created for that
purpose, then run `make test` again. Do not point it at a shared or
production database.

- **Quoted error:** `PGTEST_DSN is not set; PostgreSQL integration test skipped` in `internal/runintent/postgres/repository_integration_test.go`
- **Make targets:** `test`
- **Paths:** `Makefile`, `internal/runintent/postgres/repository_integration_test.go`, `.github/workflows/go.yml`

## Operations binary

`make run` builds `cmd/agent-control-panel` and runs it with no arguments.
`make build` also compiles `acp-authority-api`, `acp-goal-api`, `acp-goal`,
`acp-evidence-verify`, `acp-postfault-verify`, and `acp-devctl`. `make clean`
deletes the `bin` directory only. That directory is not in the checkout
until a build creates it (`bin/` is gitignored). `make run` does not use
`ACP_DEV_HTTP_PORT`.

### The operations process exits before it serves

**Symptom:** The process prints `unexpected argument:` or
`omit all arguments to start the listener`, or it logs `control plane stopped`.
`-h` and `-help` print usage and exit 0. An unknown flag also prints usage
and exits 2. The usage text starts with `Usage of agent-control-panel:`.

**Likely cause:** Any argument other than help or `-version` refuses to
listen. `-version` prints the version and exits 0 without reading
`LISTEN_ADDR`. Extra words after flags hit `unexpected argument:`. A parsed
flag set that is not version-and-nothing-else hits
`omit all arguments to start the listener`. A listen failure, including a
busy `127.0.0.1:8080`, hits `control plane stopped` (see the port section).

**How to check:**

```sh
make build
```

Then run the operations binary with `-h` and with no arguments in a
checkout where `127.0.0.1:8080` is free. With no arguments the log contains
`control plane listening`. In another shell, with `ADDR` set to that
address:

```sh
curl --fail --show-error --silent http://127.0.0.1:8080/livez
curl --fail --show-error --silent http://127.0.0.1:8080/readyz
curl --fail --show-error --silent http://127.0.0.1:8080/api/v1/meta
```

Expected bodies are `ok`, `ready`, and the meta object
`{"service":"agent-control-panel","api_version":"v1"}`. Readiness here is
the HTTP process, not database connectivity.

**Fix:** Start the listener with no arguments. Use `-version`, `-h`, or
`-help` only when you want the process to exit. Set `LISTEN_ADDR` to
`127.0.0.1:0` when `8080` is busy and read `addr=` from
`control plane listening`. `make build` refuses a symbolic link for its
output directory; that message is in the permissions section.

- **Quoted error:** `unexpected argument:` in `cmd/agent-control-panel/main.go`
- **Quoted error:** `omit all arguments to start the listener` in `cmd/agent-control-panel/main.go`
- **Quoted source:** `Usage of agent-control-panel:` in `cmd/agent-control-panel/main.go`
- **Make targets:** `build`, `run`, `clean`, `build-operations`
- **Paths:** `cmd/agent-control-panel/main.go`, `Makefile`, `.gitignore`

## Other built commands

`make run` and `make dev-up` start the operations process only. The other
binaries from `make build` exit when their own arguments or environment are
missing. This guide does not supply production database URLs, TLS material,
or evidence bundles.

### A built command exits for missing arguments or settings

**Symptom:** You ran a second binary and the process exits immediately.

- `acp-goal` with no command prints `acp-goal:` and
  `usage: acp-goal <command> [options]`. `acp-goal prepare` without `--file`
  prints `prepare requires exactly one --file path`. A missing manifest path
  prints `open manifest:` and the OS error.
- `acp-devctl` with no argument prints `usage: acp-devctl help | version [--json] | migrate | probe | accept PREPARED_GOAL BEARER_FILE | reconcile PREPARED_GOAL BEARER_FILE`.
- `acp-goal-api` logs `ACP Goal API configuration incomplete or invalid:` and
  `missing or invalid required setting` plus the setting name.
- `acp-authority-api` logs `database, mTLS trust and tenant configuration required`
  when any of `ACP_AUTHORITY_DATABASE_URL`, `ACP_AUTHORITY_TLS_CERT`,
  `ACP_AUTHORITY_TLS_KEY`, `ACP_AUTHORITY_CLIENT_CA`,
  `ACP_AUTHORITY_PEER_SPIFFE_ID`, or `ACP_AUTHORITY_TENANT` is empty.
  When `ACP_AUTHORITY_LISTEN_ADDR` is empty the listen default is
  `127.0.0.1:8444`.
- `acp-evidence-verify` prints `EVIDENCE PACKAGE BLOCKED:` and
  `--package, --expected and --trust-dir are mandatory`.
- `acp-postfault-verify` with no arguments prints `POSTFAULT RECOVERY BLOCKED:`
  and `requires bundle, expected binding, independently signed Head acceptance, trust keys and AgentD mTLS endpoint/certificate/CA/server-name; absence is not a PASS`.

**Likely cause:** The command was started the way `make run` starts
operations, with an empty environment. Those commands do not default to the
Compose database. Goal API's required names include `ACP_GOAL_LISTEN_ADDR`,
`ACP_GOAL_TLS_CERT_FILE`, `ACP_GOAL_TLS_KEY_FILE`, `ACP_GOAL_PG_DSN_FILE`,
and the OAuth, catalog, and budget variables read in
`cmd/acp-goal-api/main.go`. The native preview sets the listener, TLS, and
DSN itself when you pass `--enable-goal`; it still requires the
`ACP_GOAL_*` names in its `GOAL_SETTINGS` tuple. A missing one raises
`missing required Goal setting:`. `ACP_GOAL_OAUTH_CA_FILE` and
`ACP_GOAL_OAUTH_CLIENT_SECRET_FILE` must be absolute paths
(`must be an absolute file path`). `ACP_GOAL_ALLOW_UNPROTECTED_TEST_BRANCH`
must be empty or `true` (`invalid explicit development branch override`).

**How to check:** Run `make build` and then the command with `-h` only where
that binary implements help (`acp-goal` does; `acp-devctl` does not). Compare
the missing-setting name in the log with the names above. For the offline
Goal demo, the documented command is `acp-goal prepare --file` on the example
manifest under `docs/examples/issue-goal.example.json`.

**Fix:** Use `make run` or `make dev-up` when you wanted the operations
listener. For `acp-goal prepare`, pass `--file` and a manifest that exists.
For `acp-devctl migrate`, set `ACP_DEV_PG_ADDRESS` and
`ACP_DEV_PG_PASSWORD_FILE`; the Compose file already does that inside the
migrate container. For Goal, either skip `--enable-goal` or set every
`GOAL_SETTINGS` variable the launcher lists in the error. Leave
`ACP_GOAL_ALLOW_UNPROTECTED_TEST_BRANCH` unset unless you intentionally pass
`true`. Authority, evidence verify, and postfault verify stay failed closed
until their real inputs exist. Absence of those inputs is not a successful
verification.

- **Quoted error:** `usage: acp-goal <command> [options]` in `cmd/acp-goal/main.go`
- **Quoted error:** `prepare requires exactly one --file path` in `cmd/acp-goal/main.go`
- **Quoted error:** `open manifest:` in `cmd/acp-goal/main.go`
- **Quoted error:** `acp-goal:` in `cmd/acp-goal/main.go`
- **Quoted error:** `ACP Goal API configuration incomplete or invalid:` in `cmd/acp-goal-api/main.go`
- **Quoted error:** `missing or invalid required setting` in `cmd/acp-goal-api/main.go`
- **Quoted error:** `database, mTLS trust and tenant configuration required` in `cmd/acp-authority-api/main.go`
- **Quoted error:** `EVIDENCE PACKAGE BLOCKED:` in `cmd/acp-evidence-verify/main.go`
- **Quoted error:** `--package, --expected and --trust-dir are mandatory` in `cmd/acp-evidence-verify/main.go`
- **Quoted error:** `POSTFAULT RECOVERY BLOCKED:` in `cmd/acp-postfault-verify/main.go`
- **Quoted error:** `requires bundle, expected binding, independently signed Head acceptance, trust keys and AgentD mTLS endpoint/certificate/CA/server-name; absence is not a PASS` in `cmd/acp-postfault-verify/main.go`
- **Quoted error:** `missing required Goal setting:` in `deploy/dev/execution-preview.py`
- **Quoted error:** `must be an absolute file path` in `deploy/dev/execution-preview.py`
- **Quoted error:** `invalid explicit development branch override` in `deploy/dev/execution-preview.py`
- **Quoted source:** `127.0.0.1:8444` in `cmd/acp-authority-api/main.go`
- **Make targets:** `build`, `run`
- **Paths:** `cmd/acp-goal/main.go`, `cmd/acp-goal-api/main.go`, `cmd/acp-authority-api/main.go`, `cmd/acp-evidence-verify/main.go`, `cmd/acp-postfault-verify/main.go`, `cmd/acp-devctl/main.go`, `docs/examples/issue-goal.example.json`, `deploy/dev/execution-preview.py`

## Native execution preview

The launcher is `python3 deploy/dev/execution-preview.py`. Source mode needs
`--runtime-source` and `--state`. Installed mode needs `--installed` and
`--state`. Those two modes are mutually exclusive. `--check` starts, verifies,
and stops. `--enable-goal` is optional and off by default. The guide for the
prebuilt archive is `deploy/dev/EXECUTION-INSTALL.md`. The source-build
prerequisites (non-root Linux, Python 3.11+, Git, Go `1.27.5`, OpenSSL,
PostgreSQL 16 or 17 client tools, Temporal CLI `1.10.0`) are in
`deploy/dev/README.md`.

The script calls `hashlib.file_digest` and does not print its own
Python-version sentence. The Temporal archive digest documented next to the
install steps is
`521f461f3d108902763bb71e85cd0fd382dc9357b59604ae03da6ae734d16890`.
`sha256sum` reports a mismatch itself when the bytes differ.

Listeners are ephemeral loopback ports (`bind` on `127.0.0.1` port `0`).
Read the printed URL. Do not assume `18080` or `8080`.

- **Quoted source:** `hashlib.file_digest` in `deploy/dev/execution-preview.py`
- **Quoted source:** `521f461f3d108902763bb71e85cd0fd382dc9357b59604ae03da6ae734d16890` in `deploy/dev/README.md`
- **Quoted source:** `add_mutually_exclusive_group(required=True)` in `deploy/dev/execution-preview.py`
- **Quoted source:** `RUNTIME_SHA = "32df55a7cf4d512e257efe6d07ee58f01c6da0ed"` in `deploy/dev/execution-preview.py`

### The preview refuses the state directory, checkout, or install tree

**Symptom:** The process exits before `ACP_EXECUTION_PREVIEW_READY`. You see
`execution preview failed:` or one of these sentences:

- `state must be a private directory`
- `state directory must be owner-private`
- `state not initialized by this preview; use a new directory`
- `Runtime checkout must match the documented exact SHA`
- `Runtime checkout must be clean`
- `installed execution preview requires Linux/amd64`
- `installed preview state must be outside the installation`
- `unexpected link in execution preview installation`
- `unexpected execution preview installation layout`
- `execution preview installation checksum mismatch`
- `execution preview executable missing permission`
- `invalid execution preview build metadata`
- `execution preview build metadata mismatch`

**Likely cause:** `--state` must be a directory you own, not a symlink, and
not group- or world-accessible. A partial directory, a different Runtime SHA
in its `initialized` marker, or a missing `temporal.db` produces
`state not initialized by this preview; use a new directory`. Source mode
requires a clean Runtime checkout at
`32df55a7cf4d512e257efe6d07ee58f01c6da0ed`. Installed mode checks Linux
`x86_64`, the archive layout, checksums, metadata, and the executable bit on
installed binaries. The state directory must sit outside that install tree.
Development certificates are created with `-days` `30`. The launcher does
not rewrite an expired or partial certificate directory.

**How to check:**

```sh
python3 --version
go env GOVERSION
```

Confirm `--state` is a new path outside the checkout (source mode) or
outside the extracted install tree (`--installed`). For source mode, `git rev-parse HEAD`
in the Runtime checkout must equal the `RUNTIME_SHA` above, and
`git status --porcelain --untracked-files=all` must be empty. For an install
tree, rerun the `sha256sum --check --strict` steps in `deploy/dev/EXECUTION-INSTALL.md`.

**Fix:** Choose a new state directory when initialization failed, the
directory is not private, or the certificates are no longer the ones this
preview wrote. Point `--runtime-source` at a clean checkout of the pinned
SHA. For `--installed`, extract the archive again without editing it, on
Linux/amd64, and keep `--state` outside that directory. Restore the
executable bit on the installed binaries if the permission sentence appears.
Do not point `--state` at a shared or production data directory.

- **Quoted error:** `execution preview failed:` in `deploy/dev/execution-preview.py`
- **Quoted error:** `state must be a private directory` in `deploy/dev/execution-preview.py`
- **Quoted error:** `state directory must be owner-private` in `deploy/dev/execution-preview.py`
- **Quoted error:** `state not initialized by this preview; use a new directory` in `deploy/dev/execution-preview.py`
- **Quoted error:** `Runtime checkout must match the documented exact SHA` in `deploy/dev/execution-preview.py`
- **Quoted error:** `Runtime checkout must be clean` in `deploy/dev/execution-preview.py`
- **Quoted error:** `installed execution preview requires Linux/amd64` in `deploy/dev/execution-preview.py`
- **Quoted error:** `installed preview state must be outside the installation` in `deploy/dev/execution-preview.py`
- **Quoted error:** `unexpected link in execution preview installation` in `deploy/dev/execution-preview.py`
- **Quoted error:** `unexpected execution preview installation layout` in `deploy/dev/execution-preview.py`
- **Quoted error:** `execution preview installation checksum mismatch` in `deploy/dev/execution-preview.py`
- **Quoted error:** `execution preview executable missing permission` in `deploy/dev/execution-preview.py`
- **Quoted error:** `invalid execution preview build metadata` in `deploy/dev/execution-preview.py`
- **Quoted error:** `execution preview build metadata mismatch` in `deploy/dev/execution-preview.py`
- **Quoted source:** `"--porcelain", "--untracked-files=all"` in `deploy/dev/execution-preview.py`
- **Paths:** `deploy/dev/execution-preview.py`, `deploy/dev/README.md`, `deploy/dev/EXECUTION-INSTALL.md`

### A prerequisite command or readiness check fails

**Symptom:** stderr contains `execution preview failed:` and either
`<command> failed (exit N)` or `<label> not ready; see private logs`. A child
that dies first prints `<name> exited; see private <name>.log`.

**Likely cause:** `initdb`, `postgres`, `psql`, `openssl`, `temporal`, or
`go` is missing or returns nonzero. The launcher turns that into
`failed (exit ` plus the code, and does not echo command stderr (it avoids
printing database secrets). Readiness waits up to about 30 seconds and then
raises `<label> not ready; see private logs` for `PostgreSQL`, `Temporal`,
`Runtime mTLS rejection`, `Runtime Worker polling`, `Operations`, or
`Goal API unauthenticated rejection`. Logs are `<name>.log` in the state
directory (`postgres`, `temporal`, `runtime-api`, `runtime-worker`,
`operations`, `goal-api`). After the processes are up, the preview still
fails if a migration ledger or the cluster id is missing
(`persistent preview storage not ready`, `invalid Runtime migration ledger`,
`Runtime migration ledger differs from pinned preview`). Goal role setup can
print `Goal database role initialization incomplete; use a fresh preview state`,
`Goal database role failed privilege checks`, or
`Goal TLS files incomplete; use a fresh preview state`. The SQL it applies
is `deploy/dev/goal-db-role.sql`. An unauthenticated Runtime request that
unexpectedly succeeds raises `Runtime API accepted an unauthenticated request`.

**How to check:**

```sh
command -v initdb
command -v postgres
command -v psql
command -v openssl
command -v temporal
command -v go
python3 --version
```

Then read the private log named in the error, inside the state directory you
passed to `--state`. `ACP_EXECUTION_PREVIEW_READY` is the success line.
`ACP_GOAL_PREVIEW_READY` is the extra line when `--enable-goal` was set.
`ACP_EXECUTION_INSTALL_VERIFIED` is the installed-mode line before startup.

**Fix:** Install the missing executable on `PATH` and use a new state
directory after a partial initialization. PostgreSQL tools must include
`initdb`, `postgres`, and `psql` (16 or 17, as `deploy/dev/README.md` states).
Temporal must be the documented CLI `1.10.0` whose archive matches the digest
above. If the Runtime API accepted an unauthenticated request, leave the
preview stopped and inspect `runtime-api.log`; that result is a failed
startup check. Goal role or TLS errors use a fresh state directory rather
than repairing the old one in place. Ctrl-C after a successful ready line
stops the processes and keeps the state directory.

- **Quoted error:** `failed (exit ` in `deploy/dev/execution-preview.py`
- **Quoted error:** `not ready; see private logs` in `deploy/dev/execution-preview.py`
- **Quoted error:** `exited; see private` in `deploy/dev/execution-preview.py`
- **Quoted error:** `persistent preview storage not ready` in `deploy/dev/execution-preview.py`
- **Quoted error:** `invalid Runtime migration ledger` in `deploy/dev/execution-preview.py`
- **Quoted error:** `Runtime migration ledger differs from pinned preview` in `deploy/dev/execution-preview.py`
- **Quoted error:** `Goal database role initialization incomplete; use a fresh preview state` in `deploy/dev/execution-preview.py`
- **Quoted error:** `Goal database role failed privilege checks` in `deploy/dev/execution-preview.py`
- **Quoted error:** `Goal TLS files incomplete; use a fresh preview state` in `deploy/dev/execution-preview.py`
- **Quoted error:** `Runtime API accepted an unauthenticated request` in `deploy/dev/execution-preview.py`
- **Quoted source:** `ACP_GOAL_PREVIEW_READY` in `deploy/dev/execution-preview.py`
- **Quoted source:** `ACP_EXECUTION_INSTALL_VERIFIED` in `deploy/dev/execution-preview.py`
- **Paths:** `deploy/dev/execution-preview.py`, `deploy/dev/goal-db-role.sql`, `deploy/dev/README.md`, `deploy/dev/EXECUTION-INSTALL.md`

## Permissions and symlinks

### A script, secret, or output path is not usable

**Symptom:** The shell refuses to run `./deploy/dev/verify.sh` (or
`make dev-up`, which calls that path). Or `make build` prints
`error: bin/ must not be a symbolic link`. Or `init.sh` prints
`refusing symlinked .secrets directory`. Or installed mode prints
`execution preview executable missing permission` or
`unexpected link in execution preview installation`.

**Likely cause:** `make dev-up` executes `./deploy/dev/verify.sh`. That script
changes into `deploy/dev` and runs `deploy/dev/init.sh` and `deploy/dev/compose.sh`.
Those three files are meant to be
executed directly. `deploy/dev/verify-restart.sh`, the `test-*.sh` contracts,
and `deploy/dev/execution-preview.py` are invoked through `sh` or `python3`
in the docs and in `.github/workflows/acp-dev-compose.yml`. A kernel
"permission denied" on a direct `./` run happens before the script prints
anything. `make build` refuses a symlink at its output directory so builds
stay inside the checkout. `init.sh` refuses a symlink at `.secrets`.
Installed mode refuses a symlink anywhere in the extract tree and requires
the installed binaries to be executable.

**How to check:**

```sh
test -x deploy/dev/verify.sh && test -x deploy/dev/compose.sh && test -x deploy/dev/init.sh
python3 deploy/dev/execution-preview.py --help
```

`--help` on the launcher prints argparse usage and exits. It does not need
Docker. The restart script is the one in the restart section; run that only
when you mean to stop and start the stack.

**Fix:** `chmod +x deploy/dev/verify.sh deploy/dev/compose.sh deploy/dev/init.sh`
when `make dev-up` cannot execute them. Run the restart script and the
contract scripts with `sh`, and the preview with `python3`, which is how
`deploy/dev/README.md` and the workflow invoke them. If `bin` is a symlink,
`make clean` removes that path (`rm -rf` on `BIN_DIR`) and the next
`make build` creates a real directory. `make build` exits before compiling
while the symlink is still there. Replace a symlinked `.secrets` directory
with a real one, then rerun `make dev-up`. For an installed tree, extract
again so the binaries are executable and no path is a symlink.

The Makefile source contains `$(BIN_DIR)`, and `BIN_DIR` is `bin`, so the
terminal line is `error: bin/ must not be a symbolic link`. The Go workflow
searches for that expanded line.

- **Quoted error:** `error: $(BIN_DIR)/ must not be a symbolic link` in `Makefile`
- **Quoted error:** `error: bin/ must not be a symbolic link` in `.github/workflows/go.yml`
- **Quoted error:** `refusing symlinked .secrets directory` in `deploy/dev/init.sh`
- **Quoted error:** `execution preview executable missing permission` in `deploy/dev/execution-preview.py`
- **Quoted error:** `unexpected link in execution preview installation` in `deploy/dev/execution-preview.py`
- **Quoted source:** `override BIN_DIR := bin` in `Makefile`
- **Make targets:** `dev-up`, `build`, `clean`, `build-operations`
- **Paths:** `Makefile`, `deploy/dev/verify.sh`, `deploy/dev/compose.sh`, `deploy/dev/init.sh`, `deploy/dev/verify-restart.sh`, `deploy/dev/execution-preview.py`, `.github/workflows/go.yml`, `.github/workflows/acp-dev-compose.yml`
