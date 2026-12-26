# Agent Control Panel

Agent Control Panel (ACP) is the control plane for self-hosted agent workloads. It owns Tenant and Project scope, Agent and Release configuration, SessionIdentity, and durable RunIntent admission.

A RunIntent records ACP's acceptance of an execution request. Agent Runtime creates the canonical Run and Workflow IDs and owns execution, retries, and recovery. ACP can retain verified references to Runtime records. EngageGuard owns approvals and protected effects. External query executors retain authority over query execution. Sandbox and compute providers manage execution infrastructure.

**Review the system in one page / 一页了解系统:** [Enterprise Agent Infrastructure — system map](docs/architecture/SYSTEM-MAP.md). It links the existing Runtime, EngageGuard, Sandbox, compute and SRE evidence, and distinguishes accepted local paths from remaining live integration gates.

## Install with an AI Coding Agent / 一句话体验

> From `https://github.com/avaargsh/agent-control-panel`, follow the ACP use skill. Verify a trusted fixed offline preview, check prerequisites, run the local Operations and synthetic Goal preparation, return the version, verification evidence and stop method. Do not submit or dispatch a Goal or modify permissions.

[ACP use skill](skills/acp/SKILL.md) · [Offline preview](docs/operations/OFFLINE-PREVIEW.md)

**No artifact download account?** From a clean public checkout of a trusted
full commit containing the source command, run it once to build only
Operations and the Goal CLI, verify the synthetic proposal and real read-only
HTTP process, and stop the owned listener:

```bash
python3 -B deploy/dev/offline-preview.py source --expect-source "$trusted_source_sha" --json
```

Requires Linux/amd64, Python 3.9+, Git, make, and a local Go SDK satisfying
`go.mod` (Go 1.27.5 in CI); dependency downloads may need network access.
The checked-out full SHA must equal the independently selected trusted SHA.
Use `--extract-to` with a new private existing parent if you want to keep the
verified two-binary installation. No GitHub account, database, Runtime,
model/tool calls or dispatch is needed for this synthetic first experience.
See [source first run](docs/operations/OFFLINE-PREVIEW.md#source-first-run).

**Verified offline preview:** [Linux/amd64 archive + checksum](https://github.com/avaargsh/agent-control-panel/actions/runs/51518827024/artifacts/17740861643), source `d23f34067660b11b832945c5bca73188e25cb2a0`. GitHub Actions downloads require signed-in repository access and expire 2026-12-31 UTC; the local demo itself needs no credentials. [Verify the exact artifact or use the pinned source fallback](docs/operations/OFFLINE-PREVIEW.md#verified-source-and-download).

This first experience is intentionally read-only and offline: Goal preparation
is not RunIntent admission or a completed Run. ACP retains its role as the
single upper control plane and does not duplicate Runtime or EngageGuard.

## Product preview / 产品预览

ACP 是自托管 Agent 工作负载的控制面。首次体验从本地只读 Operations
和合成 Goal 提案开始；真正的任务受理、运行、保护操作须经过对应的授权路径。

![Actual ACP Operations page, local read-only preview](docs/operations/screenshots/operations-light-1440.png)

Actual installed-preview Chromium capture from [source 2759c73](https://github.com/avaargsh/agent-control-panel/actions/runs/51504600804) (read-only local process, not a Run dashboard). [Dark theme](docs/operations/screenshots/operations-dark-1440.png) · [Mobile](docs/operations/screenshots/operations-light-390.png). The workflow checks six viewport widths, theme contrast, keyboard navigation and read-only behavior.

## What this repository implements

| Component | Implementation |
|---|---|
| Operations HTTP service | [`cmd/agent-control-panel`](cmd/agent-control-panel) exposes liveness, readiness, and service metadata. Readiness reflects process availability. |
| RunIntent admission | [`internal/admission`](internal/admission) validates execution input and authorizes it against the ACP catalog. The PostgreSQL repository persists the admitted input, principal snapshot, RunIntent, and Outbox event in one transaction. Admission is an internal Go interface. |
| RunIntent persistence and messaging | [`internal/runintent`](internal/runintent) and [`internal/inboxtransport`](internal/inboxtransport) implement PostgreSQL persistence, transactional Outbox publishing, ordered Inbox consumption, and transport handling. Schema changes live in [`migrations`](migrations). |
| Runtime reconciliation | [`internal/runtimeinspect`](internal/runtimeinspect) provides an authenticated, read-only client for inspecting RunIntent outcomes. Ambiguous outcomes remain `UNKNOWN` until reconciled with Runtime. |
| Internal execution authority | [`cmd/acp-authority-api`](cmd/acp-authority-api) serves tenant-scoped RunIntent lookups over mTLS with read-only PostgreSQL access. It can also serve signed Decision publication records when configured with release artifacts and a signing key. |
| Workspace persistence | [`internal/workspace`](internal/workspace) and the PostgreSQL repository implement manifest revisions, upload recovery, and verified reads of S3-compatible objects. |

The operations HTTP service exposes GET endpoints only. The table describes repository components and does not establish production deployment or authorize Runtime dispatch, protected effects, or provider mutations.

## Choose an installation path

All three prebuilt packages are short-lived, unsigned Linux/amd64 CI previews,
not production releases. Choose the smallest package that meets your purpose.

| Installation | Use it for | Local prerequisites | What is not enabled |
|---|---|---|---|
| [Offline preview](docs/operations/OFFLINE-PREVIEW.md) | Inspect Operations and prepare a synthetic Goal | Linux/amd64, archive and checksum utilities | Admission, database, Runtime, model and tool calls |
| [Goal install preview](docs/implementation/ISSUE-GOAL-OPERATOR-PROCESS-ACCEPTANCE.md#download-and-verify-the-non-production-linuxamd64-preview) | Prepare a Goal; optionally test authenticated, non-dispatch admission | Linux/amd64; for admission, separately configured PostgreSQL, trusted OAuth issuer and catalog | Runtime dispatch and protected effects |
| [Native application install preview](deploy/dev/EXECUTION-INSTALL.md) | Start real local Operations, Runtime API and Temporal Worker without a Go SDK | Trusted non-root Linux/amd64 host, Python, OpenSSL, PostgreSQL and verified Temporal CLI | Dispatch, model/tool egress and protected effects |
| [Local Compose stack](deploy/dev/README.md) | Develop and verify Operations and PostgreSQL from source | Linux, Docker Engine/Compose v2, OpenSSL and curl | Runtime, Goal admission and business execution |

For prebuilt packages, select the successful workflow run for the intended
source and integration revision: [Go/PG](.github/workflows/go.yml) for
Offline, [OIDC](.github/workflows/real-oidc-admission.yml) for Goal, and
[development Compose](.github/workflows/acp-dev-compose.yml) for Native.
Check the downloaded ZIP SHA-256 against GitHub artifact metadata, follow the
package-specific archive and file checksum instructions, and compare BUILD-INFO
with the accepted checkout. A PR merge artifact can have a different commit
from the literal source head; do not mix artifacts or evidence from unrelated
revisions. Checksums are integrity checks, not publisher signatures.

The bundled Goal manifest can be prepared offline with the installed CLI in
each prebuilt package. This produces a proposal, not an accepted RunIntent or
a completed Run. For a native install without Git or Go, follow the prebuilt
guide above; the native source-build instructions below are an alternative.
The native package still requires local infrastructure and separate operator
configuration for optional Goal admission. A deliberately separate local
operator command can request bounded Runtime acceptance/reconciliation of an
already admitted Goal under the original current OAuth/catalog authority and
independently provisioned mTLS. See [explicit local acceptance](deploy/dev/EXECUTION-INSTALL.md#explicit-local-acceptance).
Default startup and Goal HTTP admission do not dispatch, and no preview
provides a complete authorized business execution stack.

## Local development

### Quick start with Docker Compose (Linux)

Install Docker Engine with Compose v2, OpenSSL, curl, and optionally GNU Make.
From this checkout:

```sh
make dev-up
make dev-status
curl --fail --silent --show-error http://127.0.0.1:18080/api/v1/meta
make dev-down
```

Without Make, use `./deploy/dev/verify.sh`, `./deploy/dev/compose.sh ps`, and
`./deploy/dev/compose.sh down` respectively. `ACP_DEV_HTTP_PORT=18081 make dev-up`
selects another loopback port; use the same port for subsequent probes and commands.
The stack starts only read-only Operations and private PostgreSQL, applies the
existing migrations, and keeps the database volume on normal shutdown. It is not
an Agent task execution installation. See the [Compose guide](deploy/dev/README.md)
for prerequisites, persistence verification and deliberate volume removal.

### Native execution infrastructure preview (Linux AMD64)

For an explicit, non-Docker preview of the real Runtime API and Temporal Worker
alongside private PostgreSQL and Operations, follow the
[native execution preview guide](deploy/dev/README.md#native-execution-infrastructure-preview).
One foreground command builds, migrates, starts and probes the components; it
retains its own development state on shutdown. Goal admission is disabled by
default; explicitly enable the existing non-dispatch Goal API with an operator
supplied trusted OAuth issuer and catalog. Model egress and protected effects
remain disabled.

### Try the prebuilt offline preview (Linux AMD64)

The Go and PostgreSQL validation workflow retains a short-lived, checksummed
candidate archive after acceptance. Use the [offline preview guide](docs/operations/OFFLINE-PREVIEW.md)
to run the installed Operations page and prepare a synthetic Goal without
Go, Docker, a database or credentials. It is not an execution installation.

### Try authenticated Goal admission with the prebuilt preview (Linux AMD64)

The [live admission workflow](.github/workflows/real-oidc-admission.yml) retains
the installed and process-recovery-tested Goal API and Goal CLI as short-lived
artifacts, with an independent download/installation consumer gate. Follow the
[Goal install preview guide](docs/implementation/ISSUE-GOAL-OPERATOR-PROCESS-ACCEPTANCE.md#download-and-verify-the-non-production-linuxamd64-preview)
to verify the archive and prepare the bundled synthetic Goal without a Go SDK.
For actual non-dispatch admission, supply the separately migrated PostgreSQL
authority, scoped catalog, trusted OAuth issuer and direct TLS described in
the [Goal TLS host guide](docs/implementation/ISSUE-GOAL-TLS-HOST.md). This
preview is not included in the default read-only Compose service and does not
dispatch Runtime work, grant effects or create GitHub pull requests.

### Build and run the local operations service

Prerequisites: Git, curl, and the Go version declared by [`go.mod`](go.mod) (prefer the patched version pinned in [CI](.github/workflows/go.yml)). These commands use a POSIX shell on Linux or macOS. The initial build may need network access to download Go modules. The local operations service does not need PostgreSQL, Runtime, Guard, or credentials.

With GNU Make installed, a checkout can also use the root Makefile. `make` with no target runs `make help` and lists the targets. Those targets set `GOTOOLCHAIN=local` and use only the Go toolchain already installed on `PATH`. If `go` is missing, or older than the version in `go.mod`, the target stops with an error and does not download a toolchain.

```sh
make help
make lint
make test
make build
make run
make clean
```

`make lint` requires `gofmt -l .` to be empty, then runs `go vet ./...` and `go mod verify`. `make build` compiles each main package under `./cmd` into `bin/<name>`: `agent-control-panel`, `acp-authority-api`, `acp-goal-api`, `acp-goal`, `acp-evidence-verify`, `acp-postfault-verify`, and `acp-devctl`. `make run` builds and runs only `bin/agent-control-panel`, honoring `LISTEN_ADDR` the same way as the binary below. `make clean` deletes `bin/` only and does not clear the Go build cache. Flags, subcommands, and environment variables for each of those programs are in the [command-line reference](docs/operations/CLI-REFERENCE.md).

`make lint`, `make test`, `make build`, and `make run` do not start PostgreSQL or JetStream. `make test` runs `go test -race -count=1 ./...`. PostgreSQL tests skip when `PGTEST_DSN` is unset, so a passing `make test` is not the full [Go and PostgreSQL workflow](.github/workflows/go.yml). These helpers are for a local checkout. They are not a production deployment, and they do not show database connectivity or end-to-end execution readiness.

The commands below build and run the operations service without `make`.

```sh
git clone https://github.com/avaargsh/agent-control-panel.git
cd agent-control-panel
go version
mkdir -p bin
go build -o bin/agent-control-panel ./cmd/agent-control-panel
./bin/agent-control-panel
```

`./bin/agent-control-panel -version` prints the version, commit, and build date, then exits without listening or reading the environment. `-h` and `-help` print usage and exit the same way. If not injected, the version is `devel`; the commit and modified state use `vcs.revision` and `vcs.modified` when available. The build date must be injected; a commit timestamp is not a build date. Unavailable metadata prints as `unknown`. To start the listener, omit all arguments.

```sh
./bin/agent-control-panel -version
go build -ldflags "-X main.version=v0.1.0 -X main.commit=abc123 -X main.buildDate=2026-11-28T00:00:00Z -X main.modified=false" -o bin/agent-control-panel ./cmd/agent-control-panel
```

`LISTEN_ADDR` defaults to `127.0.0.1:8080`. The `control plane listening` log reports the actual bound address. If port 8080 is busy, run `LISTEN_ADDR=127.0.0.1:0 ./bin/agent-control-panel` instead; the OS assigns a free loopback port. Keep the service running in this terminal.

In another terminal, set `ADDR` to the address printed by the service (replace the example below when using a dynamic port):

```sh
ADDR=127.0.0.1:8080
curl --fail --show-error --silent "http://$ADDR/livez"
curl --fail --show-error --silent "http://$ADDR/readyz"
curl --fail --show-error --silent "http://$ADDR/api/v1/meta"
```

Expected responses, respectively: `ok`, `ready`, and a JSON object with `service` equal to `agent-control-panel` and `api_version` equal to `v1`. Readiness confirms the local HTTP process is available, not database connectivity or end-to-end execution readiness. Stop the service with Ctrl-C in its terminal. To remove the local build, delete `bin/agent-control-panel` from the repository checkout, or run `make clean` to delete `bin/` only.

For source development, `go run ./cmd/agent-control-panel` remains an alternative. Keep the operations listener on loopback for this demo; the endpoints are not a production deployment interface.

Run the Go test suite with `go test -race ./...`, or with `make test` (`go test -race -count=1 ./...`). PostgreSQL tests require `PGTEST_DSN` pointing to an isolated test database and skip when `PGTEST_DSN` is unset. Neither command starts PostgreSQL or JetStream. The [Go and PostgreSQL workflow](.github/workflows/go.yml) shows the CI setup. The [RunIntent admission guide](docs/implementation/RUNINTENT-ADMISSION.md) documents the opt-in live identity-provider test.

To try the Goal CLI with the bundled manifest, follow the [offline Issue Goal demo](docs/implementation/ISSUE-GOAL-PREPARE.md#try-the-offline-demo). The demo needs no database or GitHub credentials.

For a disposable real PostgreSQL/JetStream recovery demonstration, see the [local integration demo](experiments/jetstream-poc/LOCAL-REPRO.md). It is not a deployable broker worker or production acceptance.

## Changes and release evidence

Use the [PR evidence template](.github/PULL_REQUEST_TEMPLATE.md) to record the base and head commits, affected authority boundaries, verification, and any open gates. CI evidence applies to the tested commit, environment, and assertions. Changes that enable Runtime dispatch, protected effects, or provider mutations require evidence from the services that own those operations.

## Documentation

Security reports and contribution steps: [SECURITY.md](SECURITY.md) and [CONTRIBUTING.md](CONTRIBUTING.md).

- [Command-line reference](docs/operations/CLI-REFERENCE.md)
- [Local Compose development stack](deploy/dev/README.md)

- [Domain ownership](docs/architecture/DOMAIN-OWNERSHIP.md)
- [Architecture baseline](docs/architecture/BASELINE.md)
- [P0 Golden Path design](docs/roadmap/P0-GOLDEN-PATH.md)
- [Workspace manifest persistence](docs/implementation/WORKSPACE-MANIFEST-CAS.md)
