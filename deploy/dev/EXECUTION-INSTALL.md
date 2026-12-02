# ACP / Runtime native application install preview (Linux/amd64)

This archive contains the prebuilt Operations, migration tool, Runtime API,
Runtime Worker and Goal API/CLI, the native launcher, the development Goal
database ACL and an example manifest. No Git checkout or Go SDK is needed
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

Check the ACP commit/tree and pinned Runtime commit in BUILD-INFO against
the accepted CI checkout. Keep this directory unchanged; the launcher
checks the exact file layout, inner digests, platform and metadata before
starting anything. Neither checksum is an independent signature.

Choose a **new** state directory outside the install directory. This v22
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
the exact Runtime v22 migration ledger. It does not issue Runtime client credentials, dispatch
RunIntents, call models/tools, provision an OIDC provider or enable
protected writes. Ctrl-C stops its processes while preserving the state.
Use `--check` to verify startup and stop; two consecutive successful checks
of the same state must produce the same ledger fingerprint.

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
