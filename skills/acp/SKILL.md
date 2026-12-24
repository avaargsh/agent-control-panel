---
name: acp
description: Install, diagnose and verify the Agent Control Panel (ACP) local offline preview, or locate the existing authorized Goal and Run workflow. Use for ACP installation, synthetic Goal preparation, or read-only Operations verification.
---

# ACP

Start with [README](../../README.md). Establish the user's goal, host OS and
architecture, trusted source revision/artifact digest, and whether this is
offline preparation or a separately authorized real execution environment.

## First local experience

1. From a trusted successful [Go/PG run](https://github.com/avaargsh/agent-control-panel/actions/workflows/go.yml), obtain the Linux amd64 offline preview and its sidecar. Verify the outer GitHub artifact digest before extracting the two download files. Record the exact tested commit and archive SHA-256 independently of an untrusted file.
2. From a trusted source checkout, use the actual [offline guide](../../docs/operations/OFFLINE-PREVIEW.md). Run `python3 -B deploy/dev/offline-preview.py doctor --archive "$archive" --expect-source "$tested_commit" --expect-sha256 "$archive_sha256" --json`. This is a read-only package and environment check, not business success.
3. Change `doctor` to `verify` with the same arguments. It safely extracts the archive, verifies the manifest, runs the actual Goal prepare/file/stdin comparison and read-only Operations process, rejects invalid inputs, then stops the owned process. Report source, version, stable status and receipt digest. It does not admit or execute a Run.
4. To keep a verified copy, use `--extract-to` with a fresh operator-owned private parent. It refuses overwrite. Start Operations on the printed or chosen loopback address only if the user wants an interactive instance; stop only the process you started.

## Source first run without an artifact account

From a clean trusted public checkout containing the source command, use
`python3 -B deploy/dev/offline-preview.py source --expect-source "$trusted_source_sha" --json`.
Provide the independently selected full commit; it builds only Operations
and Goal CLI and runs the same offline verification, without admitting a Run.
If interactive use is requested, include `--extract-to` with a new private
existing parent; use the returned path and stop only your own process.
See [source first run](../../docs/operations/OFFLINE-PREVIEW.md#source-first-run).

## Diagnose and use

- `ARCHIVE_DIGEST_MISMATCH`, `ARCHIVE_SIDECAR_MISMATCH` or `ARCHIVE_LAYOUT_INVALID`: do not execute. Re-obtain trusted bytes and independent digest; never alter the verifier to accept an unexpected package.
- `PLATFORM_UNSUPPORTED`: the offline binary preview is Linux/amd64 only. Use the documented source path rather than pretending another architecture was verified.
- `INSTALL_EXISTS`: use a fresh parent. Do not delete an existing installation automatically.
- `GOAL_PROPOSAL_MISMATCH` or `OPERATIONS_*`: record the actual error, verify source and local environment; do not infer actual Runtime health from Operations readiness.
- For a real authorized Goal or Run, follow the existing [native installation guide](../../deploy/dev/EXECUTION-INSTALL.md) and its explicit local acceptance scope. Runtime owns canonical execution; EngageGuard owns protected effects. Never treat offline proposal, readiness or test credentials as production authority. Do not dispatch, grant permits, or modify production without explicit authorization.

## Authorized native reference workflow

For the existing [native installation](../../deploy/dev/EXECUTION-INSTALL.md),
obtain its accepted fixed main artifact and verify its outer GitHub digest,
archive and file checksums, and BUILD-INFO source pins. `bin/acp-devctl --help`
and `bin/acp-devctl version --json` do not load credentials. Require `source_sha`
to equal the ACP build commit and `modified=false`. Run the documented isolated
launcher `--check` for actual startup and stop, not for completed business execution.

For a separately provisioned reference-only SRE Run, follow the actual
[reference workflow](../../deploy/dev/EXECUTION-INSTALL.md#reference-only-sre-execution-preview).
`status-sre SRE_MANIFEST BEARER_FILE` returns only currently authorized Run
identity/status and, when independently committed and verified, `known_read_result`.
An absent result is not zero or success. Do not replay or start anything implicitly;
UNKNOWN requires explicit reconciliation and current authorization. No new approval,
credentials or production scope may be inferred from the returned receipt.
