# M0 operator-process acceptance: Goal API + Goal CLI (non-dispatch)

## Confirmed execution and boundaries

**Observed PASS:** [GitHub Actions #44866565087](https://github.com/avaargsh/agent-control-panel/actions/runs/44866565087), source commit `fde186eb56c9a51fa51d23b440f22ca15fa3c007`. In the job logs, `TestRealOIDCServiceAccountCatalogAdmission` and `TestRealGoalHTTPKeycloakGitHubPostgres` both passed. The latter reports an **independent Goal API and CLI** process-level PASS, not an in-process handler-only test.

The command in `scripts/test-real-oidc-admission.sh` builds **two real executables** from the exact CI checkout. The original hosted evidence above used direct builds; the current installation gate additionally checks an extracted package:

- Build the existing `acp-goal-api` and `acp-goal` commands with CGO disabled, VCS stamping enabled, and an exact clean source revision.
- Stage a five-file payload (two binaries, BUILD-INFO.txt, SHA256SUMS and the existing synthetic Goal manifest), archive it, extract it into a fresh temporary installation directory, and verify every checksum.
- Run the existing live named test with the extracted binaries. The script requires the test's PASS and prints `ACP_GOAL_INSTALL_PACKAGE_PASS` with the source commit only after successful process acceptance.
- The live workflow stores only the **same tested archive** and its outer SHA-256 checksum after the installed recovery gate passes. It never uploads the surrounding disposable job root, generated credentials, test database or TLS material. This is not a release, production deployment or general-purpose installer.

```sh
# Executed only in the disposable CI job that supplies PGTEST_DSN.
bash scripts/test-real-oidc-admission.sh
```

The test under `internal/goalhttp/live_operator_process_test.go`:

1. Uses actual **read-only** `api.github.com` Issue #70, current `main` integration SHA and independently fetched parent/experiment SHA, with a canonical prepared input.
2. Boots the existing pinned, disposable TLS Keycloak test realm and PostgreSQL 16 test service, migrates a separate schema and creates an explicitly scoped RUNNER membership.
3. Issues a short-lived Keycloak service-account bearer; generates a separate ephemeral self-signed HTTPS certificate with **127.0.0.1 IP SAN** and a trusted PEM CA.
4. Starts the extracted `acp-goal-api` from an empty working directory with only its explicitly configured environment, a loopback socket, owner-private DSN/client-secret/token files, explicit test-only unprotected-branch policy, exact repository and budget, and a dedicated database `search_path`. Waits for a **verified TLS handshake**, not a `sleep` or an invented health endpoint.
5. Executes the extracted `acp-goal submit` as a **different OS process** from a separate empty working directory with no inherited environment, a prepared Goal file, TLS CA and private bearer file. Requires an exact `acp.issue-goal-acceptance/v1` acceptance receipt, status `PENDING`, `created=true` and the original request digest.
6. Queries the authoritative PostgreSQL schema: exactly **one** RunIntent, **one** Outbox event and byte-for-byte identical accepted execution input.
7. The first submit also creates a private, bounded `--hold-record` marker. Verify its exact request digest, idempotency key, scope, `UNKNOWN/HOLD` disposition and 0600 file mode.
8. After the authoritative commit, SIGKILL the installed API process, verify the OS wait status, then restart the same extracted binary with the same schema, TLS identity and loopback listener. Mint a fresh Keycloak token for the original service-account identity. Query the existing `status` command with the original proposal and HOLD marker; require the same RunIntent ID, digest and PENDING status, one original Outbox event and unchanged stored execution input. No resubmission is used to recover the original admission.
9. Downgrade the authorized membership to VIEWER. Both a separate submit and status command must fail without returning success JSON; an independent TLS status request must return the ambiguous HTTP 404 denial, not a transport failure. The original private HOLD marker and its bytes must survive all checks; RunIntent and Outbox cardinality must remain one.
10. Terminate the replacement API process with SIGTERM and require graceful shutdown within a bounded interval. If startup fails, readiness and cleanup can both observe the same process exit. All test database records and secrets are disposable.

The installation gate requires the named live test PASS plus
`ACP_GOAL_INSTALLED_RECOVERY_BINDING` and
`ACP_GOAL_INSTALLED_RECOVERY_PASS` from its executed process acceptance before
printing the package PASS. This is ACP API-process restart/readback, not
loss of the initial HTTP acknowledgment, Runtime/Temporal recovery, signed
postfault proof, or permission to retry.

The ordinary non-live `go test -race -count=1 ./...` workflow compiles these tests, but **does not run** the live process path unless `ACP_REAL_GOAL_PROCESS=1` and the disposable CI environment and binaries exist. The dedicated live-issuer workflow must report `--- PASS: TestRealGoalHTTPKeycloakGitHubPostgres`; zero tests or skipped tests are failures in its shell harness.

## Download and verify the non-production Linux/amd64 preview

Open a successful [Live OIDC service-account admission workflow run](https://github.com/avaargsh/agent-control-panel/actions/workflows/real-oidc-admission.yml). For a PR, confirm **both** `live-issuer (source)` and `live-issuer (merge)` passed at the intended exact revisions, followed by `install-preview-consumer`. The separate consumer runner downloads the actual ZIPs, checks their GitHub artifact digests, verifies both archive checksum layers and exact checkout metadata, and executes the installed CLI and the API's missing-config denial with no source checkout, Go setup, or inherited credentials. Download the artifact matching the desired checkout and SHA:

- `acp-goal-install-source-<source-head-sha>-linux-amd64-attempt-<n>`
- `acp-goal-install-merge-<synthetic-merge-sha>-linux-amd64-attempt-<n>`

Each job uploads its own archive only after its own live gate passes; an artifact from one passing job is not proof of the other checkout. The artifacts expire after seven days. They are CI previews, not versioned releases or signed provenance.

Unzip the downloaded Actions artifact, then from that directory on a Linux/amd64 machine:

```sh
set -euo pipefail # Bash
test "$(wc -l < goal-install.tar.gz.sha256)" -eq 1
grep -Ex '[a-f0-9]{64}  goal-install.tar.gz' goal-install.tar.gz.sha256
sha256sum --check --strict goal-install.tar.gz.sha256
# Reject unexpected paths or non-regular-file members before extraction.
test "$(tar -tzf goal-install.tar.gz)" = "$(printf '%s\n' BUILD-INFO.txt SHA256SUMS bin/acp-goal-api bin/acp-goal docs/examples/issue-goal.example.json)"
tar -tvzf goal-install.tar.gz | awk 'substr($1,1,1) != "-" { exit 1 }'
install_dir="$(mktemp -d)"
tar -C "$install_dir" -xzf goal-install.tar.gz
(
  cd "$install_dir"
  test "$(awk '{print $2}' SHA256SUMS)" = "$(printf '%s\n' BUILD-INFO.txt bin/acp-goal-api bin/acp-goal docs/examples/issue-goal.example.json)"
  sha256sum --check --strict SHA256SUMS
  cat BUILD-INFO.txt
)
```

Verify `source_commit` in BUILD-INFO.txt equals the artifact's exact **tested checkout** SHA (the merge SHA for a merge artifact), `goos=linux`, `goarch=amd64`, `production=false` and `dispatch=false`. The two executables were built with CGO disabled; no Go SDK is needed to run them. SHA-256 verifies integrity when compared with the trusted CI artifact, not independent publisher identity.

Run a credential-free offline preparation from the installed example:

```sh
"$install_dir/bin/acp-goal" prepare --file "$install_dir/docs/examples/issue-goal.example.json" > proposal.json
"$install_dir/bin/acp-goal" prepare --file - < "$install_dir/docs/examples/issue-goal.example.json" > proposal-stdin.json
cmp proposal.json proposal-stdin.json
```

This is synthetic input; it neither reads GitHub nor admits a RunIntent. The
consumer acceptance is offline only; the producer's actual TLS/Keycloak/
PostgreSQL process test remains the independent live admission gate.

Follow [Goal TLS host prerequisites and commands](ISSUE-GOAL-TLS-HOST.md): supply your own already-migrated PostgreSQL 16 authority, catalog membership, verified OAuth introspection issuer, direct loopback TLS and private secrets. Replace `go run ./cmd/acp-goal-api` with `"$install_dir/bin/acp-goal-api"` and `go run ./cmd/acp-goal` with `"$install_dir/bin/acp-goal"` in those commands. No database installer, provider configuration, Runtime dispatch, or protected-effect authority is included. On ambiguous admission results preserve the original HOLD and use the existing authenticated status lookup, never an automatic re-POST.

## What this does *not* prove

- No main branch protection: the demo's `RequireProtectedBranch=false` exception is valid **only** under explicit `ACP_GOAL_ENV=test`; production remains fail-closed.
- No independently signed acceptance-rule authority or production budget/Permit checks.
- No public deployment, multi-tenant remote ingress, persistent service supervision, or high-availability acceptance.
- No Temporal Runtime Run, Sandbox/AgentD tool execution, independent Verifier, human-approved GitHub PR creation, or completed Issue-to-PR Golden Path.
- A test-local self-signed certificate and disposable Keycloak realm do not establish enterprise PKI/IAM operational readiness.
- The test covers a **first real submission**, API-process SIGKILL and read-only reconciliation, plus role-revoked **denied submit/status**. It does not guarantee that re-observing live public GitHub repeatedly will always succeed: see the distinct live-provider replay success and HTTP 503 uncertainty in [live acceptance evidence](ISSUE-GOAL-LIVE-ACCEPTANCE.md).

**Approval boundary:** The original #86 host was integrated; the ACP product integration candidate [#186](https://github.com/avaargsh/agent-control-panel/pull/186) remains Draft/HOLD. No merge or full-M1 production claim without exact-HEAD hosted CI, independent review and protected-source/signed-rule evidence.
