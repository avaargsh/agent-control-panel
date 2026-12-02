# M0 operator-process acceptance: Goal API + Goal CLI (non-dispatch)

## Confirmed execution and boundaries

**Observed PASS:** [GitHub Actions #44866565087](https://github.com/avaargsh/agent-control-panel/actions/runs/44866565087), source commit `fde186eb56c9a51fa51d23b440f22ca15fa3c007`. In the job logs, `TestRealOIDCServiceAccountCatalogAdmission` and `TestRealGoalHTTPKeycloakGitHubPostgres` both passed. The latter reports an **independent Goal API and CLI** process-level PASS, not an in-process handler-only test.

The command in `scripts/test-real-oidc-admission.sh` builds **two real executables** from the exact CI checkout. The original hosted evidence above used direct builds; the current installation gate additionally checks an extracted package:

- Build the existing `acp-goal-api` and `acp-goal` commands with CGO disabled, VCS stamping enabled, and an exact clean source revision.
- Stage a four-file payload (two binaries, BUILD-INFO.txt and SHA256SUMS), archive it, extract it into a fresh temporary installation directory, and verify every checksum.
- Run the existing live named test with the extracted binaries. The script requires the test's PASS and prints `ACP_GOAL_INSTALL_PACKAGE_PASS` with the source commit only after successful process acceptance.
- Neither the ephemeral archive nor generated credentials are uploaded. This is not a release, production deployment or general-purpose installer.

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

## What this does *not* prove

- No main branch protection: the demo's `RequireProtectedBranch=false` exception is valid **only** under explicit `ACP_GOAL_ENV=test`; production remains fail-closed.
- No independently signed acceptance-rule authority or production budget/Permit checks.
- No public deployment, multi-tenant remote ingress, persistent service supervision, or high-availability acceptance.
- No Temporal Runtime Run, Sandbox/AgentD tool execution, independent Verifier, human-approved GitHub PR creation, or completed Issue-to-PR Golden Path.
- A test-local self-signed certificate and disposable Keycloak realm do not establish enterprise PKI/IAM operational readiness.
- The test covers a **first real submission**, API-process SIGKILL and read-only reconciliation, plus role-revoked **denied submit/status**. It does not guarantee that re-observing live public GitHub repeatedly will always succeed: see the distinct live-provider replay success and HTTP 503 uncertainty in [live acceptance evidence](ISSUE-GOAL-LIVE-ACCEPTANCE.md).

**Approval boundary:** #86 remains Draft on the stacked #82 → #85 → #86 path. No merge or full-M1 production claim without exact-HEAD hosted CI, independent review and protected-source/signed-rule evidence.
