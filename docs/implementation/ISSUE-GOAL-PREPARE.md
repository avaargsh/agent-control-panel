# Issue Goal input preparation (M0 candidate, non-dispatch)

This is the **offline** user-facing input step toward ACP's GitHub Issue → PR Golden Path. It prepares a strictly validated, immutable input proposal; **prepare alone** does not submit a Goal, admit a RunIntent, start a Runtime Run, contact GitHub, enforce budgets, run a model, or grant any protected operation. An opt-in, loopback-only HTTPS admission host and an explicit `acp-goal submit` client are present in main following [PR #86](https://github.com/avaargsh/agent-control-panel/pull/86). They only admit an ACP RunIntent; they do not dispatch or create a PR. The read-only `acp-goal status` command can reconcile the original admission after an ambiguous ACK; it is not a Runtime status or permission to retry. These remain non-production features. See [the TLS host and client guide](ISSUE-GOAL-TLS-HOST.md).

## Recover an approval reference (read-only connected candidate)

If the reviewer knows the original **Operation ID** but lost the Approval ID
after disconnecting, the CLI can ask EngageGuard for that exact operation's
latest durable approval snapshot. This is separate from ACP RunIntent status.
It requires an independently provisioned **reviewer** mTLS credential and
the Guard review service; it is not part of the offline demo.

```bash
acp-goal approval-status --operation-id "$OPERATION_ID" \
  --url https://127.0.0.1:8443/internal/v1/approvals:query-operation \
  --ca-file /path/to/guard-ca.pem --cert-file /path/to/reviewer.pem \
  --key-file /path/to/reviewer.key \
  --reviewer-spiffe spiffe://review.example/reviewer/alice \
  --server-spiffe spiffe://review.example/ns/guard/sa/approval
```

Use the exact configured local endpoint, CA and SPIFFE identities; the example
names are placeholders. The private key must be a private regular file (0600;
no symlink). The CLI accepts only direct numeric loopback HTTPS with TLS 1.3,
normal server hostname/IP and CA verification, and the exact configured
reviewer and Guard server certificate identities. It sends only the Operation
ID and never uses the Goal API token or a Runtime workload credential.

On success the JSON records `operation_id`, `approval_id`, `status`,
`revision`, `revoked` and `expires_at`. The receipt remains **historical**:
an expired or revoked approval can still be observed, and even APPROVED is
not a Scoped Permit or permission to execute. A rejected, missing, malformed
or unavailable reply yields nonzero exit and no JSON result (UNKNOWN/HOLD);
do not infer that the approval is absent or create a replacement.

The Guard endpoint is an isolated candidate, not a provisioned production
listener. Issuance of reviewer credentials, the browser BFF, real reviewer
permission authority, approval mutations and protected dispatch are separate
gates. No credentials are shipped in the offline preview.

## Submit an explicit reviewer decision (connected non-production candidate)

After recovering the exact Approval ID and current Revision, an authorized
reviewer can submit one explicit decision through Guard. This is a separate
state-changing command; the read-only `approval-status` command remains
unchanged. Guard re-resolves the mTLS reviewer, current operation ActionHash,
policy and `approval.decide` permission before the append-only PostgreSQL
revision-CAS. ACP never supplies the reviewer identity or authorization.

```bash
acp-goal approval-decide \
  --operation-id "$OPERATION_ID" --approval-id "$APPROVAL_ID" \
  --decision-id "$DECISION_ID" --outcome APPROVED --expected-revision 1 \
  --confirm "DECIDE APPROVED $OPERATION_ID $APPROVAL_ID" \
  --url https://127.0.0.1:8443/internal/v1/approvals:decide \
  --ca-file /path/to/guard-ca.pem --cert-file /path/to/reviewer.pem \
  --key-file /path/to/reviewer.key \
  --reviewer-spiffe spiffe://review.example/reviewer/alice \
  --server-spiffe spiffe://review.example/ns/guard/sa/approval
```

The Decision ID is caller-generated and **must be persisted and reused
unchanged** with the same outcome and expected revision after an ambiguous
response. The CLI never automatically retries. A timeout or service
unavailability returns nonzero with UNKNOWN/HOLD and no receipt. To reconcile,
rerun the exact same command; Guard's ledger recognizes the same decision
identity without appending a duplicate event. Reusing that ID with a changed
outcome conflicts. A stale revision conflicts and requires a fresh status
read and a new explicit human decision. Never generate a new Decision ID
merely because the previous response was lost.

The command requires the exact confirmation phrase
`DECIDE <OUTCOME> <OPERATION_ID> <APPROVAL_ID>`, the same independently
provisioned reviewer mTLS credential as the status command, TLS 1.3, explicit
CA and exact server/reviewer SPIFFE pins. It accepts only direct numeric
loopback HTTPS, rejects redirects and proxy use, and never sends a Goal bearer
token or Runtime workload credential. Guard returns only a bounded historical
decision receipt. APPROVED is not a Scoped Permit, is not proof the approval
remains effective, and does not dispatch a Runtime task. An approval that is
later revoked or expires remains historical evidence, not execution authority.

This remains a non-production client candidate. Production reviewer
credential provisioning, a browser BFF, effect-time Permit/PEP enforcement,
independent verification and production deployment remain separate gates.

## Try the offline demo

From the repository root, use the Go version declared in `go.mod` or the patched version pinned in CI. Build the CLI and prepare the bundled manifest without editing it.

```bash
demo_dir="$(mktemp -d)"
go build -o "$demo_dir/acp-goal" ./cmd/acp-goal
"$demo_dir/acp-goal" prepare --file docs/examples/issue-goal.example.json > "$demo_dir/proposal.json"
cat "$demo_dir/proposal.json"
"$demo_dir/acp-goal" prepare --file - < docs/examples/issue-goal.example.json > "$demo_dir/proposal-stdin.json"
cmp "$demo_dir/proposal.json" "$demo_dir/proposal-stdin.json"
```

A successful `cmp` prints nothing: file and stdin inputs produce identical proposal bytes. The demo requires no database or credentials; module downloads may require network access during the build. Remove the temporary directory when finished with `rm -r -- "$demo_dir"`.

The example uses synthetic SHAs, digests, identifiers, and an Issue URL. A successful `prepare` produces a local proposal from those inputs. For a real goal, copy the manifest and fill in your own IDs, baseline SHAs, and rule digest. Use the public Issue snapshot command below to obtain the Issue digest and save the edited manifest as `/tmp/acp-issue-goal.json` for the subsequent inspect example. The CLI accepts input from standard input with `prepare --file -`.

The result has `schema=acp.issue-goal-submission/v1`, ACP admission selectors, a caller-chosen idempotency key, `request_digest`, and `execution_input_base64`. Decode the last field to recover **exact JSON bytes**; do not parse/re-serialize them before comparing the digest. The digest uses the existing `runintent.ExecutionInputDigest` versioned framing, scoped to tenant/project/agent/release/session/idempotency key. There is no client-authenticated identity or Permit in this result.

## Contract and safety

- Only canonical HTTPS URLs of the form `https://github.com/OWNER/REPO/issues/N` are accepted. No URL credentials, ports, queries, fragments, or percent-encoded path aliases. This is parsing only, **not a GitHub existence/permission check**.
- The Issue snapshot is pinned by an independent `issue_snapshot_digest` (SHA-256). The CLI **does not verify** the digest or capture the snapshot; the trusted source verifier must do so against actual GitHub content, and persistent byte-addressed snapshot retrieval remains a separate integration gate.
- Experiment and integration baselines are two separately named **40-character commit SHAs**. Reusing one SHA for both is allowed; changing either changes the digest. Branch is a constrained short ref name, not a verified protected target.
- Acceptance rules are pinned by the shape `sha256:<64 lowercase hex chars>`; their bytes/signature must be verified by a separate rules authority before execution.
- Budget requests must be positive and bounded (10M tokens, 24h runtime, sandbox time no more than runtime). **These are requests, not live quotas or enforcement.** Admission and executor still need to verify live policy and budget ceilings.
- Unknown fields, duplicate JSON keys (also escaped spelling collisions), unsupported versions, invalid scopes, oversized documents, unsafe branches and malformed digests fail closed. Input is limited to 32 KiB.
- Repeating the same manifest produces the same exact input bytes/digest. A replay with the same idempotency key but changed pinned content must **conflict at the authoritative PostgreSQL RunIntent admission boundary**, not silently start a second Run. An offline digest does not itself provide database-level idempotency.

## Mandatory next integration gate

The opt-in HTTPS admission candidate now composes the existing `admission.Service.AdmitPreparedIssueGoal` adapter with TLS OAuth introspection, current CatalogPolicy, a fixed-origin public GitHub source reader, and one PostgreSQL RunIntent/Outbox authority. However, a deployed real-issuer + live-public-GitHub + PostgreSQL operator acceptance is **not yet proven**. Never accept the proposal JSON as an authorization assertion: the server must independently decode/validate scope (using `issuegoal.DecodePrepared`), recalculate the input digest from exact bytes, verify external source evidence, and recheck current authorization. Signed acceptance rules, per-run budget consumption, Runtime dispatch, Sandbox and independent Verifier remain outside M0. Keep Runtime/Temporal Run IDs owned exclusively by agent-runtime.

Before claiming M0 complete, demonstrate real tenant-isolated PostgreSQL admissions, identical replay yielding one RunIntent/Outbox, changed-content conflict, revoked actor denial, wrong-scope denial, signed release/rules existence, and an operator-facing Run view. Protected action/PR creation remains blocked on EngageGuard, Sandbox and Independent Verifier gates (#70–#72).

### Focused regression

```bash
go test -race -count=1 ./internal/issuegoal ./cmd/acp-goal ./internal/admission
# The repository's full workflow also runs gofmt, go mod verify/tidy, go vet ./..., go test -race -count=1 ./...
```


## Public Issue snapshot (read-only)

From the repository root, inspect a public open GitHub Issue and obtain a
content-addressed digest for the existing manifest's `issue_snapshot_digest`:

```bash
go run ./cmd/acp-goal snapshot \
  --issue-url https://github.com/avaargsh/agent-control-panel/issues/70
```

The CLI sends exactly one unauthenticated read-only request to
`https://api.github.com/repos/<owner>/<repo>/issues/<number>`.
The endpoint is fixed and cannot be redirected by a user URL. TLS verification,
a 10-second timeout, response-size limit and no-redirect policy are enforced.
The CLI emits only the version, Issue URL, numeric Issue ID, updated timestamp
and digest, **not** the Issue body. The Issue text remains untrusted input.

The digest version is `acp.github-issue-snapshot/v1`. Its SHA-256
preimage uses Go's `encoding/json` (UTF-8, no indentation), with
keys in this exact order:
`schema, issue_url, issue_id, number, state, title, body, updated_at`.
A null Issue body is normalized to the empty string; `updated_at` is the
original RFC3339 value. The digest itself is **not** part of the preimage. See
`TestPublicIssueReaderCanonicalDigestAndChangeDetection` for the
independently pinned golden vector.

**Scope:** Public open Issues only. This is a GitHub TLS API observation,
not a GitHub-signed attestation, immutable stored copy or complete Source
Verifier. It neither verifies baseline commits nor acceptance-rule signatures,
release/budget policy or user authorization. A trusted server must re-fetch and
compare the snapshot and independently verify all other preconditions before
using `AdmitPreparedIssueGoal`. It does not submit a RunIntent,
dispatch a model, create a PR or authorize a protected effect.

Local focused acceptance:
```bash
go test -race -count=1 ./internal/issuegoal ./cmd/acp-goal
```


## Public Baseline inspection (optional CLI, non-authoritative)

After obtaining a real public Issue snapshot with `acp-goal snapshot`, edit
the Goal manifest with that `issue_snapshot_digest`, a real full
`experiment_baseline_sha`, and the **exact current branch HEAD** as
`integration_baseline_sha`. A real Issue and actual commit IDs must be
substituted for the deliberately fake values in the example.

```sh
go run ./cmd/acp-goal inspect --file /tmp/acp-issue-goal.json
```

The new `inspect` command first checks the immutable manifest; then it
reads the current public Issue and requires the content digest to match.
It reads `GET /repos/{owner}/{repo}/branches/{target_branch}` from the
fixed GitHub API hostname and requires the observed branch tip to equal
the exact integration SHA. It then reads both
`GET /repos/{owner}/{repo}/git/commits/{full_sha}` endpoints and requires
the returned SHA to match. When both SHA values are identical, the object
is fetched once. All endpoints are constructed from canonical selectors:
no configurable host, no credential, no redirect and no HTTP write.
Failed source, stale Issue, moved branch, bad commit ID, rate limit,
response ambiguity and timeout are **fail-closed**.

The output schema `acp.public-goal-inspection/v1` deliberately uses
`status=public-source-observed-only`, alongside immutable request digest
and observed branch tip. **This is not GoalSubmit, authorization, a signed
GitHub statement, commit ancestry validation, verified rule content,
release/budget approval, or a durable source snapshot.** Even when
`inspect` succeeds, the server must independently verify these inputs,
and maintain its OAuth/CatalogPolicy admission and independent source
authority before writing RunIntent. The branch may move after inspection;
a fresh authoritative recheck remains required.


## Internal trusted GitHub source verification

The `admission.NewTrustedGitHubIssueVerifier` adapter now supplies the
existing `IssueGoalSourceVerifier` boundary. It is internal-only and
not yet wired to a production HTTP endpoint. Its trusted configuration is
host-owned (`TrustedGitHubIssuePolicy`), with an exact ACP Target
(tenant/project/agent/release/session), public repository, target branch,
operator-approved acceptance rules digest, maximum requested token/runtime/
sandbox budgets, and optional protected-branch requirement.

For a configured source verifier, `AdmitPreparedIssueGoal` performs:

1. Validate immutable proposal bytes and compute scope-bound request digest.
2. Authenticate the current caller and check CatalogPolicy **before any
   GitHub request** (unauthorized requests cannot trigger provider egress).
3. Fail closed on a target/repository/branch/rules-digest/budget mismatch,
   before any provider read.
4. Re-fetch public Issue and validate the versioned Issue ID/content digest.
5. Re-fetch exact GitHub baseline commits and compare integration SHA with
   observed current target branch HEAD, optionally requiring branch protection.
6. Re-authenticate/authorize on the same exact bytes, then use the existing
   PostgreSQL-authoritative RunIntent/Outbox transaction.

The source verifier makes no GitHub writes, mints no credentials and grants no
Guard Permit. Its operator-configured rules **digest** is only an allowlist
constraint: this implementation does **not** yet independently verify rules
bytes or a cryptographic release signature. The budgets are admission ceilings,
not actual Runtime token or Sandbox time enforcement.

This boundary does **not** prove the Issue's original content was durably
retained; the GitHub API observation can change later. A production Source
Evidence plane, signed rules authority, release-bound authorization, configured
server API, Runtime dispatch and independently verified Issue→PR completion
are still separate, required gates. No operator should treat a public CLI
inspection receipt as authentication or execution authorization.
