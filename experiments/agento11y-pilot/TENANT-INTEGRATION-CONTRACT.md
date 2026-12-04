# AgentO11y → LLM Telemetry Pipeline → ACP integration contract

**Status: proposed boundary contract; dynamic trace authorization is blocked on LTP #119.**
**Scope: read-only external agent observations. No production deployment is approved.**

## 1. Verified baseline and what it does not prove

At ACP pilot HEAD `02f99bacbcca6c0beb8efd24c45fae70d98024bd`:

- The isolated pilot passes 41 Python tests and runs the pinned upstream AgentO11y regression executables.
- The CI lab sends synthetic OTLP to two disposable Collector TLS/Bearer endpoints and reads the traces back through separate Jaeger mTLS query trust domains.
- The tests verify wrong-scope ingest denial, query-certificate denial, same Trace ID isolation and no cross-scope visibility.
- The local projection strips content fields, uses HMAC-scoped external references, preserves missing token usage, and distinguishes generation/tool-call proposal from separately observed tool execution.
- The offline projection now preserves source generation and tool-execution timestamps at RFC3339Nano precision, computes duration only from a complete valid pair, and emits explicit snapshot-export semantics when source times are absent. Agent/model/operation/tool labels and categorical error metadata are allowlisted; content and raw exception text remain excluded.
- Backend readback verification uses an independent wire fixture, rejects boolean/integer type coercion, and emits escaped attribute names without values in synthetic diagnostics.
- The runbook prepares a real Codex capture in a disposable Linux account. **No real agent session has yet been captured.**

These are synthetic static trust-domain tests. They do not prove dynamic OIDC/JWT authentication, current membership resolution, shared-backend tenant authorization, production ingestion, durable delivery, retention, HA or production readiness.

The current LTP trace query lab at `459be12ea252f80fa62c9d34b346be6c8bb2e936` uses separate static tokens, networks, Jaeger/Badger stores and query client CAs for two disposable scopes. LTP issue #115 explicitly describes this as a static isolation lab, not dynamic multi-tenant authorization.

LTP's M12 usage-query API demonstrates a different capability: a bearer token plus a dedicated PostgreSQL reader login bound to one tenant/project, with a fresh database binding check on each request. It reads the authoritative token usage ledger. **It is not a trace query API and must not be repurposed to return trace content or to bill AgentO11y observations.**

ACP's `internal/admission/trace_read_candidate_policy_test.go` is test-only policy code. It is not a serving path or a reusable authorization grant.

## 2. Ownership boundary

| Concern | Owner | Contract |
|---|---|---|
| Agent hooks and local capture | Grafana AgentO11y | Upstream-owned; local raw store may contain full conversation content |
| Metadata-only extraction | LTP integration adapter (to be designed) | Strict allowlist; never export prompt/completion/tool arguments/results |
| OTLP ingest, storage, dedupe and delivery | LLM Telemetry Pipeline | One ingestion/query authority; no second ACP receiver or trace database |
| Source workload identity | LTP | Verify credential, then resolve installation/workload → tenant/project from trusted catalog |
| Human query identity | Identity provider + LTP | Verify user identity and current tenant/project membership at query time |
| ACP timeline and UI | ACP | Read-only consumer; never infer authority from trace attributes |
| Protected actions | EngageGuard | Unchanged; observation and local Guard verdicts do not authorize effects |
| Token usage / billing | LTP authoritative usage ledger | External observation token counts are informational only; no ledger writes |

## 3. Target trust flow

### 3.1 Ingest

1. AgentO11y records a user-authorized session in an isolated or explicitly configured local installation. Local storage is treated as sensitive because it can retain full prompts, completions, tool arguments and results.
2. A separately reviewed exporter reads only the required source records and emits an allowlisted metadata projection. It must not enable cloud forwarding of raw AgentO11y content or copy the local database/JSONL to ACP.
3. The exporter authenticates as an installation/workload principal using a verifiable OIDC workload token or reviewed mTLS identity. The exact mechanism is an LTP architecture decision.
4. LTP validates issuer, audience, signature/certificate chain, expiry and revocation; it resolves the authenticated principal to a current tenant/project binding from a trusted catalog.
5. LTP applies payload, span, attribute, rate, concurrency and tenant quotas before accepting the OTLP request. The tenant scope is derived from verified identity, never from `x-tenant`, baggage, resource attributes, `tenant.id`, conversation IDs or client query parameters.
6. LTP stores and deduplicates observations according to a documented at-least-once/retry contract. An uncertain ACK must not cause the client to fabricate a successful receipt.

### 3.2 Query

1. A human user authenticates to ACP.
2. ACP obtains a short-lived, audience-restricted identity credential accepted by LTP. Preferred initial design: forward an identity-provider token whose audience is LTP; do not mint caller-controlled tenant claims in ACP.
3. LTP independently validates the token and resolves the current user/project membership from its trusted catalog for every query. If token exchange is later required, it must be separately reviewed and cryptographically bind the original subject, audience and delegated scope.
4. ACP calls a read-only LTP trace query API using an exact trace reference. Tenant/project scope is derived from the verified identity; the caller cannot override it.
5. LTP enforces authorization at query time and prevents direct network bypass to Collector or Jaeger. ACP receives only the metadata allowlist needed for its timeline.

Ingest identity and human query identity are distinct principals. A workload credential is not a human viewer credential and must never be reused for ACP read access.

## 4. Observation semantics

Use upstream AgentO11y and OpenTelemetry GenAI fields as source evidence; do not invent canonical ACP Runtime identities.

| Timeline item | Source evidence | Required interpretation |
|---|---|---|
| Generation | `gen_ai.conversation.id`, `agento11y.generation.id`, GenAI model/usage attributes, source start/end | External generation observation; not a Runtime Run or Attempt |
| Tool-call proposal | Tool-call part in the generation output; external tool-call ID/name | Model proposed a tool call; this is not proof the tool ran |
| Tool execution | Separate `execute_tool` span, `gen_ai.tool.call.id`, tool name, observed span timestamps/status | Actual execution observation only when a separate execution span exists |
| Usage | Source-reported input/output/total token attributes | Missing remains unknown; explicit zero remains zero; never infer billing from these values |
| Error | Allowlisted error category/type and process exit code | No raw exception message, stderr, prompt or tool result |

Correlate proposal and execution only through observed external tool-call identifiers. A proposal without a matching execution remains proposed/not-observed; do not synthesize an execution. A shared tool-call reference is not automatically a parent/child span relationship.

ACP timeline should initially expose only: timestamp semantics, agent, model (if present), generation state, tool name, proposal/execution distinction, observed execution duration when actual source start/end exist, allowlisted failure category, token usage presence, and source reference. Snapshot-export timestamps must not be presented as model latency or tool execution time.

## 5. Privacy and data minimization

- AgentO11y Local mode can retain full conversation content. Its `metadata_only` cloud-forwarding mode does not redact the local copy.
- The real capture runbook requires a disposable OS account, empty workspace, no cloud/OTLP credentials or forwarding, Guards disabled, and no sharing of raw local stores, transcripts, prompts, tool arguments/results, environment dumps or screenshots with conversation text.
- A production exporter must be a separately reviewed component with an exact allowlist and negative secret-canary tests. It must not assume that changing an AgentO11y content-capture mode is sufficient.
- ACP stores no raw prompts, completions, tool arguments/results, arbitrary baggage, credentials, or unredacted exception text.
- Local Guard allow/deny observations are not EngageGuard Permit/Receipt records and cannot authorize protected effects.

## 6. Dependency and acceptance gates

### LTP owner gate — [Issue #119](https://github.com/avaargsh/llm-telemetry-pipeline/issues/119)

LTP must define and test dynamic source authentication, current catalog binding, query-time authorization, backend bypass prevention, payload/resource bounds, retry/dedup, retention and revocation. Existing LTP issue #115 remains the static two-scope regression fixture. M12 usage query is not a substitute.

### ACP consumer gate — [Issue #231](https://github.com/avaargsh/agent-control-panel/issues/231)

1. Human-run one real Codex or Claude Code turn in the disposable environment and attach only a validated sanitized receipt.
2. Verify the LTP dynamic-auth contract and exact query API; no static fixture credential may be used as production identity.
3. Add an ACP client that forwards the authenticated human identity to LTP, enforces read-only methods, validates response bounds/schema, and never accepts caller-supplied tenant scope.
4. Add cross-tenant, expired/revoked identity, wrong audience, replay, oversized response, missing-vs-zero and secret-canary tests against a real disposable backend.
5. Add the read-only timeline only after the API and authorization gates pass.
6. Keep exact commits, image/source digests, CI runs and limitations in the PR. Require independent review and protected main before merge.

## 7. Explicit blockers

- LTP #119: dynamic tenant-bound trace ingest/query is not implemented.
- LTP #26: repository currently has no explicit root LICENSE; public third-party reuse/redistribution must not be assumed until provenance and license review is complete.
- ACP #231: no real AgentO11y Codex/Claude session receipt yet.
- ACP #232: remains Draft/HOLD; all synthetic pilot success is non-production evidence.
- ACP main currently has branch protection disabled. This is an owner/admin governance task, not a code change to bypass.

**Decision:** ACP does not implement another trace receiver or query store. The next engineering dependency is LTP #119; ACP proceeds with a read-only client and UI only after the LTP identity/query contract is accepted.
