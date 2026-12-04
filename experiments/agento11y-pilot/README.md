# Agento11y local observation acceptance — ACP #231

**Non-production, synthetic only.** This isolated experiment does not mount an
ACP API, start a second telemetry receiver or create Runtime IDs. Ingest and
query authority for shared telemetry remains in the existing
[LLM telemetry pipeline](https://github.com/avaargsh/llm-telemetry-pipeline);
ACP's eventual view must be read-only and scoped by authenticated tenant/project.

## Pinned source and scope

- [Grafana agento11y source](https://github.com/grafana/agento11y/tree/a2ac0a3017c9bcfb2fff4a86672627d77c4eabb7),
  Apache-2.0 root LICENSE, upstream Go module built with the ACP CI toolchain
  Go 1.27.4, GOWORK=off, module checksums verified. The latest changelog section
  at this source is 0.58.0, but the source pin is not a released binary.
- Reuse the original upstream Codex golden recording and OTLP execute_tool
  fixture rather than copying vendor source or decoding OTLP in ACP.
- The build is allowed dependency fetches. Runtime verification executes in
  a dedicated network namespace with only loopback, unprivileged user, clean
  HOME/environment, disabled usage stats and updates, and no real credentials.
  The runner must fail rather than fall back to a non-isolated network.
- The harness starts the compiled upstream daemon in a disposable XDG home,
  captures a synthetic generation and a separate synthetic tool span joined
  by the external conversation/tool call IDs, verifies exact token values,
  checks missing-vs-zero ambiguity in the viewer against source presence,
  and demonstrates that the local generation still retains a synthetic secret
  even in metadata-only forwarding mode. The tool-sidecar projection must not
  retain arguments or results. No arbitrary raw session content is uploaded.
- Enable actual bundled local Guard Packs through the daemon; submit only
  synthetic strings to the real `guards test` CLI as argv (never execute them).
  Assert file/Git/delete/permission/disk deny, benign allow, secret transform,
  unchanged rules, and invalid-file diagnostic. Upstream regression executables
  separately exercise default-off forwarding, relay redaction/failure, malformed
  rules fail-open, tool-span metadata and dedupe, SDK roundtrip, and the Codex
  golden hook sequence. No real host guard enforcement is claimed.

Run the workflow **Agento11y isolated observation pilot (non-production)** on a
PR containing this experiment. The checked-in workflow is the reproduction
recipe: source verification, build and checksum, isolated runner, and exact
named tests. Outside a GitHub runner, use equivalent Linux namespace isolation,
disposable directories and the same pinned toolchain; do not point the pilot at
a real local agent installation.

## Interpretation and remaining gates

- A model-requested tool call is not execution; join observed IDs, do not invent
  canonical Runtime Run/Attempt/Step/Permit/Receipt identifiers. The golden
  record and synthetic span demonstrate the join shape, not a real completed
  Codex or Claude Code turn.
- Local-only forwarding does not mean no full local content. The browser UI can
  make independent network requests (the upstream CSP permits models.dev).
  The CI experiment disables cloud relay and restricts process networking; it does
  not open a browser or attest all possible host environments.
- The local API's token fields are scalar integers: absent usage can become
  zero. Preserve source presence in the next projection, not an inferred zero
  from the UI. Likewise, cost is not a billing ledger.
- Guard dry runs are diagnostic, and malformed/unreadable/empty policies can
  fail open in the daemon. Host hook coverage is limited. Even a local allow
  is never authorization; EngageGuard remains the authoritative protected-effect
  owner, production gates unchanged.
- Pending: verified real user-authorized agent turn in an isolated installation;
  authenticated tenant-bound ingestion/query via the telemetry owner, strict
  metadata-only ACP timeline, missing-vs-zero semantics, cross-tenant negatives,
  resource/cost limits, and CI review. No production readiness or main protection
  exception is implied.


## Experimental metadata projection

`projection.py` and `store_projection.py` are offline experiment helpers, not
serving APIs or a production ingestion contract. The existing isolated daemon
harness now checks the actual persisted generation and tool-span JSONL using
these helpers. Each snapshot is limited to 1 MiB and 256 records; invalid JSON,
duplicate JSON keys, mismatched sessions and conflicting projected metadata
are rejected. Identical projected records are collapsed, which is not proof
that the original payloads were identical. External references are HMAC scoped
by a trusted caller's tenant/project/installation tuple; this is not access
control or proof of authenticated tenancy. The fixture uses an ephemeral key;
production key custody/rotation, snapshot consistency, source authentication,
retention, backend transport and real-agent capture remain unimplemented.
The harness does not emit raw data or send any events to shared storage.


## Experimental OTLP snapshot wire mapping

The `otlp_projection.py` helper encodes already projected observations as
the protobuf JSON mapping of an OTLP ExportTraceServiceRequest (base64 byte
fields, decimal strings for uint64). This is not the OTLP/HTTP hex-ID JSON
wire format; parse into official protobuf messages for gRPC transport.
External observation spans use explicit `acp.observation.*` attributes,
not authoritative Runtime spans or gen_ai billing usage. Missing token
counts remain absent; unsigned counts are decimal strings. When both source
start/completion timestamps exist, the projection parses RFC3339Nano without
float rounding and uses those event timestamps plus their measured duration.
If source timestamps are absent, it emits a zero-duration snapshot-export span
with an explicit `snapshot_export` semantic; partial, reversed or invalid
timestamp pairs are rejected. Agent/model/tool names and categorical error
type/category are short allowlisted labels only; no prompt, completion, tool
arguments/results or raw exception text is retained. A shared call reference
is not a causal parent relationship. Deterministic transport IDs are
domain-separated from the external reference, with in-batch collision checks
only. Preserve the exact encoded request on retry; durable deduplication,
delivery, source trust, retention and key management are separate unresolved
requirements. No authentication or network operation is performed by the
helper.

The existing LTP Collector/Jaeger two-scope lab proves only static fixture
trust domains. Dynamic source identity, catalog-backed tenant/project binding
and query-time authorization are tracked separately in
[LLM Telemetry Pipeline #119](https://github.com/avaargsh/llm-telemetry-pipeline/issues/119).
Do not treat static fixture tokens or the M12 usage-summary API as a dynamic
trace authorization service. Do not deploy another receiver or treat a
fixture as a real user session.

See [TENANT-INTEGRATION-CONTRACT.md](TENANT-INTEGRATION-CONTRACT.md) for the
proposed source identity, human query identity, ownership, privacy and
acceptance boundaries.

## Backend acceptance candidate
The same disposable Daemon harness exports only synthetic projected snapshots into a private runner directory. The subsequent job compiles the official OTLP gRPC fixture sender against the pinned upstream Go module and runs the existing Telemetry Pipeline Compose profile at 459be12ea252f80fa62c9d34b346be6c8bb2e936. Two separate trust domains use ephemeral TLS bearer tokens and mTLS query certificates. Tests require real readback, exact span attribute set (including missing usage fields and ordered tool-call references), denied cross-token ingest, denied wrong/missing client certificates and no cross-scope trace visibility, including usage snapshots. Typed arrays and equivalent JSON-string arrays are accepted; dropped, changed, duplicate, or unexpected span attributes are rejected. Query redirects are rejected before following. No production endpoint, runtime identity, billing ledger, or real-agent content is used. The test does not establish dynamic authorization, durable delivery, HA, or backend restart behavior. New CI execution required.


## Real-agent capture acceptance

Before any real Codex capture, follow [REAL-AGENT-CAPTURE.md](REAL-AGENT-CAPTURE.md). It requires a disposable OS account and workspace, Local only mode, no Cloud/OTLP credentials or forwarding, Guards disabled, Codex workspace sandboxing and a sanitized receipt. The upstream local store retains full conversation content; do not use a normal work account or real project data.

The proposed LTP/ACP trust boundary and dynamic authorization dependency are documented in [TENANT-INTEGRATION-CONTRACT.md](TENANT-INTEGRATION-CONTRACT.md).


### Tool call label presence

Projected proposal references and optional names are parallel ordered arrays.
Exactly repeated reference/name pairs collapse; conflicting names for the same
reference reject the snapshot. The protobuf JSON wire mapping uses a reserved
empty `stringValue` for an absent proposal name (never `nullValue`, which is not
an OTLP AnyValue field). Genuine names remain non-empty; the consumer must
interpret the reserved value as unknown, not as a reported tool name. The
synthetic backend acceptance fixture exercises this representation through
the official protobuf client, the pinned Collector and Jaeger, including
negative cross-scope queries. It is not proof of a real unnamed tool capture.
