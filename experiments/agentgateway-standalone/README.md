# Agentgateway standalone experiment (M1a)

The Compose experiment is startup-only: it adds no model or tool route, accepts no production credentials, and enables no protected effect. The separate native-process smoke below verifies a local model and read-only MCP through a single loopback Gateway. Upstream candidate: [v1.7.0 release](https://github.com/agentgateway/agentgateway/releases/tag/v1.7.0); [Standalone Docker guide](https://agentgateway.dev/docs/standalone/latest/documentation/setup/install/docker/). Compose pins the registry OCI index digest for Linux amd64 and arm64. Verify provenance and review advisories before broader deployment; a matching digest is not a signature or a runtime isolation check.

## Run on an authorized local development host

Use an authorized disposable Linux host with Docker Engine, Compose v2, Bash, curl and Python 3. Run as a non-root operator with an accessible local Unix Docker context and registry access. Use a local rootful Linux Engine; a VM-based or rootless daemon may not provide the host-to-container route. Do not use a remote daemon.

```sh
bash experiments/agentgateway-standalone/docker_smoke.sh
```

The test starts a uniquely named Compose project and probes the container IP from the Linux Docker host without publishing a port. The startup fixture disables admin, metrics, and readiness listeners, so the probe requires the expected data-plane 404 rather than a management UI. It inspects the container and internal network, checks that the configuration remains intact across a restart, and removes only the disposable project. Configuration persistence does not establish SQLite persistence or a packet-level egress denial. The exact-head Hosted Docker job runs these same checks.

## Native model and read-only MCP smoke

On Linux, use Python 3.12+ with `mcp==1.29.0`, `uvicorn==0.52.1`, `httpx==0.28.1` and `opentelemetry-proto==1.39.0` in a dedicated virtual environment. Supply absolute paths to trusted local binaries and GGUF weights; this script does not download assets or use API keys:

```sh
python model_mcp_smoke.py --gateway /path/to/agentgateway \
  --llama-server /path/to/llama-server --weights /path/to/model.gguf
```

Verified locally with [agentgateway v1.7.0](https://github.com/agentgateway/agentgateway/releases/tag/v1.7.0), [llama.cpp b12843](https://github.com/ggml-org/llama.cpp/releases/tag/b12843) and [SmolLM2-135M-Instruct Q4_K_M](https://huggingface.co/unsloth/SmolLM2-135M-Instruct-GGUF/tree/9e6855bc4be717fca1ef21360a1db4b29d5c559a) (GGUF SHA-256 `ed5fa30c487b282ec156c29062f1222e5c20875a944ac98289dbd242e947f747`). Uses synthetic prompts, CPU-only inference, loopback listeners and a disposable config directory. Checks a generated completion, SSE content and termination, and exactly one read-only synthetic MCP call via the same Gateway. The same model route also tests strict JSON structured output and a malformed schema (HTTP 400 with no completion or tool call). Structured output is validated independently of the model and is never treated as a tool authorization. Model requests do not invoke MCP automatically. After the success probes, the script pauses the disposable llama.cpp child and checks the Gateway returns HTTP 504 at its two-second request deadline, resumes it and verifies a fresh completion, then shuts it down and checks HTTP 503. The two failure responses contain no completion or usage, and the access logs carry status and duration without an output-token count. Those error checks read access logs, not the billing ledger. A separate loopback OTLP/HTTP receiver verifies that one model completion and the explicit MCP call share the caller-supplied W3C trace ID while preserving distinct parent span IDs. The model span input and output token counts must match the response. The fixture does not connect an ACP Run, production collector or billing ledger. This is transport evidence, not model quality, enterprise authentication, Guard authorization, Docker isolation or production readiness.

### Optional real Worker model receipt recovery

On a disposable local development host only, prepare the documented pinned GGUF,
trusted Gateway/llama.cpp binaries, Go 1.27.5, the clean Runtime checkout
`1bb28f00db0b8cf18cd0b5ec3d334d6173e8a789`, and the isolated test database
`agent_runtime_test` on loopback port 5432 (fixture-only postgres/postgres).
The Temporal development server is started by the existing Runtime test;
prepare the verified CLI with the native asset helper --with-temporal and
set RUNTIME_ISSUE_TEMPORAL_CLI to its absolute path. Go module dependencies
must be available.
Do not use a shared or production database.

```sh
python model_mcp_smoke.py --gateway /path/to/agentgateway \
  --llama-server /path/to/llama-server --weights /path/to/model.gguf \
  --runtime-checkout /path/to/clean/agent-runtime
```

The opt-in stage runs the existing named real-model Worker regression before
any diagnostic smoke traffic, checks both committed and UNKNOWN subtest PASS
markers using the v21 persistent observation reservation and v20 immutable receipt,
and independently requires exactly two successful completion access
records with unique positive output-token fields within the 24-token limit and
no MCP calls. The first access record must match the committed Runtime receipt's
output token count (committed precedes UNKNOWN); the second has no persisted
receipt to reconcile. The GGUF checksum and Runtime
source pin are checked; binary provenance remains the operator's prerequisite.
The same Hosted workflow now has a separate native-worker-recovery job on
Ubuntu 24.04 with a disposable loopback PostgreSQL 17 service. It checks out the
exact Runtime candidate, downloads the pinned public Gateway and CPU llama.cpp
release assets and GGUF revision, verifies SHA-256 before executing them, and
installs the documented Python dependencies in a dedicated virtual environment.
The job requires the real Worker acceptance marker including bounded committed
output tokens; Docker startup and offline tests remain separate. Release asset
hashes are not signatures, and the Python transitive dependencies and PostgreSQL
image tag are not fully digest-locked. No production dispatch, terminal
business status, general retry authorization or billing is established.


### Same ACP Run with a real local CPU model and synthetic admitted input

The native-worker-recovery job uses the same verified assets with the current
Runtime main pin and runs an additional bounded same-Run fixture. It creates
fresh, dedicated loopback PostgreSQL databases `acp72_disposable` and
`runtime72_disposable`, compiles actual ACP/Runtime test binaries and the
Runtime API from the exact source checkouts, and exercises real mTLS,
PostgreSQL, Temporal, Worker process loss and a real model via the Gateway.
The fixture persists explicitly synthetic ACP input, not public-source
authorization or a successful real business Run. The separate live-Issue
test below remains pinned and unchanged.

The local launcher uses the existing verified assets (prepare with
`--with-temporal`) and the same named disposable databases, and requires
absolute fixture binary paths:

```sh
export ACP_DATABASE_URL='postgres://postgres:postgres@127.0.0.1:5432/acp72_disposable?sslmode=disable'
export ACP_RUNTIME_DATABASE_URL='postgres://postgres:postgres@127.0.0.1:5432/runtime72_disposable?sslmode=disable'
export ACP_RUNTIME_API_BIN=/absolute/path/to/runtime-api
export ACP_DISPOSABLE_ISSUE_TEMPORAL_TEST_BIN=/absolute/path/to/runtime.test
export ACP_DISPOSABLE_ISSUE_TEMPORAL_CLI=/absolute/path/to/verified/temporal
python model_mcp_smoke.py --gateway /path/to/agentgateway \
  --llama-server /path/to/llama-server --weights /path/to/model.gguf \
  --acp-cpu-fixture-test-bin /absolute/path/to/acp-runtimeinspect.test
```

Build the binaries at ACP's current checkout and the explicitly pinned
Runtime main revision using the native-worker-recovery job commands.
The test verifies a single matching Run identity, persisted receipt and
independent Gateway count and output-token count. It makes no Runtime MCP
call; the subsequent separate diagnostic MCP call is read-only and synthetic.
No public Issue is fetched, no original caller grant is attested, no
protected effect or terminal business outcome is claimed.


### Optional same-ACP-Run model recovery

On an authorized disposable host, provision the two fresh named loopback
PostgreSQL databases `acp72_disposable` and `runtime72_disposable` and the
isolated HTTPS Keycloak realm `acp-ci` used by the existing Issue fixture.
Build the ACP runtimeinspect test binary from this candidate, and the Runtime
API and postgres test binary from the verified Runtime candidate
`b5e2a7473189c7be5f27ccd6a17642c5b75e2459`. Supply the existing fixture
environment variables ACP_DATABASE_URL, ACP_RUNTIME_DATABASE_URL,
ACP_RUNTIME_API_BIN, ACP_DISPOSABLE_ISSUE_TEMPORAL_TEST_BIN,
ACP_DISPOSABLE_ISSUE_TEMPORAL_CLI, ACP_REAL_IDP_ISSUER, ACP_REAL_IDP_CA,
ACP_REAL_RUNNER_SECRET and ACP_REAL_IDP_SECRET; binaries and CA paths must
be absolute. Use only disposable fixture secrets. This mode does not build
or verify binary provenance itself. The public test Issue must still exist
and satisfy its pinned identity/baseline checks.

```sh
python model_mcp_smoke.py --gateway /path/to/agentgateway \
  --llama-server /path/to/llama-server --weights /path/to/model.gguf \
  --acp-issue-test-bin /path/to/acp-runtimeinspect.test
```

This mode is mutually exclusive with --runtime-checkout. It runs the named
ACP Issue recovery test before diagnostic model requests, verifies matching
ACP and Runtime Run IDs and the committed receipt count, and independently
requires one successful Gateway completion record with matching output tokens
before any diagnostic traffic. After the replacement Worker returns the
original durable model checkpoint, the same Temporal workflow schedules a
single test-only read activity with an immutable, non-reclaimable PostgreSQL
reservation. It independently checks current
ACP admission through verified loopback mTLS, calls the fixed public
`avaargsh/tmp#1` Issue snapshot tool via the MCP SDK and Gateway, and checks
current admission again. The provider uses the installed Goal CLI's
`snapshot` command; only the admitted Issue URL and digest are selectors,
and only the digest is returned. The v22 reservation and receipt bind the Run,
attempt, turn,
ToolExecutionID and observed Issue digest. The second Worker is killed
after the receipt commit and before Activity ACK; a third Worker rechecks
current admission and reuses the original receipt without another provider
call. ACP independently reads the v22 receipt and checkpoint back,
verifies the binding and proves that revocation causes the mTLS catalog
endpoint to deny continuation. A provider-side call count must be exactly one.
An unconfirmed reserved tool read stays UNKNOWN; retrying the Activity
cannot reclaim the reservation or reissue a provider call. The pinned
Runtime's separate Temporal CI gate executes
`TestCodingWorkerPersistsIssueObservationWithLocalHTTPFixture` for both
receipt-committed and receipt-unknown failure points. In the latter it kills
the second Worker after a successful synthetic tool response but before the
receipt write; the third Worker must return non-retryable
`MCP_RECEIPT_UNKNOWN`, retain the reservation ID, and leave the receipt absent.
Both lanes require exactly one model request, one tool request, three current
authority reads, unchanged Run/Attempt/Turn identity and no execution outbox
effects. They use real PostgreSQL, Temporal, process SIGKILL and mTLS but
synthetic model, tool and authority responses (not real MCP interoperability).
No reconciliation of an UNKNOWN provider outcome is implemented.

The subsequent diagnostic model and separate synthetic read-only MCP call
use the domain-separated trace ID derived from the verified Run UUID (the
same framing as the existing Go trace probe). The collectors verify two
separate parents with the same trace. The log gate requires installed Goal,
model recovery, Runtime Issue MCP and diagnostic trace markers for the same
Run. The same-Run mode derives the trace automatically; do not supply
`--trace-id`. The helper forwards only explicit fixture variables and never
prints raw child output. The dedicated `same-run-live-model` job runs this
opt-in stage; Docker smoke and offline parser tests remain separate. Missing
prerequisites are NOT_RUN, not acceptance.

This is a fixed, public, read-only test workflow using an owner-backed
test catalog handler, not a deployed service authorization boundary. The
model does not select tools. The pre/post catalog observations are not atomic
with the source read and are not a Guard permit; no generalized MCP dispatch,
protected effects, Issue coding execution, terminal business write, generalized tool journal, billing, or production authorization is claimed.

### Reuse the same-Run acceptance entry point outside CI

The existing same-Run Hosted job and a local operator use the same launcher.
On an authorized non-root disposable Linux host, provision the **fresh** named
loopback databases above, a local Unix Docker context (no Docker environment
overrides), and the exact prebuilt binaries and CPU-only model assets used in the
[same-run-live-model job](../../.github/workflows/agentgateway-standalone-docker.yml).
Port 8443 must be free. Verify the immutable checkout and asset identities before
running; this command does not install Docker, PostgreSQL or build the binaries.

Prepare the pinned native assets with the same command used by Hosted CI.
This downloads public CPU-only assets, verifies all selected SHA-256 digests
**before** extraction, then creates a dedicated Python virtual environment.
It requires Python 3.12+, curl, tar, and network access; the four top-level
Python package versions are pinned, but their transitive dependencies are
not locked. It does not start services or access business data. The destination
must be a new absolute directory; ordinary preparation failure removes only
that invocation's newly created directory. Do not consume an interrupted
preparation; require exit zero and `ACP_NATIVE_ASSETS_PREPARED`.

```sh
lab="$(mktemp -d)/assets"
python3 -B experiments/agentgateway-standalone/prepare_native_assets.py "$lab" --with-temporal
```

The separate native Worker gate uses the same preparer without `--with-temporal`.
After the pinned Runtime build and exact ACP test + Goal release builds, export the absolute paths and dedicated
database DSNs (do not use live or shared databases):

```sh
export ACP_RUNTIME_API_BIN=/absolute/same-issue-runtime-api
export ACP_DISPOSABLE_ISSUE_TEMPORAL_TEST_BIN=/absolute/same-issue-runtime.test
export ACP_DISPOSABLE_ISSUE_TEMPORAL_CLI="$lab/temporal"
export ACP_RECOVERY_TEST_BIN=/absolute/same-issue-acp.test
export ACP_DISPOSABLE_ISSUE_GOAL_API_BIN=/absolute/bin/acp-goal-api
export ACP_DISPOSABLE_ISSUE_GOAL_CLI_BIN=/absolute/bin/acp-goal
export ACP_DISPOSABLE_ISSUE_GOAL_ROLE_SQL="$PWD/deploy/dev/goal-db-role.sql"
export ACP_RECOVERY_PYTHON="$lab/venv/bin/python"
export ACP_RECOVERY_GATEWAY="$lab/agentgateway"
export ACP_RECOVERY_LLAMA_SERVER="$(cat "$lab/llama-server.path")"
export ACP_RECOVERY_WEIGHTS="$lab/model.gguf"
# ACP_DATABASE_URL and ACP_RUNTIME_DATABASE_URL must already be set.
# Obtain the pinned issuer fixture from the existing source (not current HEAD).
issuer=$(mktemp)
trap 'rm -f -- "$issuer"' EXIT
git show 5b0109cbafcf659f2230f7a38fc560b8644332a9:scripts/test-real-oidc-admission.sh > "$issuer"
python3 -B experiments/agentgateway-standalone/prepare_same_issue_issuer.py "$issuer"
```

The launcher verifies the issuer source blob, required asset paths and disposable
database names before starting the issuer, rejects remote Docker contexts and
derives PGTEST_DSN from the ACP database. It ignores unrelated inherited
environment secrets. The reused issuer fixture creates and cleans up its own
temporary Keycloak instance; the existing smoke verifies a real CPU model,
actual Goal API/CLI subprocesses with the restricted preview role (prepare, submit, exact replay, revoked membership denial, and status after recovery),
Runtime recovery, the fixed public Issue MCP read bound to the recovered
checkpoint, and a separate synthetic read-only MCP diagnostic trace. Require the **`ACP_SAME_RUN_GATEWAY_MCP_TRACE_LOG_PASS`**
marker, the bound **`ACP_SAME_RUN_INSTALLED_GOAL_PASS`** and
**`ACP_SAME_RUN_RUNTIME_MCP_PASS`** markers, and exit zero.
The status receipt is ACP ACCEPTED, not a terminal business result. The dispatch
remains a test-only driver; no production dispatcher is enabled. This is a single acceptance entry point, not a persistent
Agent installation, generalized business MCP dispatch, or production authorization.
The databases belong to the operator; the launcher never drops them.

### Optional recovered Runtime Run correlation

On a disposable integration host with the two-database mTLS fixture already configured, supply absolute paths in `ACP_GATEWAY_BIN`, `ACP_LLAMA_SERVER_BIN` and `ACP_GGUF_WEIGHTS`. Use `ACP_GATEWAY_PYTHONPATH` only if dependencies live outside the selected Python environment. Then run:

```sh
ACP_CROSS_SERVICE=1 ACP_GATEWAY_TRACE_PROBE=1 \
  go test -race -count=1 -v -run '^TestCrossServiceLostACKRecoversOneRuntimeRunAfterProcessRestart$' ./internal/runtimeinspect
```

The test requires that the persisted ACP receipt, authenticated Runtime Inspect, and acceptance replay all identify the same Runtime Run. The test harness derives a diagnostic trace ID from that UUID and passes only the trace ID to the loopback Gateway probe; no database details or identity credentials are forwarded. This is cross-process test correlation, not the Runtime worker's production model/tool dispatch or an authorization mechanism.

## Scope and next gates

- M1a: Docker startup, data-listener reachability, isolation configuration, restart, and cleanup. Require a successful Docker smoke on the exact commit.
- M1b: native loopback model plus synthetic read-only MCP passed; container networking and production service integration are separate gates.
- M1c: tenant identity, OIDC, authorized routes, denial and revocation cases, trace and usage correlation. No production identity or permits in this experiment.

ACP remains the RunIntent authority; Runtime owns execution state and EngageGuard owns protected effects. Gateway transport success is not authorization or business completion.

Static YAML parsing and configuration assertions are not Docker Compose schema validation or deployment evidence.

### Data Agent offline catalog and PLAN_ONLY protocol gate

The independent stdio protocol test pins Data Agent `756e8bdbafe0ca28498a480ea74ae3ecf4acd3fb` and invokes its
existing `scripts/finance_mcp.py` subprocess, not a new adapter. It checks
initialization, tool discovery, the exact finance_catalog and finance_query
bindings, 156 unique bilingual templates and 312 distinct questions, and a
second initialized subprocess checks every English and Chinese question with
explicit boolean `plan_only=true` and the pinned synthetic cutoff. Each
successful result must contain exactly the expected non-authorizing PLAN_ONLY
fields, the same plan as its catalog entry, the fixed synthetic tenant and
cutoff, false authority flags, and matching text/structured results. Malformed
plan shapes, duplicate plans or questions, unexpected fields, scope override,
non-boolean plan_only and unsupported questions must fail the corresponding
checks. The invalid-type probe uses an unsupported question; no supported
question is submitted without explicit boolean true.

The public Hosted job runs only the three named offline validator tests.
Provider-owned CI with access to both pinned sources must verify both source
identities and verifier bytes and run the actual provider gate without skips:

```bash
ACP_DATA_AGENT_CATALOG_ROOT=/absolute/pinned/data-agent \
  python3 -B -m unittest discover -s experiments/agentgateway-standalone -p test_data_agent_catalog.py -v
```

Require both `ACP_DATA_AGENT_CATALOG_PROTOCOL_PASS` and
`ACP_DATA_AGENT_PLAN_ONLY_PROTOCOL_PASS` from executed tests; EXTERNAL_GATE is
not provider execution or interoperability acceptance. Recheck separate
provider evidence whenever either fixture or verifier changes. Never copy
private sources or grant public pull requests provider credentials. Use a
disposable source-only fixture without business data, credentials or database
access. The test does not request SQL or authorize publication, and does not
prove sandbox confinement. It is a provider adapter contract gate, not
same-Run authorized MCP acceptance, Gateway HTTP integration or Runtime
dispatch.

### Operator-launched local SRE read-only MCP observation

This optional **local development** adapter exposes the existing SRE Agent
`investigate-alert` and `verify-alert-evidence` commands as one stdio MCP tool,
`sre_alert_observation`. The only tool arguments are `{}`. It does not create a
new collector, model, runtime, money-spending API or remotely listening service.
The local operator supplies the existing trusted SRE CLI binary, the Alertmanager
notification and canonical plan, their SHA-256 pins, a fixed Kubernetes
namespace/Deployment, a fixed PromQL, read-only ServiceAccount token file,
CA file and numeric loopback endpoints. The Kubernetes endpoint must be HTTPS;
the Prometheus endpoint is an isolated loopback HTTP(S) endpoint.

The subprocess does not inherit the model's environment, proxy or credentials.
The adapter captures the pinned alert/plan bytes and reserves a private,
create-only output attempt before making any source request. The existing
collector reads Kubernetes and Prometheus, then a separate invocation of the
existing evidence verifier must confirm exact structural linkage. The bundle is
stored in an operator-owned directory (mode 0700), in a file with mode 0600.
The MCP response only contains evidence digests and a structural review status,
never raw alert contents, metric samples, Kubernetes payloads, token or path.

Example MCP server configuration (adapt the paths and **independently review**
the endpoint, scope, query, binary and input pins; no default activation):

```json
{
  "command": "/absolute/venv/bin/python",
  "args": [
    "/absolute/agent-control-panel/experiments/agentgateway-standalone/sre_observation_mcp.py",
    "--binary", "/absolute/sre-agent",
    "--alert-file", "/absolute/private/alert.json",
    "--alert-sha256", "<64 lowercase hex digits>",
    "--plan", "/absolute/private/plan.json",
    "--plan-sha256", "<64 lowercase hex digits>",
    "--cluster", "golden-aiops",
    "--namespace", "golden-demo",
    "--deployment", "checkout-api",
    "--kube-api", "https://127.0.0.1:6443",
    "--prometheus", "http://127.0.0.1:9090",
    "--kube-token-file", "/absolute/private/reader.token",
    "--ca-file", "/absolute/private/ca.pem",
    "--query", "max(checkout_request_latency_seconds)",
    "--output", "/absolute/private/evidence.json"
  ]
}
```

Use the documented `mcp==1.29.0` environment. A trusted operator's MCP client
can initialize, list the tool and call it once with an empty object. If the
response is lost, **do not remove the attempt marker or repeat the source
request**. Independently inspect the existing private bundle, if any, using
the existing SRE CLI `verify-alert-evidence` with the original pinned alert,
plan, target and expected query. A marker without a bundle means the local
attempt is unresolved; a fresh explicitly authorized observation must use a
new output path. The marker is a local filesystem reservation, not a
distributed exactly-once guarantee or a durable ACP Run ledger.

Do not expose this tool to an untrusted model or remote client. It is not an
EngageGuard Permit endpoint, does not bind the local operator to a current
ACP Run/Attempt/Turn, and does not implement production egress or result
publication. The source token provides genuine Kubernetes RBAC, but
`STRUCTURALLY_LINKED` is not a source-origin attestation, policy approval,
root-cause proof or recovery verification. It does not claim that access to
both Kubernetes and Prometheus is implied by an ACP `sre.metrics.read` grant.

#### Reproducible native-source acceptance

Use a clean SRE Agent checkout at
`88f8b062210f7aa720dcbe7f367449bce7a33aeb`, build its existing
`./cmd/sre-agent` using Go 1.27.5, and supply verified official native
Linux amd64 executables. Local acceptance used:

* [controller-tools envtest v1.36.2](https://github.com/kubernetes-sigs/controller-tools/releases/tag/envtest-v1.36.2):
  archive SHA-256 `5e99f4eef3d6f9d4dd063730299f708c98da8801f2f14d8fc762cb354f30c332`,
  Kubernetes 1.36.2 and etcd 3.6.8.
* [Prometheus v3.17.0](https://github.com/prometheus/prometheus/releases/tag/v3.17.0):
  Linux amd64 archive SHA-256 `9a73a05033c76ccec9dba2285eabdd897d347186908fa79417356f915fdb9427`.

Run without Python optimization on a disposable Linux host with OpenSSL and
loopback networking, from the ACP checkout. The work directory must not exist.

```sh
python -B -m unittest discover -s experiments/agentgateway-standalone \
  -p test_sre_observation_mcp.py -v
python -B experiments/agentgateway-standalone/sre_observation_live.py \
  --work-dir /absolute/new-private-lab \
  --sre-agent-bin /absolute/sre-agent \
  --kube-apiserver /absolute/kube-apiserver \
  --etcd /absolute/etcd \
  --prometheus-bin /absolute/prometheus
```

The live test starts genuine Kubernetes API/etcd and Prometheus processes, creates
only disposable synthetic Deployment and Pod state (no kubelet or controller
execution), uses a real TokenRequest and RBAC grants, serves a synthetic metric
for actual Prometheus scraping and queries, and calls the stdio MCP tool with
the official SDK. It independently checks two observations against the
provisioned state, rejects a caller-selected query, and uses the Kubernetes
audit log to prove exactly one Deployment GET and one Pod LIST per successful
attempt. Revoking the reader RoleBinding must deny the actual API read with no
bundle; after restoring the RBAC grant, another process must refuse the reserved
output with zero API calls. A new explicit output then succeeds. The lab
directory contains disposable credentials and data, so keep it private and
remove it after collecting non-secret evidence. It is not a production
diagnostic, actual Pod execution, complete same-Run ACP/Runtime/Guard
authorization, or full business delivery.

The same-Run Golden Path uses the independent Decision evidence-source registry
for **pre-Decision** metrics evidence as a separate lane from the operator
stdio adapter above. Its genuine native Prometheus fixture scrapes actual
isolated checkout latency/counter observations, invokes the pinned SRE Agent
`verify-sli` collector and persists the signed metrics evidence under the
recovered Run's immutable source scope. The independently authenticated
source reader serves the existing Decision evidence-publication contract;
source revocation invalidates fresh Decision/Guard observations. This proves
evidence provenance and recovery, not an executed post-Decision MCP tool or
a protected-effect Permit. See the Decision local source process and the ACP
`acp-temporal-golden-path.yml` workflow for the exact pinned fixture.

The Golden Path now additionally runs the existing EngageGuard
`TestExternalLiveBoundAdmissionController`. Only its restricted publisher and
reader configuration crosses the fixture boundary. The actual OAuth-admitted
ACP subject/actor is distinct from the independently mTLS-authenticated Runtime
transport fixture; the immutable v2 release binds each read-only capability to
an explicit fixture tool tuple. The fixed Step's service is its resource
selector, with canonical empty action arguments, not caller-supplied scope.

The actual local ACP authority is opted into its existing v2/v3 read-only
review observations using `ACP_AUTHORITY_LOCAL_BOUND_REVIEW_CANDIDATE=1`;
the dedicated Guard-only listener and fresh read-role checks remain mandatory.
The bound Guard candidate uses its existing isolated PostgreSQL v20
original-identity adapter and does **not** register that migration in normal
installation. The controller requires exactly one accepted operation, original
snapshot, Runtime transport identity and outbox row across the live verified
and revoked subprocesses, with zero permits. Same-key replay must preserve the
original operation, while live revocation denies both replay and fresh
submission. This is durable admission and independent review evidence, not
authorization to execute a tool or a production identity registry.


### Explicit local SRE result model/MCP readback

This optional lane consumes an **already successful** typed payments/latency
SRE Run from the installed ACP CLI. It does not create an Agent, issue a
Permit, dispatch another provider read, switch the rule-only Decision
strategy to an LLM, or enable Runtime's default model egress. The ACP
known-read numeric fact remains authoritative. The model's output is
advisory only.

1. Prepare the exact public CPU/Gateway assets with
   `prepare_native_assets.py`; the existing SHA checks verify all binaries
   and weights before use. This runs locally, not against a paid API.
2. In your private isolated preview directory, use the existing authenticated
   `acp-devctl status-sre MANIFEST BEARER_FILE`. Copy the actual
   `run_intent_id`, `run_id`, `known_read_result.operation_id` and
   `evidence_digest` into the following private JSON envelope. Its
   `environment` map is the exact installed CLI configuration described in
   the execution-install README; the bearer and credentials are file paths,
   not values. Include all exact `ACP_DEV_*` keys enumerated by
   `sre_result_model_readback.py:ENV_KEYS`. No other environment overrides.
3. Use a new receipt path in an owner-private directory.

```json
{
  "schema": "acp.sre-result-model-readback.v1",
  "cli": "/absolute/install/bin/acp-devctl",
  "manifest": "/private/sre-manifest.json",
  "bearer_file": "/private/current-bearer",
  "environment": {
    "ACP_DEV_ACCEPT_ENABLE": "true",
    "ACP_DEV_PG_ADDRESS": "127.0.0.1:15432",
    "ACP_DEV_PG_PASSWORD_FILE": "/private/acp-password",
    "ACP_DEV_OAUTH_ISSUER": "https://127.0.0.1:8443/realms/acp-ci",
    "ACP_DEV_OAUTH_ENDPOINT": "https://127.0.0.1:8443/realms/acp-ci/protocol/openid-connect/token/introspect",
    "ACP_DEV_OAUTH_AUDIENCE": "acp-control-plane",
    "ACP_DEV_OAUTH_CLIENT_ID": "acp-control-plane",
    "ACP_DEV_OAUTH_CLIENT_SECRET_FILE": "/private/introspection-secret",
    "ACP_DEV_OAUTH_CA_FILE": "/private/issuer-ca.pem",
    "ACP_DEV_RUNTIME_ORIGIN": "https://127.0.0.1:18443",
    "ACP_DEV_RUNTIME_SPIFFE_ID": "spiffe://acp-preview.local/runtime",
    "ACP_DEV_RUNTIME_CA_FILE": "/private/runtime-ca.pem",
    "ACP_DEV_RUNTIME_CLIENT_CERT_FILE": "/private/acp.pem",
    "ACP_DEV_RUNTIME_CLIENT_KEY_FILE": "/private/acp.key"
  },
  "expected": {
    "run_intent_id": "<exact UUID>",
    "run_id": "<exact UUID>",
    "operation_id": "<exact UUID>",
    "evidence_digest": "<64 lowercase hex digits>"
  },
  "receipt": "/private/new-readback-receipt.json"
}
```

The example is a shape illustration; a complete actual `environment`
from the installed CLI is required. Keep the envelope and manifest mode 0600.
Run the existing local Gateway launcher (no elevated privileges):

```sh
"$lab/venv/bin/python" -B model_mcp_smoke.py \
  --gateway "$lab/agentgateway" --llama-server "$(cat "$lab/llama-server.path")" \
  --weights "$lab/model.gguf" --sre-readback-config /private/readback.json
```

The MCP tool is an isolated stdio child with exactly one no-argument
`read_sre_result` capability. It invokes the actual installed CLI under
current OAuth and catalog authority; neither model nor Gateway receives the
bearer, manifest, identity, or database credentials. Only a finite,
independently verified metric value is sent to the loopback CPU model.
The CLI result is independently rechecked after the advisory response.
The private receipt links the immutable Guard evidence to token count,
prompt/output digests, a diagnostic trace ID and the advisory. A reservation
is created before inference; uncertainty or a prior receipt never implies
permission to repeat the model request. This is a local readback audit, not
an enterprise billing ledger, automatic tool decision, or general MCP
write authorization.
