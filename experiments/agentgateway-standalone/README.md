# Agentgateway standalone experiment (M1a)

The Compose experiment is startup-only: it adds no model or tool route, accepts no production credentials, and enables no protected effect. The separate native-process smoke below verifies a local model and read-only MCP through a single loopback Gateway. Upstream candidate: [v1.7.0 release](https://github.com/agentgateway/agentgateway/releases/tag/v1.7.0); [Standalone Docker guide](https://agentgateway.dev/docs/standalone/latest/documentation/setup/install/docker/). Compose pins the registry OCI index digest for Linux amd64 and arm64. Verify provenance and review advisories before broader deployment; a matching digest is not a signature or a runtime isolation check.

## Run on an authorized local development host

Requires Docker Engine and Compose v2, a local Unix Docker context, a non-root operator, and access to the upstream registry to obtain the image. Do not run against a remote Docker daemon. Use a fresh checkout and unique Compose project name. The following commands are proposed for runtime acceptance, not reported as executed.

```sh
cd experiments/agentgateway-standalone
test "$(id -u)" -ne 0
export AGW_UID="$(id -u)" AGW_GID="$(id -g)"
export COMPOSE_PROJECT_NAME=acp-agw-local-poc
mkdir -m 700 state
docker compose config --quiet
docker compose up -d
docker compose ps
docker compose logs --tail=50 agentgateway
curl --fail --show-error --silent --max-time 10 -o /dev/null http://127.0.0.1:4000/ui
```

Use an unused local port via AGW_PORT if needed and update the URL. Confirm actual listener bindings, container user, internal network, generated config with no model/tool routes, and lack of access from outside the intended development host. Confirm SQLite/config persistence across restart and check that logs contain no credentials. Loopback binding is not enterprise authentication. Docker's actual network behavior, upstream generated defaults and compatibility with dropped capabilities must be verified before declaring PASS.

Stop only the disposable Compose project with `docker compose down`. Retain the state directory for inspection; remove it separately only after confirming it belongs to this experiment. Do not reuse it across tenants.

## Native model and read-only MCP smoke

Use Python 3.12+ with `mcp==1.29.0`, `uvicorn==0.52.1` and `httpx==0.28.1` in a dedicated virtual environment. Supply absolute paths to trusted local binaries and GGUF weights; this script does not download assets or use API keys:

```sh
python model_mcp_smoke.py --gateway /path/to/agentgateway \
  --llama-server /path/to/llama-server --weights /path/to/model.gguf
```

Verified locally with [agentgateway v1.7.0](https://github.com/agentgateway/agentgateway/releases/tag/v1.7.0), [llama.cpp b12843](https://github.com/ggml-org/llama.cpp/releases/tag/b12843) and [SmolLM2-135M-Instruct Q4_K_M](https://huggingface.co/unsloth/SmolLM2-135M-Instruct-GGUF/tree/9e6855bc4be717fca1ef21360a1db4b29d5c559a) (GGUF SHA-256 `ed5fa30c487b282ec156c29062f1222e5c20875a944ac98289dbd242e947f747`). Uses synthetic prompts, CPU-only inference, loopback listeners and a disposable config directory. Checks a generated completion, SSE content and termination, and exactly one read-only synthetic MCP call via the same Gateway. Model requests do not invoke MCP automatically. This is transport evidence, not model quality, enterprise authentication, Guard authorization, Docker isolation or production readiness.

## Scope and next gates

- M1a: real startup, local UI reachability, image identity, restart, cleanup; currently unverified.
- M1b: native loopback model plus synthetic read-only MCP passed; container networking and production service integration are separate gates.
- M1c: tenant identity, OIDC, authorized routes, denial and revocation cases, trace and usage correlation. No production identity or permits in this experiment.

ACP remains the RunIntent authority; Runtime owns execution state and EngageGuard owns protected effects. Gateway transport success is not authorization or business completion.

Static YAML parsing and configuration assertions are not Docker Compose schema validation or deployment evidence.
