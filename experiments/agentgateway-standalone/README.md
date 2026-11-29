# Agentgateway standalone experiment (M1a)

This disposable experiment tests startup only. It does not join ACP, Runtime or Guard authority, expose model/tool routes, accept production credentials, or enable protected effects. Upstream candidate: [v1.7.0 release](https://github.com/agentgateway/agentgateway/releases/tag/v1.7.0); [Standalone Docker guide](https://agentgateway.dev/docs/standalone/latest/documentation/setup/install/docker/). The release tag is not an immutable image digest; verify provenance, resolve a platform-specific digest and review advisories before any broader deployment.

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

## Scope and next gates

- M1a: real startup, local UI reachability, image identity, restart, cleanup; currently unverified.
- M1b: explicit approved model and read-only MCP fixtures, separately reviewed connectivity, no unrestricted egress or privileged tools.
- M1c: tenant identity, OIDC, authorized routes, denial and revocation cases, trace and usage correlation. No production identity or permits in this experiment.

ACP remains the RunIntent authority; Runtime owns execution state and EngageGuard owns protected effects. Gateway transport success is not authorization or business completion.

Static YAML parsing and configuration assertions are not Docker Compose schema validation or deployment evidence.
