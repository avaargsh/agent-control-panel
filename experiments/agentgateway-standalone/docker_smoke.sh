#!/usr/bin/env bash
# Run this only on a disposable local Docker host.
set -euo pipefail
source_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
[[ $(id -u) != 0 ]] || { echo 'Run as a non-root operator.' >&2; exit 1; }
[[ -z ${DOCKER_HOST-} && -z ${DOCKER_CONTEXT-} ]]
endpoint=$(docker context inspect --format '{{.Endpoints.docker.Host}}')
[[ $endpoint == unix://* ]] || { echo 'Require a local Unix Docker context.' >&2; exit 1; }
docker info --format 'Docker server {{.ServerVersion}}'

work=$(mktemp -d)
project="acp-agw-${work##*.}"
project=${project,,}
compose=(docker compose -p "$project" -f "$work/compose.yaml")
cleanup() {
    code=$?
    trap - EXIT
    if (( code != 0 )); then "${compose[@]}" logs --no-color --tail 50 >&2 || true; fi
    if ! "${compose[@]}" down --timeout 10; then code=1; fi
    rm -f -- "$work/state/config.yaml" "$work/compose.yaml" "$work/response" "$work/container.json" "$work/network.json"
    # No recursive deletion or volume pruning; retain unrecognized runtime files.
    if ! rmdir -- "$work/state" "$work" 2>/dev/null; then
        printf 'Preserved disposable state at %s\n' "$work"
    fi
    exit "$code"
}
trap cleanup EXIT
cp -- "$source_dir/compose.yaml" "$work/compose.yaml"
mkdir -m 700 "$work/state"
install -m 600 -- "$source_dir/startup.yaml" "$work/state/config.yaml"
# Avoid the image attempting to generate a key into the read-only mount.
python3 - "$work/state/config.yaml" <<'PYKEY'
import pathlib
import secrets
import sys

config = pathlib.Path(sys.argv[1])
key = secrets.token_hex(32)
config.write_text(config.read_text().replace("config:\n", f"config:\n  session:\n    key: {key}\n", 1))
PYKEY
export AGW_UID=$(id -u) AGW_GID=$(id -g)
before=$(sha256sum "$work/state/config.yaml")
"${compose[@]}" config --quiet
"${compose[@]}" up -d --pull always
id=$("${compose[@]}" ps -q agentgateway)
discover_ip() {
    docker inspect --format '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$id"
}
binding=$(discover_ip)
[[ $binding =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo 'Internal IPv4 address missing' >&2; exit 1; }

check_listener() {
    for _ in {1..30}; do
        local status
        status=$(curl --noproxy '*' --silent --max-time 2 -o "$work/response" -w '%{http_code}' \
            "http://$binding:4000/_acp_startup_probe") || true
        if [[ $status == 404 ]] && grep -Fxq 'route not found' "$work/response"; then
            return 0
        fi
        sleep 1
    done
    echo "Expected a running, route-free data listener at $binding:4000" >&2
    return 1
}
check_listener

docker inspect "$id" > "$work/container.json"
docker network inspect "${project}_isolated" > "$work/network.json"
python3 - "$work" <<'PY'
import json
import os
import pathlib
import sys

root = pathlib.Path(sys.argv[1])
container = json.loads((root / "container.json").read_text())[0]
network = json.loads((root / "network.json").read_text())[0]
config = container["Config"]
host = container["HostConfig"]
actual_networks = container["NetworkSettings"]["Networks"]
ports = container["NetworkSettings"]["Ports"] or {}
assert container["State"]["Running"] and not host["Privileged"]
assert config["User"] == f"{os.environ['AGW_UID']}:{os.environ['AGW_GID']}"
assert "@sha256:" in config["Image"]
assert "ALL" in host["CapDrop"] and "no-new-privileges:true" in host["SecurityOpt"]
assert network["Internal"] is True and set(actual_networks) == {network["Name"]}
assert not host.get("PortBindings") and not any(ports.values()), "unexpected host port publication"
mounts = container["Mounts"]
assert len(mounts) == 1 and mounts[0]["Destination"] == "/config"
assert mounts[0]["Type"] == "bind" and not mounts[0]["RW"]
assert pathlib.Path(mounts[0]["Source"]) == (root / "state").resolve()
print("Docker reports no published ports, one internal network, non-root user, dropped caps, and no-new-privileges.")
PY

"${compose[@]}" restart agentgateway
binding=$(discover_ip)
[[ $binding =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo 'Internal IPv4 address missing after restart' >&2; exit 1; }
check_listener
[[ $(sha256sum "$work/state/config.yaml") == "$before" ]]
"${compose[@]}" down --timeout 10
remaining_containers=$(docker ps -aq --filter "label=com.docker.compose.project=$project")
remaining_networks=$(docker network ls -q --filter "label=com.docker.compose.project=$project")
[[ -z $remaining_containers && -z $remaining_networks ]]
echo 'PASS: startup, listener, Docker isolation settings, restart, config persistence, and project cleanup.'
