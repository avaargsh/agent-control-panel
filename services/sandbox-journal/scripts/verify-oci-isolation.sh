#!/usr/bin/env bash
# Actual OCI/cgroup-v2 smoke on a trusted disposable Docker target.
# Fixed synthetic workloads only; never grant a provider or execution Permit.
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
if ! command -v docker >/dev/null || ! docker info >/dev/null 2>&1; then
  echo "OCI_TARGET_HOLD: Docker engine unavailable" >&2
  exit 2
fi
if [[ -n "${DOCKER_HOST:-}" && "$DOCKER_HOST" != unix://* ]] ||
   [[ "$(docker context inspect "$(docker context show)" --format '{{.Endpoints.docker.Host}}')" != unix://* ]]; then
  echo "OCI_TARGET_HOLD: local Unix Docker endpoint required" >&2
  exit 2
fi
if [[ "$(docker info --format '{{.OSType}}/{{.CgroupVersion}}')" != linux/2 ]]; then
  echo "OCI_TARGET_HOLD: Linux cgroup v2 Docker target required" >&2
  exit 2
fi
temp="$(mktemp -d)"
suffix="$(basename "$temp" | tr '[:upper:]' '[:lower:]' | tr -cd 'a-z0-9')"
image="acp-sandbox-oci-canary:${suffix}"
primary="acp-sandbox-oci-probe-${suffix}"
memory="acp-sandbox-oci-memory-${suffix}"
negative="acp-sandbox-oci-negative-${suffix}"
cleanup() {
  local rc=$?
  trap - EXIT
  # The unique names originate from our private mktemp directory.
  for container in "$primary" "$memory" "$negative"; do
    if docker container inspect "$container" >/dev/null 2>&1; then
      docker rm -f "$container" >/dev/null || rc=4
    fi
  done
  if docker image inspect "$image" >/dev/null 2>&1; then
    docker image rm "$image" >/dev/null || rc=4
  fi
  rm -rf -- "$temp"
  exit "$rc"
}
trap cleanup EXIT
mkdir -p "$temp/build" "$temp/input" "$temp/owner-private"
chmod 0755 "$temp/input"
printf '%s\n' 'readonly-test-input' > "$temp/input/fixture"
chmod 0444 "$temp/input/fixture"
printf '%s\n' 'synthetic-private-data' > "$temp/owner-private/fixture"
chmod 0700 "$temp/owner-private"
cd "$root"
CGO_ENABLED=0 GOOS=linux go build -trimpath -buildvcs=false -o "$temp/build/probe" ./scripts/oci-canary
cat > "$temp/build/Dockerfile" <<'DOCKERFILE'
FROM scratch
COPY probe /probe
USER 65532:65532
ENTRYPOINT ["/probe"]
DOCKERFILE
docker build --network=none -t "$image" "$temp/build" >&2
flags=(--pull=never --user=65532:65532 --read-only --network=none
  --cgroupns=private --cap-drop=ALL --security-opt=no-new-privileges:true
  --memory=64m --memory-swap=64m --pids-limit=48
  --tmpfs /workspace:rw,nosuid,nodev,noexec,size=4m,uid=65532,gid=65532,mode=0700
  --mount "type=bind,src=$temp/input,dst=/input,readonly"
  -e GOMAXPROCS=1 -e GOGC=off
  -e "CANARY_HOST_UID=$(id -u)" -e "CANARY_PRIVATE_PATH=$temp/owner-private/fixture")
# timeout is a failure, never a fallback to a less restrictive target.
timeout 30s docker run --name "$primary" "${flags[@]}" --cpus=0.25 "$image" cpu-pids | tee "$temp/primary.log"
for marker in OCI_KERNEL_PROFILE_PASS OCI_FILESYSTEM_WRITE_DENIED_PASS OCI_CPU_THROTTLE_PASS OCI_PID_LIMIT_PASS; do
  grep -Fxq "$marker" "$temp/primary.log"
done
set +e
timeout 30s docker run --name "$memory" "${flags[@]}" --cpus=0.25 "$image" memory > "$temp/memory.log" 2>&1
code=$?
set -e
cat "$temp/memory.log"
test "$code" = 137
grep -Fxq OCI_KERNEL_PROFILE_PASS "$temp/memory.log"
grep -Fxq OCI_MEMORY_PRESSURE_BEGIN "$temp/memory.log"
test "$(docker inspect --format '{{.State.OOMKilled}}|{{.State.ExitCode}}' "$memory")" = 'true|137'
test "$(cat "$temp/input/fixture")" = readonly-test-input
test "$(cat "$temp/owner-private/fixture")" = synthetic-private-data
echo "OCI_MEMORY_OOM_PASS"
# Negative control: a wrong CPU quota must be denied before pressure starts.
set +e
timeout 15s docker run --name "$negative" "${flags[@]}" --cpus=0.5 "$image" cpu-pids > "$temp/negative.log" 2>&1
negative_code=$?
set -e
test "$negative_code" = 1
grep -Fxq 'OCI_CANARY_HOLD: CPU quota' "$temp/negative.log"
if grep -q '_PASS' "$temp/negative.log"; then
  echo 'OCI_CANARY_HOLD: invalid profile emitted success' >&2
  exit 1
fi
echo 'OCI_WRONG_PROFILE_DENIED'
echo "SANDBOX_OCI_KERNEL_PASS: bounded actual cgroup CPU/PID/memory enforcement"
python3 -I -B "$root/scripts/test-verify-oci-lifecycle.py"
python3 -I -B "$root/scripts/verify-oci-lifecycle.py" "$image" "$temp" -- "${flags[@]}"
