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
credential_negative="acp-sandbox-oci-credential-negative-${suffix}"
network_probe="acp-sandbox-oci-network-${suffix}"
memory_observer=""
cleanup() {
  local rc=$?
  trap - EXIT
  if [[ -n "$memory_observer" ]]; then
    kill "$memory_observer" 2>/dev/null || true
    wait "$memory_observer" 2>/dev/null || true
  fi
  # The unique names originate from our private mktemp directory.
  for container in "$primary" "$memory" "$negative" "$credential_negative" "$network_probe"; do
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
python3 -I -B "$root/scripts/test-verify-oci-memory.py"
python3 -I -B "$root/scripts/test-observe-oci-memory-cgroup.py"
CGO_ENABLED=0 GOOS=linux go build -trimpath -buildvcs=false -o "$temp/build/probe" ./scripts/oci-canary
# The scratch image runs as UID 65532 even when the builder uses umask 077.
chmod 0555 "$temp/build/probe"
cat > "$temp/build/Dockerfile" <<'DOCKERFILE'
FROM scratch
COPY probe /probe
USER 65532:65532
ENTRYPOINT ["/probe"]
DOCKERFILE
docker build --network=none -t "$image" "$temp/build" >&2
# Unique synthetic owner-only value, never a real credential. Do not trace it.
set +x
export ACP_OCI_SYNTHETIC_OWNER_TOKEN="acp-oci-synthetic-${suffix}"
scan_fixture_log() {
  local scan_rc=0
  grep -Fq -e "$ACP_OCI_SYNTHETIC_OWNER_TOKEN" -- "$1" || scan_rc=$?
  if [[ "$scan_rc" != 1 ]]; then
    echo 'OCI_CREDENTIAL_HOLD: synthetic value present or log unreadable' >&2
    return 1
  fi
}
flags=(--pull=never --user=65532:65532 --read-only --network=none
  --cgroupns=private --cap-drop=ALL --security-opt=no-new-privileges:true
  --memory=64m --memory-swap=64m --pids-limit=48
  --tmpfs /workspace:rw,nosuid,nodev,noexec,size=4m,uid=65532,gid=65532,mode=0700
  --mount "type=bind,src=$temp/input,dst=/input,readonly"
  -e GOMAXPROCS=1 -e GOGC=off
  -e "CANARY_HOST_UID=$(id -u)" -e "CANARY_PRIVATE_PATH=$temp/owner-private/fixture")
# timeout is a failure, never a fallback to a less restrictive target.
primary_code=0
timeout 30s docker run --name "$primary" "${flags[@]}" --cpus=0.25 "$image" cpu-pids > "$temp/primary.log" 2>&1 || primary_code=$?
scan_fixture_log "$temp/primary.log"
cat "$temp/primary.log"
test "$primary_code" = 0
for marker in OCI_KERNEL_PROFILE_PASS OCI_FILESYSTEM_WRITE_DENIED_PASS OCI_SYNTHETIC_CREDENTIAL_ISOLATION_PASS OCI_CPU_THROTTLE_PASS OCI_PID_LIMIT_PASS; do
  grep -Fxq "$marker" "$temp/primary.log"
done
memory_since="$(date +%s)"
# Independent host observation, not an alternate acceptance signal. Run the
# existing Docker probe and verifier unchanged; do not wait before its verdict.
timeout 40s python3 -I -B "$root/scripts/observe-oci-memory-cgroup.py" "$memory" > "$temp/memory-cgroup.log" 2>/dev/null &
memory_observer=$!
set +e
timeout 30s docker run --name "$memory" "${flags[@]}" --cpus=0.25 "$image" memory > "$temp/memory.log" 2>&1
code=$?
set -e
scan_fixture_log "$temp/memory.log"
memory_verdict=0
python3 -I -B "$root/scripts/verify-oci-memory.py" "$temp" "$memory" "$code" "$memory_since" || memory_verdict=$?
observer_rc=0
wait "$memory_observer" || observer_rc=$?
memory_observer=""
if [[ "$observer_rc" == 0 && "$(wc -l < "$temp/memory-cgroup.log")" == 1 ]] &&
   grep -Ex 'OCI_MEMORY_CGROUP (unavailable|samples=[0-9]{1,4} first_max=[0-9]{1,19} last_max=[0-9]{1,19} first_oom=[0-9]{1,19} last_oom=[0-9]{1,19} first_oom_kill=[0-9]{1,19} last_oom_kill=[0-9]{1,19}) history_may_be_incomplete=1' "$temp/memory-cgroup.log"; then
  :
else
  echo 'OCI_MEMORY_CGROUP unavailable history_may_be_incomplete=1'
fi
# Kernel records are queried only after the original verifier has failed.
# The exact-ID window is bounded and does not require or request privilege.
if [[ "$memory_verdict" != 0 ]]; then
  python3 -I -B "$root/scripts/observe-oci-memory-cgroup.py" --kernel "$memory" "$memory_since" > "$temp/memory-kernel.log" 2>/dev/null || true
  if ! grep -Ex 'OCI_MEMORY_KERNEL (unavailable_or_no_match|leaf_memcg=[0-9]{1,2} ancestor_memcg=[0-9]{1,2} global_oom=[0-9]{1,2} unclassified=[0-9]{1,2}) history_may_be_incomplete=1' "$temp/memory-kernel.log"; then
    echo 'OCI_MEMORY_KERNEL unavailable_or_no_match history_may_be_incomplete=1'
  fi
fi
# A kernel sample can explain daemon disagreement but can never excuse it.
test "$memory_verdict" = 0
cat "$temp/memory.log"
echo "OCI_MEMORY_OOM_PASS"
# Negative control: a wrong CPU quota must be denied before pressure starts.
set +e
timeout 15s docker run --name "$negative" "${flags[@]}" --cpus=0.5 "$image" cpu-pids > "$temp/negative.log" 2>&1
negative_code=$?
set -e
scan_fixture_log "$temp/negative.log"
test "$negative_code" = 1
grep -Fxq 'OCI_CANARY_HOLD: CPU quota' "$temp/negative.log"
if grep -q '_PASS' "$temp/negative.log"; then
  echo 'OCI_CANARY_HOLD: invalid profile emitted success' >&2
  exit 1
fi
echo 'OCI_WRONG_PROFILE_DENIED'
# Explicitly inject only the synthetic name into a disposable negative control.
credential_code=0
timeout 15s docker run --name "$credential_negative" "${flags[@]}" --cpus=0.25 \
  -e ACP_OCI_SYNTHETIC_OWNER_TOKEN "$image" cpu-pids > "$temp/credential-negative.log" 2>&1 || credential_code=$?
scan_fixture_log "$temp/credential-negative.log"
test "$credential_code" = 1
grep -Fxq 'OCI_CANARY_HOLD: synthetic owner environment inherited' "$temp/credential-negative.log"
if grep -q '_PASS' "$temp/credential-negative.log"; then
  echo 'OCI_CREDENTIAL_HOLD: negative control emitted success' >&2
  exit 1
fi
echo 'OCI_SYNTHETIC_CREDENTIAL_NEGATIVE_DENIED'
python3 -I -B "$root/scripts/test-verify-oci-loopback.py"
network_code=0
python3 -I -B "$root/scripts/verify-oci-loopback.py" "$image" "$network_probe" -- "${flags[@]}" > "$temp/network.log" 2>&1 || network_code=$?
scan_fixture_log "$temp/network.log"
cat "$temp/network.log"
test "$network_code" = 0
grep -Fxq OCI_LOOPBACK_CONNECTION_REFUSED_PASS "$temp/network.log"
grep -Fxq OCI_HOST_LOOPBACK_LISTENER_PASS "$temp/network.log"
echo "SANDBOX_OCI_KERNEL_PASS: bounded actual cgroup CPU/PID/memory enforcement"
python3 -I -B "$root/scripts/test-verify-oci-lifecycle.py"
lifecycle_code=0
python3 -I -B "$root/scripts/verify-oci-lifecycle.py" "$image" "$temp" -- "${flags[@]}" > "$temp/lifecycle.log" 2>&1 || lifecycle_code=$?
scan_fixture_log "$temp/lifecycle.log"
cat "$temp/lifecycle.log"
test "$lifecycle_code" = 0
