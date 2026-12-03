#!/bin/sh
# Shell contract regression only. No Docker daemon or network access.
set -eu
source_dir=$(CDPATH= cd -- "$(dirname "$0")" && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
cp "$source_dir/verify.sh" "$tmp/verify.sh"
mkdir "$tmp/bin"
cat > "$tmp/init.sh" <<'STUB'
#!/bin/sh
exit 0
STUB
cat > "$tmp/compose.sh" <<'STUB'
#!/bin/sh
set -eu
case "$1" in
    up) printf '%s\n' "${ACP_DEV_HTTP_PORT:-19090}" > "$TEST_PORT_FILE" ;;
    exec) printf '%s\n' 160016; exit "${TEST_DB_EXIT:-0}" ;;
    config|run) : ;;
    *) exit 2 ;;
esac
STUB
cat > "$tmp/bin/curl" <<'STUB'
#!/bin/sh
set -eu
for arg do url=$arg; done
port=$(cat "$TEST_PORT_FILE")
case "$url" in
    "http://127.0.0.1:$port/livez") printf '%s' ok; exit "${TEST_LIVE_EXIT:-0}" ;;
    "http://127.0.0.1:$port/readyz") printf '%s' ready; exit "${TEST_READY_EXIT:-0}" ;;
    "http://127.0.0.1:$port/api/v1/meta") printf '%s' '{"service":"agent-control-panel","api_version":"v1"}' ;;
    *) exit 7 ;;
esac
STUB
chmod +x "$tmp/init.sh" "$tmp/compose.sh" "$tmp/bin/curl"
export TEST_PORT_FILE="$tmp/port"
PATH="$tmp/bin:$PATH"; export PATH
unset ACP_DEV_HTTP_PORT TEST_DB_EXIT TEST_LIVE_EXIT TEST_READY_EXIT
sh "$tmp/verify.sh"
test "$(cat "$TEST_PORT_FILE")" = 18080
ACP_DEV_HTTP_PORT=18081 sh "$tmp/verify.sh"
test "$(cat "$TEST_PORT_FILE")" = 18081
ACP_DEV_HTTP_PORT= sh "$tmp/verify.sh"
test "$(cat "$TEST_PORT_FILE")" = 18080
expect_failure() {
    if "$@" > "$tmp/result" 2>&1; then
        printf '%s\n' 'expected smoke verification to fail' >&2
        exit 1
    fi
    if grep -q ACP_COMPOSE_SMOKE_PASS "$tmp/result"; then
        printf '%s\n' 'failure printed a success marker' >&2
        exit 1
    fi
}
expect_failure env TEST_DB_EXIT=1 sh "$tmp/verify.sh"
expect_failure env TEST_LIVE_EXIT=18 sh "$tmp/verify.sh"
expect_failure env TEST_READY_EXIT=18 sh "$tmp/verify.sh"
printf '%s\n' ACP_COMPOSE_PORT_CONTRACT_PASS
