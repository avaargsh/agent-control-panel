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
    exec) printf '%s\n' 160016 ;;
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
    "http://127.0.0.1:$port/livez") printf '%s' ok ;;
    "http://127.0.0.1:$port/readyz") printf '%s' ready ;;
    "http://127.0.0.1:$port/api/v1/meta") printf '%s' '{"service":"agent-control-panel","api_version":"v1"}' ;;
    *) exit 7 ;;
esac
STUB
chmod +x "$tmp/init.sh" "$tmp/compose.sh" "$tmp/bin/curl"
export TEST_PORT_FILE="$tmp/port"
PATH="$tmp/bin:$PATH"; export PATH
unset ACP_DEV_HTTP_PORT
sh "$tmp/verify.sh"
test "$(cat "$TEST_PORT_FILE")" = 18080
ACP_DEV_HTTP_PORT=18081 sh "$tmp/verify.sh"
test "$(cat "$TEST_PORT_FILE")" = 18081
ACP_DEV_HTTP_PORT= sh "$tmp/verify.sh"
test "$(cat "$TEST_PORT_FILE")" = 18080
printf '%s\n' ACP_COMPOSE_PORT_CONTRACT_PASS
