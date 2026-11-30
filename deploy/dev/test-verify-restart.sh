#!/bin/sh
# Offline shell contract regression. No Docker daemon or network access.
set -eu
source_dir=$(CDPATH= cd -- "$(dirname "$0")" && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
cp "$source_dir/verify-restart.sh" "$tmp/verify-restart.sh"
mkdir "$tmp/bin"
cat > "$tmp/compose.sh" <<'STUB'
#!/bin/sh
set -eu
case "$1" in
    exec)
        if [ -f "$TEST_STATE/restarted" ]; then
            printf '%s\n' "${TEST_AFTER:-2|2|0123456789abcdef0123456789abcdef}"
        else
            printf '%s\n' "${TEST_BEFORE:-2|2|0123456789abcdef0123456789abcdef}"
        fi
        ;;
    down)
        test "$#" = 1
        printf '%s\n' down >> "$TEST_STATE/events"
        ;;
    up)
        test "$*" = 'up --wait --wait-timeout 120'
        test -f "$TEST_STATE/events"
        printf '%s\n' up >> "$TEST_STATE/events"
        touch "$TEST_STATE/restarted"
        printf '%s\n' "${ACP_DEV_HTTP_PORT:-19090}" > "$TEST_STATE/port"
        ;;
    *) exit 2 ;;
esac
STUB
cat > "$tmp/bin/curl" <<'STUB'
#!/bin/sh
set -eu
for arg do url=$arg; done
port=$(cat "$TEST_STATE/port")
test "$url" = "http://127.0.0.1:$port/readyz"
printf '%s' "${TEST_READY:-ready}"
exit "${TEST_READY_EXIT:-0}"
STUB
chmod +x "$tmp/compose.sh" "$tmp/bin/curl"
PATH="$tmp/bin:$PATH"; export PATH
export TEST_STATE="$tmp/state"
reset() {
    rm -rf "$TEST_STATE"
    mkdir "$TEST_STATE"
}
expect_failure() {
    if "$@" > "$tmp/result" 2>&1; then
        printf '%s\n' 'expected verification to fail' >&2
        exit 1
    fi
    if grep -q ACP_COMPOSE_PERSISTENCE_PASS "$tmp/result"; then
        printf '%s\n' 'failure printed a success marker' >&2
        exit 1
    fi
}
unset ACP_DEV_HTTP_PORT TEST_BEFORE TEST_AFTER TEST_READY TEST_READY_EXIT
reset
sh "$tmp/verify-restart.sh" | grep -Fx ACP_COMPOSE_PERSISTENCE_PASS
test "$(cat "$TEST_STATE/port")" = 18080
test "$(cat "$TEST_STATE/events")" = "$(printf 'down\nup')"
reset
ACP_DEV_HTTP_PORT=18081 sh "$tmp/verify-restart.sh" | grep -Fx ACP_COMPOSE_PERSISTENCE_PASS
test "$(cat "$TEST_STATE/port")" = 18081
reset
ACP_DEV_HTTP_PORT= sh "$tmp/verify-restart.sh" | grep -Fx ACP_COMPOSE_PERSISTENCE_PASS
test "$(cat "$TEST_STATE/port")" = 18080
reset
expect_failure env 'TEST_BEFORE=0||' sh "$tmp/verify-restart.sh"
test ! -e "$TEST_STATE/events"
reset
expect_failure env 'TEST_BEFORE=2' sh "$tmp/verify-restart.sh"
test ! -e "$TEST_STATE/events"
reset
expect_failure env 'TEST_AFTER=2|2|changed' sh "$tmp/verify-restart.sh"
reset
expect_failure env TEST_READY=not-ready sh "$tmp/verify-restart.sh"
reset
multiline=$(printf '%s\n%s' '2|2|0123456789abcdef0123456789abcdef' 'unexpected row')
expect_failure env TEST_BEFORE="$multiline" TEST_AFTER="$multiline" sh "$tmp/verify-restart.sh"
test ! -e "$TEST_STATE/events"
reset
expect_failure env TEST_READY=ready TEST_READY_EXIT=18 sh "$tmp/verify-restart.sh"
printf '%s\n' ACP_COMPOSE_RESTART_CONTRACT_PASS
