#!/bin/sh
# Restart the current disposable development stack without removing its volume.
set -eu
cd "$(dirname "$0")"
export ACP_DEV_HTTP_PORT="${ACP_DEV_HTTP_PORT:-18080}"
ledger() {
    ./compose.sh exec -T db psql -XAt -v ON_ERROR_STOP=1 -U acp_dev -d acp_dev \
        -c "SELECT count(*), max(version), md5(string_agg(checksum || applied_at::text, ',' ORDER BY version)) FROM schema_migrations;"
}
before=$(ledger)
if [ "$(printf '%s\n' "$before" | wc -l)" -ne 1 ] ||
    ! printf '%s\n' "$before" | LC_ALL=C grep -Eq '^[1-9][0-9]*\|[1-9][0-9]*\|[0-9a-f]{32}$'; then
    printf '%s\n' 'invalid or empty development migration ledger' >&2
    exit 1
fi
./compose.sh down
./compose.sh up --wait --wait-timeout 120
after=$(ledger)
test "$after" = "$before"
ready=$(curl --noproxy '*' -fsS --max-time 5 "http://127.0.0.1:$ACP_DEV_HTTP_PORT/readyz")
test "$ready" = ready
printf '%s\n' ACP_COMPOSE_PERSISTENCE_PASS
