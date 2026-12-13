#!/bin/sh
# Offline wrapper contract: no Docker daemon, network, or real secrets.
set -eu
source_dir=$(CDPATH= cd -- "$(dirname "$0")" && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
cp "$source_dir/compose.sh" "$tmp/compose.sh"
mkdir "$tmp/bin" "$tmp/.secrets"
printf '%s\n' acp-dev-0123456789abcdef > "$tmp/.secrets/project-name"
printf '%s\n' 'COMPOSE_FILE=other.yaml' 'ACP_DEV_HTTP_PORT=19999' > "$tmp/.env"
cat > "$tmp/init.sh" <<'STUB'
#!/bin/sh
exit 0
STUB
cat > "$tmp/bin/docker" <<'STUB'
#!/bin/sh
set -eu
test -z "${DOCKER_HOST+x}${DOCKER_CONTEXT+x}"
test -z "${COMPOSE_FILE+x}${COMPOSE_ENV_FILES+x}${COMPOSE_PROFILES+x}${COMPOSE_PROJECT_NAME+x}"
test "${ACP_DEV_PROJECT_NAME:-}" = acp-dev-0123456789abcdef
test "${ACP_DEV_HTTP_PORT:-}" = 18081
test "$#" -eq 13
test "$1" = --host && test "$2" = unix:///tmp/acp-fixture.sock && test "$3" = compose
shift 3
test "$1" = -p && test "$2" = acp-dev-0123456789abcdef
shift 2
test "$1" = --file && test "$2" = "$PWD/compose.yaml"
shift 2
test "$1" = --project-directory && test "$2" = "$PWD"
shift 2
test "$1" = --env-file && test "$2" = /dev/null
shift 2
test "$1" = config && test "$2" = --quiet
STUB
chmod +x "$tmp/init.sh" "$tmp/bin/docker"
PATH="$tmp/bin:$PATH"; export PATH
export DOCKER_HOST=unix:///tmp/acp-fixture.sock
unset DOCKER_CONTEXT
export COMPOSE_FILE=other.yaml COMPOSE_ENV_FILES=other.env COMPOSE_PROFILES=other COMPOSE_PROJECT_NAME=other ACP_DEV_HTTP_PORT=18081
sh "$tmp/compose.sh" config --quiet
printf '%s\n' ACP_COMPOSE_SCOPE_CONTRACT_PASS
