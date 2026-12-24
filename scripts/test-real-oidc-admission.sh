#!/usr/bin/env bash
set -euo pipefail

mode="${1:-oidc}"
case "$mode" in
  oidc|golden-path|native-preview|local-acceptance|local-reference-sre) ;;
  *) echo "expected oidc, golden-path, native-preview, local-acceptance or local-reference-sre"; exit 1 ;;
esac

# Disposable issuer and credentials only. Never point this script at an
# existing issuer, cluster, production realm or externally exposed port.
if [[ "$mode" != native-preview && "$mode" != local-acceptance && "$mode" != local-reference-sre ]]; then
  : "${PGTEST_DSN:?disposable PostgreSQL DSN required}"
fi
root="$(mktemp -d)"
name="acp-oidc-$RANDOM-$$"
cleanup() {
  docker rm -f "$name" >/dev/null 2>&1 || true
  rm -rf -- "$root"
}
trap cleanup EXIT
mkdir -p "$root/realm" "$root/tls"
chmod 755 "$root" "$root/realm" "$root/tls"

openssl req -x509 -newkey rsa:2048 -nodes -days 1 \
  -subj '/CN=ACP disposable issuer CA' \
  -addext 'basicConstraints=critical,CA:TRUE' \
  -addext 'keyUsage=critical,keyCertSign,cRLSign' \
  -keyout "$root/ca.key" -out "$root/ca.crt" >/dev/null 2>&1
openssl req -new -newkey rsa:2048 -nodes -subj '/CN=localhost' \
  -keyout "$root/tls/server.key" -out "$root/server.csr" >/dev/null 2>&1
cat > "$root/server.ext" <<'EOF'
basicConstraints=critical,CA:FALSE
subjectAltName=DNS:localhost,IP:127.0.0.1
extendedKeyUsage=serverAuth
keyUsage=critical,digitalSignature,keyEncipherment
EOF
openssl x509 -req -in "$root/server.csr" -CA "$root/ca.crt" \
  -CAkey "$root/ca.key" -CAcreateserial -days 1 \
  -extfile "$root/server.ext" -out "$root/tls/server.crt" >/dev/null 2>&1

export ACP_REAL_IDP_SECRET="$(openssl rand -hex 32)"
export ACP_REAL_RUNNER_SECRET="$(openssl rand -hex 32)"
if [[ "${ACP_LIVE_FORMAL_REVIEWER_GRANT:-0}" == 1 ]]; then export ACP_REAL_REVIEWER_ISSUER_SECRET="$(openssl rand -hex 32)"; fi
# Scope activation is request-specific; old admission-only fixtures cannot
# accidentally acquire the separate local acceptance permission.
export ACP_REAL_DISPATCH_FIXTURE=0
export ACP_REAL_START_FIXTURE=0
issuer_host=https://localhost:8443
if [[ "$mode" == local-acceptance || "$mode" == local-reference-sre ]]; then
  ACP_REAL_DISPATCH_FIXTURE=1
  issuer_host=https://127.0.0.1:8443
fi
if [[ "$mode" == local-reference-sre ]]; then ACP_REAL_START_FIXTURE=1; fi
if [[ "$mode" == golden-path && -n "${ACP_INSTALLED_DEVCTL:-}" ]]; then
  ACP_REAL_DISPATCH_FIXTURE=1
  ACP_REAL_START_FIXTURE=1
  issuer_host=https://127.0.0.1:8443
fi
if [[ "${GITHUB_ACTIONS:-}" == true ]]; then
  echo "::add-mask::$ACP_REAL_IDP_SECRET"
  echo "::add-mask::$ACP_REAL_RUNNER_SECRET"
  if [[ -n "${ACP_REAL_REVIEWER_ISSUER_SECRET:-}" ]]; then echo "::add-mask::$ACP_REAL_REVIEWER_ISSUER_SECRET"; fi
fi

python3 - "$root/realm/acp-ci-realm.json" <<'PY'
import json
import os
import sys

def scope(name, include=True, mappers=None):
    return {
        "name": name, "protocol": "openid-connect",
        "attributes": {"include.in.token.scope": str(include).lower(),
                       "display.on.consent.screen": "false"},
        "protocolMappers": mappers or [],
    }

def client(client_id, secret, service_account=False):
    return {
        "clientId": client_id, "secret": secret, "enabled": True,
        "protocol": "openid-connect", "publicClient": False,
        "clientAuthenticatorType": "client-secret", "standardFlowEnabled": False,
        "directAccessGrantsEnabled": False, "serviceAccountsEnabled": service_account,
        "defaultClientScopes": ["acp-ci-observe", "acp-ci-audience"] if service_account else [],
        "optionalClientScopes": (["acp:run-intent:create"] +
                                 (["acp:run-intent:dispatch"] if os.environ["ACP_REAL_DISPATCH_FIXTURE"] == "1" else []) +
                                 (["acp:run-intent:start"] if os.environ["ACP_REAL_START_FIXTURE"] == "1" else []))
                                if service_account else [],
    }

realm = {
    "realm": "acp-ci", "enabled": True, "sslRequired": "all",
    "accessTokenLifespan": 30,
    "clientScopes": [
        scope("acp-ci-observe"),
        scope("acp:run-intent:create"),
        *([scope("acp:run-intent:dispatch")] if os.environ["ACP_REAL_DISPATCH_FIXTURE"] == "1" else []),
        *([scope("acp:run-intent:start")] if os.environ["ACP_REAL_START_FIXTURE"] == "1" else []),
        scope("acp-ci-audience", False, [{
            "name": "ACP audience", "protocol": "openid-connect",
            "protocolMapper": "oidc-audience-mapper",
            "config": {"included.client.audience": "acp-control-plane",
                       "access.token.claim": "true", "id.token.claim": "false",
                       "introspection.token.claim": "true"}
        }]),
    ],
    "clients": [
        client("acp-control-plane", os.environ["ACP_REAL_IDP_SECRET"]),
        client("acp-ci-runner", os.environ["ACP_REAL_RUNNER_SECRET"], True),
    ],
}
# Separate issuer account: no reviewer-management scope is added to the
# ordinary Runtime admission client, even in this disposable isolated realm.
if os.environ.get("ACP_LIVE_FORMAL_REVIEWER_GRANT") == "1":
    realm["clientScopes"].append(scope("acp:reviewer-grant:manage"))
    reviewer = client("acp-ci-reviewer-issuer", os.environ["ACP_REAL_REVIEWER_ISSUER_SECRET"], True)
    reviewer["optionalClientScopes"] = ["acp:reviewer-grant:manage"]
    realm["clients"].append(reviewer)
with open(sys.argv[1], "w") as f:
    json.dump(realm, f)
PY

# The container runs as a different UID. These are disposable job-only
# files; the CA key is never mounted into the issuer container.
chmod 644 "$root/realm/acp-ci-realm.json" "$root/tls/server.crt" "$root/tls/server.key"
# Keycloak 26.8.2, observed in live issuer acceptance #44249476537.
image="quay.io/keycloak/keycloak@sha256:c68e286cacd87b942ac1939a0a1481461109d6acd3a57dc496969a319a76bbf0"
docker pull "$image"
digest="$(docker image inspect --format '{{index .RepoDigests 0}}' "$image")"
if [[ "$digest" != "$image" ]]; then
  echo "unexpected issuer image digest"
  exit 1
fi
echo "Disposable issuer image: $digest"
docker run --rm -d --name "$name" \
  -p 127.0.0.1:8443:8443 \
  -v "$root/realm:/opt/keycloak/data/import:ro" \
  -v "$root/tls:/tls:ro" \
  "$digest" start-dev --import-realm --http-enabled=false \
  --hostname="$issuer_host" \
  --https-certificate-file=/tls/server.crt \
  --https-certificate-key-file=/tls/server.key >/dev/null

export ACP_REAL_IDP_ISSUER="$issuer_host/realms/acp-ci"
export ACP_REAL_IDP_CA="$root/ca.crt"
export ACP_REAL_IDP=1
ready=0
for _ in $(seq 1 90); do
  if curl --cacert "$ACP_REAL_IDP_CA" --silent --fail --max-time 3 \
      "$ACP_REAL_IDP_ISSUER/.well-known/openid-configuration" >/dev/null; then
    ready=1
    break
  fi
  if ! docker inspect --format '{{.State.Running}}' "$name" 2>/dev/null | grep -qx true; then
    echo "Disposable issuer exited before discovery was ready"
    exit 1
  fi
  sleep 2
done
if (( ready != 1 )); then
  echo "Disposable issuer HTTPS discovery did not become ready"
  exit 1
fi

if [[ "$mode" == native-preview ]]; then
  python3 -B deploy/dev/test-native-goal-oidc.py
  exit
fi

if [[ "$mode" == local-acceptance || "$mode" == local-reference-sre ]]; then
  : "${ACP_LOCAL_ACCEPT_DB:?fresh local acp_dev fixture required}"
  : "${ACP_LOCAL_RUNTIME_DB:?fresh separate runtime_dev fixture required}"
  : "${ACP_LOCAL_ACCEPT_PASSWORD_FILE:?private development database password required}"
  : "${ACP_LOCAL_DEVCTL:?exact local devctl executable required}"
  : "${ACP_LOCAL_RUNTIME_API:?exact Runtime API executable required}"
  export ACP_LOCAL_ACCEPT_E2E=1
  if [[ "$mode" == local-reference-sre ]]; then
    : "${ACP_LOCAL_RUNTIME_WORKER:?exact installed Runtime Worker required}"
    : "${ACP_LOCAL_TEMPORAL_BIN:?verified Temporal CLI required}"
    export ACP_LOCAL_REFERENCE_E2E=1
  fi
  go test -race -count=1 -v -run '^TestLocalAuthorizedAcceptanceProcess$' ./internal/runtimeinspect | tee "$root/local-acceptance.log"
  grep -Fq -- '--- PASS: TestLocalAuthorizedAcceptanceProcess ' "$root/local-acceptance.log"
  grep -Fq 'ACP_LOCAL_AUTHORIZED_ACCEPTANCE_PASS:' "$root/local-acceptance.log"
  if [[ "$mode" == local-reference-sre ]]; then grep -Fq 'ACP_LOCAL_REFERENCE_SRE_PASS:' "$root/local-acceptance.log"; fi
  exit
fi

if [[ "$mode" == golden-path ]]; then
  : "${ACP_CROSS_SERVICE:?golden path requires two independent databases}"
  : "${ACP_RUNTIME_API_BIN:?golden path requires the pinned Runtime API binary}"
  : "${ACP_RUNTIME_TEMPORAL_TEST_BIN:?golden path requires the pinned Temporal test binary}"
  export ACP_GOLDEN_PATH=1
  selector='^TestCrossServiceLostACKRecoversOneRuntimeRunAfterProcessRestart$'
  package='./internal/runtimeinspect'
  test_name='TestCrossServiceLostACKRecoversOneRuntimeRunAfterProcessRestart'
else
  selector='^TestRealOIDCServiceAccountCatalogAdmission$'
  package='./internal/admission'
  test_name='TestRealOIDCServiceAccountCatalogAdmission'
fi
# A zero-test invocation or an unexpected Skip is a failed acceptance gate.
go test -race -count=1 -v -run "$selector" "$package" | tee "$root/acceptance.log"
grep -Fq "=== RUN   $test_name" "$root/acceptance.log"
grep -Fq -- "--- PASS: $test_name " "$root/acceptance.log"

# A second, strictly opt-in-to-this-disposable-job acceptance crosses the
# actual public api.github.com boundary and the same independent Keycloak,
# Go HTTPS GoalSubmit host, ACP CatalogPolicy and PostgreSQL authority.
# No GitHub writes or Runtime dispatch are permitted.
if [[ "$mode" == oidc ]]; then
  # Stage, archive, and install only the two existing non-dispatch commands.
  # The payload is separate from generated realm, token and TLS fixtures;
  # retain only this archive and its checksum on explicit preview opt-in.
  # Never retain its surrounding configuration or the job secrets.
  revision="$(git rev-parse --verify HEAD)"
  [[ "$revision" =~ ^[0-9a-f]{40}$ ]]
  goos="$(go env GOOS)"
  goarch="$(go env GOARCH)"
  payload="$root/goal-payload"
  install_dir="$root/goal-install"
  archive="$root/goal-install.tar.gz"
  mkdir -p "$payload/bin" "$payload/docs/examples" "$install_dir"
  cp -- docs/examples/issue-goal.example.json "$payload/docs/examples/issue-goal.example.json"
  for command in acp-goal-api acp-goal; do
    CGO_ENABLED=0 go build -trimpath -buildvcs=true -o "$payload/bin/$command" "./cmd/$command"
    metadata="$(go version -m "$payload/bin/$command")"
    grep -Fxq "$(printf '\tbuild\tvcs.revision=%s' "$revision")" <<<"$metadata"
    grep -Fxq $'\tbuild\tvcs.modified=false' <<<"$metadata"
    grep -Fxq $'\tbuild\tCGO_ENABLED=0' <<<"$metadata"
    grep -Fxq "$(printf '\tbuild\tGOOS=%s' "$goos")" <<<"$metadata"
    grep -Fxq "$(printf '\tbuild\tGOARCH=%s' "$goarch")" <<<"$metadata"
  done
  printf 'source_commit=%s\ngoos=%s\ngoarch=%s\nproduction=false\ndispatch=false\n' \
    "$revision" "$goos" "$goarch" > "$payload/BUILD-INFO.txt"
  (cd "$payload"; sha256sum BUILD-INFO.txt bin/acp-goal-api bin/acp-goal docs/examples/issue-goal.example.json > SHA256SUMS)
  tar -C "$payload" -czf "$archive" BUILD-INFO.txt SHA256SUMS bin/acp-goal-api bin/acp-goal docs/examples/issue-goal.example.json
  # Bind the exact archive before the installed process acceptance, not a rebuild.
  diff -u <(printf '%s\n' BUILD-INFO.txt SHA256SUMS bin/acp-goal-api bin/acp-goal docs/examples/issue-goal.example.json) <(tar -tzf "$archive")
  (cd "$root"; sha256sum goal-install.tar.gz > goal-install.tar.gz.sha256)
  tar -C "$install_dir" -xzf "$archive"
  (cd "$install_dir"; sha256sum --check --strict SHA256SUMS)
  test "$(find "$install_dir" -type f | wc -l)" -eq 5
  grep -Fxq "source_commit=$revision" "$install_dir/BUILD-INFO.txt"
  export ACP_REAL_GOAL_API_BIN="$install_dir/bin/acp-goal-api"
  export ACP_REAL_GOAL_CLI_BIN="$install_dir/bin/acp-goal"
  test -x "$ACP_REAL_GOAL_API_BIN" && test -x "$ACP_REAL_GOAL_CLI_BIN"
  printf 'ACP_GOAL_INSTALL_INTEGRITY_PASS source_commit=%s production=false dispatch=false\n' "$revision"
  export ACP_REAL_GOAL_PROCESS=1
  export ACP_REAL_GOAL_E2E=1
  goal_test='TestRealGoalHTTPKeycloakGitHubPostgres'
  go test -race -count=1 -v -run "^$goal_test$" ./internal/goalhttp | tee "$root/goal-acceptance.log"
  grep -Fq "=== RUN   $goal_test" "$root/goal-acceptance.log"
  grep -Fq -- "--- PASS: $goal_test " "$root/goal-acceptance.log"
  # t.Helper() attributes the installed-process log to the named live test's call site.
  grep -Eq '^[[:space:]]+live_provider_e2e_test\.go:[0-9]+: ACP_GOAL_INSTALLED_RECOVERY_BINDING: run_intent_id=[^[:space:]]+ status=PENDING$' "$root/goal-acceptance.log"
  grep -Eq '^[[:space:]]+live_provider_e2e_test\.go:[0-9]+: ACP_GOAL_INSTALLED_RECOVERY_PASS: same RunIntent after SIGKILL; HOLD preserved; submit/status revoked \(HTTP 404\); one outbox; no dispatch$' "$root/goal-acceptance.log"
  grep -Eq '^[[:space:]]+live_provider_e2e_test\.go:[0-9]+: ACP_GOAL_RESTRICTED_DB_ROLE_PASS: Catalog mutation, DDL, Run transition and forged event rejected$' "$root/goal-acceptance.log"
  grep -Eq '^[[:space:]]+live_provider_e2e_test\.go:[0-9]+: ACP_GOAL_RESTRICTED_CATALOG_LOCK_PASS: administrator revocation serialized by Goal row lock$' "$root/goal-acceptance.log"
  (cd "$root"; sha256sum --check --strict goal-install.tar.gz.sha256)
  printf 'ACP_GOAL_INSTALL_PACKAGE_PASS source_commit=%s api=installed cli=installed production=false dispatch=false\n' "$revision"
  if [[ -n "${ACP_GOAL_INSTALL_PREVIEW_DIR:-}" ]]; then
    # Require a fresh private directory; no stale or unrelated files may be uploaded.
    mkdir -m 0700 -- "$ACP_GOAL_INSTALL_PREVIEW_DIR"
    cp -- "$archive" "$root/goal-install.tar.gz.sha256" "$ACP_GOAL_INSTALL_PREVIEW_DIR/"
    (cd "$ACP_GOAL_INSTALL_PREVIEW_DIR"; sha256sum --check --strict goal-install.tar.gz.sha256)
    printf 'ACP_GOAL_INSTALL_PREVIEW_PASS tested_commit=%s platform=%s/%s production=false dispatch=false\n' \
      "$revision" "$goos" "$goarch"
  fi
fi
