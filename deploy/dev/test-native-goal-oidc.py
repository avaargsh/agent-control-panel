"""Hosted-only check using the existing disposable real Keycloak issuer fixture."""
import base64
import json
import os
from pathlib import Path
import re
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

ROOT = Path(__file__).resolve().parents[2]


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def client(cafile):
    context = ssl.create_default_context(cafile=str(cafile))
    return urllib.request.build_opener(urllib.request.ProxyHandler({}),
                                       urllib.request.HTTPSHandler(context=context), NoRedirect())


def status(opener, url, data, bearer=None):
    headers = {"Content-Type": "application/json"}
    if bearer is not None:
        headers["Authorization"] = "Bearer " + bearer
    request = urllib.request.Request(url, data=data, headers=headers, method="POST")
    try:
        with opener.open(request, timeout=10) as response:
            return response.status
    except urllib.error.HTTPError as exc:
        with exc:
            return exc.code


def mint(issuer, ca):
    credentials = "acp-ci-runner:" + os.environ["ACP_REAL_RUNNER_SECRET"]
    auth = base64.b64encode(credentials.encode()).decode()
    request = urllib.request.Request(
        issuer + "/protocol/openid-connect/token",
        data=urllib.parse.urlencode({"grant_type": "client_credentials",
                                    "scope": "acp:run-intent:create"}).encode(),
        headers={"Authorization": "Basic " + auth, "Content-Type": "application/x-www-form-urlencoded"},
        method="POST")
    with client(ca).open(request, timeout=10) as response:
        token = json.load(response)["access_token"]
    if not isinstance(token, str) or not token:
        raise RuntimeError("real issuer token unavailable")
    return token


def main():
    if os.environ.get("ACP_REAL_IDP") != "1":
        raise SystemExit("must use the existing disposable live issuer fixture")
    issuer = os.environ["ACP_REAL_IDP_ISSUER"]
    if issuer != "https://localhost:8443/realms/acp-ci":
        raise SystemExit("unexpected disposable issuer")
    ca = Path(os.environ["ACP_REAL_IDP_CA"]).resolve()
    state = Path(os.environ["ACP_PREVIEW_STATE"]).resolve()
    installed, source = os.environ.get("ACP_PREVIEW_INSTALL_DIR"), os.environ.get("ACP_PREVIEW_RUNTIME_SOURCE")
    if bool(installed) == bool(source):
        raise SystemExit("select exactly one preview installation or Runtime source")
    if installed:
        install = Path(installed).resolve()
        launch = [sys.executable, "-I", "-B", str(install / "deploy/dev/execution-preview.py"), "--installed"]
        bin_dir, example = install / "bin", install / "docs/examples/issue-goal.example.json"
    else:
        launch = [sys.executable, "-B", str(ROOT / "deploy/dev/execution-preview.py"),
                  "--runtime-source", str(Path(source).resolve())]
        bin_dir, example = state / "bin", ROOT / "docs/examples/issue-goal.example.json"
    launch.extend(["--state", str(state), "--enable-goal"])
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="acp-native-oidc-") as tmp:
        root = Path(tmp)
        secret = root / "oauth-secret"
        secret.write_text(os.environ["ACP_REAL_IDP_SECRET"] + "\n")
        config = {
            "OAUTH_CA_FILE": str(ca), "OAUTH_ENDPOINT": issuer + "/protocol/openid-connect/token/introspect",
            "OAUTH_ISSUER": issuer, "OAUTH_AUDIENCE": "acp-control-plane",
            "OAUTH_CLIENT_ID": "acp-control-plane", "OAUTH_CLIENT_SECRET_FILE": str(secret),
            "TENANT_ID": "tenant-a", "PROJECT_ID": "project-a", "AGENT_ID": "coding-agent",
            "RELEASE_ID": "release-v1", "SESSION_ID": "session-123",
            "GITHUB_REPOSITORY": "example/repository", "TARGET_BRANCH": "main",
            "RULES_DIGEST": "sha256:" + "3" * 64, "MAX_TOKENS": "2048",
            "MAX_RUNTIME_SECONDS": "3600", "MAX_SANDBOX_SECONDS": "1800",
        }
        env = {key: value for key, value in os.environ.items() if not key.startswith("ACP_GOAL_")}
        env.update({"ACP_GOAL_" + key: value for key, value in config.items()})
        log = root / "preview.log"
        with log.open("wb") as output:
            process = subprocess.Popen(launch, env=env, stdout=output, stderr=output)
        try:
            for _ in range(300):
                if process.poll() is not None:
                    raise RuntimeError("native preview exited before readiness")
                text = log.read_text()
                if "ACP_EXECUTION_PREVIEW_READY " in text:
                    match = re.search(r"ACP_GOAL_PREVIEW_READY url=(https://127\.0\.0\.1:\d+) .* postgres=127\.0\.0\.1:(\d+) ", text)
                    if match is None or "db_role=acp_goal_dev " not in text:
                        raise RuntimeError("Goal endpoint is missing from preview readiness")
                    break
                time.sleep(1)
            else:
                raise RuntimeError("native Goal preview startup timed out")
            goal, pg_port = match.groups()
            prepared = subprocess.check_output([str(bin_dir / "acp-goal"), "prepare", "--file", str(example)])
            endpoint = goal + "/api/v1/goals:submit"
            opener = client(state / "goal-server.crt")
            if status(opener, endpoint, prepared) != 401:
                raise RuntimeError("unauthenticated Goal request was not rejected")
            if status(opener, endpoint, prepared, "invalid-preview-bearer") != 401:
                raise RuntimeError("invalid real-issuer token was not rejected")
            # Mint only after native startup; Keycloak tokens live 30 seconds.
            if status(opener, endpoint, prepared, mint(issuer, ca)) != 403:
                raise RuntimeError("real scoped token without a catalog grant was not denied")
            # Independently check the preview login, then inspect state as owner.
            pg_env = {k: v for k, v in env.items() if not k.startswith("PG")}
            pg_env["PGPASSWORD"] = (state / "goal-db-password").read_text().strip()
            role = subprocess.check_output(
                ["psql", "-XAt", "-h", "127.0.0.1", "-p", pg_port, "-U", "acp_goal_dev",
                 "-d", "acp_dev", "-v", "ON_ERROR_STOP=1", "-c",
                 "SELECT current_user, NOT (rolsuper OR rolcreatedb OR rolcreaterole OR rolbypassrls "
                 "OR rolreplication OR rolinherit) FROM pg_roles WHERE rolname=current_user"],
                env=pg_env, text=True).strip()
            if role != "acp_goal_dev|t":
                raise RuntimeError("native Goal preview login is not restricted")
            print("ACP_NATIVE_GOAL_RESTRICTED_LOGIN_PASS: acp_goal_dev non-owner posture")
            pg_env["PGPASSWORD"] = (state / "acp-password").read_text().strip()
            counts = subprocess.check_output(["psql", "-XAt", "-h", "127.0.0.1", "-p", pg_port,
                                               "-U", "acp_dev", "-d", "acp_dev", "-v", "ON_ERROR_STOP=1",
                                               "-c", "SELECT (SELECT count(*) FROM admission_memberships),"
                                               "(SELECT count(*) FROM run_intents),(SELECT count(*) FROM outbox_events)"],
                                              env=pg_env, text=True).strip()
            if counts != "0|0|0":
                raise RuntimeError("native Goal preview created unauthorized catalog or intent state")
            print("ACP_NATIVE_GOAL_REAL_OIDC_DENIAL_PASS: missing/invalid=401 scoped-without-catalog=403 grants=0 intents=0 outbox=0")
        finally:
            failed = sys.exc_info()[0] is not None
            if process.poll() is None:
                process.terminate()
            if process.wait(timeout=60) != 0 and not failed:
                raise RuntimeError("native Goal preview did not shut down cleanly")

        # Restart the complete stack with the same role, database and issuer
        # configuration. The full migration verifier must still pass; the
        # launcher must neither recreate the login nor rotate its credential.
        credential = (state / "goal-db-password").read_bytes()
        restart = subprocess.run([*launch, "--check"], env=env, capture_output=True,
                                 text=True, timeout=300)
        if (restart.returncode != 0 or "ACP_EXECUTION_PREVIEW_READY " not in restart.stdout
                or "db_role=acp_goal_dev " not in restart.stdout
                or (state / "goal-db-password").read_bytes() != credential):
            raise RuntimeError("native Goal preview role reuse failed")
        print("ACP_NATIVE_GOAL_ROLE_REUSE_PASS: same role and credential after full stack restart")


if __name__ == "__main__":
    main()
