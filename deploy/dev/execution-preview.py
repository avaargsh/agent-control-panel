#!/usr/bin/env python3
"""Run the isolated native ACP/Runtime execution infrastructure in the foreground."""
import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path
import secrets
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

ROOT = Path(__file__).resolve().parents[2]
RUNTIME_SHA = "91bac8d1ce66ab253107e36a5e07a78a679be29f"
IDENTITY = "spiffe://acp-preview.local/unissued-acp"
QUEUE = "agent-runtime-v1"

# Reuse the Goal host's existing operator contract. The preview owns listener,
# TLS, DB selection and environment; no caller-supplied DSN or test token.
GOAL_SETTINGS = (
    "OAUTH_CA_FILE", "OAUTH_ENDPOINT", "OAUTH_ISSUER", "OAUTH_AUDIENCE",
    "OAUTH_CLIENT_ID", "OAUTH_CLIENT_SECRET_FILE", "TENANT_ID", "PROJECT_ID",
    "AGENT_ID", "RELEASE_ID", "SESSION_ID", "GITHUB_REPOSITORY", "TARGET_BRANCH",
    "RULES_DIGEST", "MAX_TOKENS", "MAX_RUNTIME_SECONDS", "MAX_SANDBOX_SECONDS",
)


def goal_settings():
    keys = ["ACP_GOAL_" + setting for setting in GOAL_SETTINGS]
    settings = {key: os.environ[key] for key in keys if os.environ.get(key)}
    if len(settings) != len(keys):
        raise RuntimeError("missing required Goal setting: " + ", ".join(k for k in keys if k not in settings))
    for key in ("ACP_GOAL_OAUTH_CA_FILE", "ACP_GOAL_OAUTH_CLIENT_SECRET_FILE"):
        if not Path(settings[key]).is_absolute():
            raise RuntimeError(f"{key} must be an absolute file path")
    override = os.environ.get("ACP_GOAL_ALLOW_UNPROTECTED_TEST_BRANCH", "")
    if override not in ("", "true"):
        raise RuntimeError("invalid explicit development branch override")
    if override:
        settings["ACP_GOAL_ALLOW_UNPROTECTED_TEST_BRANCH"] = override
    settings["ACP_GOAL_ENV"] = "development"
    return settings



def clean_env():
    # Never inherit deployment credentials, alternative hosts, or tracing sinks.
    prefixes = ("ACP_", "RUNTIME_", "TEMPORAL_", "DECISION_", "PG", "OTEL_")
    excluded = {"DATABASE_URL", "LISTEN_ADDR", "HTTP_PROXY", "HTTPS_PROXY",
                "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"}
    return {k: v for k, v in os.environ.items()
            if not k.startswith(prefixes) and k not in excluded}


def run(args, *, env, cwd=None, input=None, timeout=15):
    result = subprocess.run(args, cwd=cwd, env=env, input=input, text=True,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout)
    if result.returncode:
        # In particular, never echo SQL or database connection secrets.
        raise RuntimeError(f"{Path(args[0]).name} failed (exit {result.returncode})")
    return result.stdout.strip()


def private_text(path, value):
    with path.open("x") as stream:
        stream.write(value + "\n")


def current_poller(value, prefix):
    if isinstance(value, dict):
        return (isinstance(value.get("identity"), str) and value["identity"].startswith(prefix)
                or any(current_poller(item, prefix) for item in value.values()))
    if isinstance(value, list):
        return any(current_poller(item, prefix) for item in value)
    return False


def port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def loopback_client(context=None):
    handlers = [urllib.request.ProxyHandler({}), NoRedirect()]
    if context is not None:
        handlers.append(urllib.request.HTTPSHandler(context=context))
    return urllib.request.build_opener(*handlers)


class Preview:
    def __init__(self, state, runtime, goal=None):
        self.state, self.runtime, self.goal = state, runtime, goal
        self.env = clean_env()
        self.children = []
        self.pg_port, self.temporal_port, self.runtime_port, self.ops_port, self.goal_port = (
            port() for _ in range(5))
        if len({self.pg_port, self.temporal_port, self.runtime_port, self.ops_port, self.goal_port}) != 5:
            raise RuntimeError("temporary port collision; retry")

    def command(self, args, **kwargs):
        return run(args, env=self.env, **kwargs)

    def spawn(self, name, args, extra=None):
        env = {**self.env, **(extra or {})}
        with (self.state / f"{name}.log").open("ab") as log:
            child = subprocess.Popen(args, env=env, stdout=log, stderr=log,
                                     start_new_session=True)
        self.children.append((name, child))
        return child

    def alive(self):
        for name, process in self.children:
            if process.poll() is not None:
                raise RuntimeError(f"{name} exited; see private {name}.log")

    def wait(self, label, predicate):
        for _ in range(60):
            self.alive()
            try:
                if predicate():
                    self.alive()
                    return
            except (OSError, RuntimeError, subprocess.TimeoutExpired, ValueError):
                pass
            time.sleep(0.5)
        raise RuntimeError(f"{label} not ready; see private logs")

    def stop(self):
        # Only signal processes launched and still owned by this invocation.
        forced = []
        for name, process in reversed(self.children):
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=15)
                except subprocess.TimeoutExpired:
                    forced.append(name)
                    os.killpg(process.pid, signal.SIGKILL)
                    process.wait()
        if forced:
            raise RuntimeError("forced shutdown: " + ", ".join(forced))

    def psql(self, db, sql, *, user="acp_dev", password=None):
        secret = password or (self.state / "acp-password").read_text().strip()
        return run(["psql", "-XAt", "-h", "127.0.0.1", "-p", str(self.pg_port),
                    "-U", user, "-d", db, "-v", "ON_ERROR_STOP=1"],
                   env={**self.env, "PGPASSWORD": secret, "PGTZ": "UTC"}, input=sql)

    def prepare(self):
        if self.command(["git", "rev-parse", "HEAD"], cwd=self.runtime) != RUNTIME_SHA:
            raise RuntimeError("Runtime checkout must match the documented exact SHA")
        if self.command(["git", "status", "--porcelain", "--untracked-files=all"], cwd=self.runtime):
            raise RuntimeError("Runtime checkout must be clean")
        self.env.update(GOTOOLCHAIN="local", GOWORK="off")
        if self.command(["go", "env", "GOVERSION"], cwd=ROOT) != "go1.27.4":
            raise RuntimeError("preview requires the pinned Go 1.27.4 toolchain")
        bin_dir = self.state / "bin"
        bin_dir.mkdir(exist_ok=True)
        targets = [
            (ROOT, "agent-control-panel", "operations"),
            (ROOT, "acp-devctl", "acp-devctl"),
            (self.runtime, "acp-api", "runtime-api"),
            (self.runtime, "worker", "runtime-worker"),
        ]
        if self.goal:
            targets.extend((ROOT, name, name) for name in ("acp-goal-api", "acp-goal"))
        for cwd, target, output in targets:
            print(f"Building {output}...", flush=True)
            self.command(["go", "build", "-trimpath", "-o", str(bin_dir / output),
                          f"./cmd/{target}"], cwd=cwd, timeout=600)

    def initialize(self):
        state = self.state
        private_text(state / "acp-password", secrets.token_hex(32))
        private_text(state / "runtime-password", secrets.token_hex(32))
        self.command(["initdb", "-D", str(state / "postgres"), "-U", "acp_dev",
                      "--auth-local=reject", "--auth-host=scram-sha-256",
                      "--pwfile", str(state / "acp-password"), "--no-locale", "--encoding=UTF8"])
        self.command(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                      "-subj", "/CN=ACP local preview CA", "-days", "30",
                      "-keyout", str(state / "ca.key"), "-out", str(state / "ca.crt")])
        self.command(["openssl", "req", "-newkey", "rsa:2048", "-nodes",
                      "-subj", "/CN=127.0.0.1", "-keyout", str(state / "server.key"),
                      "-out", str(state / "server.csr")])
        private_text(state / "server.ext", "subjectAltName=IP:127.0.0.1\nextendedKeyUsage=serverAuth")
        self.command(["openssl", "x509", "-req", "-in", str(state / "server.csr"),
                      "-CA", str(state / "ca.crt"), "-CAkey", str(state / "ca.key"),
                      "-CAcreateserial", "-days", "30", "-extfile", str(state / "server.ext"),
                      "-out", str(state / "server.crt")])
        # No ACP client credential is issued: the Runtime API stays inaccessible.
        (state / "ca.key").unlink()

    def goal_database_password(self):
        # The isolated migration owner provisions the bounded login once.
        # Reuse the private credential on restart, never silently recreate an
        # externally revoked role or repair a partially initialized state.
        s = self.state
        password_file = s / "goal-db-password"
        marker = s / "goal-db-role-initialized"
        if not password_file.exists() and not marker.exists():
            private_text(password_file, secrets.token_hex(32))
            password = password_file.read_text().strip()
            owner_password = (s / "acp-password").read_text().strip()
            run(["psql", "-XqAt", "-h", "127.0.0.1", "-p", str(self.pg_port),
                 "-U", "acp_dev", "-d", "acp_dev", "-v", "ON_ERROR_STOP=1",
                 "-v", "goal_schema=public", "-v", "goal_role=acp_goal_dev",
                 "-f", str(ROOT / "deploy/dev/goal-db-role.sql")],
                env={**self.env, "PGPASSWORD": owner_password,
                     "ACP_PREVIEW_DB_ROLE_PASSWORD": password})
            private_text(marker, "acp_goal_dev")
        if not password_file.is_file() or not marker.is_file() or marker.read_text().strip() != "acp_goal_dev":
            raise RuntimeError("Goal database role initialization incomplete; use a fresh preview state")
        password = password_file.read_text().strip()
        # Check the role actually connects as a non-owner with the expected
        # non-escalating posture. Never pass the migration owner's DSN.
        role_ok = self.psql("acp_dev", """
            SELECT current_user = 'acp_goal_dev'
              AND NOT (rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls OR rolinherit)
              AND NOT EXISTS (SELECT 1 FROM pg_auth_members WHERE member = pg_roles.oid)
              AND NOT has_schema_privilege(current_user, 'public', 'CREATE')
              AND NOT has_table_privilege(current_user, 'schema_migrations', 'SELECT,INSERT,UPDATE,DELETE,TRUNCATE')
              AND has_table_privilege(current_user, 'goal_migration_receipt', 'SELECT')
              AND row_security_active('admission_tenants')
              AND row_security_active('admission_projects')
              AND row_security_active('admission_principals')
              AND row_security_active('admission_memberships')
              AND row_security_active('admission_releases')
              AND row_security_active('admission_sessions')
              AND row_security_active('run_intents')
              AND row_security_active('outbox_events')
              AND NOT has_table_privilege(current_user, 'run_intents', 'UPDATE,DELETE,TRUNCATE')
              AND NOT has_table_privilege(current_user, 'outbox_events', 'UPDATE,DELETE,TRUNCATE')
              AND NOT has_table_privilege(current_user, 'admission_memberships', 'INSERT,DELETE,TRUNCATE')
            FROM pg_roles WHERE rolname = current_user
        """, user="acp_goal_dev", password=password)
        if role_ok != "t":
            raise RuntimeError("Goal database role failed privilege checks")
        return password

    def start_goal(self):
        s = self.state
        cert, key = s / "goal-server.crt", s / "goal-server.key"
        if not cert.exists() and not key.exists():
            self.command(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                          "-subj", "/CN=ACP Goal development preview", "-days", "30",
                          "-addext", "subjectAltName=IP:127.0.0.1",
                          "-addext", "extendedKeyUsage=serverAuth",
                          "-keyout", str(key), "-out", str(cert)])
        if not cert.is_file() or not key.is_file():
            raise RuntimeError("Goal TLS files incomplete; use a fresh preview state")
        address = f"127.0.0.1:{self.goal_port}"
        url = f"https://{address}"
        context = ssl.create_default_context(cafile=str(cert))
        context.minimum_version = ssl.TLSVersion.TLSv1_3
        # A per-launch file avoids persisting a stale port/DSN. Only the
        # restricted Goal role credential is passed into the service.
        password = self.goal_database_password()
        with tempfile.TemporaryDirectory(prefix="goal-config-", dir=s) as directory:
            dsn = Path(directory) / "dsn"
            private_text(dsn, f"postgres://acp_goal_dev:{password}@127.0.0.1:{self.pg_port}/acp_dev?sslmode=disable")
            self.spawn("goal-api", [str(s / "bin/acp-goal-api")], {
                **self.goal, "ACP_GOAL_LISTEN_ADDR": address,
                "ACP_GOAL_TLS_CERT_FILE": str(cert), "ACP_GOAL_TLS_KEY_FILE": str(key),
                "ACP_GOAL_PG_DSN_FILE": str(dsn)})

            def denied():
                request = urllib.request.Request(url + "/api/v1/goals:submit", data=b"{}",
                                                 headers={"Content-Type": "application/json"}, method="POST")
                try:
                    loopback_client(context).open(request, timeout=2).close()
                except urllib.error.HTTPError as exc:
                    with exc:
                        return exc.code == 401 and exc.headers.get("WWW-Authenticate") == 'Bearer realm="acp-goal"'
                return False

            self.wait("Goal API unauthenticated rejection", denied)
        print(f"ACP_GOAL_PREVIEW_READY url={url} ca={cert} postgres=127.0.0.1:{self.pg_port} "
              "db_role=acp_goal_dev catalog_bootstrap=false oauth_probed=false dispatch=false", flush=True)

    def start(self, fresh):
        s = self.state
        if fresh:
            self.initialize()
        self.spawn("postgres", ["postgres", "-D", str(s / "postgres"), "-h", "127.0.0.1",
                                "-p", str(self.pg_port), "-c", "unix_socket_directories="])
        self.wait("PostgreSQL", lambda: self.psql("postgres", "SELECT 1") == "1")
        pw = (s / "runtime-password").read_text().strip()
        if fresh:
            self.psql("postgres", "CREATE DATABASE acp_dev;")
            self.psql("postgres", f"CREATE ROLE runtime_dev LOGIN PASSWORD '{pw}';")
            self.psql("postgres", "CREATE DATABASE runtime_dev OWNER runtime_dev;")
        self.spawn("temporal", ["temporal", "server", "start-dev", "--ip", "127.0.0.1",
                               "--port", str(self.temporal_port), "--headless",
                               "--db-filename", str(s / "temporal.db"),
                               "--dynamic-config-value", "frontend.enableServerVersionCheck=false"])
        address = f"127.0.0.1:{self.temporal_port}"
        self.wait("Temporal", lambda: json.loads(self.command(
            ["temporal", "--address", address, "--output", "json",
             "operator", "cluster", "health"])).get("status") == "SERVING")
        run([str(s / "bin/acp-devctl"), "migrate"], env={
            **self.env, "ACP_DEV_PG_ADDRESS": f"127.0.0.1:{self.pg_port}",
            "ACP_DEV_PG_PASSWORD_FILE": str(s / "acp-password")}, timeout=60)
        if self.goal:
            self.start_goal()
        dsn = f"postgres://runtime_dev:{pw}@127.0.0.1:{self.pg_port}/runtime_dev?sslmode=disable"
        self.spawn("runtime-api", [str(s / "bin/runtime-api")], {
            "RUNTIME_DATABASE_URL": dsn,
            "RUNTIME_TLS_CERT": str(s / "server.crt"), "RUNTIME_TLS_KEY": str(s / "server.key"),
            "RUNTIME_CLIENT_CA": str(s / "ca.crt"), "RUNTIME_ACP_SPIFFE_ID": IDENTITY,
            "RUNTIME_ACP_LISTEN_ADDR": f"127.0.0.1:{self.runtime_port}"})
        def tls_denied():
            context = ssl.create_default_context(cafile=str(s / "ca.crt"))
            context.minimum_version = ssl.TLSVersion.TLSv1_3
            try:
                loopback_client(context).open(f"https://127.0.0.1:{self.runtime_port}/", timeout=2).close()
            except urllib.error.URLError as exc:
                return isinstance(exc.reason, ssl.SSLError) and "CERTIFICATE_REQUIRED" in str(exc.reason)
            except ssl.SSLError as exc:
                return "CERTIFICATE_REQUIRED" in str(exc)
            raise RuntimeError("Runtime API accepted an unauthenticated request")
        self.wait("Runtime mTLS rejection", tls_denied)
        worker = self.spawn("runtime-worker", [str(s / "bin/runtime-worker")], {
            "DATABASE_URL": dsn, "TEMPORAL_ADDRESS": address,
            # No Decision provider is installed and Runtime's data protector is absent.
            "DECISION_PLUGIN_URL": "http://127.0.0.1:0/"})
        def worker_polling():
            # Prior pollers can remain visible after a restart. Require this
            # invocation's Worker PID in both the Workflow and Activity queues.
            for kind in ("workflow", "activity"):
                result = self.command(["temporal", "--address", address, "--output", "json",
                                       "task-queue", "describe", "--task-queue", QUEUE,
                                       "--task-queue-type", kind])
                if not current_poller(json.loads(result), f"{worker.pid}@"):
                    return False
            return True
        self.wait("Runtime Worker polling", worker_polling)
        self.spawn("operations", [str(s / "bin/operations")],
                   {"LISTEN_ADDR": f"127.0.0.1:{self.ops_port}"})
        url = f"http://127.0.0.1:{self.ops_port}"
        def ops_ready():
            with loopback_client().open(url + "/readyz", timeout=2) as response:
                return response.read(16).strip() == b"ready"
        self.wait("Operations", ops_ready)
        acp = self.psql("acp_dev", "SELECT row_to_json(m) FROM schema_migrations m ORDER BY version;")
        runtime = self.psql("runtime_dev", "SELECT row_to_json(m) FROM runtime_schema_migrations m ORDER BY version;",
                            user="runtime_dev", password=pw)
        cluster = self.psql("postgres", "SELECT system_identifier FROM pg_control_system();")
        if not acp or not runtime or not cluster.isdecimal() or not (s / "temporal.db").is_file():
            raise RuntimeError("persistent preview storage not ready")
        ledger = hashlib.sha256((cluster + "\n" + acp + "\n" + runtime).encode()).hexdigest()
        if fresh:
            private_text(s / "initialized", RUNTIME_SHA)
        print(f"ACP_EXECUTION_PREVIEW_LEDGER sha256={ledger}", flush=True)
        print(f"ACP_EXECUTION_PREVIEW_READY operations={url}/operations "
              f"temporal={address} runtime=127.0.0.1:{self.runtime_port} "
              f"admission={'opt-in' if self.goal else 'false'} "
              "model_egress=false protected_effects=false", flush=True)


def interrupted(*_):
    raise KeyboardInterrupt


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--state", type=Path, required=True, help="private new or initialized preview directory")
    parser.add_argument("--runtime-source", type=Path, required=True, help=f"clean Runtime checkout at {RUNTIME_SHA}")
    parser.add_argument("--check", action="store_true", help="verify startup and stop; preserve state")
    parser.add_argument("--enable-goal", action="store_true",
                        help="explicitly enable the non-dispatch Goal API using existing OAuth/scope settings")
    args = parser.parse_args()
    try:
        goal = goal_settings() if args.enable_goal else None
    except RuntimeError as exc:
        parser.error(str(exc))
    os.umask(0o077)
    state = args.state.absolute()
    if state.is_symlink() or (state.exists() and not state.is_dir()):
        raise SystemExit("state must be a private directory")
    fresh = not state.exists()
    if fresh:
        state.mkdir(mode=0o700)
    if state.stat().st_uid != os.getuid() or state.stat().st_mode & 0o077:
        raise SystemExit("state directory must be owner-private")
    with (state / ".lock").open("a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            if not fresh and (not (state / "initialized").is_file() or
                              (state / "initialized").read_text().strip() != RUNTIME_SHA
                              or not (state / "temporal.db").is_file()):
                raise RuntimeError("state not initialized by this preview; use a new directory")
            preview = Preview(state, args.runtime_source.resolve(), goal)
            signal.signal(signal.SIGTERM, interrupted)
            ready = False
            try:
                preview.prepare()
                preview.start(fresh)
                ready = True
                while not args.check:
                    preview.alive()
                    time.sleep(1)
            except KeyboardInterrupt:
                if not ready:
                    return 1
            finally:
                preview.stop()
        except (OSError, RuntimeError, subprocess.TimeoutExpired) as exc:
            print(f"execution preview failed: {exc}", file=sys.stderr)
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
