#!/usr/bin/env python3
"""Run the isolated native ACP/Runtime execution infrastructure in the foreground."""
import argparse
from contextlib import ExitStack
import fcntl
import hashlib
import json
import os
import platform
import re
from pathlib import Path
import secrets
import signal
import socket
import ssl
import stat
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

ROOT = Path(__file__).resolve().parents[2]
RUNTIME_SHA = "348c80fc809af63bdf2cfdfff60467eb9f5c7cdf"
# Local Guard is packaged but never started by this launcher. The exact
# source pin must be updated to the accepted main before building.
GUARD_SHA = "b8c5772e4c9d21308e15fdea90818deea0839b7a"
GUARD_TREE = "89957c1b7085726d384ce77bec4f736c49ab0297"
RUNTIME_SCHEMA_VERSION = 25
IDENTITY = "spiffe://acp-preview.local/unissued-acp"
REFERENCE_CLIENT_IDENTITY = "spiffe://acp-preview.local/acp"
REFERENCE_SERVER_IDENTITY = "spiffe://acp-preview.local/runtime"
QUEUE = "agent-runtime-v1"
REFERENCE_QUEUE = "runtime-accepted-decision-development-v1"
GO_VERSION = "go1.27.5"
BUILD_TARGETS = (("acp", "agent-control-panel", "operations"),
                 ("acp", "acp-devctl", "acp-devctl"),
                 ("runtime", "acp-api", "runtime-api"),
                 ("runtime", "worker", "runtime-worker"),
                 ("acp", "acp-goal-api", "acp-goal-api"),
                 ("acp", "acp-goal", "acp-goal"),
                 ("acp", "acp-postfault-verify", "acp-postfault-verify"))
# Explicit product delivery allowlist. The Head ledger SQL is opt-in for
# its own database; it is never applied by the native preview launcher.
INSTALL_SOURCE_FILES = (
    "deploy/dev/execution-preview.py", "deploy/dev/goal-db-role.sql",
    "docs/examples/issue-goal.example.json",
    "docs/implementation/G05-AGENTD-MTLS-CLIENT.md",
    "migrations/head-acceptance/0001_checkpoint_ledger.sql",
    "migrations/head-acceptance/0002_signed_envelope.sql",
    "migrations/head-acceptance/0003_operation_identity.sql",
)
GUARD_BUILD_TARGETS = (("local-reference", "guard-local-reference"),
                       ("risk-authority", "guard-risk-authority"))
GUARD_INSTALL_DOC = "docs/guard/local-reference-install.md"
INSTALL_FILES = tuple(sorted(("BUILD-INFO.txt", "README.md",
    *INSTALL_SOURCE_FILES, GUARD_INSTALL_DOC,
    *("bin/" + name for _, _, name in BUILD_TARGETS),
    *("bin/" + name for _, name in GUARD_BUILD_TARGETS))))
INSTALL_ENTRIES = tuple(sorted((*INSTALL_FILES, "SHA256SUMS")))


def file_sha256(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def verify_runtime_ledger(raw):
    """The exact pinned candidate must have every migration through v25."""
    try:
        versions = [json.loads(line)["version"] for line in raw.splitlines()]
    except (ValueError, KeyError, TypeError) as exc:
        raise RuntimeError("invalid Runtime migration ledger") from exc
    if any(type(version) is not int for version in versions) or versions != list(range(1, RUNTIME_SCHEMA_VERSION + 1)):
        raise RuntimeError("Runtime migration ledger differs from pinned preview")

def install_info(commit, tree):
    if not all(re.fullmatch(r"[a-f0-9]{40}", value) for value in (commit, tree)):
        raise RuntimeError("invalid execution preview source identity")
    return (f"acp_commit={commit}\nacp_tree={tree}\nruntime_commit={RUNTIME_SHA}\n"
            f"guard_commit={GUARD_SHA}\nguard_tree={GUARD_TREE}\n"
            f"go_version={GO_VERSION}\ngoos=linux\ngoarch=amd64\n"
            "production=false\ndispatch=false\n")


def verify_install(root):
    # The trusted outer artifact digest must be verified before executing this
    # launcher. This inner check detects local corruption, not a signed release.
    if platform.system() != "Linux" or platform.machine() != "x86_64":
        raise RuntimeError("installed execution preview requires Linux/amd64")
    expected_dirs = {str(parent) for name in INSTALL_ENTRIES
                     for parent in Path(name).parents if str(parent) != "."}
    files, directories = set(), set()
    for path in root.rglob("*"):
        relative = path.relative_to(root).as_posix()
        if path.is_symlink():
            raise RuntimeError("unexpected link in execution preview installation")
        if path.is_dir():
            directories.add(relative)
        elif path.is_file():
            files.add(relative)
        else:
            raise RuntimeError("unexpected special file in execution preview installation")
    if files != set(INSTALL_ENTRIES) or directories != expected_dirs:
        raise RuntimeError("unexpected execution preview installation layout")
    expected = "".join(f"{file_sha256(root / name)}  {name}\n" for name in INSTALL_FILES)
    if (root / "SHA256SUMS").read_text() != expected:
        raise RuntimeError("execution preview installation checksum mismatch")
    info = (root / "BUILD-INFO.txt").read_text()
    lines = info.splitlines()
    if len(lines) != 10 or not lines[0].startswith("acp_commit=") or not lines[1].startswith("acp_tree="):
        raise RuntimeError("invalid execution preview build metadata")
    commit, tree = lines[0].split("=", 1)[1], lines[1].split("=", 1)[1]
    if info != install_info(commit, tree):
        raise RuntimeError("execution preview build metadata mismatch")
    if any(not os.access(root / name, os.X_OK) for name in INSTALL_FILES if name.startswith("bin/")):
        raise RuntimeError("execution preview executable missing permission")
    return commit, tree


def build_binaries(runtime, bin_dir, env, goal):
    if run(["git", "rev-parse", "HEAD"], env=env, cwd=runtime) != RUNTIME_SHA:
        raise RuntimeError("Runtime checkout must match the documented exact SHA")
    if run(["git", "status", "--porcelain", "--untracked-files=all"], env=env, cwd=runtime):
        raise RuntimeError("Runtime checkout must be clean")
    env = {**env, "GOTOOLCHAIN": "local", "GOWORK": "off"}
    if run(["go", "env", "GOVERSION"], env=env, cwd=ROOT) != GO_VERSION:
        raise RuntimeError("preview requires the pinned Go toolchain")
    bin_dir.mkdir(exist_ok=True)
    for repo, target, output in BUILD_TARGETS if goal else BUILD_TARGETS[:4]:
        print(f"Building {output}...", flush=True)
        run(["go", "build", "-trimpath", "-o", str(bin_dir / output),
             f"./cmd/{target}"], env=env, cwd=ROOT if repo == "acp" else runtime, timeout=600)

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


def reference_authority_bytes(path):
    # Operator-owned JSON contains only absolute credential paths and scope.
    # The Runtime independently validates the config and TLS files at startup.
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        meta = os.fstat(stream.fileno())
        if (not stat.S_ISREG(meta.st_mode) or meta.st_uid != os.getuid()
                or meta.st_mode & 0o077 or not 0 < meta.st_size <= 65536):
            raise ValueError("authority config must be an owner-private regular file")
        data = stream.read(65537)
        if not data or len(data) > 65536:
            raise ValueError("invalid authority config size")
        return data


def retain_reference_authority(state, data, *, fresh):
    path = state / "reference-authority.json"
    if fresh:
        if data is not None:
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as stream:
                stream.write(data)
        return
    if path.exists() or path.is_symlink():
        if data is None or reference_authority_bytes(path) != data:
            raise RuntimeError("reference authority config changed; use a new directory")
    elif data is not None:
        raise RuntimeError("reference authority opt-in changed; use a new directory")


def current_poller(value, prefix):
    if isinstance(value, dict):
        return (isinstance(value.get("identity"), str) and value["identity"].startswith(prefix)
                or any(current_poller(item, prefix) for item in value.values()))
    if isinstance(value, list):
        return any(current_poller(item, prefix) for item in value)
    return False


def allocate_ports(count):
    # Keep all ephemeral bindings alive until the entire distinct set has
    # been selected. Releasing each socket immediately permits the kernel
    # to reuse a port within this same allocation. External processes may
    # still race after release; actual service startup must remain checked.
    with ExitStack() as stack:
        ports = []
        for _ in range(count):
            sock = stack.enter_context(socket.socket())
            sock.bind(("127.0.0.1", 0))
            ports.append(sock.getsockname()[1])
        return tuple(ports)


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def loopback_client(context=None):
    handlers = [urllib.request.ProxyHandler({}), NoRedirect()]
    if context is not None:
        handlers.append(urllib.request.HTTPSHandler(context=context))
    return urllib.request.build_opener(*handlers)


class Preview:
    def __init__(self, state, runtime, goal=None, *, installed=False, reference_sre_tenant=None, reference_client_ca=None, reference_authority=None):
        self.state, self.runtime, self.goal = state, runtime, goal
        self.bin_dir = ROOT / "bin" if installed else state / "bin"
        self.installed = installed
        self.reference_sre_tenant = reference_sre_tenant
        self.reference_client_ca = reference_client_ca
        self.reference_authority = reference_authority
        self.env = clean_env()
        self.children = []
        (self.pg_port, self.temporal_port, self.runtime_port,
         self.ops_port, self.goal_port) = allocate_ports(5)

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
        if not self.installed:
            build_binaries(self.runtime, self.bin_dir, self.env, bool(self.goal))

    def initialize(self):
        state = self.state
        private_text(state / "acp-password", secrets.token_hex(32))
        private_text(state / "runtime-password", secrets.token_hex(32))
        self.command(["initdb", "-D", str(state / "postgres"), "-U", "acp_dev",
                      "--auth-local=reject", "--auth-host=scram-sha-256",
                      "--pwfile", str(state / "acp-password"), "--no-locale", "--encoding=UTF8"])
        self.command(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                      "-subj", "/CN=ACP local preview CA", "-days", "30",
                      "-addext", "basicConstraints=critical,CA:TRUE",
                      "-addext", "keyUsage=critical,keyCertSign,cRLSign",
                      "-addext", "subjectKeyIdentifier=hash",
                      "-keyout", str(state / "ca.key"), "-out", str(state / "ca.crt")])
        self.command(["openssl", "req", "-newkey", "rsa:2048", "-nodes",
                      "-subj", "/CN=127.0.0.1", "-keyout", str(state / "server.key"),
                      "-out", str(state / "server.csr")])
        if self.reference_client_ca is not None:
            with (state / "reference-client-ca.pem").open("xb") as stream:
                stream.write(self.reference_client_ca)
        retain_reference_authority(state, self.reference_authority, fresh=True)
        san = "IP:127.0.0.1"
        if self.reference_sre_tenant:
            san += ",URI:" + REFERENCE_SERVER_IDENTITY
        private_text(state / "server.ext",
                     "basicConstraints=critical,CA:FALSE\n"
                     "keyUsage=critical,digitalSignature,keyEncipherment\n"
                     "subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid,issuer\n"
                     f"subjectAltName={san}\nextendedKeyUsage=serverAuth")
        self.command(["openssl", "x509", "-req", "-in", str(state / "server.csr"),
                      "-CA", str(state / "ca.crt"), "-CAkey", str(state / "ca.key"),
                      "-CAcreateserial", "-days", "30", "-extfile", str(state / "server.ext"),
                      "-out", str(state / "server.crt")])
        # No ACP client credential is issued. Reference mode trusts the separately provisioned client CA.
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
                          "-addext", "basicConstraints=critical,CA:FALSE",
                          "-addext", "keyUsage=critical,digitalSignature,keyEncipherment",
                          "-addext", "subjectKeyIdentifier=hash",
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
            self.spawn("goal-api", [str(self.bin_dir / "acp-goal-api")], {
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
        run([str(self.bin_dir / "acp-devctl"), "migrate"], env={
            **self.env, "ACP_DEV_PG_ADDRESS": f"127.0.0.1:{self.pg_port}",
            "ACP_DEV_PG_PASSWORD_FILE": str(s / "acp-password")}, timeout=60)
        if self.goal:
            self.start_goal()
        dsn = f"postgres://runtime_dev:{pw}@127.0.0.1:{self.pg_port}/runtime_dev?sslmode=disable"
        reference_env = ({"RUNTIME_DEV_REFERENCE_ENABLE": "true",
                          "RUNTIME_DEV_REFERENCE_TENANT": self.reference_sre_tenant,
                          "TEMPORAL_ADDRESS": address}
                         if self.reference_sre_tenant else {})
        self.spawn("runtime-api", [str(self.bin_dir / "runtime-api")], {
            **reference_env, "RUNTIME_DATABASE_URL": dsn,
            "RUNTIME_TLS_CERT": str(s / "server.crt"), "RUNTIME_TLS_KEY": str(s / "server.key"),
            "RUNTIME_CLIENT_CA": str(s / ("reference-client-ca.pem" if self.reference_sre_tenant else "ca.crt")),
            "RUNTIME_ACP_SPIFFE_ID": REFERENCE_CLIENT_IDENTITY if self.reference_sre_tenant else IDENTITY,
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
        authority_env = ({"RUNTIME_DEV_REFERENCE_AUTHORITY_CONFIG": str(s / "reference-authority.json")}
                         if self.reference_authority is not None else {})
        worker = self.spawn("runtime-worker", [str(self.bin_dir / "runtime-worker")], {
            **reference_env, **authority_env, "DATABASE_URL": dsn, "TEMPORAL_ADDRESS": address,
            # No model provider is installed and Runtime's data protector is absent.
            "DECISION_PLUGIN_URL": "http://127.0.0.1:0/"})
        def worker_polling():
            # Prior pollers can remain visible after a restart. Require this
            # invocation's Worker PID in both the Workflow and Activity queues.
            for kind in ("workflow", "activity"):
                result = self.command(["temporal", "--address", address, "--output", "json",
                                       "task-queue", "describe", "--task-queue", REFERENCE_QUEUE if self.reference_sre_tenant else QUEUE,
                                       "--task-queue-type", kind])
                if not current_poller(json.loads(result), f"{worker.pid}@"):
                    return False
            return True
        self.wait("Runtime Worker polling", worker_polling)
        self.spawn("operations", [str(self.bin_dir / "operations")],
                   {"LISTEN_ADDR": f"127.0.0.1:{self.ops_port}"})
        url = f"http://127.0.0.1:{self.ops_port}"
        def ops_ready():
            with loopback_client().open(url + "/readyz", timeout=2) as response:
                return response.read(16).strip() == b"ready"
        self.wait("Operations", ops_ready)
        acp = self.psql("acp_dev", "SELECT row_to_json(m) FROM schema_migrations m ORDER BY version;")
        runtime = self.psql("runtime_dev", "SELECT row_to_json(m) FROM runtime_schema_migrations m ORDER BY version;",
                            user="runtime_dev", password=pw)
        verify_runtime_ledger(runtime)
        cluster = self.psql("postgres", "SELECT system_identifier FROM pg_control_system();")
        if not acp or not runtime or not cluster.isdecimal() or not (s / "temporal.db").is_file():
            raise RuntimeError("persistent preview storage not ready")
        ledger = hashlib.sha256((cluster + "\n" + acp + "\n" + runtime).encode()).hexdigest()
        if fresh:
            private_text(s / "reference-tenant", self.reference_sre_tenant or "")
            private_text(s / "initialized", RUNTIME_SHA)
        print(f"ACP_EXECUTION_PREVIEW_LEDGER sha256={ledger}", flush=True)
        print(f"ACP_EXECUTION_RUNTIME_SCHEMA_PASS version={RUNTIME_SCHEMA_VERSION}", flush=True)
        print(f"ACP_EXECUTION_PREVIEW_READY operations={url}/operations "
              f"postgres=127.0.0.1:{self.pg_port} temporal={address} runtime=127.0.0.1:{self.runtime_port} "
              f"admission={'opt-in' if self.goal else 'false'} "
              f"reference_start={'opt-in' if self.reference_sre_tenant else 'false'} "
              "model_egress=false protected_effects=false "
              f"reference_authority={'opt-in' if self.reference_authority is not None else 'false'}", flush=True)


def interrupted(*_):
    raise KeyboardInterrupt


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--state", type=Path, required=True, help="private new or initialized preview directory")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--runtime-source", type=Path, help=f"clean Runtime checkout at {RUNTIME_SHA}")
    mode.add_argument("--installed", action="store_true", help="use verified prebuilt executables from the installation")
    parser.add_argument("--check", action="store_true", help="verify startup and stop; preserve state")
    parser.add_argument("--enable-goal", action="store_true",
                        help="explicitly enable the non-dispatch Goal API using existing OAuth/scope settings")
    parser.add_argument("--reference-sre-tenant",
                        help="opt into isolated, reference-only SRE preparation for this tenant")
    parser.add_argument("--reference-client-ca", type=Path,
                        help="operator-provisioned PEM CA for the exact local ACP client identity")
    parser.add_argument("--reference-authority-config", type=Path,
                        help="owner-private isolated Decision/Guard mTLS configuration; admission only")
    args = parser.parse_args()
    tenant = args.reference_sre_tenant
    if tenant is not None and (not tenant or len(tenant.encode("utf-8")) > 255
                               or tenant.strip() != tenant or any(c in tenant for c in "\x00\r\n\t")):
        parser.error("invalid reference SRE tenant")
    if bool(tenant) != bool(args.reference_client_ca):
        parser.error("reference mode requires both tenant and operator client CA")
    authority = None
    if args.reference_authority_config is not None:
        if not tenant:
            parser.error("reference authority requires reference SRE tenant and client CA")
        try:
            authority = reference_authority_bytes(args.reference_authority_config)
        except (OSError, ValueError):
            parser.error("invalid private reference authority configuration")
    client_ca = None
    if args.reference_client_ca:
        try:
            if not args.reference_client_ca.is_file() or args.reference_client_ca.is_symlink():
                raise ValueError("client CA must be a regular PEM file")
            with args.reference_client_ca.open("rb") as stream:
                client_ca = stream.read(65537)
            if not client_ca or len(client_ca) > 65536:
                raise ValueError("invalid client CA size")
            ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER).load_verify_locations(cadata=client_ca.decode("ascii"))
        except (OSError, ValueError, UnicodeError) as exc:
            parser.error("invalid reference client CA")
    try:
        goal = goal_settings() if args.enable_goal else None
    except RuntimeError as exc:
        parser.error(str(exc))
    os.umask(0o077)
    state = args.state.absolute()
    if state.is_symlink() or (state.exists() and not state.is_dir()):
        raise SystemExit("state must be a private directory")
    if args.installed:
        try:
            if state.resolve().is_relative_to(ROOT):
                raise RuntimeError("installed preview state must be outside the installation")
            commit, tree = verify_install(ROOT)
            print(f"ACP_EXECUTION_INSTALL_VERIFIED acp_commit={commit} acp_tree={tree} runtime_commit={RUNTIME_SHA} guard_commit={GUARD_SHA}", flush=True)
        except (OSError, RuntimeError, ValueError) as exc:
            parser.error(str(exc))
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
                              or not (state / "temporal.db").is_file()
                              or not (state / "reference-tenant").is_file()
                              or (state / "reference-tenant").read_text() != (tenant or "") + "\n"):
                raise RuntimeError("state not initialized by this preview; use a new directory")
            if not fresh and client_ca is not None and (not (state / "reference-client-ca.pem").is_file()
                    or (state / "reference-client-ca.pem").read_bytes() != client_ca):
                raise RuntimeError("reference client CA changed; use a new directory")
            if not fresh:
                retain_reference_authority(state, authority, fresh=False)
            preview = Preview(state, args.runtime_source.resolve() if args.runtime_source else None,
                              goal, installed=args.installed, reference_sre_tenant=tenant, reference_client_ca=client_ca,
                              reference_authority=authority)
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
