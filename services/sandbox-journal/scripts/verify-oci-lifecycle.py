#!/usr/bin/env python3
"""Fixed disposable OCI recovery fixture; NOT a provider or Permit/release authority."""
import hashlib
import json
import os
from pathlib import Path
import re
import select
import signal
import stat
import subprocess
import sys
import time
import uuid

ID = re.compile(r"[0-9a-f]{64}\Z")
NONCE = re.compile(r"[0-9a-f]{32}\Z")
FIXTURE = "acp.synthetic-oci-lifecycle.v1"
EXECUTION_SPEC_SCHEMA = "acp.synthetic-oci-execution-spec.v1"


class Hold(RuntimeError):
    pass


def require(ok, reason):
    if not ok:
        raise Hold(reason)


def docker(*args):
    try:
        result = subprocess.run(["docker", *args], check=True, text=True,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=12)
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired, OSError) as exc:
        raise Hold("Docker operation unverified: " + args[0]) from exc
    return result.stdout.strip()


def local_engine():
    # Never run the fixture against an SSH/TCP target, even if a context is set.
    override = os.environ.get("DOCKER_HOST", "")
    require(not override or override.startswith("unix://"), "nonlocal Docker override")
    endpoint = docker("context", "inspect", docker("context", "show"),
                      "--format", "{{.Endpoints.docker.Host}}")
    require(endpoint.startswith("unix://"), "nonlocal Docker context")
    value = docker("info", "--format", "{{.ID}}")
    require(bool(value) and len(value) < 128 and value != "<no value>", "daemon identity")
    return value


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def publish(path, obj):
    raw = canonical(obj)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(raw)
        f.flush()
        os.fsync(f.fileno())
    fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)
    return digest(raw)


def read_record(path, expected):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as f:
        info = os.fstat(f.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid()
                and stat.S_IMODE(info.st_mode) == 0o600 and info.st_size <= 4096,
                "private recovery record required")
        raw = f.read(4097)
    require(len(raw) <= 4096 and digest(raw) == expected, "record digest mismatch")
    data = json.loads(raw)
    require(canonical(data) == raw, "noncanonical recovery record")
    return data


def scope(nonce):
    require(bool(NONCE.fullmatch(nonce)), "fixture nonce")
    return {"schema": FIXTURE, "tenant": "synthetic-tenant", "run": "run-" + nonce,
            "runtime_attempt": "attempt-" + nonce, "sandbox": "sandbox-" + nonce,
            "command": "command-" + nonce, "synthetic_permit": "fixture-only-" + nonce}


def runtime_scope(nonce):
    # The dedicated CI bootstrap obtains a Run receipt from the actual Runtime
    # API and seeds disposable Attempt/Turn rows. Guard independently rereads
    # their authority over mTLS; environment values alone cannot authorize.
    value = scope(nonce)
    value["tenant"] = os.environ.get("GUARD_RUNTIME_TENANT", "")
    value["run"] = os.environ.get("GUARD_RUNTIME_RUN", "")
    value["runtime_attempt"] = os.environ.get("ACP_OCI_RUNTIME_ATTEMPT", "")
    require(value["tenant"] == "tenant-1", "isolated Runtime tenant required")
    for key in ("run", "runtime_attempt"):
        require(str(uuid.UUID(value[key])) == value[key], "canonical Runtime UUID required")
    return value


def inspect(cid):
    require(bool(ID.fullmatch(cid)), "full immutable container ID required")
    data = json.loads(docker("container", "inspect", cid))
    require(isinstance(data, list) and len(data) == 1 and data[0]["Id"] == cid,
            "original container identity mismatch")
    return data[0]


def oom_policy_form(host_config):
    # Docker's optional boolean may be materialized as false at start.
    # On this fixed cgroup-v2 fixture only, require the field to be present
    # and reject disabling OOM killing or any ambiguous value/type.
    require("OomKillDisable" in host_config, "OOM kill policy missing")
    value = host_config["OomKillDisable"]
    require(value is None or value is False, "OOM kill policy must not disable killing")
    return "null" if value is None else "false"


def execution_spec_digest(live):
    # Fixture-local observation, NOT the normative cross-service OCI contract.
    # Hash the daemon's complete configuration objects, not caller arguments.
    # Never persist or print raw configuration (even in this synthetic fixture).
    snapshot = {"schema": EXECUTION_SPEC_SCHEMA}
    for key, expected in (("Config", dict), ("HostConfig", dict),
                          ("Mounts", list), ("Path", str), ("Args", list)):
        value = live.get(key)
        require(type(value) is expected, "incomplete execution configuration")
        snapshot[key] = value
    require(bool(snapshot["Config"]) and bool(snapshot["HostConfig"])
            and snapshot["Path"].startswith("/")
            and all(type(v) is str for v in snapshot["Args"])
            and all(type(v) is dict for v in snapshot["Mounts"]),
            "invalid execution configuration")
    # Only this observed optional bool is normalized. Everything else is
    # retained exactly, including unknown fields. Do not mutate inspect data.
    host = dict(snapshot["HostConfig"])
    oom_policy_form(host)
    host["OomKillDisable"] = False
    snapshot["HostConfig"] = host
    return "sha256:" + digest(canonical(snapshot))


def configuration_drift_fields(before, after):
    # Diagnostics only: never output values, labels, environment keys or paths
    # taken from the container. Compare top-level inspect configuration fields
    # and known Docker schema member names, not arbitrary map keys.
    changed = []
    for section in ("Config", "HostConfig", "Mounts", "Path", "Args"):
        left, right = before.get(section), after.get(section)
        if canonical(left) == canonical(right):
            continue
        if section in ("Config", "HostConfig") and type(left) is dict and type(right) is dict:
            for key in sorted(set(left) | set(right)):
                if key not in left or key not in right or canonical(left[key]) != canonical(right[key]):
                    # Docker configuration member names are identifiers.
                    # Unknown/non-identifier keys are deliberately redacted.
                    known = key if re.fullmatch(r"[A-Za-z][A-Za-z0-9]{0,63}", key) else "<redacted>"
                    changed.append(section + "." + known)
        else:
            changed.append(section)
    return sorted(set(changed))


def diagnose_configuration_drift(before, after, stage):
    if execution_spec_digest(before) != execution_spec_digest(after):
        fields = configuration_drift_fields(before, after)
        print("OCI_CONFIG_DRIFT stage=" + stage + " fields=" + ",".join(fields),
              file=sys.stderr, flush=True)


def validate_never_started(live):
    s = live.get("State")
    require(type(s) is dict and s.get("Status") == "created"
            and all(s.get(k) is False for k in ("Running", "Paused", "Restarting", "Dead"))
            and type(s.get("Pid")) is int and s["Pid"] == 0
            and all(type(s.get(k)) is str and
                    re.fullmatch(r"0001-01-01T00:00:00(?:\.0+)?Z", s[k])
                    for k in ("StartedAt", "FinishedAt"))
            and type(live.get("RestartCount")) is int and live["RestartCount"] == 0,
            "original never-started state unverified")


def validate_binding(b, live):
    require(set(b) == {"scope", "nonce", "engine", "image", "id",
                       "execution_spec_schema", "execution_spec_digest"}, "binding shape")
    require(b["execution_spec_schema"] == EXECUTION_SPEC_SCHEMA,
            "original execution configuration schema mismatch")
    expected_scope = (scope(b["nonce"]) if b["scope"].get("tenant") == "synthetic-tenant"
                      else runtime_scope(b["nonce"]))
    require(b["scope"] == expected_scope and b["engine"] == local_engine(),
            "scope or engine mismatch")
    require(bool(ID.fullmatch(b["id"])) and b["image"].startswith("sha256:")
            and bool(ID.fullmatch(b["image"][7:])), "binding identity")
    labels = live["Config"]["Labels"] or {}
    require(live["Id"] == b["id"] and live["Image"] == b["image"]
            and live["Name"] == "/acp-sandbox-oci-life-" + b["nonce"]
            and labels.get("acp.oci.fixture") == FIXTURE
            and labels.get("acp.oci.binding") == digest(canonical(b["scope"]))
            and live["HostConfig"]["RestartPolicy"]["Name"] == "no"
            and live["RestartCount"] == 0, "original object binding mismatch")
    require(b["execution_spec_digest"] == execution_spec_digest(live),
            "original execution configuration mismatch")


def live_state(b, original):
    live = inspect(b["id"])
    validate_binding(b, live)
    s = live["State"]
    require(s["Running"] and not s["Paused"] and not s["Restarting"]
            and s["Pid"] > 0 and s["StartedAt"] == original["started_at"]
            and s["Pid"] == original["pid"], "original active incarnation unverified")
    return live


def present(cid):
    return cid in docker("container", "ls", "--all", "--no-trunc", "--filter",
                         "id=" + cid, "--format", "{{.ID}}").splitlines()


def terminal_state(b, original):
    terminal = inspect(b["id"])
    validate_binding(b, terminal)
    s = terminal["State"]
    require(not s["Running"] and not s["Paused"] and not s["Restarting"]
            and s["Pid"] == 0 and s["ExitCode"] == 137 and not s["OOMKilled"]
            and s["StartedAt"] == original["started_at"] and not s["FinishedAt"].startswith("0001-"),
            "terminal incarnation unverified")


def recover(path, expected, pause_after_wait=False):
    record = read_record(path, expected)
    require(set(record) == {"binding", "started_at", "pid"}, "running receipt shape")
    b = record["binding"]
    # A live source lookup must succeed and match the exact durable identity.
    # Never adopt a name match, missing object, stale start timestamp or label.
    current = inspect(b["id"])
    validate_binding(b, current)
    if current["State"]["Running"]:
        live_state(b, record)
        docker("container", "kill", "--signal", "KILL", b["id"])
        require(docker("container", "wait", b["id"]) == "137", "wait exit unverified")
        terminal_state(b, record)
        if pause_after_wait:
            # Actual fault injection before removing the stopped object.
            print("OCI_ORIGINAL_WAIT_CONFIRMED_BEFORE_REMOVE", flush=True)
            time.sleep(45)
            raise Hold("parent did not crash recovery process")
    else:
        require(not pause_after_wait, "expected live original for first recovery")
        terminal_state(b, record)
        require(docker("container", "wait", b["id"]) == "137", "replayed wait unverified")
        print("OCI_RECOVERY_REUSED_ORIGINAL_TERMINAL", flush=True)
    # Non-force removal only after exact terminal readback.
    require(docker("container", "rm", b["id"]) == b["id"], "remove response unverified")
    require(local_engine() == b["engine"] and not present(b["id"]), "original object still present")
    print("OCI_ORIGINAL_WAIT_AND_REMOVE_PASS", flush=True)


def recovery_process(path, expected, success):
    result = subprocess.run([sys.executable, "-I", "-B", __file__, "--recover",
                             str(path), expected], text=True, capture_output=True, timeout=45)
    if success:
        require(result.returncode == 0 and result.stdout.splitlines() == [
                    "OCI_RECOVERY_REUSED_ORIGINAL_TERMINAL", "OCI_ORIGINAL_WAIT_AND_REMOVE_PASS"],
                "independent recovery failed: " + result.stderr[-300:])
        print(result.stdout.strip(), flush=True)
    else:
        require(result.returncode == 1 and result.stderr.startswith("OCI_LIFECYCLE_HOLD:")
                and "_PASS" not in result.stdout, "negative recovery accepted")


def apply_fixture_memory_drift(b):
    # Only the exact, already bound, never-started synthetic object.
    cid = b["id"]
    initial = inspect(cid)
    validate_binding(b, initial)
    validate_never_started(initial)
    require(initial["HostConfig"]["Memory"] == 67108864
            and initial["HostConfig"]["MemorySwap"] == 67108864,
            "unexpected original fixture memory limits")
    require(docker("container", "update", "--memory", "128m", "--memory-swap", "128m", cid)
            == cid, "fixture config update unverified")
    changed = inspect(cid)
    validate_never_started(changed)
    changed_digest = execution_spec_digest(changed)
    require(changed["HostConfig"]["Memory"] == 134217728
            and changed["HostConfig"]["MemorySwap"] == 134217728
            and changed_digest != b["execution_spec_digest"], "real memory drift not observed")
    validate_binding({**b, "execution_spec_digest": changed_digest}, changed)
    try:
        validate_binding(b, changed)
    except Hold as exc:
        require(str(exc) == "original execution configuration mismatch", "unexpected real drift rejection")
    else:
        raise Hold("real configuration drift accepted original binding")
    validate_never_started(inspect(cid))
    return changed_digest


def restore_fixture_memory(b, changed_digest):
    require(type(changed_digest) is str and changed_digest.startswith("sha256:")
            and bool(ID.fullmatch(changed_digest[7:]))
            and changed_digest != b["execution_spec_digest"], "expected changed digest")
    cid = b["id"]
    changed = inspect(cid)
    validate_never_started(changed)
    validate_binding({**b, "execution_spec_digest": changed_digest}, changed)
    require(changed["HostConfig"]["Memory"] == 134217728
            and changed["HostConfig"]["MemorySwap"] == 134217728,
            "unexpected changed fixture memory limits")
    require(docker("container", "update", "--memory", "64m", "--memory-swap", "64m", cid)
            == cid, "fixture config restore unverified")
    restored = inspect(cid)
    validate_binding(b, restored)
    validate_never_started(restored)
    return restored


def observe_real_memory_drift(b, initial):
    changed_digest = apply_fixture_memory_drift(b)
    print("OCI_REAL_CONFIG_DRIFT_DENIED_BEFORE_START", flush=True)
    restored = restore_fixture_memory(b, changed_digest)
    diagnose_configuration_drift(initial, restored, "after-restore")
    print("OCI_REAL_CONFIG_RESTORE_PASS", flush=True)
    return changed_digest


def fixture_owner_probe(mode, path, expected, changed_digest=None):
    # Internal CI subprocess, fixed fixture only. The caller cannot select
    # an object from an ActionRequest, provide Docker flags or invoke start.
    require(path.is_absolute() and path.name == "binding.json"
            and path.parent.name == "lifecycle" and not path.parent.is_symlink(),
            "original fixture receipt required")
    b = read_record(path, expected)
    require(os.environ.get("ACP_OCI_LIVE_RECEIPT") == str(path)
            and os.environ.get("ACP_OCI_LIVE_HASH") == expected,
            "owner fixture scope required")
    if mode == "--observe-created":
        current = inspect(b["id"])
        validate_binding(b, current)
        validate_never_started(current)
        print(canonical(guard_arguments(b)).decode(), flush=True)
    elif mode == "--fixture-drift":
        require(changed_digest == os.environ.get("ACP_OCI_LIVE_CHANGED_DIGEST"),
                "original observed changed digest required")
        require(apply_fixture_memory_drift(b) == changed_digest, "changed digest drifted")
        print("OCI_OWNER_DRIFT_APPLIED", flush=True)
    elif mode == "--fixture-restore":
        require(changed_digest == os.environ.get("ACP_OCI_LIVE_CHANGED_DIGEST"),
                "original observed changed digest required")
        restore_fixture_memory(b, changed_digest)
        print("OCI_OWNER_ORIGINAL_RESTORED", flush=True)
    else:
        raise Hold("unknown fixture owner mode")


def run_guard_while_created(work, expected, b, changed_digest):
    binary = os.environ.get("ACP_OCI_LEDGER_TEST_BINARY")
    if not binary:
        return False
    require(Path(binary).is_absolute() and Path(binary).is_file()
            and os.environ.get("ACP_OCI_CONTRACT_FIXTURE") and os.environ.get("GUARD_PG_DSN"),
            "pinned test binary and private fixture/database required")
    env = dict(os.environ, ACP_OCI_LIVE_PYTHON=sys.executable,
               ACP_OCI_LIVE_SCRIPT=str(Path(__file__).resolve()),
               ACP_OCI_LIVE_RECEIPT=str(work / "binding.json"),
               ACP_OCI_LIVE_HASH=expected, ACP_OCI_LIVE_CHANGED_DIGEST=changed_digest)
    # Parent owns the lifetime. Any child failure aborts before start;
    # the existing exact-ID finally cleanup still runs.
    validate_binding(b, inspect(b["id"]))
    validate_never_started(inspect(b["id"]))
    subprocess.run([binary, "-test.v", "-test.count=1",
                    "-test.run=^TestACPObservedOCIPermitLedger$", "-test.timeout=90s"],
                   env=env, timeout=100, check=True)
    current = inspect(b["id"])
    validate_binding(b, current)
    validate_never_started(current)
    print("OCI_OWNER_GATE_ORIGINAL_STILL_CREATED_PASS", flush=True)
    return True


def retire_guard_fixture(b):
    # Never start the exact object whose synthetic Guard claims are now
    # UNKNOWN/revoked. Removal is non-force and only for the original
    # fixture-owned full ID after a fresh never-started check.
    current = inspect(b["id"])
    validate_binding(b, current)
    validate_never_started(current)
    require(docker("container", "rm", b["id"]) == b["id"], "guard fixture remove unverified")
    require(local_engine() == b["engine"] and not present(b["id"]), "guard fixture still present")
    print("OCI_OWNER_GATE_RETIRED_WITHOUT_START", flush=True)


def run(image, directory, flags):
    parent = Path(directory)
    require(parent.is_absolute() and parent.is_dir()
            and stat.S_IMODE(parent.stat().st_mode) == 0o700, "private fixture directory")
    work = parent / "lifecycle"
    work.mkdir(mode=0o700)
    nonce = uuid.uuid4().hex
    name = "acp-sandbox-oci-life-" + nonce
    engine = local_engine()
    image_id = docker("image", "inspect", image, "--format", "{{.Id}}")
    require(image_id.startswith("sha256:") and bool(ID.fullmatch(image_id[7:])), "fixture image ID")
    # Only the original never-started Guard object uses the Runtime scope.
    # The independent recovery canary retains its own synthetic identity.
    identity = runtime_scope(nonce) if os.environ.get("ACP_OCI_LEDGER_TEST_BINARY") else scope(nonce)
    owned = []
    fds = []
    controller = None

    def create(binding):
        cid = docker("container", "create", *flags, "--name", name, "--restart=no",
                     "--cpus=0.25", "--label", "acp.oci.fixture=" + FIXTURE,
                     "--label", "acp.oci.binding=" + digest(canonical(binding)),
                     image_id, "lifecycle")
        require(bool(ID.fullmatch(cid)), "create did not return full ID")
        owned.append(cid)
        return cid

    def create_bound():
        cid = create(identity)
        initial = inspect(cid)
        validate_never_started(initial)
        b = {"scope": identity, "nonce": nonce, "engine": engine, "image": image_id,
             "id": cid, "execution_spec_schema": EXECUTION_SPEC_SCHEMA,
             "execution_spec_digest": execution_spec_digest(initial)}
        print("OCI_OOM_POLICY_OBSERVED stage=created form=" +
              oom_policy_form(initial["HostConfig"]), flush=True)
        validate_binding(b, initial)
        binding_hash = publish(work / "binding.json", b)
        require(read_record(work / "binding.json", binding_hash) == b, "binding replay")
        return cid, initial, b, binding_hash

    try:
        cid, initial, b, binding_hash = create_bound()
        changed_digest = observe_real_memory_drift(b, initial)
        publish_guard_contract_fixture(b, changed_digest)
        if run_guard_while_created(work, binding_hash, b, changed_digest):
            guard_cid, guard_scope = cid, identity
            retire_guard_fixture(b)
            # Preserve the original Guard receipt; independent lifecycle
            # canary gets a new nonce, name, scope, object and receipt.
            work = parent / "recovery"
            work.mkdir(mode=0o700)
            nonce = uuid.uuid4().hex
            name = "acp-sandbox-oci-life-" + nonce
            identity = scope(nonce)
            cid, initial, b, binding_hash = create_bound()
            require(cid != guard_cid and identity != guard_scope and not present(guard_cid),
                    "independent lifecycle fixture required")
            print("OCI_DISTINCT_LIFECYCLE_OBJECT_PASS", flush=True)
        # Re-observe the exact object immediately before the existing fixed
        # synthetic start. This is not an atomic provider/authorization fence.
        fresh = inspect(cid)
        diagnose_configuration_drift(initial, fresh, "before-start")
        validate_binding(b, fresh)
        validate_never_started(fresh)
        with open(work / "controller.log", "wb") as output:
            controller = subprocess.Popen(["docker", "container", "start", "--attach", cid],
                                          stdout=output, stderr=subprocess.STDOUT)
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            if "OCI_LIFECYCLE_READY" in (work / "controller.log").read_text().splitlines():
                break
            require(controller.poll() is None, "controller exited before readiness")
            time.sleep(.05)
        else:
            raise Hold("lifecycle readiness timeout")
        require("OCI_KERNEL_PROFILE_PASS" in (work / "controller.log").read_text().splitlines(),
                "actual kernel profile missing")
        live = inspect(cid)
        print("OCI_OOM_POLICY_OBSERVED stage=started form=" +
              oom_policy_form(live["HostConfig"]), flush=True)
        diagnose_configuration_drift(initial, live, "after-start")
        validate_binding(b, live)
        s = live["State"]
        original = {"binding": b, "started_at": s["StartedAt"], "pid": s["Pid"]}
        live_state(b, original)
        expected = publish(work / "running.json", original)
        pids = docker("container", "top", cid, "-eo", "pid").splitlines()[1:]
        pids = {int(p.strip()) for p in pids}
        require(len(pids) == 2 and original["pid"] in pids, "original init and detached child required")
        poll = select.poll()
        for pid in pids:
            fd = os.pidfd_open(pid)
            fds.append(fd)
            poll.register(fd, select.POLLIN)
        require(not poll.poll(0), "process already exited")
        # Real abrupt loss of the attached Docker controller, NOT a stop.
        controller.kill()
        require(controller.wait(timeout=5) == -signal.SIGKILL, "controller not SIGKILLed")
        live_state(b, original)
        require(not poll.poll(0), "daemon-owned workload did not survive controller loss")
        print("OCI_CONTROLLER_SIGKILL_WORKLOAD_SURVIVES", flush=True)

        tampered = {**original, "pid": original["pid"] + 1}
        wrong = work / "tampered.json"
        wrong_hash = publish(wrong, tampered)
        recovery_process(wrong, expected, False)  # bytes do not match pinned receipt
        recovery_process(wrong, wrong_hash, False)  # even valid bytes, wrong actual incarnation
        live_state(b, original)
        require(not poll.poll(0), "negative recovery touched original")
        print("OCI_TAMPERED_AND_WRONG_INCARNATION_DENIED", flush=True)

        # Kill a different recovery process after daemon wait, before removal.
        log = work / "recovery.log"
        with open(log, "wb") as output:
            stopping = subprocess.Popen([sys.executable, "-I", "-B", __file__, "--stop-and-pause",
                                         str(work / "running.json"), expected],
                                        stdout=output, stderr=subprocess.STDOUT)
        try:
            deadline = time.monotonic() + 20
            while time.monotonic() < deadline:
                if "OCI_ORIGINAL_WAIT_CONFIRMED_BEFORE_REMOVE" in log.read_text().splitlines():
                    break
                require(stopping.poll() is None, "first recovery exited: " + log.read_text()[-300:])
                time.sleep(.05)
            else:
                raise Hold("original wait readiness timeout")
            stopping.kill()
            require(stopping.wait(timeout=5) == -signal.SIGKILL, "recovery not SIGKILLed")
            terminal_state(b, original)
            print("OCI_RECOVERY_SIGKILL_AFTER_WAIT_BEFORE_REMOVE", flush=True)
        finally:
            if stopping.poll() is None:
                stopping.kill()
                stopping.wait(timeout=5)

        recovery_process(work / "running.json", expected, True)
        deadline = time.monotonic() + 10
        exited = set()
        while time.monotonic() < deadline and len(exited) < len(fds):
            for fd, events in poll.poll(100):
                require(bool(events & select.POLLIN), "pidfd exit unverified")
                exited.add(fd)
                poll.unregister(fd)
        require(exited == set(fds), "init/descendant not terminated")
        print("OCI_ORIGINAL_AND_DETACHED_PIDFD_EXIT_PASS", flush=True)

        # An object with the same name is not the original incarnation.
        replacement = create(scope(uuid.uuid4().hex))
        require(replacement != cid and not present(cid), "replacement identity")
        recovery_process(work / "running.json", expected, False)
        require(inspect(replacement)["State"]["Status"] == "created", "replacement was touched")
        print("OCI_SAME_NAME_REPLACEMENT_DENIED", flush=True)
    finally:
        if controller is not None and controller.poll() is None:
            controller.kill()
            controller.wait(timeout=5)
        for fd in fds:
            os.close(fd)
        # Failure-only harness cleanup of exact IDs returned by its own create.
        for cid in owned:
            if present(cid):
                docker("container", "rm", "-f", cid)
    print("SANDBOX_OCI_LIFECYCLE_PASS: synthetic recovery only; no Permit or release authority", flush=True)


def guard_arguments(binding):
    s = binding["scope"]
    request = {"schema": "acp.synthetic-oci-request.v1", "tenant_id": s["tenant"],
               "run_id": s["run"], "runtime_attempt_id": s["runtime_attempt"],
               "sandbox_uid": s["sandbox"], "command_id": s["command"], "mode": "lifecycle"}
    return {"runtime_attempt_id": s["runtime_attempt"], "sandbox_uid": s["sandbox"],
                 "command_id": s["command"], "request_digest": "sha256:" + digest(canonical(request)),
                 "engine_id": binding["engine"], "container_id": binding["id"],
                 "image_id": binding["image"], "execution_spec_digest": binding["execution_spec_digest"]}


def publish_guard_contract_fixture(binding, changed_digest):
    # Optional CI-only transfer of synthetic observation, never an attestation
    # or Permit. No raw Docker inspect, credentials or synthetic_permit leave
    # this harness. The original configuration and scope came from the fixed
    # disposable workload; Run/Attempt originate from the isolated Runtime.
    # No production identity, capability authorization or effect is granted.
    destination = os.environ.get("ACP_OCI_CONTRACT_FIXTURE")
    if not destination:
        return
    path = Path(destination)
    require(path.is_absolute() and path.name == "binding.json"
            and not path.parent.is_symlink(), "private contract fixture path")
    info = path.parent.stat()
    require(stat.S_ISDIR(info.st_mode) and info.st_uid == os.getuid()
            and stat.S_IMODE(info.st_mode) == 0o700, "private contract fixture directory")
    s = binding["scope"]
    arguments = guard_arguments(binding)
    # The alternate digest came from a real daemon observation of the
    # exact never-started fixture after a bounded memory-limit update.
    require(type(changed_digest) is str and changed_digest.startswith("sha256:")
            and bool(ID.fullmatch(changed_digest[7:]))
            and changed_digest != arguments["execution_spec_digest"],
            "observed config digest missing or unchanged")
    publish(path, {"schema": "acp.synthetic-oci-guard-binding.v1",
                   "execution_spec_schema": EXECUTION_SPEC_SCHEMA, "synthetic_only": True,
                   "tenant_id": s["tenant"], "run_id": s["run"], "arguments": arguments,
                   "changed_execution_spec_digest": changed_digest})
    print("OCI_GUARD_CONTRACT_FIXTURE_WRITTEN synthetic_only=true", flush=True)


def main():
    try:
        if len(sys.argv) == 4 and sys.argv[1] in {"--recover", "--stop-and-pause"}:
            recover(Path(sys.argv[2]), sys.argv[3], sys.argv[1] == "--stop-and-pause")
        elif len(sys.argv) == 4 and sys.argv[1] == "--observe-created":
            fixture_owner_probe(sys.argv[1], Path(sys.argv[2]), sys.argv[3])
        elif len(sys.argv) == 5 and sys.argv[1] in {"--fixture-drift", "--fixture-restore"}:
            fixture_owner_probe(sys.argv[1], Path(sys.argv[2]), sys.argv[3], sys.argv[4])
        elif len(sys.argv) > 4 and sys.argv[3] == "--":
            run(sys.argv[1], sys.argv[2], sys.argv[4:])
        else:
            raise Hold("fixed fixture mode required")
    except (Hold, OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as exc:
        print("OCI_LIFECYCLE_HOLD: " + str(exc), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
