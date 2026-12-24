#!/usr/bin/env python3
"""Check and exercise the exact, unsigned ACP offline preview; no dispatch."""
import argparse
from datetime import datetime, timezone
import base64
import hashlib
import http.client
import io
import json
import os
from pathlib import Path
import platform
import re
import stat
import subprocess
import tarfile
import tempfile
import time

COMMIT = re.compile(r"[a-f0-9]{40}\Z")
DIGEST = re.compile(r"[a-f0-9]{64}\Z")
DATE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z\Z")
FILES = {"BUILD-INFO.txt", "README.md", "SHA256SUMS", "bin/acp-goal",
         "bin/agent-control-panel", "docs/examples/issue-goal.example.json"}
DIRS = {"", "bin", "docs", "docs/examples"}
MAX_ARCHIVE = 64 * 1024 * 1024
MAX_UNPACKED = 96 * 1024 * 1024
MAX_REPLY = 64 * 1024
SOURCE_ROOT = Path(__file__).resolve().parents[2]


class Blocked(Exception):
    """Stable public diagnostic code; never include archive or child output."""


def require(ok, code):
    if not ok:
        raise Blocked(code)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def bounded_read(path, limit):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as stream:
            st = os.fstat(stream.fileno())
            require(stat.S_ISREG(st.st_mode) and st.st_size <= limit,
                    "ARCHIVE_FILE_INVALID")
            data = stream.read(limit + 1)
            require(len(data) == st.st_size <= limit, "ARCHIVE_FILE_INVALID")
            return data
    except OSError as exc:
        raise Blocked("ARCHIVE_UNAVAILABLE") from exc


def archive_payload(path, source, digest):
    require(COMMIT.fullmatch(source) and DIGEST.fullmatch(digest),
            "TRUSTED_IDENTITY_REQUIRED")
    root = f"acp-offline-preview-{source}-linux-amd64"
    require(path.name == root + ".tar.gz", "ARCHIVE_NAME_MISMATCH")
    raw = bounded_read(path, MAX_ARCHIVE)
    require(sha(raw) == digest, "ARCHIVE_DIGEST_MISMATCH")
    sidecar = bounded_read(path.with_name(path.name + ".sha256"), 1024)
    require(sidecar == f"{digest}  {path.name}\n".encode(), "ARCHIVE_SIDECAR_MISMATCH")
    data, seen, total = {}, set(), 0
    try:
        with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as archive:
            for member in archive:
                name = member.name.rstrip("/") if member.isdir() else member.name
                require(name not in seen, "ARCHIVE_DUPLICATE_MEMBER")
                seen.add(name)
                rel = "" if name == root else name.removeprefix(root + "/")
                require(name == root or name.startswith(root + "/"), "ARCHIVE_LAYOUT_INVALID")
                if member.isdir():
                    require(rel in DIRS and member.size == 0, "ARCHIVE_LAYOUT_INVALID")
                    continue
                require(member.isreg() and rel in FILES, "ARCHIVE_LAYOUT_INVALID")
                total += member.size
                require(0 <= member.size <= MAX_UNPACKED and total <= MAX_UNPACKED,
                        "ARCHIVE_SIZE_LIMIT")
                with archive.extractfile(member) as stream:
                    contents = stream.read(member.size + 1)
                require(len(contents) == member.size, "ARCHIVE_LAYOUT_INVALID")
                data[rel] = contents
        require(set(data) == FILES and seen == {root if not x else root + "/" + x
                                                  for x in FILES | DIRS},
                "ARCHIVE_LAYOUT_INVALID")
    except (tarfile.TarError, OSError, EOFError, ValueError) as exc:
        raise Blocked("ARCHIVE_INVALID") from exc
    expected_manifest = "".join(f"{sha(data[p])}  ./{p}\n"
                                for p in sorted(FILES - {"SHA256SUMS"})).encode()
    require(data["SHA256SUMS"] == expected_manifest, "FILE_CHECKSUM_MISMATCH")
    try:
        pairs = [line.split("=", 1) for line in data["BUILD-INFO.txt"].decode("ascii").splitlines()]
        info = dict(pairs)
    except (UnicodeError, ValueError) as exc:
        raise Blocked("BUILD_INFO_INVALID") from exc
    require(len(pairs) == len(info) == 7 and set(info) == {
        "tested_commit", "source_head", "tree", "platform", "preview_version",
        "build_date", "production"} and info["tested_commit"] == source
        and COMMIT.fullmatch(info["source_head"]) and COMMIT.fullmatch(info["tree"])
        and info["platform"] == "linux/amd64" and info["preview_version"] == f"preview-{source}"
        and DATE.fullmatch(info["build_date"]) and info["production"] == "false",
        "BUILD_INFO_INVALID")
    return root, info, data


def check_destination(parent, name):
    require(parent.is_dir() and not parent.is_symlink() and
            parent.absolute() == parent.resolve(), "INSTALL_PARENT_INVALID")
    if parent.stat().st_uid != os.getuid() or parent.stat().st_mode & 0o022:
        raise Blocked("INSTALL_PARENT_INVALID")
    root = parent / name
    require(not root.exists() and not root.is_symlink(), "INSTALL_EXISTS")
    return root


def materialize(parent, name, data):
    root = check_destination(parent, name)
    try:
        root.mkdir(mode=0o700)
    except FileExistsError as exc:
        raise Blocked("INSTALL_EXISTS") from exc
    for directory in ("bin", "docs", "docs/examples"):
        (root / directory).mkdir(mode=0o700)
    for path, content in data.items():
        with (root / path).open("xb") as stream:
            stream.write(content)
        (root / path).chmod(0o700 if path.startswith("bin/") else 0o600)
    return root


def source_environment():
    # Inherited Git overrides must not redirect the checked-out source;
    # make and Go use this same tree with a local SDK and read-only modules.
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env.update(GOTOOLCHAIN="local", GOWORK="off", GOENV="off", GOFLAGS="",
               CGO_ENABLED="0", GOOS="linux", GOARCH="amd64", GIT_TERMINAL_PROMPT="0")
    return env


def source_command(args, code, timeout=30):
    try:
        result = subprocess.run(args, cwd=SOURCE_ROOT, env=source_environment(),
                                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                timeout=timeout, check=False)
    except (OSError, subprocess.SubprocessError) as exc:
        raise Blocked(code) from exc
    require(result.returncode == 0, code)
    return result.stdout


def source_identity(source):
    require(COMMIT.fullmatch(source), "TRUSTED_IDENTITY_REQUIRED")
    top = source_command(["git", "rev-parse", "--show-toplevel"], "SOURCE_CHECKOUT_REQUIRED")
    require(os.fsdecode(top.rstrip(b"\n")) == str(SOURCE_ROOT), "SOURCE_CHECKOUT_REQUIRED")
    head = source_command(["git", "rev-parse", "HEAD"], "SOURCE_CHECKOUT_REQUIRED")
    require(head.strip() == source.encode(), "SOURCE_SHA_MISMATCH")
    status = source_command(["git", "status", "--porcelain", "--untracked-files=all",
                             "--ignored=matching"],
                            "SOURCE_STATUS_FAILED")
    require(not status, "SOURCE_NOT_CLEAN")
    tree = source_command(["git", "rev-parse", "HEAD^{tree}"], "SOURCE_TREE_INVALID")
    try:
        tree = tree.strip().decode("ascii")
    except UnicodeError as exc:
        raise Blocked("SOURCE_TREE_INVALID") from exc
    require(COMMIT.fullmatch(tree), "SOURCE_TREE_INVALID")
    # A Git-clean status and Go vcs.modified=false do not attest bytes when
    # ignored inputs, index hints or checkout filters hide worktree changes.
    entries = source_command(["git", "ls-tree", "-r", "-z", tree], "SOURCE_TREE_INVALID")
    try:
        for entry in entries.rstrip(b"\0").split(b"\0"):
            meta, raw_path = entry.split(b"\t", 1)
            mode, kind, expected = meta.split(b" ")
            require(kind == b"blob" and mode in (b"100644", b"100755"),
                    "SOURCE_TREE_INVALID")
            rel = Path(os.fsdecode(raw_path))
            require(not rel.is_absolute() and ".." not in rel.parts, "SOURCE_TREE_INVALID")
            path = SOURCE_ROOT / rel
            require(path.resolve(strict=True) == path and path.is_file(),
                    "SOURCE_NOT_CLEAN")
            st = path.stat()
            require(stat.S_ISREG(st.st_mode) and bool(st.st_mode & stat.S_IXUSR) == (mode == b"100755"),
                    "SOURCE_NOT_CLEAN")
            digest = hashlib.sha1(b"blob " + str(st.st_size).encode() + b"\0")
            read = 0
            with path.open("rb") as handle:
                for block in iter(lambda: handle.read(1024 * 1024), b""):
                    digest.update(block)
                    read += len(block)
            require(read == st.st_size and digest.hexdigest().encode() == expected,
                    "SOURCE_NOT_CLEAN")
    except (OSError, ValueError) as exc:
        raise Blocked("SOURCE_TREE_INVALID") from exc
    return tree


def build_source(work, source, tree):
    # Existing toolchain prerequisite check; build only the two allowlisted
    # offline binaries into our private temporary directory. No app or module
    # installation into the checkout, no credentials passed to verification.
    source_command(["make", "require-go"], "SOURCE_GO_REQUIRED")
    version = f"preview-{source}"
    date = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    data = {}
    for name in ("agent-control-panel", "acp-goal"):
        binary = work / name
        args = ["go", "build", "-mod=readonly", "-buildvcs=true",
                "-trimpath", "-o", str(binary)]
        if name == "agent-control-panel":
            args += ["-ldflags", f"-X main.version={version} -X main.buildDate={date}"]
        args.append(f"./cmd/{name}")
        source_command(args, "SOURCE_BUILD_FAILED", timeout=600)
        metadata = source_command(["go", "version", "-m", str(binary)], "SOURCE_BINARY_IDENTITY_INVALID")
        fields = metadata.splitlines()
        require(all(fields.count(b"\tbuild\t" + field) == 1 for field in
                    (b"vcs.revision=" + source.encode(), b"vcs.modified=false",
                     b"CGO_ENABLED=0")), "SOURCE_BINARY_IDENTITY_INVALID")
        data["bin/" + name] = bounded_read(binary, MAX_UNPACKED)
    require(source_identity(source) == tree, "SOURCE_TREE_INVALID")
    for rel, original in (("README.md", "docs/operations/OFFLINE-PREVIEW.md"),
                          ("docs/examples/issue-goal.example.json",
                           "docs/examples/issue-goal.example.json")):
        data[rel] = bounded_read(SOURCE_ROOT / original, MAX_REPLY)
    info = {"tested_commit": source, "source_head": source, "tree": tree,
            "platform": "linux/amd64", "preview_version": version,
            "build_date": date, "production": "false"}
    data["BUILD-INFO.txt"] = "".join(f"{k}={v}\n" for k, v in info.items()).encode("ascii")
    data["SHA256SUMS"] = "".join(f"{sha(data[p])}  ./{p}\n"
                                 for p in sorted(data)).encode("ascii")
    require(set(data) == FILES and sum(map(len, data.values())) <= MAX_UNPACKED,
            "SOURCE_PAYLOAD_INVALID")
    return info, data


def command(root, name, args, stdin=None):
    try:
        return subprocess.run([str(root / "bin" / name), *args], input=stdin,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              env={}, cwd=root, timeout=10, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise Blocked("CLI_EXECUTION_FAILED") from exc


def verify_goal(root, info):
    version = (f"agent-control-panel version {info['preview_version']}\ncommit: "
               f"{info['tested_commit']}\nbuild date: {info['build_date']}\nmodified: false\n").encode()
    for flag in ("-version", "--version"):
        result = command(root, "agent-control-panel", [flag])
        require(result.returncode == 0 and result.stdout == version, "CLI_VERSION_MISMATCH")
    manifest = "docs/examples/issue-goal.example.json"
    raw = (root / manifest).read_bytes()
    first = command(root, "acp-goal", ["prepare", "--file", manifest])
    second = command(root, "acp-goal", ["prepare", "--file", "-"], raw)
    require(first.returncode == second.returncode == 0 and first.stdout == second.stdout,
            "GOAL_PREPARE_FAILED")
    try:
        original, proposal = json.loads(raw), json.loads(first.stdout)
        expected = {k: v for k, v in original.items()
                    if k not in {"schema_version", "target", "idempotency_key"}}
        expected["kind"] = "github.issue.fix.v1"
        require(set(proposal) == {"schema", "target", "idempotency_key",
                                 "request_digest", "execution_input_base64"}
                and proposal["schema"] == "acp.issue-goal-submission/v1"
                and proposal["target"] == original["target"]
                and proposal["idempotency_key"] == original["idempotency_key"]
                and isinstance(proposal["request_digest"], str) and proposal["request_digest"]
                and json.loads(base64.b64decode(proposal["execution_input_base64"], validate=True))
                == expected, "GOAL_PROPOSAL_MISMATCH")
    except (ValueError, KeyError, TypeError) as exc:
        raise Blocked("GOAL_PROPOSAL_MISMATCH") from exc
    bad = command(root, "acp-goal", ["prepare", "--file", "-"], b"{}\n")
    require(bad.returncode != 0 and not bad.stdout, "GOAL_INVALID_ACCEPTED")
    return sha(first.stdout)


def request(port, path, method="GET"):
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
    try:
        connection.request(method, path, headers={"Cache-Control": "no-store"})
        response = connection.getresponse()
        body = response.read(MAX_REPLY + 1)
        require(len(body) <= MAX_REPLY, "OPERATIONS_RESPONSE_INVALID")
        return response.status, body
    except (OSError, http.client.HTTPException) as exc:
        raise Blocked("OPERATIONS_TRANSPORT_FAILED") from exc
    finally:
        connection.close()


def verify_operations(root):
    # This verifier starts exactly one owned process and never uses a configured
    # port, proxy, credentials, database, Runtime, or network outside loopback.
    with tempfile.TemporaryFile() as log:
        try:
            process = subprocess.Popen([str(root / "bin/agent-control-panel")],
                cwd=root, env={"LISTEN_ADDR": "127.0.0.1:0"},
                stdout=log, stderr=log)
        except OSError as exc:
            raise Blocked("OPERATIONS_START_FAILED") from exc
        port = None
        try:
            for _ in range(100):
                require(process.poll() is None, "OPERATIONS_START_FAILED")
                output = os.pread(log.fileno(), MAX_REPLY, 0)
                match = re.search(rb"control plane listening.* addr=127\.0\.0\.1:([1-9][0-9]*)", output)
                if match:
                    port = int(match[1])
                    break
                time.sleep(0.1)
            require(port is not None and 0 < port < 65536, "OPERATIONS_START_FAILED")
            require(request(port, "/livez") == (200, b"ok\n")
                    and request(port, "/readyz") == (200, b"ready\n"),
                    "OPERATIONS_HEALTH_MISMATCH")
            status, raw = request(port, "/api/v1/meta")
            require(status == 200 and json.loads(raw) ==
                    {"service": "agent-control-panel", "api_version": "v1"},
                    "OPERATIONS_META_MISMATCH")
            status, html = request(port, "/operations")
            require(status == 200 and b"No task admission or execution" in html,
                    "OPERATIONS_PAGE_MISMATCH")
            require(request(port, "/operations", "POST")[0] == 405
                    and request(port, "/api/v1/run-intents")[0] == 404,
                    "OPERATIONS_BOUNDARY_MISMATCH")
        except (ValueError, TypeError) as exc:
            raise Blocked("OPERATIONS_RESPONSE_INVALID") from exc
        finally:
            if process.poll() is None:
                process.terminate()
            try:
                process.wait(timeout=20)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
                raise Blocked("OWNED_PROCESS_STOP_TIMEOUT")
        require(process.returncode == 0, "OWNED_PROCESS_STOP_FAILED")
        try:
            request(port, "/livez")
        except Blocked as exc:
            require(str(exc) == "OPERATIONS_TRANSPORT_FAILED", "OWNED_PORT_STILL_LISTENING")
        else:
            raise Blocked("OWNED_PORT_STILL_LISTENING")


def receipt_identity(receipt, info):
    receipt.update(source_sha=info["tested_commit"], source_head=info["source_head"],
                   source_tree=info["tree"], version=info["preview_version"])


def verify_payload(receipt, temp, root, info, data, extract_to):
    installed = materialize(temp, root, data)
    proposal_digest = verify_goal(installed, info)
    receipt["checks"].append({"id": "goal", "status": "pass", "code": "GOAL_PROPOSAL_MATCH"})
    verify_operations(installed)
    receipt["checks"].append({"id": "operations", "status": "pass", "code": "OPERATIONS_READ_ONLY_VERIFIED"})
    if extract_to is not None:
        retained = materialize(extract_to, root, data)
        receipt["installation"] = str(retained)
    receipt["business_verification"] = "synthetic_goal_proposal_and_operations"
    receipt["evidence"] = {"proposal_sha256": proposal_digest, "owned_process_stopped": True}


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("command", choices=("doctor", "verify", "source"))
    parser.add_argument("--archive", type=Path, help="required for doctor/verify")
    parser.add_argument("--expect-source", required=True)
    parser.add_argument("--expect-sha256", help="required for doctor/verify")
    parser.add_argument("--extract-to", type=Path, help="private existing parent; verify/source only")
    parser.add_argument("--json", action="store_true", help="structured JSON (default)")
    args = parser.parse_args()
    receipt = {"schema_version": "1.0", "project": "acp",
               "target": "offline-source-preview" if args.command == "source" else "offline-preview",
               "overall": "blocked", "checks": [], "business_verification": "not_run",
               "dispatch": False, "production": False}
    try:
        require(platform.system() == "Linux" and platform.machine() == "x86_64",
                "PLATFORM_UNSUPPORTED")
        if args.command == "source":
            require(args.archive is None and args.expect_sha256 is None, "SOURCE_MODE_INVALID")
            tree = source_identity(args.expect_source)
            root = f"acp-source-preview-{args.expect_source}-linux-amd64"
            if args.extract_to is not None:
                check_destination(args.extract_to, root)
            receipt["checks"].append({"id": "source", "status": "pass", "code": "SOURCE_IDENTITY_VERIFIED"})
            with tempfile.TemporaryDirectory(prefix="acp-source-") as temp:
                work = Path(temp)
                info, data = build_source(work, args.expect_source, tree)
                receipt_identity(receipt, info)
                receipt["checks"].append({"id": "build", "status": "pass", "code": "SOURCE_BUILD_VERIFIED"})
                verify_payload(receipt, work, root, info, data, args.extract_to)
        else:
            require(args.archive is not None and args.expect_sha256 is not None,
                    "TRUSTED_IDENTITY_REQUIRED")
            require(args.command == "verify" or args.extract_to is None, "INSTALL_MODE_INVALID")
            root, info, data = archive_payload(args.archive, args.expect_source, args.expect_sha256)
            receipt_identity(receipt, info)
            receipt["checks"].append({"id": "archive", "status": "pass", "code": "ARCHIVE_VERIFIED"})
            if args.command == "verify":
                if args.extract_to is not None:
                    check_destination(args.extract_to, root)
                with tempfile.TemporaryDirectory(prefix="acp-offline-") as temp:
                    verify_payload(receipt, Path(temp), root, info, data, args.extract_to)
        receipt["overall"] = "pass"
    except Blocked as exc:
        receipt["checks"].append({"id": "verification", "status": "fail", "code": str(exc)})
    except OSError:
        receipt["checks"].append({"id": "verification", "status": "fail", "code": "LOCAL_IO_FAILED"})
    print(json.dumps(receipt, ensure_ascii=False, separators=(",", ":")))
    return 0 if receipt["overall"] == "pass" else 1


if __name__ == "__main__":
    raise SystemExit(main())
