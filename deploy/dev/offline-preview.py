#!/usr/bin/env python3
"""Check and exercise the exact, unsigned ACP offline preview; no dispatch."""
import argparse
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
                log.seek(0)
                output = log.read(MAX_REPLY)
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


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("doctor", "verify"))
    parser.add_argument("--archive", type=Path, required=True)
    parser.add_argument("--expect-source", required=True)
    parser.add_argument("--expect-sha256", required=True)
    parser.add_argument("--extract-to", type=Path, help="private existing parent; verify only")
    parser.add_argument("--json", action="store_true", help="structured JSON (default)")
    args = parser.parse_args()
    receipt = {"schema_version": "1.0", "project": "acp", "target": "offline-preview",
               "overall": "blocked", "checks": [], "business_verification": "not_run",
               "dispatch": False, "production": False}
    try:
        require(platform.system() == "Linux" and platform.machine() == "x86_64",
                "PLATFORM_UNSUPPORTED")
        require(args.command == "verify" or args.extract_to is None, "INSTALL_MODE_INVALID")
        root, info, data = archive_payload(args.archive, args.expect_source, args.expect_sha256)
        receipt.update(source_sha=info["tested_commit"], source_head=info["source_head"],
                       source_tree=info["tree"], version=info["preview_version"])
        receipt["checks"].append({"id": "archive", "status": "pass", "code": "ARCHIVE_VERIFIED"})
        if args.command == "verify":
            if args.extract_to is not None:
                check_destination(args.extract_to, root)
            with tempfile.TemporaryDirectory(prefix="acp-offline-") as temp:
                installed = materialize(Path(temp), root, data)
                proposal_digest = verify_goal(installed, info)
                receipt["checks"].append({"id": "goal", "status": "pass", "code": "GOAL_PROPOSAL_MATCH"})
                verify_operations(installed)
                receipt["checks"].append({"id": "operations", "status": "pass", "code": "OPERATIONS_READ_ONLY_VERIFIED"})
                if args.extract_to is not None:
                    retained = materialize(args.extract_to, root, data)
                    receipt["installation"] = str(retained)
                receipt["business_verification"] = "synthetic_goal_proposal_and_operations"
                receipt["evidence"] = {"proposal_sha256": proposal_digest, "owned_process_stopped": True}
        receipt["overall"] = "pass"
    except Blocked as exc:
        receipt["checks"].append({"id": "verification", "status": "fail", "code": str(exc)})
    except OSError:
        receipt["checks"].append({"id": "verification", "status": "fail", "code": "LOCAL_IO_FAILED"})
    print(json.dumps(receipt, ensure_ascii=False, separators=(",", ":")))
    return 0 if receipt["overall"] == "pass" else 1


if __name__ == "__main__":
    raise SystemExit(main())
