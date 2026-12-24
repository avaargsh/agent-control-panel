"""Operator-launched, one-observation stdio MCP adapter for the existing SRE CLI.

This local development adapter is NOT a Guard/ACP authorization endpoint.
Never attach it directly to an untrusted model or deploy it remotely.
"""

import argparse
import asyncio
import hashlib
import json
import os
import re
from pathlib import Path
import stat
import subprocess
import tempfile
from urllib.parse import urlsplit

from mcp.server import Server
from mcp.server.stdio import stdio_server
from mcp.types import CallToolResult, TextContent, Tool

from issue_mcp_client import unique_json

TOOL = "sre_alert_observation"
MAX_BUNDLE = 8 << 20
SHA256 = re.compile(r"[0-9a-f]{64}\Z")


def loopback(value, https_only=False):
    u = urlsplit(value)
    schemes = ("https",) if https_only else ("https", "http")
    if u.scheme not in schemes or not u.port or value != f"{u.scheme}://127.0.0.1:{u.port}":
        raise ValueError("exact numeric loopback origin required")
    return value


def private_directory(path):
    if not path.is_absolute() or path.resolve() != path:
        raise ValueError("absolute non-symlink directory required")
    info = path.stat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o700:
        raise ValueError("private operator-owned directory required")


def absolute_file(path):
    if not path.is_absolute() or path.resolve() != path or not path.is_file():
        raise ValueError("absolute operator-controlled file required")
    return str(path)


def pinned_bytes(path, digest, limit):
    if not SHA256.fullmatch(digest):
        raise ValueError("invalid expected digest")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size > limit:
            raise ValueError("invalid pinned input")
        raw = stream.read(limit + 1)
    if not raw or len(raw) > limit or hashlib.sha256(raw).hexdigest() != digest:
        raise ValueError("pinned input mismatch")
    return raw


def sync_directory(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def run_cli(binary, argv):
    # Absolute binary, no shell, no inherited tokens or proxy configuration.
    # Both commands are bounded internally; external timeout also kills a hung
    # trusted child. The CLI writes only a path or short structured review.
    proc = subprocess.run(
        [binary, *argv],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        timeout=25,
        check=True,
        env={"LANG": "C", "LC_ALL": "C"},
    )
    if len(proc.stdout) > 4096:
        raise ValueError("oversized CLI receipt")
    return proc.stdout


class Observation:
    def __init__(self, args):
        self.binary = absolute_file(args.binary)
        self.alert = pinned_bytes(absolute_file(args.alert_file), args.alert_sha256, 1 << 20)
        self.plan = pinned_bytes(absolute_file(args.plan), args.plan_sha256, 16 << 10)
        self.alert_sha = args.alert_sha256
        self.plan_sha = args.plan_sha256
        self.out = args.output
        private_directory(self.out.parent)
        if not self.out.is_absolute() or self.out.name in ("", ".", "..") or os.path.lexists(self.out):
            raise ValueError("new private evidence output required")
        self.scope = [
            "--cluster",
            args.cluster,
            "--namespace",
            args.namespace,
            "--deployment",
            args.deployment,
        ]
        self.attempt = self.out.with_name(self.out.name + ".attempt")
        self.query = args.query
        if not self.query.strip() or len(self.query.encode()) > 512:
            raise ValueError("bounded operator query required")
        self.sources = [
            "--kube-api",
            loopback(args.kube_api, https_only=True),
            "--prometheus",
            loopback(args.prometheus),
            "--kube-token-file",
            absolute_file(args.kube_token_file),
            "--ca-file",
            absolute_file(args.ca_file),
            "--query",
            self.query,
            "--timeout",
            "15s",
        ]

    def collect(self):
        # An existing artifact is not permission to re-read or overwrite.
        # On lost ACK, inspect the existing file with verify-alert-evidence.
        # Reserve durably before the first read. A crash or unknown outcome
        # leaves the reservation, not permission to repeat a network read.
        if os.path.lexists(self.out):
            raise ValueError("observation already attempted")
        marker = os.open(self.attempt, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(marker, "wb") as stream:
            stream.write(b"local observation reserved\n")
            stream.flush()
            os.fsync(stream.fileno())
        sync_directory(self.out.parent)
        with tempfile.TemporaryDirectory(prefix=".sre-mcp-", dir=self.out.parent) as staged:
            alert, plan, bundle = (Path(staged) / name for name in ("alert.json", "plan.json", "bundle.json"))
            for file, data in ((alert, self.alert), (plan, self.plan)):
                with os.fdopen(os.open(file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as stream:
                    stream.write(data)
            inputs = ["--alert-file", str(alert), "--plan", str(plan), *self.scope]
            run_cli(
                self.binary,
                ["investigate-alert", *inputs, *self.sources, "--out", str(bundle)],
            )
            raw_review = run_cli(
                self.binary,
                [
                    "verify-alert-evidence",
                    *inputs,
                    "--bundle",
                    str(bundle),
                    "--expected-query",
                    self.query,
                ],
            )
            review = unique_json(raw_review)
            if (
                review.get("schema_version") != "sre.alert-evidence-review/v1"
                or review.get("status") != "STRUCTURALLY_LINKED"
                or review.get("raw_alert_sha256") != self.alert_sha
                or review.get("plan_file_sha256") != self.plan_sha
                or not isinstance(review.get("canonical_bundle_sha256"), str)
                or not SHA256.fullmatch(review["canonical_bundle_sha256"])
                or type(review.get("evidence_count")) is not int
                or review["evidence_count"] != 2
                or any(
                    review.get(k) is not False
                    for k in (
                        "source_authenticated",
                        "authorizes_execution",
                        "root_cause_verified",
                        "recovery_verified",
                    )
                )
            ):
                raise ValueError("structural review incomplete")
            with bundle.open("rb") as stream:
                info = os.fstat(stream.fileno())
                if (
                    not stat.S_ISREG(info.st_mode)
                    or info.st_size > MAX_BUNDLE
                    or stat.S_IMODE(info.st_mode) != 0o600
                ):
                    raise ValueError("invalid staged evidence")
                raw = stream.read(MAX_BUNDLE + 1)
                if not raw or len(raw) > MAX_BUNDLE:
                    raise ValueError("invalid staged evidence size")
                os.fsync(stream.fileno())
            os.link(bundle, self.out, follow_symlinks=False)
            sync_directory(self.out.parent)
            return {
                "schema": "acp.sre-observation-local/v1",
                "status": "STRUCTURALLY_LINKED",
                "bundle_file_sha256": hashlib.sha256(raw).hexdigest(),
                "canonical_bundle_sha256": review["canonical_bundle_sha256"],
                "raw_alert_sha256": review["raw_alert_sha256"],
                "plan_file_sha256": review["plan_file_sha256"],
                "evidence_count": 2,
                "source_authenticated": False,
                "authorizes_execution": False,
                "root_cause_verified": False,
                "recovery_verified": False,
            }


def server(observation):
    app = Server("sre-local-observation")

    @app.list_tools()
    async def list_tools():
        return [
            Tool(
                name=TOOL,
                description="Read the operator-pinned local SRE alert observation once; return only structural evidence digests.",
                inputSchema={
                    "type": "object",
                    "properties": {},
                    "additionalProperties": False,
                },
            )
        ]

    @app.call_tool(validate_input=False)
    async def call_tool(name, arguments):
        if name != TOOL or type(arguments) is not dict or arguments:
            return CallToolResult(
                isError=True,
                content=[TextContent(type="text", text="invalid fixed observation selector")],
            )
        # Serial within the session even if requests arrive concurrently.
        async with lock:
            try:
                result = await asyncio.to_thread(observation.collect)
            except Exception:
                # No source output, file path, token, query or exception text.
                return CallToolResult(
                    isError=True,
                    content=[
                        TextContent(
                            type="text",
                            text="local observation not confirmed; inspect private attempt and artifact",
                        )
                    ],
                )
        return CallToolResult(
            content=[TextContent(type="text", text=json.dumps(result, separators=(",", ":")))]
        )

    lock = asyncio.Lock()
    return app


async def serve(observation):
    app = server(observation)
    async with stdio_server() as (rx, tx):
        await app.run(rx, tx, app.create_initialization_options())


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for name in (
        "binary",
        "alert-file",
        "plan",
        "output",
        "kube-token-file",
        "ca-file",
    ):
        p.add_argument("--" + name, type=Path, required=True)
    for name in (
        "cluster",
        "namespace",
        "deployment",
        "kube-api",
        "prometheus",
        "query",
        "alert-sha256",
        "plan-sha256",
    ):
        p.add_argument("--" + name, required=True)
    try:
        asyncio.run(serve(Observation(p.parse_args())))
    except (ValueError, OSError):
        raise SystemExit("invalid local operator configuration") from None


if __name__ == "__main__":
    main()
