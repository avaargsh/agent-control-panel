"""Local operator readback: one authenticated ACP result via MCP, local model advisory.

The stdio MCP child only reads the already completed, exact SRE run. It has
no network listener and no task/model-controlled credentials, selector, or
effect. A model is not the author of the numeric result or of an authority
decision. This is an explicit local reference operator, not general dispatch.
"""
import argparse
import asyncio
import hashlib
import json
import math
import os
from pathlib import Path
import re
import secrets
import stat
import subprocess
import sys
from urllib.parse import urlsplit

import httpx
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
from mcp.server import Server
from mcp.server.stdio import stdio_server
from mcp.types import TextContent, Tool

UUID = re.compile(r"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}")
DIGEST = re.compile(r"[a-f0-9]{64}")
ENV_KEYS = frozenset((
    "ACP_DEV_ACCEPT_ENABLE", "ACP_DEV_PG_ADDRESS", "ACP_DEV_PG_PASSWORD_FILE",
    "ACP_DEV_OAUTH_ISSUER", "ACP_DEV_OAUTH_ENDPOINT", "ACP_DEV_OAUTH_AUDIENCE",
    "ACP_DEV_OAUTH_CLIENT_ID", "ACP_DEV_OAUTH_CLIENT_SECRET_FILE", "ACP_DEV_OAUTH_CA_FILE",
    "ACP_DEV_RUNTIME_ORIGIN", "ACP_DEV_RUNTIME_SPIFFE_ID", "ACP_DEV_RUNTIME_CA_FILE",
    "ACP_DEV_RUNTIME_CLIENT_CERT_FILE", "ACP_DEV_RUNTIME_CLIENT_KEY_FILE",
))
EXPECTED_KEYS = frozenset(("run_intent_id", "run_id", "operation_id", "evidence_digest"))


def unique_object(pairs):
    value = {}
    for k, v in pairs:
        if k in value:
            raise ValueError("duplicate JSON key")
        value[k] = v
    return value


def private_file(path, limit):
    if not path.is_absolute() or path.resolve() != path:
        raise ValueError("absolute private file required")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                or info.st_mode & 0o077 or not 0 < info.st_size <= limit):
            raise ValueError("invalid private operator file")
        data = stream.read(limit + 1)
        if not 0 < len(data) <= limit:
            raise ValueError("invalid private operator payload")
        return data


def private_directory(path):
    info = path.stat()
    if (not path.is_absolute() or path.resolve() != path or not stat.S_ISDIR(info.st_mode)
            or info.st_uid != os.getuid() or info.st_mode & 0o077):
        raise ValueError("private local directory required")


def absolute_file(value):
    path = Path(value)
    if not path.is_absolute() or path.resolve() != path or not path.is_file():
        raise ValueError("absolute operator-controlled file required")
    return path


def load_config(path):
    value = json.loads(private_file(path, 65536), object_pairs_hook=unique_object)
    if (not isinstance(value, dict) or set(value) != {
            "schema", "cli", "manifest", "bearer_file", "environment", "expected", "receipt"}
            or value["schema"] != "acp.sre-result-model-readback.v1"):
        raise ValueError("invalid readback config")
    for key in ("cli", "manifest", "bearer_file"):
        absolute_file(value[key])
    if not os.access(value["cli"], os.X_OK):
        raise ValueError("installed CLI unavailable")
    private_file(Path(value["bearer_file"]), 65536)
    expected = value["expected"]
    if (not isinstance(expected, dict) or set(expected) != EXPECTED_KEYS
            or any(not isinstance(expected[k], str) or not UUID.fullmatch(expected[k])
                   for k in ("run_intent_id", "run_id", "operation_id"))
            or not isinstance(expected["evidence_digest"], str) or not DIGEST.fullmatch(expected["evidence_digest"])):
        raise ValueError("invalid immutable readback selector")
    env = value["environment"]
    if (not isinstance(env, dict) or set(env) != ENV_KEYS or env["ACP_DEV_ACCEPT_ENABLE"] != "true"
            or any(not isinstance(v, str) or not v or "\x00" in v for v in env.values())):
        raise ValueError("invalid explicit installed CLI environment")
    manifest = json.loads(private_file(absolute_file(value["manifest"]), 4096), object_pairs_hook=unique_object)
    if manifest.get("input") != {"objective": "sre_incident_triage", "service": "payments", "signal": "latency"}:
        raise ValueError("only the typed reference metrics result is supported")
    receipt = Path(value["receipt"])
    private_directory(receipt.parent)
    if not receipt.is_absolute() or receipt.name in ("", ".", ".."):
        raise ValueError("private model receipt path required")
    return value


def status(config):
    # Actual installed CLI performs current original OAuth + catalog checks.
    # Never substitute model-supplied selectors or a cached status.
    p = subprocess.run([config["cli"], "status-sre", config["manifest"], config["bearer_file"]],
                       env={"LANG": "C.UTF-8", **config["environment"]},
                       stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                       timeout=20, check=False)
    if p.returncode != 0 or not 0 < len(p.stdout) <= 65536:
        raise ValueError("current authorized result unavailable")
    response = json.loads(p.stdout, object_pairs_hook=unique_object)
    fact = response.get("known_read_result")
    expected = config["expected"]
    if (response.get("schema") != "acp.dev.sre-reference/v1" or response.get("status") != "ACCEPTED"
            or response.get("run_status") != "SUCCEEDED" or response.get("run_id") != expected["run_id"]
            or response.get("run_intent_id") != expected["run_intent_id"] or not isinstance(fact, dict)
            or fact.get("operation_id") != expected["operation_id"] or fact.get("evidence_digest") != expected["evidence_digest"]):
        raise ValueError("immutable successful readback mismatch")
    value = fact.get("value")
    if not isinstance(value, str) or len(value) > 32 or not math.isfinite(float(value)) or float(value) < 0:
        raise ValueError("invalid authoritative metric")
    observed_at = fact.get("observed_at")
    if not isinstance(observed_at, str) or not observed_at:
        raise ValueError("missing metric timestamp")
    return {**expected, "value": value, "unit": "seconds", "observed_at": observed_at}


async def serve(path):
    config = load_config(path)
    server = Server("acp-sre-result-readback")

    @server.list_tools()
    async def tools():
        return [Tool(name="read_sre_result", description="Read the exact completed local SRE result under current ACP authorization",
                     inputSchema={"type": "object", "properties": {}, "additionalProperties": False})]

    @server.call_tool()
    async def call(name, arguments):
        if name != "read_sre_result" or arguments != {}:
            raise ValueError("no caller-controlled selector or effect")
        fact = await asyncio.to_thread(status, config)
        return [TextContent(type="text", text=json.dumps(fact, separators=(",", ":")))]

    async with stdio_server() as (rx, tx):
        await server.run(rx, tx, server.create_initialization_options())


def reserve(path, data):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())
    dfd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(dfd)
    finally:
        os.close(dfd)


def route(endpoint):
    parsed = urlsplit(endpoint)
    if (parsed.scheme != "http" or parsed.hostname != "127.0.0.1" or not parsed.port
            or endpoint != f"http://127.0.0.1:{parsed.port}/v1/chat/completions"):
        raise ValueError("only exact loopback model Gateway route is permitted")
    return endpoint


def trace_id(run_id):
    return hashlib.sha256(b"acp-gateway-trace-probe/v1\x00" + run_id.encode("ascii")).hexdigest()[:32]


async def readback(path, endpoint):
    config = load_config(path)
    endpoint = route(endpoint)
    receipt = Path(config["receipt"])
    if os.path.lexists(receipt):
        raise ValueError("readback already completed")
    params = StdioServerParameters(command=sys.executable, args=["-B", str(Path(__file__).resolve()), "--serve", str(path)],
                                   env={"LANG": "C.UTF-8"})
    async with stdio_client(params) as (rx, tx):
        async with ClientSession(rx, tx) as session:
            await session.initialize()
            tools = await session.list_tools()
            if [tool.name for tool in tools.tools] != ["read_sre_result"]:
                raise ValueError("unexpected MCP capabilities")
            result = await session.call_tool("read_sre_result", {})
            if result.isError or len(result.content) != 1 or result.content[0].type != "text":
                raise ValueError("authorized MCP result unavailable")
            fact = json.loads(result.content[0].text, object_pairs_hook=unique_object)
            if any(fact.get(k) != v for k, v in config["expected"].items()):
                raise ValueError("MCP returned a different completed result")
    # Only the finite, independently validated result value goes into the
    # local advisory model. Never pass the original request/identity/secret.
    if not isinstance(fact.get("value"), str) or not math.isfinite(float(fact["value"])) or float(fact["value"]) < 0:
        raise ValueError("invalid MCP metric")
    prompt = f"Measured checkout latency is {fact['value']} seconds. In one short sentence explain this measurement; do not invent facts."
    trace = trace_id(fact["run_id"])
    attempt = receipt.with_name(receipt.name + ".attempt")
    reserve(attempt, b"local model readback reserved; uncertainty is not permission to retry\n")
    async with httpx.AsyncClient(trust_env=False, timeout=15) as client:
        response = await client.post(endpoint, json={"model": "local-smollm2", "messages": [{"role": "user", "content": prompt}],
                                                      "max_tokens": 24, "temperature": 0},
                                     headers={"traceparent": f"00-{trace}-{secrets.token_hex(8)}-01"})
        response.raise_for_status()
        completion = response.json()
    message = completion["choices"][0]["message"]["content"]
    tokens = completion["usage"]["completion_tokens"]
    if (completion.get("model") != "local-smollm2" or not isinstance(message, str) or not message.strip()
            or len(message.encode()) > 4096 or type(tokens) is not int or not 1 <= tokens <= 24):
        raise ValueError("local advisory completion unavailable")
    if await asyncio.to_thread(status, config) != fact:
        raise ValueError("current authorization/result changed during advisory read")
    audit = {"schema": "acp.sre-model-mcp-readback.v1", "fact": fact, "trace_id": trace,
             "model": completion.get("model"), "prompt_sha256": hashlib.sha256(prompt.encode()).hexdigest(),
             "output_sha256": hashlib.sha256(message.encode()).hexdigest(), "completion_tokens": tokens,
             "advisory": message, "tool": "read_sre_result", "mcp_calls": 1, "model_is_authority": False}
    reserve(receipt, json.dumps(audit, ensure_ascii=False, sort_keys=True).encode())
    print(f"ACP_SRE_REAL_MODEL_MCP_READBACK_PASS run={fact['run_id']} operation={fact['operation_id']} evidence={fact['evidence_digest']} value={fact['value']} model_tokens={tokens} mcp_calls=1 advisory_only=true")
    return audit


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--serve", type=Path, required=True, help="private exact local ACP result config")
    args = parser.parse_args()
    asyncio.run(serve(args.serve))
