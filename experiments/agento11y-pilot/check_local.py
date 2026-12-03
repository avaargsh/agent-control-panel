#!/usr/bin/env python3
"""Isolated, synthetic upstream acceptance; never reads a real agent's home."""
import argparse
import copy
from datetime import datetime
import http.client
import json
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import time
from urllib.parse import urlsplit

UPSTREAM = "a2ac0a3017c9bcfb2fff4a86672627d77c4eabb7"
CANARY = "ghp_" + "a" * 36  # synthetic string; never a real credential
SESSION = "codex-sess-1"
CALL = "tu-codex-1"


def require(condition, label):
    if not condition:
        raise RuntimeError(label)


def require_isolated():
    require(os.geteuid() != 0, "refuse root execution")
    require({name for _, name in socket.if_nameindex()} == {"lo"},
            "refuse execution outside a loopback-only network namespace")


def fixtures(upstream):
    """Reuse exact upstream synthetic fixtures; join by observed call ID."""
    base = upstream / "plugins/agento11y/internal"
    generation = copy.deepcopy(json.loads(
        (base / "entry/testdata/golden/codex-basic/export.golden.json").read_text()
    )[0]["generations"][0])
    require(generation["conversation_id"] == SESSION, "unexpected fixture session")
    require(generation["output"][0]["parts"][0]["tool_call"]["id"] == CALL,
            "unexpected fixture call ID")
    generation["started_at"] = "2026-05-02T12:00:01Z"
    generation["completed_at"] = "2026-05-02T12:00:03Z"
    generation["input"][0]["parts"][0]["text"] = CANARY
    trace = json.loads((base / "local/testdata/otlp-tool-trace.json").read_text())
    span = trace["resourceSpans"][0]["scopeSpans"][0]["spans"][0]
    span["startTimeUnixNano"] = "1777723201000000000"
    span["endTimeUnixNano"] = "1777723203000000000"
    attrs = {a["key"]: a["value"] for a in span["attributes"]}
    attrs["gen_ai.conversation.id"]["stringValue"] = SESSION
    attrs["gen_ai.tool.call.id"]["stringValue"] = CALL
    attrs["gen_ai.tool.call.arguments"]["stringValue"] = CANARY
    return generation, trace


def json_request(endpoint, path, method="GET", payload=None):
    url = urlsplit(endpoint)
    require(url.scheme == "http" and url.hostname == "127.0.0.1"
            and url.port and not url.username and not url.path.strip("/")
            and not url.query and not url.fragment, "non-loopback daemon endpoint")
    con = http.client.HTTPConnection(url.hostname, url.port, timeout=5)
    try:
        body = None if payload is None else json.dumps(payload).encode()
        con.request(method, path, body, {"Content-Type": "application/json"})
        response = con.getresponse()
        data = response.read(1024 * 1024 + 1)
        require(len(data) <= 1024 * 1024, "pilot response too large")
        require(response.status == 200, f"{method} {path}: HTTP {response.status}")
        return json.loads(data)
    finally:
        con.close()


def cli(binary, env, *args, code=0):
    result = subprocess.run([str(binary), *args], env=env, capture_output=True,
                            timeout=15, check=False)
    require(result.returncode == code, f"CLI {args[:2]} exit {result.returncode}, expected {code}")
    return result.stdout


def wait_endpoint(binary, env, proc):
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        require(proc.poll() is None, "local daemon exited")
        try:
            status = json.loads(cli(binary, env, "local", "status", "--json"))
            if status["running"]:
                require(status["pid"] == proc.pid, "unexpected daemon ownership")
                return status["endpoint"]
        except (OSError, subprocess.TimeoutExpired):
            pass
        time.sleep(0.1)
    raise RuntimeError("local daemon startup timeout")


def guard_check(binary, env, command, expected, code, rule=None):
    data = json.loads(cli(binary, env, "guards", "test", "--json", "--agent",
                          "codex", "--", command, code=code))
    require(data["schema_version"] == 1 and data["scope"] == "local", "guard report schema")
    require(not data["errors"], "guard dry run reported errors")
    response = data["response"]
    require(response["action"] == expected, "unexpected guard action")
    if rule:
        require(response["rule_id"] == "pack." + rule, "unexpected guard rule")
    return response


def check(binary, upstream):
    require_isolated()
    actual = subprocess.check_output(["git", "-C", str(upstream), "rev-parse", "HEAD"],
                                     text=True).strip()
    require(actual == UPSTREAM, "wrong upstream checkout")
    generation, trace = fixtures(upstream)
    with tempfile.TemporaryDirectory(prefix="acp-agento11y-") as tmp:
        home = Path(tmp)
        config = home / "config/agento11y"
        config.mkdir(parents=True, mode=0o700)
        state = home / "state/agento11y/local"
        # No inherited credentials, proxy, plugin state, or real agent transcript.
        env = {"PATH": "/usr/bin:/bin", "HOME": tmp, "XDG_CONFIG_HOME": str(home / "config"),
               "XDG_STATE_HOME": str(home / "state"), "XDG_DATA_HOME": str(home / "data"),
               "XDG_CACHE_HOME": str(home / "cache"), "DO_NOT_TRACK": "1",
               "AGENTO11Y_ANONYMOUS_USAGE_STATS": "disabled", "AGENTO11Y_AUTO_UPDATE": "false"}
        (config / "config.env").write_text(
            "AGENTO11Y_LOCAL=true\nAGENTO11Y_LOCAL_FORWARD=false\n"
            "AGENTO11Y_CONTENT_CAPTURE_MODE=metadata_only\n"
            "AGENTO11Y_GUARDS_ENABLED=true\n")
        with (home / "daemon.log").open("wb") as log:
            proc = subprocess.Popen([str(binary), "local", "serve"], env=env,
                                    stdout=log, stderr=log, cwd=home)
            try:
                endpoint = wait_endpoint(binary, env, proc)
                cfg = json_request(endpoint, "/api/v1/config")
                posture = cfg["forwardStatus"]
                require(not any(posture[k] for k in ("enabled", "generations", "otlp", "hooks")),
                        "forwarding enabled")
                result = json_request(endpoint, "/api/v1/generations:export", "POST",
                                      {"generations": [generation]})
                require(result["results"][0]["accepted"], "generation not accepted")
                detail = json_request(endpoint, "/api/v1/conversations/" + SESSION)
                require(detail["id"] == SESSION and len(detail["generations"]) == 1,
                        "generation readback missing")
                observed = detail["generations"][0]
                require((observed["input_tokens"], observed["output_tokens"], observed["total_tokens"])
                        == (120, 40, 160), "token readback mismatch")
                require(CANARY in json.dumps(detail), "local full content assumption changed")
                # The raw export retains source presence; the local viewer's
                # scalar counts cannot distinguish missing usage from zero.
                missing, zero = copy.deepcopy(generation), copy.deepcopy(generation)
                for item, gid in ((missing, "missing-usage"), (zero, "zero-usage")):
                    item["conversation_id"] = "usage-presence"
                    item["id"] = gid
                del missing["usage"]
                zero["usage"] = {"input_tokens": "0", "output_tokens": "0", "total_tokens": "0"}
                response = json_request(endpoint, "/api/v1/generations:export", "POST",
                                        {"generations": [missing, zero]})
                require(len(response["results"]) == 2
                        and all(item["accepted"] for item in response["results"]),
                        "usage presence exports not accepted")
                raw = (state / "conversations/usage-presence.jsonl").read_text().splitlines()
                raw_by_id = {item["generation_id"]: item["generation"]
                             for item in map(json.loads, raw)}
                require("usage" not in raw_by_id["missing-usage"]
                        and raw_by_id["zero-usage"]["usage"]["total_tokens"] == "0",
                        "usage presence lost in raw store")
                rows = json_request(endpoint, "/api/v1/conversations/usage-presence")["generations"]
                require(len(rows) == 2 and all(row["total_tokens"] == 0 for row in rows),
                        "view usage shape changed")
                print("PASS source usage presence retained; viewer zero is ambiguous", flush=True)
                # An actual execute_tool span, not a tool call inferred to have run.
                json_request(endpoint, "/otlp/v1/traces", "POST", trace)
                spans = (state / "tool-spans" / (SESSION + ".jsonl")).read_text().splitlines()
                require(len(spans) == 1, "tool span not persisted")
                span = json.loads(spans[0])
                require(span["conversation_id"] == SESSION and span["tool_call_id"] == CALL
                        and span["trace_id"] == "01" * 16 and span["span_id"] == "02" * 8
                        and span["failed"] and span["process_exit_code"] == 0,
                        "execution metadata mismatch")
                duration = (datetime.fromisoformat(span["completed_at"])
                            - datetime.fromisoformat(span["started_at"])).total_seconds()
                require(duration == 2, "tool latency mismatch")
                require(CANARY not in spans[0] and "secret result" not in spans[0]
                        and "secret exception" not in spans[0], "tool span leaked content")
                print("PASS synthetic generation + separate tool execution correlation; local content retained",
                      flush=True)
                packs = ("secrets", "files", "git", "destructive", "permissions", "disk")
                json_request(endpoint, "/api/v1/guards", "PUT",
                             {"enabled": True, "packs": dict.fromkeys(packs, True)})
                rules = config / "guards.toml"
                before = rules.read_bytes()
                for command, rule in (("cat .env", "files"), ("git reset --hard HEAD", "git"),
                                      ("rm -rf /tmp/synthetic", "destructive"),
                                      ("chmod -R 755 /", "permissions"),
                                      ("dd if=/dev/zero of=/dev/sda", "disk")):
                    guard_check(binary, env, command, "deny", 1, rule)
                guard_check(binary, env, "printf hello", "allow", 0)
                transformed = guard_check(binary, env, "echo " + CANARY, "allow", 0)
                require("REDACTED" in json.dumps(transformed["transformed_input"])
                        and CANARY not in json.dumps(transformed["transformed_input"]),
                        "secret transform missing")
                require(rules.read_bytes() == before, "dry run modified policy")
                rules.write_text("[[rules]\nrule_id = ")
                bad = json.loads(cli(binary, env, "guards", "test", "--json", "--",
                                     "rm -rf /tmp/synthetic", code=2))
                require(bool(bad["errors"]), "invalid rules did not report error")
                print("PASS five deny packs, benign allow, secret transformation, invalid-file dry run",
                      flush=True)
            finally:
                if proc.poll() is None:
                    proc.terminate()
                    try:
                        proc.wait(timeout=10)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait()
                require(proc.returncode == 0, "local daemon did not shut down cleanly")
    print("PASS isolated synthetic pilot; no real agent capture or authorization asserted", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, required=True)
    parser.add_argument("--upstream", type=Path, required=True)
    args = parser.parse_args()
    check(args.binary.resolve(), args.upstream.resolve())


if __name__ == "__main__":
    main()
