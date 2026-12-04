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

from store_projection import MAX_BYTES, project_session
from otlp_projection import export_request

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


def read_snapshot(path):
    # Only used with known fixture paths in this experiment's disposable home.
    with path.open("rb") as source:
        data = source.read(MAX_BYTES + 1)
    require(len(data) <= MAX_BYTES, "snapshot exceeds pilot limit")
    return data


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


def check(binary, upstream, export_dir=None):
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
                usage_data = read_snapshot(state / "conversations/usage-presence.jsonl")
                raw = usage_data.splitlines()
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
                span_data = read_snapshot(state / "tool-spans" / (SESSION + ".jsonl"))
                spans = span_data.decode("utf-8").splitlines()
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
                # Project persisted daemon output, not the original injected payload.
                generation_data = read_snapshot(state / "conversations" / (SESSION + ".jsonl"))
                require(CANARY.encode() in generation_data, "raw fixture canary missing")
                key = os.urandom(32)
                scope = ("fixture-tenant", "fixture-project", "fixture-installation")
                projected = project_session(key, scope, SESSION, generation_data, span_data)
                require(len(projected["generations"]) == len(projected["executions"]) == 1,
                        "unexpected projected cardinality")
                g, e = projected["generations"][0], projected["executions"][0]
                require(g["session_ref"] == e["session_ref"] and
                        g["tool_call_refs"] == [e["tool_call_ref"]], "projection join mismatch")
                require(g["usage"] == {"input_tokens": 120, "output_tokens": 40, "total_tokens": 160}
                        and e["failed"] is True and e["process_exit_code"] == 0,
                        "projected usage or status mismatch")
                encoded = json.dumps(projected)
                require(all(value not in encoded for value in (CANARY, SESSION, CALL)),
                        "raw content or identifiers in projection")
                counts = project_session(key, scope, "usage-presence", usage_data, b"")
                require(len(counts["generations"]) == 2 and not counts["executions"] and
                        {tuple(row["usage"].values()) for row in counts["generations"]}
                        == {(None, None, None), (0, 0, 0)}, "projected usage presence mismatch")
                other = project_session(key, ("other-tenant", *scope[1:]), SESSION,
                                        generation_data, span_data)
                require(other["generations"][0]["session_ref"] != g["session_ref"] and
                        other["executions"][0]["execution_ref"] != e["execution_ref"],
                        "scope reference collision")
                if export_dir is not None:
                    # Dedicated synthetic wire edge case: derive distinct
                    # transport IDs, then simulate an absent proposal label.
                    # This is not evidence that a real source omitted its label.
                    unnamed = project_session(key, (*scope[:2], "fixture-unnamed"),
                                              SESSION, generation_data, span_data)
                    unnamed["generations"][0]["tool_call_names"] = [None] * len(g["tool_call_refs"])
                    # Only fixture projections escape the isolated namespace.
                    for name, snapshot in (("a", projected), ("b", other), ("usage", counts),
                                           ("unnamed", unnamed)):
                        payload = json.dumps(export_request(snapshot, time.time_ns())).encode()
                        require(all(value.encode() not in payload for value in (CANARY, SESSION, CALL)),
                                "raw fixture content in export")
                        with (export_dir / (name + ".json")).open("xb") as target:
                            target.write(payload)
                print("PASS persisted daemon metadata projection; raw identifiers omitted; scoped references",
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
    parser.add_argument('--export-dir', type=Path)
    args = parser.parse_args()
    check(args.binary.resolve(), args.upstream.resolve(), args.export_dir)


if __name__ == "__main__":
    main()
