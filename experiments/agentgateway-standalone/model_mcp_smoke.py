"""Disposable loopback Gateway smoke and optional exact ACP SRE readback.

The readback configuration references private CLI credentials; they remain
in the local stdio tool/CLI, never the Gateway or model. No remote endpoints.
"""
# Assertions are the acceptance checks, not optional diagnostics.
if not __debug__:
    raise SystemExit("Python optimization disables smoke assertions; run without -O or PYTHONOPTIMIZE.")

import argparse
import asyncio
import json
import os
import pathlib
import secrets
import signal
import socket
import subprocess
import tempfile
import time
import worker_recovery
import same_issue_recovery
import issue_mcp_client
import sre_result_model_readback
import httpx, uvicorn
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client
from mcp.server import Server
from mcp.server.streamable_http_manager import StreamableHTTPSessionManager
from mcp.types import Tool, TextContent
from opentelemetry.proto.collector.trace.v1.trace_service_pb2 import (
    ExportTraceServiceRequest,
    ExportTraceServiceResponse,
)

async def main(base, gateway_bin, model_bin, weights, trace_id, runtime_checkout=None,
               acp_issue_test_bin=None, acp_cpu_fixture_test_bin=None, sre_readback_config=None):
    modes = (runtime_checkout, acp_issue_test_bin, acp_cpu_fixture_test_bin, sre_readback_config)
    if sum(mode is not None for mode in modes) > 1:
        raise ValueError("choose exactly one Worker fixture mode")
    same_run = acp_issue_test_bin is not None or acp_cpu_fixture_test_bin is not None or sre_readback_config is not None
    if same_run != (trace_id is None):
        raise ValueError("same-Run mode derives its own diagnostic trace; other modes require a trace ID")
    if any(mode is not None for mode in modes):
        worker_recovery.verify_weights(weights)
    if sre_readback_config is not None:
        scope=sre_result_model_readback.load_config(sre_readback_config)
        trace_id=bytes.fromhex(sre_result_model_readback.trace_id(scope["expected"]["run_id"]))
    backend=socket.socket(); backend.bind(("127.0.0.1",0)); backend_port=backend.getsockname()[1]
    with socket.socket() as s: s.bind(("127.0.0.1",0)); port=s.getsockname()[1]
    with socket.socket() as s:
        s.bind(("127.0.0.1",0)); llm_port=s.getsockname()[1]
    app=Server("read-only-fixture"); calls=[]
    expected_calls=[]
    observed_issue_digests=[]
    model_parent=secrets.token_bytes(8)
    tool_parent=secrets.token_bytes(8)
    spans=[]
    run_id=None

    def traceparent(parent):
        return {"traceparent":f"00-{trace_id.hex()}-{parent.hex()}-01"}

    @app.list_tools()
    async def list_tools():
        tools = [Tool(name="fixture_status",description="Read a synthetic fixture status",inputSchema={"type":"object","additionalProperties":False,"properties":{}})]
        if acp_issue_test_bin is not None:
            tools.append(Tool(name="issue_snapshot", description="Read the fixed public Issue snapshot",
                              inputSchema={"type":"object","properties":{"issue_url":{"type":"string"},"digest":{"type":"string"}},
                                           "required":["issue_url","digest"],"additionalProperties":False}))
        return tools
    @app.call_tool()
    async def call_tool(name,args):
        if name == "issue_snapshot":
            if acp_issue_test_bin is None or set(args) != {"issue_url", "digest"} or calls:
                raise ValueError("unexpected disposable Issue tool call")
            issue_mcp_client.selectors(args["issue_url"], args["digest"])
            calls.append(name)
            child = await asyncio.create_subprocess_exec(
                os.environ["ACP_DISPOSABLE_ISSUE_GOAL_CLI_BIN"], "snapshot", "--issue-url", args["issue_url"],
                env={"LANG":"C.UTF-8"}, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL)
            try:
                raw, _ = await asyncio.wait_for(child.communicate(), timeout=8)
            finally:
                if child.returncode is None:
                    child.kill()
                    await child.wait()
            if child.returncode != 0:
                raise ValueError("disposable Issue source unavailable")
            result = issue_mcp_client.project_snapshot(raw, args["digest"])
            observed_issue_digests.append(result["issue_snapshot_digest"])
            return [TextContent(type="text", text=json.dumps(result,separators=(",",":")))]
        assert name=="fixture_status" and args=={}
        calls.append(name)
        return [TextContent(type="text",text="isolated fixture ready")]
    sessions=StreamableHTTPSessionManager(app,json_response=True,stateless=True)
    async def asgi(scope,receive,send):
        if scope["path"]=="/mcp":
            await sessions.handle_request(scope,receive,send)
        elif scope["path"]=="/v1/traces" and scope["method"]=="POST":
            payload=bytearray()
            while True:
                chunk=await receive()
                if chunk["type"]=="http.disconnect":
                    return
                payload.extend(chunk.get("body",b""))
                assert len(payload)<=2*1024*1024, "trace fixture request too large"
                if not chunk.get("more_body"):
                    break
            request=ExportTraceServiceRequest.FromString(bytes(payload))
            for resource in request.resource_spans:
                for scope_spans in resource.scope_spans:
                    spans.extend(sp for sp in scope_spans.spans if sp.trace_id==trace_id)
            assert len(spans)<=128, "trace fixture retained too many spans"
            await send({"type":"http.response.start","status":200,
                        "headers":[(b"content-type",b"application/x-protobuf")]})
            await send({"type":"http.response.body","body":ExportTraceServiceResponse().SerializeToString()})
        else:
            await send({"type":"http.response.start","status":404,"headers":[]})
            await send({"type":"http.response.body","body":b""})
    fixtures=uvicorn.Server(uvicorn.Config(asgi,lifespan="off",log_level="warning"))
    conf=base/"mcp-lab.yaml"
    conf.write_text(f"""config:
  adminAddr: "off"
  statsAddr: "off"
  readinessAddr: "off"
  tracing:
    otlpProtocol: http
    otlpEndpoint: http://127.0.0.1:{backend_port}
    randomSampling: false
    clientSampling: true
gateways:
  default:
    port: {port}
    bindAddress: 127.0.0.1
llm:
  policies:
    timeout:
      requestTimeout: 2s
  models:
  - name: local-smollm2
    provider: openAI
    params:
      baseUrl: http://127.0.0.1:{llm_port}
      pathOverride: /v1/chat/completions
      model: local-smollm2
mcp:
  dnsRebindingProtection: true
  failureMode: failClosed
  prefixMode: conditional
  targets:
  - name: isolated
    mcp:
      host: 127.0.0.1
      port: {backend_port}
      path: /mcp
""")
    if sre_readback_config is not None:
        # The privileged exact-result tool is stdio-only; never expose a
        # bearer-backed handler on the unauthenticated HTTP listener.
        conf.write_text(conf.read_text().split("\nmcp:\n",1)[0]+"\n")
    argv=[str(gateway_bin),"-f",str(conf)]
    env={"PATH":os.environ["PATH"],"HOME":str(base),"LANG":"C.UTF-8"}
    subprocess.run(argv+["--validate-only"],check=True,env=env)
    async with sessions.run():
        server=asyncio.create_task(fixtures.serve(sockets=[backend]))
        proc=None
        llama=None
        try:
            with (base/"llama.log").open("w") as log:
                llama=subprocess.Popen([str(model_bin),"-m",str(weights),
                    "--host","127.0.0.1","--port",str(llm_port),"--alias","local-smollm2",
                    "-ngl","0","-t","2","-c","512","-np","1"],env=env,stdout=log,stderr=subprocess.STDOUT)
            async with httpx.AsyncClient(trust_env=False, timeout=2) as health:
                async with asyncio.timeout(30):
                    while True:
                        if llama.poll() is not None: raise RuntimeError("llama-server exited; inspect llama.log")
                        try:
                            ready=await health.get(f"http://127.0.0.1:{llm_port}/health")
                            if ready.status_code==200: break
                        except httpx.TransportError: pass
                        await asyncio.sleep(.1)
            async with asyncio.timeout(8):
                while not fixtures.started:
                    await asyncio.sleep(.03)
            with (base/"gateway-mcp.log").open("w") as log: proc=subprocess.Popen(argv,env=env,stdout=log,stderr=subprocess.STDOUT)
            async with asyncio.timeout(8):
                while True:
                    if proc.poll() is not None: raise RuntimeError("gateway exited")
                    try:
                        _,writer=await asyncio.open_connection("127.0.0.1",port)
                        writer.close();await writer.wait_closed();break
                    except OSError: await asyncio.sleep(.1)
            if sre_readback_config is not None:
                audit = await sre_result_model_readback.readback(
                    sre_readback_config, f"http://127.0.0.1:{port}/v1/chat/completions")
                async with asyncio.timeout(5):
                    while not same_issue_recovery.single_model_record(
                        (base/"gateway-mcp.log").read_text().splitlines(), audit["completion_tokens"]
                    ):
                        await asyncio.sleep(.1)
                assert calls == [], "privileged tool must remain on the exact stdio channel"
                print("ACP_SRE_GATEWAY_MODEL_USAGE_PASS one_request=true authoritative_value_unchanged=true")
                return
            if runtime_checkout is not None:
                # Run before any smoke model requests, so the Gateway access
                # records independently count only the two Worker scenarios.
                committed_tokens = await asyncio.to_thread(
                    worker_recovery.run_worker, runtime_checkout,
                    f"http://127.0.0.1:{port}/v1/chat/completions")
                async with asyncio.timeout(5):
                    while not worker_recovery.model_records_complete(
                        (base/"gateway-mcp.log").read_text().splitlines(), committed_tokens
                    ):
                        await asyncio.sleep(.1)
                assert calls==expected_calls, "Worker model stage must not call MCP"
                print(f"ACP_WORKER_GATEWAY_RECOVERY_PASS: two successful model requests; committed output tokens={committed_tokens}; no MCP calls")
            if acp_cpu_fixture_test_bin is not None:
                cpu_run_id, committed_tokens = await asyncio.to_thread(
                    same_issue_recovery.run_same_cpu_fixture, acp_cpu_fixture_test_bin,
                    f"http://127.0.0.1:{port}/v1/chat/completions", os.environ)
                async with asyncio.timeout(5):
                    while not same_issue_recovery.single_model_record(
                        (base/"gateway-mcp.log").read_text().splitlines(), committed_tokens
                    ):
                        await asyncio.sleep(.1)
                assert calls==expected_calls, "CPU fixture must not call MCP"
                print(f"ACP_SAME_RUN_CPU_GATEWAY_PASS: run_id={cpu_run_id}; one actual model request; committed output tokens={committed_tokens}; synthetic input, no MCP dispatch")
                trace_id=same_issue_recovery.diagnostic_trace_id(cpu_run_id)
                spans.clear()
            if acp_issue_test_bin is not None:
                # Before diagnostic model traffic, use the existing ACP Issue
                # admission and its Runtime driver while this Gateway is live.
                run_id, committed_tokens, goal_binding, tool_binding = await asyncio.to_thread(
                    same_issue_recovery.run_same_issue, acp_issue_test_bin,
                    f"http://127.0.0.1:{port}/v1/chat/completions", os.environ)
                async with asyncio.timeout(5):
                    while not same_issue_recovery.single_model_record(
                        (base/"gateway-mcp.log").read_text().splitlines(), committed_tokens
                    ):
                        await asyncio.sleep(.1)
                assert calls==["issue_snapshot"], "expected exactly one Runtime Issue MCP call"
                assert observed_issue_digests==[same_issue_recovery.TOOL_BINDING.fullmatch(tool_binding)[4]]
                expected_calls=["issue_snapshot"]
                print(goal_binding)
                print(f"ACP_SAME_RUN_GATEWAY_RECOVERY_PASS: {run_id}; one model request; committed output tokens={committed_tokens}; model activity recovered")
                print(tool_binding)
                # Only after the recovered Run and independent model record
                # agree, derive the existing diagnostic trace for the next
                # model + separate synthetic read-only MCP diagnostic probes.
                trace_id=same_issue_recovery.diagnostic_trace_id(run_id)
                spans.clear()
            async with httpx.AsyncClient(trust_env=False,timeout=10) as hc:
                payload={"model":"local-smollm2","messages":[{"role":"user","content":"Write a short greeting."}],"max_tokens":24,"temperature":0}
                response=await hc.post(f"http://127.0.0.1:{port}/v1/chat/completions",json=payload,
                                       headers=traceparent(model_parent))
                if response.status_code != 200: raise RuntimeError(f"model HTTP {response.status_code}: {response.text[:240]}")
                completion=response.json()
                message=completion["choices"][0]["message"]["content"]
                assert message.strip() and completion["usage"]["completion_tokens"] > 0
                assert calls==expected_calls, "text-only request must not invoke MCP"
                print("agentgateway 1.7.0 CPU inference:",completion["model"],completion["usage"],repr(message))
                async with hc.stream("POST",f"http://127.0.0.1:{port}/v1/chat/completions",
                                     json={**payload,"stream":True}) as stream:
                    stream.raise_for_status()
                    assert "text/event-stream" in stream.headers["content-type"]
                    chunks=0
                    done=False
                    async for line in stream.aiter_lines():
                        if not line.startswith("data:"):
                            continue
                        data=line[5:].strip()
                        if data=="[DONE]":
                            done=True
                            break
                        event=json.loads(data)
                        chunks+=sum(bool(choice.get("delta",{}).get("content")) for choice in event["choices"])
                    assert done and chunks > 0 and calls==expected_calls
                    print("SSE generated",chunks,"text chunks and completed")
                # Ask for a constrained, synthetic envelope through the same
                # route; validate the generated JSON independently of llama.cpp.
                def unique_object(pairs):
                    result={}
                    for key,value in pairs:
                        if key in result:
                            raise ValueError(f"duplicate structured output field: {key}")
                        result[key]=value
                    return result

                response=await hc.post(f"http://127.0.0.1:{port}/v1/chat/completions",json={
                    **payload, "max_tokens":64,
                    "messages":[{"role":"user","content":"Return the readiness of the test fixture and set healthy to true."}],
                    "response_format":{"type":"json_schema","json_schema":{
                        "name":"fixture_readiness","strict":True,"schema":{
                            "type":"object","additionalProperties":False,
                            "properties":{"status":{"type":"string","enum":["ready"]},
                                          "healthy":{"type":"boolean","const":True}},
                            "required":["status","healthy"],
                        },
                    }},
                })
                response.raise_for_status()
                structured=response.json()
                choice=structured["choices"][0]
                data=json.loads(choice["message"]["content"],object_pairs_hook=unique_object)
                assert choice["finish_reason"]=="stop" and data=={"status":"ready","healthy":True}
                assert type(data["healthy"]) is bool and structured["usage"]["completion_tokens"]>0
                assert calls==expected_calls, "a structured response is not an authorization or tool call"
                print("Structured output: real llama.cpp returned a complete JSON object within the requested schema.")
                invalid=await hc.post(f"http://127.0.0.1:{port}/v1/chat/completions",json={
                    **payload, "response_format":{"type":"json_schema","json_schema":{
                        "name":"invalid_fixture","schema":{"type":"nonexistent-json-type"},
                    }},
                })
                assert invalid.status_code==400, (invalid.status_code,invalid.text[:240])
                if "json" in invalid.headers.get("content-type",""):
                    invalid_body=invalid.json()
                    assert not invalid_body.get("choices") and not invalid_body.get("usage"), invalid_body
                assert calls==expected_calls
                print(f"Malformed structured-output schema: HTTP {invalid.status_code}, no completion or tool call.")

                hc.headers.update(traceparent(tool_parent))
                async with streamable_http_client(f"http://127.0.0.1:{port}/mcp",http_client=hc,terminate_on_close=False) as (rx,tx,_):
                    async with ClientSession(rx,tx) as client:
                        ver=(await client.initialize()).protocolVersion
                        tools=(await client.list_tools()).tools
                        assert len(tools)==1+int(acp_issue_test_bin is not None),tools
                        diagnostic=[tool for tool in tools if tool.name.endswith("fixture_status")]
                        assert len(diagnostic)==1, tools
                        assert calls==expected_calls
                        result=await client.call_tool(diagnostic[0].name,arguments={})
                        assert not result.isError and result.content[0].text=="isolated fixture ready" and calls==expected_calls+["fixture_status"]
                        print("agentgateway 1.7.0 SDK negotiated",ver,"listed",diagnostic[0].name,"and made exactly one read-only synthetic MCP call")
                del hc.headers["traceparent"]

                def attributes(span):
                    return {a.key:a.value for a in span.attributes}

                async with asyncio.timeout(12):
                    while True:
                        model_spans=[sp for sp in spans if sp.trace_id==trace_id
                                     and sp.parent_span_id==model_parent
                                     and attributes(sp).get("gen_ai.operation.name") is not None]
                        call_spans=[sp for sp in spans if sp.trace_id==trace_id
                                    and sp.parent_span_id==tool_parent
                                    and "mcp.method.name" in attributes(sp)
                                    and attributes(sp)["mcp.method.name"].string_value=="tools/call"]
                        if model_spans and call_spans:
                            break
                        await asyncio.sleep(.1)
                assert len(model_spans)==len(call_spans)==1
                assert model_spans[0].span_id!=call_spans[0].span_id
                model_attributes=attributes(model_spans[0])
                input_tokens=model_attributes["gen_ai.usage.input_tokens"].int_value
                output_tokens=model_attributes["gen_ai.usage.output_tokens"].int_value
                assert input_tokens==completion["usage"]["prompt_tokens"]
                assert output_tokens==completion["usage"]["completion_tokens"]
                print("OTLP: model and MCP call exported under one trace with distinct parents;",
                      f"{input_tokens}/{output_tokens} model input/output tokens match response")

                print(f"Verified exported trace_id={trace_id.hex()}")
                if run_id is not None:
                    assert calls==expected_calls+["fixture_status"], "same-Run diagnostic must make exactly one synthetic MCP call"
                    print(f"ACP_SAME_RUN_GATEWAY_MCP_TRACE_PASS: run_id={run_id} trace_id={trace_id.hex()} calls=1 scope=synthetic-read-only runtime_dispatch=false")

                model_route=f"http://127.0.0.1:{port}/v1/chat/completions"

                def assert_no_completion(response):
                    assert response.status_code >= 400, response.status_code
                    if "json" in response.headers.get("content-type", ""):
                        result=response.json()
                        assert not result.get("choices") and not result.get("usage"), result

                # Pause only the disposable llama.cpp process after its sockets
                # are established. The HTTP client's timeout exceeds Gateway's.
                llama.send_signal(signal.SIGSTOP)
                try:
                    start=time.monotonic()
                    response=await hc.post(model_route,json=payload)
                    elapsed=time.monotonic()-start
                    assert response.status_code==504 and 1.5<=elapsed<6, (response.status_code,elapsed)
                    assert_no_completion(response)
                    print(f"Paused real llama.cpp: HTTP 504 in {elapsed:.2f}s; no completion/usage in response")
                finally:
                    llama.send_signal(signal.SIGCONT)

                resumed=await hc.post(model_route,json=payload)
                resumed.raise_for_status()
                assert resumed.json()["usage"]["completion_tokens"]>0
                print("Resumed real llama.cpp: successful completion")

                llama.terminate()
                try:
                    llama.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    llama.kill()
                    llama.wait(timeout=5)
                llama=None
                response=await hc.post(model_route,json=payload)
                assert response.status_code in (502,503), (response.status_code,response.text[:240])
                assert_no_completion(response)
                assert calls==expected_calls+["fixture_status"], "failed model requests must not invoke MCP"
                print(f"Stopped real llama.cpp: HTTP {response.status_code}; no completion/usage or extra MCP calls")
                # Read the actual access records, not just the client envelope.
                # This check does not claim OTLP export or billing-ledger behavior.
                log_path=base/"gateway-mcp.log"
                async with asyncio.timeout(3):
                    while True:
                        records=[line for line in log_path.read_text().splitlines()
                                 if "http.path=/v1/chat/completions " in line]
                        model_errors=[line for line in records if "http.status=504 " in line
                                      or f"http.status={response.status_code} " in line]
                        if len(model_errors)>=2:
                            break
                        await asyncio.sleep(.05)
                assert len(model_errors)==2, model_errors
                assert all("gen_ai.usage.output_tokens=" not in line and "duration=" in line
                           for line in model_errors), model_errors
                assert any("http.status=200 " in line and "gen_ai.usage.output_tokens=" in line
                           for line in records), records
                print("Gateway access logs separately recorded both errors, with durations and no generated-token count.")
        finally:
            for child in (proc, llama):
                if child is not None:
                    child.terminate()
                    try: child.wait(timeout=5)
                    except subprocess.TimeoutExpired: child.kill(); child.wait(timeout=5)
            fixtures.should_exit=True
            await asyncio.wait_for(server,5)
if __name__ == "__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--gateway", required=True, type=pathlib.Path)
    parser.add_argument("--llama-server", required=True, type=pathlib.Path)
    parser.add_argument("--weights", required=True, type=pathlib.Path)
    modes=parser.add_mutually_exclusive_group()
    modes.add_argument("--runtime-checkout", type=pathlib.Path, help="Opt-in clean pinned Runtime checkout; disposable loopback PostgreSQL required")
    modes.add_argument("--acp-issue-test-bin", type=pathlib.Path, help="Opt-in prebuilt ACP Issue fixture; requires dedicated loopback databases and issuer")
    modes.add_argument("--acp-cpu-fixture-test-bin", type=pathlib.Path,
                       help="Opt-in synthetic admitted-input/real CPU model test, no external source or tool authority")
    modes.add_argument("--sre-readback-config", type=pathlib.Path,
                       help="Explicit private current SRE result and local advisory readback; stdio-only MCP")
    parser.add_argument("--trace-id", help="Optional 32-character W3C trace ID from an integration fixture")
    args=parser.parse_args()
    if args.acp_issue_test_bin is not None or args.acp_cpu_fixture_test_bin is not None or args.sre_readback_config is not None:
        if args.trace_id is not None:
            parser.error("same-Run mode derives its diagnostic trace from the recovered Run; omit --trace-id")
        trace_id=None
    elif args.trace_id is None:
        trace_id=secrets.token_bytes(16)
    else:
        try:
            trace_id=bytes.fromhex(args.trace_id)
        except ValueError:
            parser.error("trace ID must be 32 lowercase hex digits and nonzero")
        if len(trace_id)!=16 or trace_id.hex()!=args.trace_id or not any(trace_id):
            parser.error("trace ID must be 32 lowercase hex digits and nonzero")
    with tempfile.TemporaryDirectory(prefix="acp-gateway-") as target:
        base=pathlib.Path(target)
        try:
            asyncio.run(main(base,args.gateway.resolve(strict=True),
                             args.llama_server.resolve(strict=True),args.weights.resolve(strict=True),trace_id,
                             args.runtime_checkout.resolve(strict=True) if args.runtime_checkout else None,
                             args.acp_issue_test_bin.resolve(strict=True) if args.acp_issue_test_bin else None,
                             args.acp_cpu_fixture_test_bin.resolve(strict=True) if args.acp_cpu_fixture_test_bin else None,
                             args.sre_readback_config.resolve(strict=True) if args.sre_readback_config else None))
        except Exception:
            for log in (base/"llama.log",base/"gateway-mcp.log"):
                if log.is_file():
                    print(log.name,log.read_text(errors="replace")[-4000:])
            raise
