"""Disposable loopback smoke; never accepts user data, credentials, or remote endpoints."""
import argparse
import asyncio
import json
import os
import pathlib
import socket
import subprocess
import tempfile
import httpx, uvicorn
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client
from mcp.server import Server
from mcp.server.streamable_http_manager import StreamableHTTPSessionManager
from mcp.types import Tool, TextContent

async def main(base, gateway_bin, model_bin, weights):
    backend=socket.socket(); backend.bind(("127.0.0.1",0)); backend_port=backend.getsockname()[1]
    with socket.socket() as s: s.bind(("127.0.0.1",0)); port=s.getsockname()[1]
    with socket.socket() as s:
        s.bind(("127.0.0.1",0)); llm_port=s.getsockname()[1]
    app=Server("read-only-fixture"); calls=[]
    @app.list_tools()
    async def list_tools():
        return [Tool(name="fixture_status",description="Read a synthetic fixture status",inputSchema={"type":"object","additionalProperties":False,"properties":{}})]
    @app.call_tool()
    async def call_tool(name,args):
        assert name=="fixture_status" and args=={}
        calls.append(name)
        return [TextContent(type="text",text="isolated fixture ready")]
    sessions=StreamableHTTPSessionManager(app,json_response=True,stateless=True)
    async def asgi(scope,receive,send):
        if scope["path"]=="/mcp": await sessions.handle_request(scope,receive,send)
        else:
            await send({"type":"http.response.start","status":404,"headers":[]})
            await send({"type":"http.response.body","body":b""})
    fixtures=uvicorn.Server(uvicorn.Config(asgi,lifespan="off",log_level="warning"))
    conf=base/"mcp-lab.yaml"
    conf.write_text(f"""config:
  adminAddr: "off"
  statsAddr: "off"
  readinessAddr: "off"
gateways:
  default:
    port: {port}
    bindAddress: 127.0.0.1
llm:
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
            async with httpx.AsyncClient(trust_env=False,timeout=10) as hc:
                payload={"model":"local-smollm2","messages":[{"role":"user","content":"Write a short greeting."}],"max_tokens":24,"temperature":0}
                response=await hc.post(f"http://127.0.0.1:{port}/v1/chat/completions",json=payload)
                if response.status_code != 200: raise RuntimeError(f"model HTTP {response.status_code}: {response.text[:240]}")
                completion=response.json()
                message=completion["choices"][0]["message"]["content"]
                assert message.strip() and completion["usage"]["completion_tokens"] > 0
                assert calls==[], "text-only request must not invoke MCP"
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
                    assert done and chunks > 0 and calls==[]
                    print("SSE generated",chunks,"text chunks and completed")
                async with streamable_http_client(f"http://127.0.0.1:{port}/mcp",http_client=hc,terminate_on_close=False) as (rx,tx,_):
                    async with ClientSession(rx,tx) as client:
                        ver=(await client.initialize()).protocolVersion
                        tools=(await client.list_tools()).tools
                        assert len(tools)==1 and tools[0].name.endswith("fixture_status"),tools
                        assert calls==[]
                        result=await client.call_tool(tools[0].name,arguments={})
                        assert not result.isError and result.content[0].text=="isolated fixture ready" and len(calls)==1
                        print("agentgateway 1.7.0 SDK negotiated",ver,"listed",tools[0].name,"and made exactly one read-only synthetic MCP call")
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
    args=parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="acp-gateway-") as target:
        base=pathlib.Path(target)
        try:
            asyncio.run(main(base,args.gateway.resolve(strict=True),
                             args.llama_server.resolve(strict=True),args.weights.resolve(strict=True)))
        except Exception:
            for log in (base/"llama.log",base/"gateway-mcp.log"):
                if log.is_file():
                    print(log.name,log.read_text(errors="replace")[-4000:])
            raise
