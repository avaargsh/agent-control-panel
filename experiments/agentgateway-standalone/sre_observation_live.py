"""Real isolated Kubernetes API/etcd and Prometheus acceptance of local MCP.

Only synthetic fixture state is created; no kubeconfig or external credential is used.
Supplied binaries must come from independently verified official assets.
"""

if not __debug__:
    raise SystemExit("Python optimization disables acceptance assertions")
import argparse
import asyncio
import hashlib
import http.server
import json
import os
import pathlib
import socket
import ssl
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from mcp import ClientSession
from mcp.client.stdio import stdio_client, StdioServerParameters
from mcp.types import TextContent

ADAPTER = pathlib.Path(__file__).resolve().with_name("sre_observation_mcp.py")
parser = argparse.ArgumentParser(description=__doc__)
for name in ("work-dir", "sre-agent-bin", "kube-apiserver", "etcd", "prometheus-bin"):
    parser.add_argument("--" + name, type=pathlib.Path, required=True)
cfg = parser.parse_args()
for binary in (cfg.sre_agent_bin, cfg.kube_apiserver, cfg.etcd, cfg.prometheus_bin):
    if not binary.is_absolute() or not binary.is_file():
        parser.error("supply absolute trusted binary paths")
lab = cfg.work_dir
if not lab.is_absolute():
    parser.error("supply a fresh absolute work directory")
os.umask(0o077)
lab.mkdir(mode=0o700)
os.chdir(lab)
sockets = [socket.socket() for _ in range(5)]
try:
    for sock in sockets:
        sock.bind(("127.0.0.1", 0))
    ep, pp, kp, mp, xp = [sock.getsockname()[1] for sock in sockets]
finally:
    for sock in sockets:
        sock.close()
k = f"https://127.0.0.1:{kp}"
p = f"http://127.0.0.1:{mp}"


def cmd(*args):
    subprocess.run(args, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def openssl(*args):
    cmd("openssl", *args)


openssl(
    "req",
    "-x509",
    "-newkey",
    "rsa:2048",
    "-nodes",
    "-keyout",
    "ca.key",
    "-out",
    "ca.crt",
    "-subj",
    "/CN=Lab CA",
    "-days",
    "1",
)
for name, subj, ext in [
    (
        "server",
        "/CN=127.0.0.1",
        "subjectAltName=IP:127.0.0.1\nextendedKeyUsage=serverAuth\n",
    ),
    ("admin", "/CN=lab-admin/O=system:masters", "extendedKeyUsage=clientAuth\n"),
]:
    openssl(
        "req",
        "-newkey",
        "rsa:2048",
        "-nodes",
        "-keyout",
        name + ".key",
        "-out",
        name + ".csr",
        "-subj",
        subj,
    )
    pathlib.Path(name + ".ext").write_text(ext)
    openssl(
        "x509",
        "-req",
        "-in",
        name + ".csr",
        "-CA",
        "ca.crt",
        "-CAkey",
        "ca.key",
        "-CAcreateserial",
        "-out",
        name + ".crt",
        "-days",
        "1",
        "-extfile",
        name + ".ext",
    )
openssl("genrsa", "-out", "sa.key", "2048")
openssl("rsa", "-in", "sa.key", "-pubout", "-out", "sa.pub")
procs = []


def launch(name, argv):
    f = open(name + ".log", "wb")
    proc = subprocess.Popen(
        argv,
        stdout=f,
        stderr=subprocess.STDOUT,
        env={"PATH": "/usr/bin:/bin", "HOME": str(lab), "LANG": "C", "GOMAXPROCS": "2"},
    )
    f.close()
    procs.append(proc)
    return proc


def wait(fn, timeout=35):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        try:
            val = fn()
            if val:
                return val
        except Exception:
            pass
        time.sleep(0.3)
    raise RuntimeError("readiness timeout")


admin = ssl.create_default_context(cafile=str(lab / "ca.crt"))
admin.load_cert_chain("admin.crt", "admin.key")
reader = ssl.create_default_context(cafile=str(lab / "ca.crt"))


def req(origin, path, method="GET", body=None, token=None, ctx=None, want=200):
    headers = {"Accept": "application/json"}
    if body is not None:
        headers["Content-Type"] = "application/json"
    if token:
        headers["Authorization"] = "Bearer " + token
    r = urllib.request.Request(
        origin + path,
        method=method,
        headers=headers,
        data=None if body is None else json.dumps(body).encode(),
    )
    op = urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        (urllib.request.HTTPSHandler(context=ctx) if ctx else urllib.request.HTTPHandler()),
    )
    try:
        with op.open(r, timeout=5) as response:
            if want != response.status:
                raise AssertionError((response.status, want))
            data = response.read()
            try:
                return json.loads(data)
            except ValueError:
                return data
    except urllib.error.HTTPError as e:
        if e.code == want:
            return None
        raise


class Metrics(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        b = b'# TYPE checkout_request_latency_seconds gauge\ncheckout_request_latency_seconds{namespace="golden-demo",deployment="checkout-api"} 0.75\n'
        self.send_response(200)
        self.send_header("Content-Type", "text/plain; version=0.0.4")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def log_message(self, *args):
        pass


metrics = http.server.ThreadingHTTPServer(("127.0.0.1", xp), Metrics)
threading.Thread(target=metrics.serve_forever, daemon=True).start()


async def call(output, args=None):
    script = ADAPTER
    params = StdioServerParameters(
        command=sys.executable,
        args=[
            str(script),
            "--binary",
            str(cfg.sre_agent_bin),
            "--alert-file",
            str(lab / "alert.json"),
            "--plan",
            str(lab / "plan.json"),
            "--alert-sha256",
            sha(lab / "alert.json"),
            "--plan-sha256",
            sha(lab / "plan.json"),
            "--output",
            str(output),
            "--kube-token-file",
            str(lab / "reader.token"),
            "--ca-file",
            str(lab / "ca.crt"),
            "--cluster",
            "golden-aiops",
            "--namespace",
            "golden-demo",
            "--deployment",
            "checkout-api",
            "--kube-api",
            k,
            "--prometheus",
            p,
            "--query",
            "max(checkout_request_latency_seconds)",
        ],
    )
    async with stdio_client(params) as (rx, tx):
        async with ClientSession(rx, tx) as client:
            init = await client.initialize()
            tools = await client.list_tools()
            assert len(tools.tools) == 1 and tools.tools[0].name == "sre_alert_observation"
            if args is not None:
                return await client.call_tool("sre_alert_observation", args)
            invalid = await client.call_tool("sre_alert_observation", {"query": "up"})
            assert (
                invalid.isError
                and not output.exists()
                and not output.with_name(output.name + ".attempt").exists()
            )
            r = await client.call_tool("sre_alert_observation", {})
            again = await client.call_tool("sre_alert_observation", {})
            assert again.isError
            return r


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def audit_reads():
    return [
        (e["verb"], e["objectRef"]["resource"], e["responseStatus"]["code"])
        for e in map(json.loads, (lab / "audit.jsonl").read_text().splitlines())
        if e.get("stage") == "ResponseComplete"
        and e.get("user", {}).get("username") == "system:serviceaccount:golden-demo:sre-agent-reader"
    ]


try:
    launch(
        "etcd",
        [
            str(cfg.etcd),
            "--name",
            "lab",
            "--data-dir",
            str(lab / "etcd"),
            "--listen-client-urls",
            f"http://127.0.0.1:{ep}",
            "--advertise-client-urls",
            f"http://127.0.0.1:{ep}",
            "--listen-peer-urls",
            f"http://127.0.0.1:{pp}",
            "--initial-advertise-peer-urls",
            f"http://127.0.0.1:{pp}",
            "--initial-cluster",
            f"lab=http://127.0.0.1:{pp}",
        ],
    )
    wait(lambda: req(f"http://127.0.0.1:{ep}", "/health"))
    pathlib.Path("audit-policy.yml").write_text(
        "apiVersion: audit.k8s.io/v1\nkind: Policy\nomitStages: [RequestReceived]\nrules:\n- level: Metadata\n  users: [system:serviceaccount:golden-demo:sre-agent-reader]\n- level: None\n"
    )
    launch(
        "kube",
        [
            str(cfg.kube_apiserver),
            "--etcd-servers",
            f"http://127.0.0.1:{ep}",
            "--secure-port",
            str(kp),
            "--bind-address",
            "127.0.0.1",
            "--advertise-address",
            "127.0.0.1",
            "--tls-cert-file",
            str(lab / "server.crt"),
            "--tls-private-key-file",
            str(lab / "server.key"),
            "--client-ca-file",
            str(lab / "ca.crt"),
            "--service-account-issuer",
            k,
            "--service-account-key-file",
            str(lab / "sa.pub"),
            "--service-account-signing-key-file",
            str(lab / "sa.key"),
            "--authorization-mode",
            "RBAC",
            "--service-cluster-ip-range",
            "10.96.0.0/24",
            "--disable-admission-plugins",
            "ServiceAccount",
            "--anonymous-auth=false",
            "--audit-policy-file",
            str(lab / "audit-policy.yml"),
            "--audit-log-path",
            str(lab / "audit.jsonl"),
            "--audit-log-mode=blocking",
        ],
    )
    wait(lambda: req(k, "/readyz", ctx=admin))

    def create(path, body):
        return req(k, path, "POST", body, ctx=admin, want=201)

    ns = "golden-demo"
    nspath = f"/api/v1/namespaces/{ns}"
    apps = f"/apis/apps/v1/namespaces/{ns}"
    create(
        "/api/v1/namespaces",
        {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": ns}},
    )
    create(
        nspath + "/serviceaccounts",
        {
            "apiVersion": "v1",
            "kind": "ServiceAccount",
            "metadata": {"name": "sre-agent-reader", "namespace": ns},
        },
    )
    role = {
        "apiVersion": "rbac.authorization.k8s.io/v1",
        "kind": "Role",
        "metadata": {"name": "reader", "namespace": ns},
        "rules": [
            {
                "apiGroups": ["apps"],
                "resources": ["deployments"],
                "resourceNames": ["checkout-api"],
                "verbs": ["get"],
            },
            {"apiGroups": [""], "resources": ["pods"], "verbs": ["list"]},
        ],
    }
    rbbase = f"/apis/rbac.authorization.k8s.io/v1/namespaces/{ns}"
    create(rbbase + "/roles", role)
    binding = {
        "apiVersion": "rbac.authorization.k8s.io/v1",
        "kind": "RoleBinding",
        "metadata": {"name": "reader", "namespace": ns},
        "subjects": [{"kind": "ServiceAccount", "name": "sre-agent-reader", "namespace": ns}],
        "roleRef": {
            "apiGroup": "rbac.authorization.k8s.io",
            "kind": "Role",
            "name": "reader",
        },
    }
    create(rbbase + "/rolebindings", binding)
    d = create(
        apps + "/deployments",
        {
            "apiVersion": "apps/v1",
            "kind": "Deployment",
            "metadata": {"name": "checkout-api", "namespace": ns},
            "spec": {
                "replicas": 2,
                "selector": {"matchLabels": {"app": "checkout"}},
                "template": {
                    "metadata": {"labels": {"app": "checkout"}},
                    "spec": {"containers": [{"name": "api", "image": "example.invalid/fixture:1"}]},
                },
            },
        },
    )
    d["status"] = {
        "replicas": 2,
        "readyReplicas": 1,
        "observedGeneration": d["metadata"]["generation"],
    }
    d = req(k, apps + "/deployments/checkout-api/status", "PUT", d, ctx=admin)
    for name, phase in [("checkout-a", "Running"), ("checkout-b", "Pending")]:
        pod = create(
            nspath + "/pods",
            {
                "apiVersion": "v1",
                "kind": "Pod",
                "metadata": {
                    "name": name,
                    "namespace": ns,
                    "labels": {"app": "checkout"},
                },
                "spec": {"containers": [{"name": "api", "image": "example.invalid/fixture:1"}]},
            },
        )
        pod["status"] = {"phase": phase}
        req(k, nspath + "/pods/" + name + "/status", "PUT", pod, ctx=admin)
    token = create(
        nspath + "/serviceaccounts/sre-agent-reader/token",
        {
            "apiVersion": "authentication.k8s.io/v1",
            "kind": "TokenRequest",
            "spec": {"audiences": [k], "expirationSeconds": 600},
        },
    )["status"]["token"]
    pathlib.Path("reader.token").write_text(token)
    wait(lambda: req(k, apps + "/deployments/checkout-api", token=token, ctx=reader))
    req(k, nspath + "/secrets", token=token, ctx=reader, want=403)
    req(
        k,
        apps + "/deployments/checkout-api",
        "DELETE",
        token=token,
        ctx=reader,
        want=403,
    )
    print(
        "KUBE_REAL_RBAC_PASS read deployment/list pods, secret/delete denied",
        flush=True,
    )
    pathlib.Path("prom.yml").write_text(
        f"global:\n  scrape_interval: 1s\nscrape_configs:\n- job_name: lab\n  static_configs:\n  - targets: ['127.0.0.1:{xp}']\n"
    )
    launch(
        "prom",
        [
            str(cfg.prometheus_bin),
            "--config.file=" + str(lab / "prom.yml"),
            "--storage.tsdb.path=" + str(lab / "tsdb"),
            "--web.listen-address=127.0.0.1:" + str(mp),
        ],
    )
    query = "/api/v1/query?query=max%28checkout_request_latency_seconds%29"
    observed = wait(lambda: (lambda r: r["data"]["result"] if r["data"]["result"] else None)(req(p, query)))
    assert observed[0]["value"][1] == "0.75"
    pathlib.Path("alert.json").write_text(
        json.dumps(
            {
                "status": "firing",
                "groupKey": "golden-aiops:checkout-latency",
                "commonLabels": {
                    "cluster": "golden-aiops",
                    "namespace": ns,
                    "deployment": "checkout-api",
                    "severity": "sev2",
                    "alertname": "CheckoutLatency",
                },
                "commonAnnotations": {"summary": "checkout test alert"},
                "alerts": [
                    {
                        "status": "firing",
                        "fingerprint": "0123456789abcdef",
                        "labels": {
                            "cluster": "golden-aiops",
                            "namespace": ns,
                            "deployment": "checkout-api",
                        },
                    }
                ],
            }
        )
    )
    cmd(
        str(cfg.sre_agent_bin),
        "plan-alert",
        "--file",
        str(lab / "alert.json"),
        "--cluster",
        "golden-aiops",
        "--namespace",
        ns,
        "--deployment",
        "checkout-api",
        "--out",
        str(lab / "plan.json"),
    )
    before = len(audit_reads())
    output = lab / "result.json"
    result = asyncio.run(call(output))
    assert not result.isError, result
    assert audit_reads()[before:] == [
        ("get", "deployments", 200),
        ("list", "pods", 200),
    ]
    assert len(result.content) == 1 and isinstance(result.content[0], TextContent)
    receipt = json.loads(result.content[0].text)
    assert set(receipt) == {
        "schema",
        "status",
        "bundle_file_sha256",
        "canonical_bundle_sha256",
        "raw_alert_sha256",
        "plan_file_sha256",
        "evidence_count",
        "source_authenticated",
        "authorizes_execution",
        "root_cause_verified",
        "recovery_verified",
    }
    assert receipt["schema"] == "acp.sre-observation-local/v1"
    assert receipt["status"] == "STRUCTURALLY_LINKED" and receipt["evidence_count"] == 2
    assert receipt["raw_alert_sha256"] == sha(lab / "alert.json")
    assert receipt["plan_file_sha256"] == sha(lab / "plan.json")
    assert all(
        receipt[key] is False
        for key in (
            "source_authenticated",
            "authorizes_execution",
            "root_cause_verified",
            "recovery_verified",
        )
    )
    bundle = json.loads(output.read_text())
    assert receipt["bundle_file_sha256"] == sha(output) and receipt["source_authenticated"] is False
    assert bundle["metadata"]["bundle_sha256"] == receipt["canonical_bundle_sha256"]
    kube = next(x for x in bundle["evidence"] if x["source"] == "kubernetes")["attributes"]
    prom = next(x for x in bundle["evidence"] if x["source"] == "prometheus")["attributes"]
    assert (
        kube["uid"] == d["metadata"]["uid"]
        and kube["desired_replicas"] == "2"
        and kube["ready_replicas"] == "1"
    )
    assert {x["name"]: x["phase"] for x in json.loads(kube["pods_json"])} == {
        "checkout-a": "Running",
        "checkout-b": "Pending",
    }
    assert json.loads(prom["samples_json"])[0]["value"] == "0.75"
    (lab / "receipt.json").write_text(json.dumps(receipt, indent=2))
    print(
        "REAL_MCP_KUBE_PROM_READBACK_PASS evidence_count=2 replicas=1/2 metric=0.75 digest_only_MCP_payload audit_exact_reads same-process_retry_denied",
        flush=True,
    )
    # Actual RBAC revocation against same independent identity; no final artifact.
    req(k, rbbase + "/rolebindings/reader", "DELETE", ctx=admin)
    wait(lambda: req(k, apps + "/deployments/checkout-api", token=token, ctx=reader, want=403) is None)
    before = len(audit_reads())
    refused = lab / "revoked.json"
    failure = asyncio.run(call(refused))
    assert audit_reads()[before:] == [("get", "deployments", 403)]
    assert failure.isError and not refused.exists() and refused.with_name(refused.name + ".attempt").exists()
    create(rbbase + "/rolebindings", binding)
    wait(lambda: req(k, apps + "/deployments/checkout-api", token=token, ctx=reader))
    before = len(audit_reads())
    failure = asyncio.run(call(refused, {}))
    assert failure.isError and not refused.exists() and audit_reads()[before:] == []
    # Fresh explicit output after the restored privilege works; original attempt never replays.
    before = len(audit_reads())
    healthy = lab / "restored.json"
    result = asyncio.run(call(healthy))
    assert not result.isError
    assert audit_reads()[before:] == [
        ("get", "deployments", 200),
        ("list", "pods", 200),
    ]
    assert output.exists() and sha(output) == receipt["bundle_file_sha256"]
    print(
        "REAL_RBAC_REVOKE_AND_RESTART_PASS revoked_no_artifact later_replay_zero_API_calls restored_new_explicit_observation original_unchanged",
        flush=True,
    )
finally:
    metrics.shutdown()
    for proc in reversed(procs):
        proc.terminate()
        try:
            proc.wait(10)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
