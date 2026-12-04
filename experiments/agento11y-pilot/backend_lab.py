"""Disposable dual-domain lab; reuse the existing pinned Compose configuration."""
import base64
import json
import os
from pathlib import Path
import secrets
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request


def run(*args, env=None):
    try:
        subprocess.run(args, env=env, check=True, stdout=subprocess.PIPE,
                       stderr=subprocess.PIPE, text=True, timeout=180)
    except subprocess.CalledProcessError as error:
        stdout = (error.stdout or "")[-4000:]
        stderr = (error.stderr or "")[-4000:]
        raise RuntimeError(
            f"command failed ({error.returncode}): {args[0]}\n"
            f"stdout: {stdout}\nstderr: {stderr}"
        ) from error


def openssl(*args):
    run('openssl', *map(str, args))


def rows(body):
    return [span for resource in body['result']['resourceSpans']
            for scope in resource['scopeSpans'] for span in scope['spans']]


def ids(request):
    spans = request['resourceSpans'][0]['scopeSpans'][0]['spans']
    return base64.b64decode(spans[0]['traceId']).hex(), {
        base64.b64decode(span['spanId']).hex(): span for span in spans}


def attribute_matches(observed, expected):
    # Python equality conflates bool and integer. Compare JSON types as well
    # as values so e.g. boolValue=1 is not accepted as boolValue=true.
    exact = json.dumps(observed, sort_keys=True) == json.dumps(expected, sort_keys=True)
    if 'arrayValue' not in expected:
        return exact
    # Jaeger may return a typed OTLP array or a JSON string containing the
    # same ordered string array. Neither form may lose or add references.
    values = expected['arrayValue']['values']
    if exact or (not values and observed == {'arrayValue': {}}):
        return True
    if type(observed) is dict and set(observed) == {'stringValue'}:
        try:
            return json.loads(observed['stringValue']) == [v['stringValue'] for v in values]
        except (ValueError, TypeError, KeyError):
            return False
    return False


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(req.full_url, code, 'fixture redirect rejected', headers, fp)


def verify(body, request):
    tid, expected = ids(request)
    actual = rows(body)
    if len(actual) != len(expected) or {s['spanId'].lower() for s in actual} != set(expected):
        raise ValueError('unexpected span identity or cardinality')
    for span in actual:
        original = expected[span['spanId'].lower()]
        if span['traceId'].lower() != tid or span['name'] != original['name']:
            raise ValueError('unexpected trace identity or name')
        attributes = span.get('attributes', [])
        observed = {a['key']: a['value'] for a in attributes}
        expected_attrs = {a['key']: a['value'] for a in original['attributes']}
        if len(observed) != len(attributes) or observed.keys() != expected_attrs.keys():
            # The disposable lab contains only synthetic fixtures. Report
            # bounded ASCII-escaped keys (not values, IDs, or response bodies).
            # Never use this diagnostic for real-session content.
            missing = sorted(expected_attrs.keys() - observed.keys())
            extra = sorted(observed.keys() - expected_attrs.keys())
            def safe_key(key):
                return ascii(key[:128]) + ('<truncated>' if len(key) > 128 else '')
            raise ValueError('unexpected, missing or duplicate span attribute: '
                             f'span={original["name"]} missing={missing} '
                             f'extra={[safe_key(k) for k in extra]} '
                             f'duplicates={len(attributes)-len(observed)}')
        for key, value in expected_attrs.items():
            if not attribute_matches(observed[key], value):
                raise ValueError('metadata readback mismatch: ' + key)
    encoded = json.dumps(body)
    if any(x in encoded for x in ('ghp_' + 'a'*36, 'codex-sess-1', 'tu-codex-1')):
        raise ValueError('raw fixture content leaked')


def lab(source, export_dir, sender):
    os.umask(0o077)
    root = Path(tempfile.mkdtemp(prefix='acp-observation-backend-'))
    suffix = secrets.token_hex(6)
    configured = {}

    def compose(scope, *args):
        run('docker', 'compose', '--project-name', 'acp-observation-'+suffix+'-'+scope,
            '-f', str(source/'deployments/trace-query-lab/compose.yaml'), *args,
            env=configured[scope])

    def query(scope, client, tid):
        port = {'a':17686,'b':27686}[scope]
        ctx = ssl.create_default_context(cafile=str(root/'server.pem'))
        if client:
            ctx.load_cert_chain(root/client/'client.pem', root/client/'client.key')
        # Explicitly bypass ambient proxies for this disposable loopback fixture.
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}),
                                             urllib.request.HTTPSHandler(context=ctx), NoRedirect())
        request = urllib.request.Request(f'https://127.0.0.1:{port}/api/v3/traces/{tid}')
        try:
            with opener.open(request, timeout=4) as response:
                data = response.read(1048577)
                if len(data)>1048576: raise ValueError('query response limit')
                return json.loads(data)
        except urllib.error.HTTPError as error:
            if error.code == 404: return None
            raise

    def wait(scope, req):
        tid, _ = ids(req)
        for _ in range(30):
            try:
                body = query(scope, scope, tid)
                if body and rows(body):
                    verify(body, req)
                    return
            except urllib.error.HTTPError:
                raise
            except (OSError, urllib.error.URLError):
                pass
            time.sleep(1)
        raise RuntimeError('missing fixture readback')

    def send(scope, credential, name, decision):
        port = {'a':14317,'b':24317}[scope]
        try:
            run(str(sender), f'127.0.0.1:{port}', str(root/'server.pem'),
                str(root/credential/'token'), str(export_dir/(name+'.json')), decision)
        except RuntimeError as error:
            raise RuntimeError(
                f"ingest decision={decision} target_scope={scope} "
                f"credential_scope={credential}: {error}"
            ) from error

    try:
        openssl('req','-x509','-newkey','rsa:2048','-nodes','-days','1','-subj','/CN=127.0.0.1',
                '-addext','subjectAltName=IP:127.0.0.1','-keyout',root/'server.key','-out',root/'server.pem')
        for scope in ('a','b'):
            d = root/scope
            for p in ('tls','data/keys','data/values'): (d/p).mkdir(parents=True)
            token = secrets.token_hex(32)
            (d/'token').write_text(token)
            for name in ('server.key','server.pem'): (d/'tls'/name).write_bytes((root/name).read_bytes())
            openssl('req','-x509','-newkey','rsa:2048','-nodes','-days','1','-subj','/CN=fixture-ca-'+scope,
                    '-keyout',d/'ca.key','-out',d/'tls/client-ca.pem')
            openssl('req','-newkey','rsa:2048','-nodes','-subj','/CN=fixture-client-'+scope,
                    '-keyout',d/'client.key','-out',d/'client.csr')
            (d/'client.ext').write_text('extendedKeyUsage=clientAuth\n')
            openssl('x509','-req','-in',d/'client.csr','-CA',d/'tls/client-ca.pem',
                    '-CAkey',d/'ca.key','-CAcreateserial','-days','1','-extfile',d/'client.ext','-out',d/'client.pem')
            env = dict(os.environ, LAB_SCOPE_DIR=str(d), LAB_UID_GID=f'{os.getuid()}:{os.getgid()}',
                       LAB_INGEST_PORT=str({'a':14317,'b':24317}[scope]),
                       LAB_QUERY_PORT=str({'a':17686,'b':27686}[scope]), LAB_INGEST_TOKEN=token)
            configured[scope] = env
            compose(scope,'config','--quiet')
            compose(scope,'up','-d')
        # Wait for the actual TLS query and collector listeners to be available.
        import socket
        for scope in ('a','b'):
            for _ in range(45):
                try:
                    query(scope,scope,'01'*16)
                    with socket.create_connection(('127.0.0.1', {'a':14317,'b':24317}[scope]),2):
                        break
                except urllib.error.HTTPError:
                    raise
                except (OSError, urllib.error.URLError):
                    time.sleep(1)
            else: raise RuntimeError('fixture readiness failed')
        requests = {name:json.loads((export_dir/(name+'.json')).read_bytes()) for name in ('a','b','usage','unnamed')}
        send('a','b','b','deny')
        send('b','a','a','deny')
        for scope,name in (('a','a'),('b','b'),('a','usage'),('a','unnamed')):
            send(scope,scope,name,'allow')
            wait(scope,requests[name])
        for scope,other in (('a','b'),('b','a')):
            body=query(scope,scope,ids(requests[other])[0])
            if body and rows(body): raise ValueError('cross-scope trace visible')
            for client in (other,None):
                try: query(scope,client,ids(requests[scope])[0])
                except ssl.SSLError: pass
                except urllib.error.URLError as error:
                    if not isinstance(error.reason,ssl.SSLError): raise
                else: raise ValueError('wrong or absent certificate accepted')
        for name in ('usage', 'unnamed'):
            body = query('b','b',ids(requests[name])[0])
            if body and rows(body): raise ValueError('cross-scope fixture trace visible')
        print('PASS missing tool name preserves call-array alignment through protobuf and backend')
        print('PASS exact snapshot span attributes, including tool call references and usage absence')
        print('PASS actual Collector TLS bearer ingress and Jaeger mTLS scoped snapshot readback')
    finally:
        failed=False
        for scope in configured:
            try: compose(scope,'down','--remove-orphans')
            except (subprocess.SubprocessError,OSError,RuntimeError): failed=True
        if failed: raise RuntimeError('fixture cleanup failed; private state retained')
        import shutil
        shutil.rmtree(root)


if __name__ == '__main__':
    lab(*(Path(p).resolve() for p in sys.argv[1:]))
