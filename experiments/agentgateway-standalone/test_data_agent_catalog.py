"""Independent stdio protocol gate for a pinned, non-authorizing Data Agent fixture."""
import copy
import json
import os
import pathlib
import subprocess
import sys
import unittest

FLAGS = ('answer_releasable', 'iam_verified', 'sql_executed',
         'metricflow_executed', 'signed_evidence')
VERSION = '2025-11-25'
MAX_OUTPUT = 1024 * 1024


def require(condition, message):
    if not condition:
        raise ValueError(message)


def unique_object(pairs):
    value = {}
    for key, item in pairs:
        require(key not in value, 'duplicate JSON member')
        value[key] = item
    return value


def invalid_constant(_):
    raise ValueError('nonfinite JSON')


def decode(raw):
    return json.loads(raw, object_pairs_hook=unique_object, parse_constant=invalid_constant)


def validate_catalog(result):
    require(type(result) is dict and result.get('isError') is False, 'catalog failed')
    data = result.get('structuredContent')
    require(type(data) is dict, 'missing structured catalog')
    require(data.get('schema_version') == 'offline-finance-query.v1'
            and data.get('source_type') == 'OFFLINE_TEMPLATE_CATALOG'
            and data.get('status') == 'CATALOG', 'unexpected catalog identity')
    require(all(data.get(flag) is False for flag in FLAGS), 'catalog claims authority')
    questions = data.get('questions')
    require(type(questions) is list and len(questions) == 120, 'unexpected catalog size')
    for item in questions:
        require(type(item) is dict and set(item) == {'en', 'zh', 'plan'}
                and all(type(item[lang]) is str and item[lang] for lang in ('en', 'zh'))
                and type(item['plan']) is dict, 'invalid question entry')
    for lang in ('en', 'zh'):
        require(len({item[lang] for item in questions}) == 120, 'duplicate question')
    content = result.get('content')
    require(type(content) is list and len(content) == 1
            and type(content[0]) is dict and content[0].get('type') == 'text'
            and type(content[0].get('text')) is str
            and decode(content[0]['text']) == data, 'text/structured result mismatch')


def request(id_, method, params=None):
    return {'jsonrpc': '2.0', 'id': id_, 'method': method, 'params': params or {}}


def test_payload():
    return [
        request(1, 'tools/list'),
        request(2, 'initialize', {'protocolVersion': VERSION, 'capabilities': {},
                                  'clientInfo': {'name': 'acp-offline-catalog-gate', 'version': '1'}}),
        {'jsonrpc': '2.0', 'method': 'notifications/initialized'},
        request(3, 'tools/list'),
        request(4, 'tools/call', {'name': 'finance_catalog', 'arguments': {}}),
        request(5, 'tools/call', {'name': 'finance_catalog', 'arguments': {'tenant': 'other'}}),
    ]


def verify_exchange(replies):
    require(type(replies) is list and len(replies) == 5, 'unexpected response count')
    for index, item in enumerate(replies, 1):
        require(type(item) is dict and item.get('jsonrpc') == '2.0'
                and type(item.get('id')) is int and item['id'] == index
                and ('result' in item) != ('error' in item), 'incorrect response envelope')
    require(replies[0].get('error', {}).get('code') == -32000, 'pre-initialize call accepted')
    init = replies[1].get('result', {})
    require(init.get('protocolVersion') == VERSION
            and init.get('serverInfo') == {'name': 'offline-finance', 'version': '0.1.0'}
            and init.get('capabilities', {}).get('tools') == {'listChanged': False}, 'protocol identity drift')
    tools = replies[2].get('result', {}).get('tools')
    require(type(tools) is list and all(type(t) is dict for t in tools), 'invalid tool discovery')
    catalog = [t for t in tools if t.get('name') == 'finance_catalog']
    require(len(catalog) == 1, 'missing or duplicate catalog binding')
    require(catalog[0].get('inputSchema') == {
        'type': 'object', 'properties': {}, 'required': [], 'additionalProperties': False}
        and catalog[0].get('annotations') == {'readOnlyHint': True, 'openWorldHint': False},
        'catalog binding drift')
    validate_catalog(replies[3].get('result'))
    denied = replies[4].get('result', {})
    data = denied.get('structuredContent', {})
    require(denied.get('isError') is True and data.get('status') == 'INVALID_REQUEST'
            and all(data.get(flag) is False for flag in FLAGS), 'unexpected argument accepted')


class DataAgentCatalogTests(unittest.TestCase):
    def test_catalog_validator(self):
        data = {'schema_version': 'offline-finance-query.v1',
                'source_type': 'OFFLINE_TEMPLATE_CATALOG', 'status': 'CATALOG',
                **dict.fromkeys(FLAGS, False),
                'questions': [{'en': str(i), 'zh': str(i), 'plan': {}} for i in range(120)]}
        def result(value):
            return {'isError': False, 'structuredContent': value,
                    'content': [{'type': 'text', 'text': json.dumps(value)}]}
        validate_catalog(result(data))
        for flag in FLAGS:
            bad = copy.deepcopy(data)
            bad[flag] = True
            with self.subTest(flag=flag), self.assertRaises(ValueError):
                validate_catalog(result(bad))
        bad = copy.deepcopy(data)
        bad['questions'][1] = bad['questions'][0]
        with self.assertRaises(ValueError):
            validate_catalog(result(bad))
        bad = result(data)
        bad['content'][0]['text'] = '{}'
        with self.assertRaises(ValueError):
            validate_catalog(bad)
        with self.assertRaises(ValueError):
            decode('{"id":1,"id":2}')

    def test_live_catalog(self):
        root = os.environ.get('ACP_DATA_AGENT_CATALOG_ROOT')
        if not root:
            self.skipTest('requires pinned Data Agent source checkout')
        root = pathlib.Path(root)
        self.assertTrue(root.is_absolute())
        script = root / 'scripts' / 'finance_mcp.py'
        self.assertTrue(script.is_file())
        payload = b''.join(json.dumps(item).encode('ascii') + b'\n' for item in test_payload())
        proc = subprocess.run([sys.executable, '-E', '-s', '-B', str(script)],
                              input=payload, capture_output=True, timeout=15,
                              cwd=root, env={'LANG': 'C.UTF-8'})
        self.assertEqual(proc.returncode, 0, 'offline catalog subprocess failed')
        self.assertEqual(proc.stderr, b'', 'unexpected subprocess diagnostics')
        self.assertLessEqual(len(proc.stdout), MAX_OUTPUT)
        verify_exchange([decode(line) for line in proc.stdout.splitlines()])
        print('ACP_DATA_AGENT_CATALOG_PROTOCOL_PASS: 120 offline templates; no authority or SQL')


if __name__ == '__main__':
    unittest.main()
