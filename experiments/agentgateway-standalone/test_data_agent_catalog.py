"""Independent stdio catalog and PLAN_ONLY gate for a pinned Data Agent fixture."""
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
PLAN_CUTOFF = '2026-11-05T00:00:00Z'
CATALOG_PLAN_COUNT = 156
BILINGUAL_QUESTION_COUNT = 2 * CATALOG_PLAN_COUNT
INIT_RESULT = {'protocolVersion': VERSION,
               'serverInfo': {'name': 'offline-finance', 'version': '0.1.0'},
               'capabilities': {'tools': {'listChanged': False}}}
PLAN_KEYS = {'operation', 'region', 'months', 'metrics', 'baseline_region'}
QUERY_SCHEMA = {
    'type': 'object', 'additionalProperties': False, 'required': ['question'],
    'properties': {
        'question': {'type': 'string', 'minLength': 1, 'maxLength': 128},
        'as_of': {'type': 'string', 'enum': ['2026-11-01T00:00:00Z', PLAN_CUTOFF]},
        'plan_only': {'type': 'boolean'},
    },
}
ANNOTATIONS = {'readOnlyHint': True, 'openWorldHint': False}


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


def same_json(left, right):
    return (json.dumps(left, sort_keys=True, allow_nan=False)
            == json.dumps(right, sort_keys=True, allow_nan=False))


def validate_result(result, *, is_error=False):
    require(type(result) is dict and result.get('isError') is is_error, 'unexpected tool result status')
    data = result.get('structuredContent')
    require(type(data) is dict, 'missing structured result')
    require(all(data.get(flag) is False for flag in FLAGS), 'result claims authority')
    content = result.get('content')
    require(type(content) is list and len(content) == 1
            and type(content[0]) is dict and content[0].get('type') == 'text'
            and type(content[0].get('text')) is str
            and same_json(decode(content[0]['text']), data), 'text/structured result mismatch')
    return data


def validate_plan_shape(plan):
    require(type(plan) is dict and set(plan) == PLAN_KEYS
            and all(type(plan[key]) is str and plan[key] for key in ('operation', 'region'))
            and all(type(plan[key]) is list and plan[key]
                    and all(type(v) is str and v for v in plan[key]) for key in ('months', 'metrics'))
            and (plan['baseline_region'] is None or
                 (type(plan['baseline_region']) is str and plan['baseline_region'])), 'invalid plan shape')


def validate_catalog(result):
    data = validate_result(result)
    require(set(data) == {'schema_version', 'source_type', 'status', 'questions', *FLAGS}
            and data.get('schema_version') == 'offline-finance-query.v1'
            and data.get('source_type') == 'OFFLINE_TEMPLATE_CATALOG'
            and data.get('status') == 'CATALOG', 'unexpected catalog identity')
    questions = data.get('questions')
    require(type(questions) is list and len(questions) == CATALOG_PLAN_COUNT, 'unexpected catalog size')
    for item in questions:
        require(type(item) is dict and set(item) == {'en', 'zh', 'plan'}
                and all(type(item[lang]) is str and 1 <= len(item[lang]) <= 128
                        for lang in ('en', 'zh')), 'invalid question entry')
        validate_plan_shape(item['plan'])
    require(len({item[lang] for item in questions for lang in ('en', 'zh')}) == BILINGUAL_QUESTION_COUNT,
            'duplicate question')
    require(len({json.dumps(item['plan'], sort_keys=True) for item in questions}) == CATALOG_PLAN_COUNT,
            'duplicate catalog plan')
    return questions


def validate_plan(result, expected_plan):
    data = validate_result(result)
    require(set(data) == {'schema_version', 'source_type', 'status', 'tenant_id',
                          'as_of_utc', 'plan', *FLAGS}
            and data['schema_version'] == 'offline-finance-query.v1'
            and data['source_type'] == 'OFFLINE_SYNTHETIC_FIXTURE'
            and data['status'] == 'PLAN_ONLY' and data['tenant_id'] == 'tenant_a'
            and data['as_of_utc'] == PLAN_CUTOFF, 'unexpected PLAN_ONLY identity or fields')
    validate_plan_shape(data['plan'])
    require(data['plan'] == expected_plan, 'PLAN_ONLY/catalog plan mismatch')


def verify_denial(result, status):
    data = validate_result(result, is_error=True)
    expected = {'schema_version': 'offline-finance-api-error.v1',
                'status': 'INVALID_REQUEST', **dict.fromkeys(FLAGS, False)}
    if status == 'UNSUPPORTED_QUERY':
        expected.update(schema_version='offline-finance-query.v1',
                        source_type='OFFLINE_SYNTHETIC_FIXTURE', status=status)
    require(same_json(data, expected), 'unexpected denial identity or fields')


def request(id_, method, params=None):
    return {'jsonrpc': '2.0', 'id': id_, 'method': method, 'params': params or {}}


def initialize(id_):
    return request(id_, 'initialize', {'protocolVersion': VERSION, 'capabilities': {},
                                      'clientInfo': {'name': 'acp-offline-catalog-gate', 'version': '1'}})


def test_payload():
    return [
        request(1, 'tools/list'),
        initialize(2),
        {'jsonrpc': '2.0', 'method': 'notifications/initialized'},
        request(3, 'tools/list'),
        request(4, 'tools/call', {'name': 'finance_catalog', 'arguments': {}}),
        request(5, 'tools/call', {'name': 'finance_catalog', 'arguments': {'tenant': 'other'}}),
    ]


def verify_envelopes(replies, count):
    require(type(replies) is list and len(replies) == count, 'unexpected response count')
    for index, item in enumerate(replies, 1):
        require(type(item) is dict and item.get('jsonrpc') == '2.0'
                and type(item.get('id')) is int and item['id'] == index
                and ('result' in item) != ('error' in item), 'incorrect response envelope')


def verify_initialize(reply):
    init = reply.get('result', {})
    require(type(init) is dict and all(same_json(init.get(key), value) for key, value in INIT_RESULT.items()),
            'protocol identity drift')


def verify_query_binding(tools):
    query = [t for t in tools if t.get('name') == 'finance_query']
    require(len(query) == 1 and same_json(query[0].get('inputSchema'), QUERY_SCHEMA)
            and same_json(query[0].get('annotations'), ANNOTATIONS), 'query binding drift')


def verify_exchange(replies):
    verify_envelopes(replies, 5)
    require(replies[0].get('error', {}).get('code') == -32000, 'pre-initialize call accepted')
    verify_initialize(replies[1])
    tools = replies[2].get('result', {}).get('tools')
    require(type(tools) is list and all(type(t) is dict for t in tools), 'invalid tool discovery')
    catalog = [t for t in tools if t.get('name') == 'finance_catalog']
    require(len(catalog) == 1, 'missing or duplicate catalog binding')
    require(same_json(catalog[0].get('inputSchema'), {
        'type': 'object', 'properties': {}, 'required': [], 'additionalProperties': False})
        and same_json(catalog[0].get('annotations'), ANNOTATIONS), 'catalog binding drift')
    verify_query_binding(tools)
    questions = validate_catalog(replies[3].get('result'))
    verify_denial(replies[4].get('result'), 'INVALID_REQUEST')
    return questions


def plan_payload(questions):
    calls = [initialize(1), {'jsonrpc': '2.0', 'method': 'notifications/initialized'}]

    def append(arguments):
        calls.append(request(len(calls), 'tools/call', {'name': 'finance_query', 'arguments': arguments}))

    for item in questions:
        for lang in ('en', 'zh'):
            append({'question': item[lang], 'as_of': PLAN_CUTOFF, 'plan_only': True})
    append({'question': questions[0]['en'], 'as_of': PLAN_CUTOFF,
            'plan_only': True, 'tenant': 'other'})
    # Use a deliberately unrecognized question for the invalid type probe;
    # never submit a supported question without explicit boolean true.
    append({'question': '__acp_invalid_question__', 'as_of': PLAN_CUTOFF, 'plan_only': 1})
    append({'question': '__acp_invalid_question__', 'as_of': PLAN_CUTOFF, 'plan_only': True})
    return calls


def verify_plan_exchange(replies, questions):
    verify_envelopes(replies, 1 + 2 * len(questions) + 3)
    verify_initialize(replies[0])
    for index, item in enumerate(questions):
        for offset in (1, 2):
            validate_plan(replies[2 * index + offset].get('result'), item['plan'])
    for reply, status in zip(replies[-3:], ('INVALID_REQUEST', 'INVALID_REQUEST', 'UNSUPPORTED_QUERY')):
        verify_denial(reply.get('result'), status)


def run_exchange(root, script, requests):
    payload = b''.join(json.dumps(item).encode('ascii') + b'\n' for item in requests)
    proc = subprocess.run([sys.executable, '-E', '-s', '-B', str(script)],
                          input=payload, capture_output=True, timeout=15,
                          cwd=root, env={'LANG': 'C.UTF-8'})
    require(proc.returncode == 0, 'offline provider subprocess failed')
    require(proc.stderr == b'', 'unexpected subprocess diagnostics')
    require(len(proc.stdout) <= MAX_OUTPUT, 'provider output exceeds acceptance limit')
    return [decode(line) for line in proc.stdout.splitlines()]


class DataAgentCatalogTests(unittest.TestCase):
    def test_catalog_validator(self):
        data = {'schema_version': 'offline-finance-query.v1',
                'source_type': 'OFFLINE_TEMPLATE_CATALOG', 'status': 'CATALOG',
                **dict.fromkeys(FLAGS, False),
                'questions': [{'en': f'en-{i}', 'zh': f'zh-{i}', 'plan': {
                        'operation': 'POINT', 'region': f'fixture-{i}',
                        'months': ['fixture-month'], 'metrics': ['fixture-metric'],
                        'baseline_region': None}} for i in range(CATALOG_PLAN_COUNT)]}
        def result(value):
            return {'isError': False, 'structuredContent': value,
                    'content': [{'type': 'text', 'text': json.dumps(value)}]}
        validate_catalog(result(data))
        for questions in (data['questions'][:-1], data['questions'] + [data['questions'][0]]):
            with self.subTest(size=len(questions)), self.assertRaises(ValueError):
                validate_catalog(result({**data, 'questions': questions}))
        for flag in FLAGS:
            bad = copy.deepcopy(data)
            bad[flag] = True
            with self.subTest(flag=flag), self.assertRaises(ValueError):
                validate_catalog(result(bad))
        bad = copy.deepcopy(data)
        bad['questions'][1] = bad['questions'][0]
        with self.assertRaises(ValueError):
            validate_catalog(result(bad))
        bad = copy.deepcopy(data)
        bad['questions'][1]['plan'] = bad['questions'][0]['plan']
        with self.assertRaises(ValueError):
            validate_catalog(result(bad))
        bad = copy.deepcopy(data)
        bad['questions'][0]['plan']['baseline_region'] = False
        with self.assertRaises(ValueError):
            validate_catalog(result(bad))
        bad = result(data)
        bad['content'][0]['text'] = '{}'
        with self.assertRaises(ValueError):
            validate_catalog(bad)
        with self.assertRaises(ValueError):
            decode('{"id":1,"id":2}')

    def test_plan_validator(self):
        plan = {'operation': 'POINT', 'region': 'fixture-region',
                'months': ['fixture-month'], 'metrics': ['fixture-metric'],
                'baseline_region': None}
        expected = {'schema_version': 'offline-finance-query.v1',
                    'source_type': 'OFFLINE_SYNTHETIC_FIXTURE', 'status': 'PLAN_ONLY',
                    **dict.fromkeys(FLAGS, False), 'tenant_id': 'tenant_a',
                    'as_of_utc': PLAN_CUTOFF, 'plan': plan}

        def result(data, is_error=False):
            return {'isError': is_error, 'structuredContent': data,
                    'content': [{'type': 'text', 'text': json.dumps(data)}]}

        validate_plan(result(expected), plan)
        for field, value in [
                *[(flag, True) for flag in FLAGS],
                ('tenant_id', 'another-tenant'), ('status', 'REFERENCE_MATCH'),
                ('as_of_utc', 'wrong'), ('schema_version', 'wrong'),
                ('source_type', 'wrong'), ('plan', {**plan, 'region': 'other'}),
                ('reference', {}), ('evidence', {}), ('unexpected', None)]:
            with self.subTest(field=field), self.assertRaises(ValueError):
                validate_plan(result({**expected, field: value}), plan)
        for field in expected:
            bad = {k: v for k, v in expected.items() if k != field}
            with self.subTest(missing=field), self.assertRaises(ValueError):
                validate_plan(result(bad), plan)
        bad = result(expected)
        # Python bool/int equality must not make different JSON types agree.
        bad['content'][0]['text'] = json.dumps({**expected, 'sql_executed': 0})
        with self.assertRaises(ValueError):
            validate_plan(bad, plan)
        bad = result(expected)
        bad['content'][0]['text'] = '{}'
        with self.assertRaises(ValueError):
            validate_plan(bad, plan)
        with self.assertRaises(ValueError):
            validate_plan(result(expected, is_error=True), plan)

    def test_plan_protocol_validator(self):
        plan = {'operation': 'POINT', 'region': 'fixture-region',
                'months': ['fixture-month'], 'metrics': ['fixture-metric'],
                'baseline_region': None}
        binding = {'name': 'finance_query', 'inputSchema': QUERY_SCHEMA,
                   'annotations': ANNOTATIONS}
        verify_query_binding([binding])
        drifted = copy.deepcopy(binding)
        drifted['inputSchema']['properties']['question']['minLength'] = True
        for tools in ([], [binding, binding], [drifted],
                      [{**binding, 'annotations': {'readOnlyHint': 1, 'openWorldHint': False}}]):
            with self.assertRaises(ValueError):
                verify_query_binding(tools)
        entries = [{'en': 'one', 'zh': '二', 'plan': plan}]
        requests = plan_payload(entries)
        calls = [item for item in requests if item.get('method') == 'tools/call']
        self.assertEqual(len(calls), 5)
        self.assertEqual([c['params']['arguments']['question'] for c in calls[:2]],
                         ['one', '二'])
        self.assertTrue(all(c['params']['name'] == 'finance_query' for c in calls))
        self.assertTrue(all(c['params']['arguments']['plan_only'] is True
                            for c in calls if c['id'] != calls[-2]['id']))
        self.assertEqual(calls[-2]['params']['arguments']['plan_only'], 1)

        def response(i, data, error=False):
            return {'jsonrpc': '2.0', 'id': i, 'result': {'isError': error,
                    'structuredContent': data, 'content': [
                        {'type': 'text', 'text': json.dumps(data)}]}}

        common = {'schema_version': 'offline-finance-query.v1',
                  'source_type': 'OFFLINE_SYNTHETIC_FIXTURE',
                  **dict.fromkeys(FLAGS, False)}
        success = {**common, 'status': 'PLAN_ONLY', 'tenant_id': 'tenant_a',
                   'as_of_utc': PLAN_CUTOFF, 'plan': plan}
        invalid = {'schema_version': 'offline-finance-api-error.v1',
                   'status': 'INVALID_REQUEST', **dict.fromkeys(FLAGS, False)}
        replies = [{'jsonrpc': '2.0', 'id': 1, 'result': INIT_RESULT},
                    response(2, success), response(3, success),
                    response(4, invalid, True), response(5, invalid, True),
                    response(6, {**common, 'status': 'UNSUPPORTED_QUERY'}, True)]
        verify_plan_exchange(replies, entries)
        for index, bad in [(1, response(2, {**success, 'sql_executed': True})),
                           (2, response(3, {**success, 'plan': {}})),
                           (3, response(4, success)),
                           (4, response(5, invalid, False)),
                           (5, response(6, {**common, 'status': 'PLAN_ONLY'}, True))]:
            changed = copy.deepcopy(replies)
            changed[index] = bad
            with self.subTest(index=index), self.assertRaises(ValueError):
                verify_plan_exchange(changed, entries)
        for changed in [replies[:-1], [replies[0], replies[2], replies[1], *replies[3:]]]:
            with self.assertRaises(ValueError):
                verify_plan_exchange(changed, entries)

    def test_live_catalog(self):
        root = os.environ.get('ACP_DATA_AGENT_CATALOG_ROOT')
        if not root:
            self.skipTest('requires pinned Data Agent source checkout')
        root = pathlib.Path(root)
        self.assertTrue(root.is_absolute())
        script = root / 'scripts' / 'finance_mcp.py'
        self.assertTrue(script.is_file())
        questions = verify_exchange(run_exchange(root, script, test_payload()))
        verify_plan_exchange(run_exchange(root, script, plan_payload(questions)), questions)
        print(f'ACP_DATA_AGENT_CATALOG_PROTOCOL_PASS: {CATALOG_PLAN_COUNT} offline templates; no authority or SQL')
        print(f'ACP_DATA_AGENT_PLAN_ONLY_PROTOCOL_PASS: {BILINGUAL_QUESTION_COUNT} bilingual plan bindings; 3 denials; no authority or SQL')


if __name__ == '__main__':
    unittest.main()
