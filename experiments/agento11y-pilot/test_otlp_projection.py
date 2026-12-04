import base64
import json
import unittest

from projection import generation, execution
from otlp_projection import export_request

KEY = b'k' * 32
SCOPE = ('tenant-a', 'project-a', 'installation-a')
STAMP = 1796349600000000000


def fixture(scope=SCOPE, with_times=False):
    raw = {'id': 'generation', 'conversation_id': 'session', 'input': ['secret-canary'],
           'agent_name': 'codex', 'agent_version': '1.2.3', 'operation_name': 'invoke_agent',
           'model': {'provider': 'openai', 'name': 'gpt-test'},
           'usage': {'input_tokens': '0', 'output_tokens': str(2**64 - 1)},
           'output': [{'parts': [{'tool_call': {'id': 'call', 'name': 'Read',
                                                 'input_json': 'secret-canary'}}]}]}
    tool = {'conversation_id': 'session', 'tool_call_id': 'call', 'trace_id': '01'*16,
            'span_id': '02'*8, 'tool_name': 'Read', 'failed': True, 'process_exit_code': 0}
    if with_times:
        raw['started_at'] = '2026-12-04T03:00:00.123456789Z'
        raw['completed_at'] = '2026-12-04T03:00:01.000000001Z'
        tool['started_at'] = '2026-12-04T03:00:01Z'
        tool['completed_at'] = '2026-12-04T03:00:02.250000000Z'
        tool['error_type'] = 'tool_error'
        tool['error_category'] = 'filesystem'
    return {'generations': [generation(KEY, scope, raw)], 'executions': [execution(KEY, scope, tool)]}


def spans(request):
    return request['resourceSpans'][0]['scopeSpans'][0]['spans']


def attrs(span):
    return {a['key']: a['value'] for a in span['attributes']}


class OTLPProjectionTest(unittest.TestCase):
    def test_metadata_only_and_precise_missing_zero(self):
        result = export_request(fixture(), STAMP)
        self.assertNotIn('secret-canary', json.dumps(result))
        g, e = spans(result)
        self.assertEqual(g['name'], 'external.generation.snapshot')
        self.assertEqual(e['name'], 'external.tool_execution.snapshot')
        self.assertEqual(g['traceId'], e['traceId'])
        self.assertNotEqual(g['spanId'], e['spanId'])
        self.assertEqual(len(base64.b64decode(g['traceId'])), 16)
        self.assertEqual(len(base64.b64decode(g['spanId'])), 8)
        self.assertEqual(attrs(g)['acp.observation.input_tokens']['stringValue'], '0')
        self.assertEqual(attrs(g)['acp.observation.output_tokens']['stringValue'], str(2**64 - 1))
        self.assertNotIn('acp.observation.total_tokens', attrs(g))
        self.assertEqual(attrs(e)['acp.observation.process_exit_code']['intValue'], '0')
        self.assertEqual(attrs(e)['acp.observation.failed']['boolValue'], True)
        self.assertEqual(attrs(g)['acp.observation.tool_call_refs']['arrayValue']['values'][0],
                         attrs(e)['acp.observation.tool_call_ref'])
        for s in (g, e):
            self.assertEqual(s['startTimeUnixNano'], str(STAMP))
            self.assertEqual(s['endTimeUnixNano'], str(STAMP))
            self.assertEqual(attrs(s)['acp.observation.timestamp_semantics']['stringValue'], 'snapshot_export')
            self.assertNotIn('parentSpanId', s)

    def test_scope_and_stable_transport_identity(self):
        a = export_request(fixture(), STAMP)
        b = export_request(fixture(('tenant-b', 'project-a', 'installation-a')), STAMP)
        self.assertNotEqual(spans(a)[0]['traceId'], spans(b)[0]['traceId'])
        self.assertEqual(spans(a)[0]['spanId'], spans(export_request(fixture(), STAMP+1))[0]['spanId'])

    def test_reject_unknown_content_and_bad_values(self):
        for field, value in [('prompt', 'secret'), ('generation_ref', 'invalid'), ('usage', {'total_tokens': True}),
                             ('source', 'runtime'), ('tool_call_refs', ['untrusted'])]:
            raw = fixture()
            raw['generations'][0][field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                export_request(raw, STAMP)

    def test_reject_duplicates_mixed_session_and_invalid_stamp(self):
        raw = fixture()
        raw['generations'].append(raw['generations'][0])
        with self.assertRaises(ValueError):
            export_request(raw, STAMP)
        raw = fixture()
        raw['executions'][0]['session_ref'] = 'a'*64
        with self.assertRaises(ValueError):
            export_request(raw, STAMP)
        for stamp in (True, 0, -1, 2**64):
            with self.assertRaises(ValueError):
                export_request(fixture(), stamp)

    def test_source_timestamps_and_tool_names_are_preserved_without_content(self):
        result = export_request(fixture(with_times=True), STAMP)
        g, e = spans(result)
        ga, ea = attrs(g), attrs(e)
        self.assertEqual(g['startTimeUnixNano'], '1796353200123456789')
        self.assertEqual(g['endTimeUnixNano'], '1796353201000000001')
        self.assertEqual(e['startTimeUnixNano'], '1796353201000000000')
        self.assertEqual(e['endTimeUnixNano'], '1796353202250000000')
        self.assertEqual(ga['acp.observation.timestamp_semantics']['stringValue'], 'source_event_time')
        self.assertEqual(ea['acp.observation.timestamp_semantics']['stringValue'], 'source_event_time')
        self.assertEqual(ga['acp.observation.duration_ns']['stringValue'], '876543212')
        self.assertEqual(ea['acp.observation.duration_ns']['stringValue'], '1250000000')
        self.assertEqual(ga['acp.observation.tool_call_names']['arrayValue']['values'][0]['stringValue'], 'Read')
        self.assertEqual(ea['acp.observation.tool_name']['stringValue'], 'Read')
        self.assertEqual(ea['acp.observation.error_type']['stringValue'], 'tool_error')
        self.assertEqual(ea['acp.observation.error_category']['stringValue'], 'filesystem')
        self.assertEqual(ga['acp.observation.agent_name']['stringValue'], 'codex')
        self.assertEqual(ga['acp.observation.agent_version']['stringValue'], '1.2.3')
        self.assertEqual(ga['acp.observation.operation_name']['stringValue'], 'invoke_agent')
        self.assertEqual(ga['acp.observation.model_provider']['stringValue'], 'openai')
        self.assertEqual(ga['acp.observation.model_name']['stringValue'], 'gpt-test')
        self.assertNotIn('secret-canary', json.dumps(result))

    def test_missing_tool_names_use_reserved_empty_string_without_losing_alignment(self):
        row = fixture()
        generation = row['generations'][0]
        generation['tool_call_names'] = [None, 'Read']
        generation['tool_call_refs'].append('b' * 64)
        output = attrs(spans(export_request(row, STAMP))[0])
        self.assertEqual(output['acp.observation.tool_call_names']['arrayValue']['values'],
                         [{'stringValue': ''}, {'stringValue': 'Read'}])
        self.assertEqual(len(output['acp.observation.tool_call_refs']['arrayValue']['values']), 2)
        generation['tool_call_names'][0] = ''
        with self.assertRaises(ValueError):
            export_request(row, STAMP)

    def test_proposal_only_stays_proposal(self):
        raw = fixture()
        raw['executions'] = []
        self.assertEqual(len(spans(export_request(raw, STAMP))), 1)
