import json
import unittest
from store_projection import project_session

KEY = b'k' * 32
SCOPE = ('tenant-a', 'project-a', 'installation-a')
SESSION = 'session-a'


def lines(*records):
    return b''.join(json.dumps(row).encode() + b'\n' for row in records)


def generation(gid='g1', usage=None):
    row = {'id': gid, 'conversation_id': SESSION,
           'input': ['synthetic-secret'],
           'output': [{'parts': [{'tool_call': {'id': 'call-a', 'input_json': 'synthetic-secret'}}]}]}
    if usage is not None:
        row['usage'] = usage
    return {'generation_id': gid, 'generation': row}


def span(call='call-a'):
    return {'conversation_id': SESSION, 'tool_call_id': call,
            'trace_id': '01' * 16, 'span_id': '02' * 8,
            'failed': True, 'process_exit_code': 0, 'arguments': 'synthetic-secret'}


class StoreProjectionTest(unittest.TestCase):
    def test_persisted_records_join_without_raw_content(self):
        result = project_session(KEY, SCOPE, SESSION,
                                 lines(generation(usage={'input_tokens': '0'})), lines(span()))
        g, e = result['generations'][0], result['executions'][0]
        self.assertEqual(g['tool_call_refs'], [e['tool_call_ref']])
        self.assertEqual(g['session_ref'], e['session_ref'])
        self.assertEqual(g['usage']['input_tokens'], 0)
        self.assertIsNone(g['usage']['total_tokens'])
        self.assertTrue(e['failed'])
        self.assertNotIn('synthetic-secret', json.dumps(result))
        self.assertNotIn(SESSION, json.dumps(result))

    def test_persisted_source_timestamps_and_tool_name_survive_allowlist(self):
        g = generation(usage={'input_tokens': '2'})
        g['generation']['started_at'] = '2026-12-04T03:00:00.123456789Z'
        g['generation']['completed_at'] = '2026-12-04T03:00:01.000000001Z'
        s = span()
        s['tool_name'] = 'Read'
        s['started_at'] = '2026-12-04T03:00:01Z'
        s['completed_at'] = '2026-12-04T03:00:02.250000000Z'
        s['error_type'] = 'tool_error'
        s['error_category'] = 'filesystem'
        result = project_session(KEY, SCOPE, SESSION, lines(g), lines(s))
        generation_event, execution_event = result['generations'][0], result['executions'][0]
        self.assertEqual(generation_event['duration_ns'], 876543212)
        self.assertEqual(generation_event['started_at_unix_nano'], 1796353200123456789)
        self.assertEqual(execution_event['tool_name'], 'Read')
        self.assertEqual(execution_event['duration_ns'], 1250000000)
        self.assertEqual(execution_event['error_type'], 'tool_error')
        self.assertEqual(execution_event['error_category'], 'filesystem')
        self.assertNotIn('synthetic-secret', json.dumps(result))

    def test_proposal_does_not_invent_execution(self):
        result = project_session(KEY, SCOPE, SESSION, lines(generation()), b'')
        self.assertEqual(result['executions'], [])
        self.assertEqual(len(result['generations'][0]['tool_call_refs']), 1)
        result = project_session(KEY, SCOPE, SESSION, lines(generation()), lines(span('unmatched')))
        self.assertNotIn(result['executions'][0]['tool_call_ref'], result['generations'][0]['tool_call_refs'])

    def test_repeat_projection_and_conflicting_metadata(self):
        g, s = generation(), span()
        result = project_session(KEY, SCOPE, SESSION, lines(g, g), lines(s, s))
        self.assertEqual(len(result['generations']), 1)
        self.assertEqual(len(result['executions']), 1)
        with self.assertRaises(ValueError):
            project_session(KEY, SCOPE, SESSION, lines(g, generation(usage={'input_tokens': 1})), b'')
        with self.assertRaises(ValueError):
            project_session(KEY, SCOPE, SESSION, lines(g), lines(s, dict(s, failed=False)))

    def test_session_and_envelope_mismatch(self):
        g = generation()
        g['generation_id'] = 'wrong'
        with self.assertRaises(ValueError):
            project_session(KEY, SCOPE, SESSION, lines(g), b'')
        with self.assertRaises(ValueError):
            project_session(KEY, SCOPE, SESSION, lines(generation()), lines(dict(span(), conversation_id='other')))

    def test_invalid_json_and_limits(self):
        for data in (b'{"generation_id":"g","generation_id":"g"}\n', b'\xff\n',
                     b'{"x":NaN}\n', b'[' * 2000 + b']' * 2000,
                     b' ' * (1024 * 1024 + 1), b'{}\n' * 257):
            with self.subTest(size=len(data)), self.assertRaises(ValueError):
                project_session(KEY, SCOPE, SESSION, data, b'')


if __name__ == '__main__':
    unittest.main()
