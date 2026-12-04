import json
import unittest
from projection import generation, execution


class ProjectionTest(unittest.TestCase):
    def setUp(self):
        self.key = b'k' * 32
        self.scope = ('tenant-a', 'project-a', 'installation-a')
        self.raw = {'conversation_id': 'session', 'id': 'generation',
                    'usage': {'input_tokens': '0', 'output_tokens': '40'},
                    'tenant_id': 'attacker', 'input': ['synthetic-secret'],
                    'metadata': {'secret': 'synthetic-secret'},
                    'output': [{'parts': [{'tool_call': {'id': 'call',
                                                        'input_json': 'synthetic-secret'}}]}]}

    def test_allowlist_and_missing_zero(self):
        row = generation(self.key, self.scope, self.raw)
        self.assertEqual(row['usage'], {'input_tokens': 0, 'output_tokens': 40,
                                       'total_tokens': None})
        self.assertEqual(set(row), {'source', 'kind', 'session_ref', 'generation_ref',
                                    'usage', 'tool_call_refs', 'tool_call_names', 'started_at_unix_nano',
                                    'completed_at_unix_nano', 'duration_ns', 'agent_name',
                                    'agent_version', 'operation_name', 'model_provider', 'model_name'})
        self.assertNotIn('synthetic-secret', json.dumps(row))
        self.assertNotIn('attacker', json.dumps(row))
        self.assertEqual(len(row['tool_call_refs']), 1)
        self.raw.pop('usage')
        self.assertTrue(all(v is None for v in generation(self.key, self.scope, self.raw)['usage'].values()))

    def test_execution_requires_separate_observation_and_scope(self):
        row = generation(self.key, self.scope, self.raw)
        span = {'conversation_id': 'session', 'tool_call_id': 'call',
                'trace_id': '01' * 16, 'span_id': '02' * 8, 'failed': True,
                'process_exit_code': 0, 'arguments': 'synthetic-secret'}
        event = execution(self.key, self.scope, span)
        self.assertEqual(event['kind'], 'tool_execution')
        self.assertEqual(event['session_ref'], row['session_ref'])
        self.assertEqual(event['tool_call_ref'], row['tool_call_refs'][0])
        self.assertTrue(event['failed'])
        self.assertEqual(event['process_exit_code'], 0)
        self.assertNotIn('synthetic-secret', json.dumps(event))
        for scope in [('tenant-b', 'project-a', 'installation-a'),
                      ('tenant-a', 'project-b', 'installation-a'),
                      ('tenant-a', 'project-a', 'installation-b')]:
            other = execution(self.key, scope, span)
            self.assertNotEqual(other['session_ref'], event['session_ref'])
            self.assertNotEqual(other['tool_call_ref'], event['tool_call_ref'])
        del span['span_id']
        with self.assertRaises(ValueError):
            execution(self.key, self.scope, span)

    def test_allowlisted_timeline_metadata_and_source_timestamps(self):
        self.raw['started_at'] = '2026-12-04T03:00:00.123456789Z'
        self.raw['completed_at'] = '2026-12-04T03:00:01.000000001Z'
        self.raw['output'][0]['parts'][0]['tool_call']['name'] = 'Read'
        row = generation(self.key, self.scope, self.raw)
        self.assertEqual(row['tool_call_names'], ['Read'])
        self.assertEqual(row['started_at_unix_nano'], 1796353200123456789)
        self.assertEqual(row['completed_at_unix_nano'], 1796353201000000001)
        self.assertEqual(row['duration_ns'], 876543212)
        self.assertNotIn('synthetic-secret', json.dumps(row))

        span = {'conversation_id': 'session', 'tool_call_id': 'call',
                'trace_id': '01' * 16, 'span_id': '02' * 8,
                'tool_name': 'Read', 'started_at': '2026-12-04T03:00:01Z',
                'completed_at': '2026-12-04T03:00:02.250000000Z',
                'failed': False, 'error_type': 'tool_error',
                'error_category': 'filesystem', 'process_exit_code': 0,
                'arguments': 'synthetic-secret', 'error_message': 'synthetic-secret'}
        event = execution(self.key, self.scope, span)
        self.assertEqual(event['tool_name'], 'Read')
        self.assertEqual(event['error_type'], 'tool_error')
        self.assertEqual(event['error_category'], 'filesystem')
        self.assertEqual(event['duration_ns'], 1250000000)
        self.assertNotIn('synthetic-secret', json.dumps(event))

    def test_missing_times_remain_unknown_and_invalid_time_pairs_fail(self):
        row = generation(self.key, self.scope, self.raw)
        self.assertIsNone(row['started_at_unix_nano'])
        self.assertIsNone(row['completed_at_unix_nano'])
        self.assertIsNone(row['duration_ns'])
        span = {'conversation_id': 'session', 'tool_call_id': 'call',
                'trace_id': '01' * 16, 'span_id': '02' * 8}
        event = execution(self.key, self.scope, span)
        self.assertIsNone(event['started_at_unix_nano'])
        self.assertIsNone(event['completed_at_unix_nano'])
        self.assertIsNone(event['duration_ns'])
        for started, completed in (
            ('2026-12-04T03:00:00Z', None),
            (None, '2026-12-04T03:00:01Z'),
            ('2026-12-04T03:00:02Z', '2026-12-04T03:00:01Z'),
            ('2026-12-04T03:00:00', '2026-12-04T03:00:01Z'),
            ('2026-12-04T03:00:00.1234567890Z', '2026-12-04T03:00:01Z'),
        ):
            bad = dict(self.raw, started_at=started, completed_at=completed)
            with self.subTest(started=started, completed=completed), self.assertRaises(ValueError):
                generation(self.key, self.scope, bad)

    def test_tool_name_and_error_categories_are_bounded(self):
        for name in ('', 'x' * 129, 'Read\nSecret'):
            span = {'conversation_id': 'session', 'tool_call_id': 'call',
                    'trace_id': '01' * 16, 'span_id': '02' * 8,
                    'tool_name': name}
            with self.subTest(name=name), self.assertRaises(ValueError):
                execution(self.key, self.scope, span)
        span = {'conversation_id': 'session', 'tool_call_id': 'call',
                'trace_id': '01' * 16, 'span_id': '02' * 8,
                'tool_name': 'Read', 'error_type': 'x' * 129}
        with self.assertRaises(ValueError):
            execution(self.key, self.scope, span)

    def test_duplicate_proposals_preserve_first_order_and_reject_conflicting_names(self):
        part = self.raw['output'][0]['parts'][0]
        part['tool_call']['name'] = 'Read'
        parts = self.raw['output'][0]['parts']
        parts.extend([{'tool_call': {'id': 'other', 'name': 'Write'}},
                      {'tool_call': {'id': 'call', 'name': 'Read'}}])
        row = generation(self.key, self.scope, self.raw)
        self.assertEqual(len(row['tool_call_refs']), 2)
        self.assertEqual(row['tool_call_names'], ['Read', 'Write'])
        parts[-1]['tool_call']['name'] = 'Write'
        with self.assertRaises(ValueError):
            generation(self.key, self.scope, self.raw)

    def test_reject_invalid_counts_and_bounds(self):
        for value in (True, -1, '01', '1e3', '9' * 21, 2**64):
            self.raw['usage']['input_tokens'] = value
            with self.subTest(value=value), self.assertRaises(ValueError):
                generation(self.key, self.scope, self.raw)
        self.raw['usage'] = {}
        self.raw['conversation_id'] = 'x' * 257
        with self.assertRaises(ValueError):
            generation(self.key, self.scope, self.raw)

    def test_no_raw_identifier_and_stable_refs(self):
        self.raw['conversation_id'] = 'synthetic-secret'
        self.raw['id'] = 'synthetic-secret'
        self.raw['output'][0]['parts'][0]['tool_call']['id'] = 'synthetic-secret'
        row = generation(self.key, self.scope, self.raw)
        self.assertNotIn('synthetic-secret', json.dumps(row))
        self.assertEqual(row, generation(self.key, self.scope, self.raw))
        self.assertNotEqual(row['session_ref'], row['generation_ref'])
        self.assertNotEqual(row['session_ref'], row['tool_call_refs'][0])
        with self.assertRaises(ValueError):
            generation(b'short', self.scope, self.raw)


if __name__ == '__main__':
    unittest.main()
