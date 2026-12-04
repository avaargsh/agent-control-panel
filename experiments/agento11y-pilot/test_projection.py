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
                                    'usage', 'tool_call_refs'})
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
