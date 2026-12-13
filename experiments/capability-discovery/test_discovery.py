import unittest

from discovery import Capability, rank, evaluate


class DiscoveryTests(unittest.TestCase):
    def setUp(self):
        self.corpus = [
            Capability('metrics', 'tenant-a', 'read_only', 'query service metrics', True),
            Capability('logs', 'tenant-a', 'read_only', 'query service logs', True),
            Capability('foreign', 'tenant-b', 'read_only', 'query service metrics', True),
            Capability('write', 'tenant-a', 'write', 'query service metrics', True),
            Capability('stale', 'tenant-a', 'read_only', 'query service metrics', False),
        ]

    def test_scope_and_deterministic_tie(self):
        self.assertEqual(rank(self.corpus, 'query service metrics', 'tenant-a', 'read_only', 5), ['metrics', 'logs'])
        self.assertEqual(rank(list(reversed(self.corpus)), 'query service', 'tenant-a', 'read_only', 5), ['logs', 'metrics'])

    def test_no_match_never_falls_back(self):
        self.assertEqual(rank(self.corpus, 'unrelated', 'tenant-a', 'read_only', 5), [])
        self.assertEqual(rank(self.corpus, 'metrics', 'unknown', 'read_only', 5), [])

    def test_duplicate_id_rejected(self):
        with self.assertRaises(ValueError):
            rank(self.corpus + [self.corpus[0]], 'metrics', 'tenant-a', 'read_only', 5)

    def test_invalid_scope_and_limit_rejected(self):
        for tenant, effect, k in [('', 'read_only', 2), ('tenant-a', '', 2), ('tenant-a', 'read_only', 0), ('tenant-a', 'read_only', True)]:
            with self.subTest(tenant=tenant, effect=effect, k=k), self.assertRaises(ValueError):
                rank(self.corpus, 'metrics', tenant, effect, k)

    def test_metrics_and_no_answer_separate(self):
        result = evaluate({'a': {'metrics', 'logs'}, 'b': set()}, {'a': ['metrics'], 'b': []}, 2)
        self.assertEqual(result, {'positive_count': 1, 'no_answer_count': 1, 'hit_at_k': 1.0, 'recall_at_k': 0.5, 'precision_at_k': 0.5, 'mrr_at_k': 1.0, 'no_answer_accuracy': 1.0})

    def test_missing_duplicate_and_overlong_predictions_rejected(self):
        for predictions in [{}, {'a': ['x', 'x']}, {'a': ['x', 'y', 'z']}, {'a': [], 'extra': []}]:
            with self.subTest(predictions=predictions), self.assertRaises(ValueError):
                evaluate({'a': {'x'}}, predictions, 2)

    def test_no_positive_cases_report_unknown(self):
        result = evaluate({'a': set()}, {'a': ['x']}, 2)
        self.assertIsNone(result['hit_at_k'])
        self.assertEqual(result['no_answer_accuracy'], 0.0)


if __name__ == '__main__':
    unittest.main()
