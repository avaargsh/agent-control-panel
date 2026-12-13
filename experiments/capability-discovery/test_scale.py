import unittest

from scale import workload, percentile, experiment


class ScaleTests(unittest.TestCase):
    def test_workload_is_deterministic_and_scoped(self):
        corpus, tasks, labels, digest = workload(32)
        self.assertEqual((corpus, tasks, labels, digest), workload(32))
        self.assertEqual(len(corpus), 35)
        self.assertEqual(len(digest), 64)
        self.assertEqual(len(tasks), 12)
        self.assertEqual(len(labels['broad']), 32)
        self.assertEqual(labels['denied'], set())

    def test_nearest_rank_percentile(self):
        self.assertEqual(percentile([4, 1, 3, 2], 50), 2)
        self.assertEqual(percentile([4, 1, 3, 2], 95), 4)
        with self.assertRaises(ValueError):
            percentile([], 95)

    def test_paired_scale_experiment(self):
        report = experiment(64, repeats=2)
        self.assertEqual(report['evidence_kind'], 'generated_synthetic_scale_only')
        self.assertEqual(report['eligible_count'], 64)
        self.assertEqual(report['trial_count'], 24)
        self.assertEqual(report['mismatch_trials'], 0)
        self.assertEqual(report['truncated_trials'], 0)
        self.assertEqual(report['flat']['metrics'], report['tree']['metrics'])
        self.assertLess(report['tree']['scored_candidates'], report['flat']['scored_candidates'])
        self.assertGreater(report['tree']['index_peak_python_bytes'], 0)
        self.assertGreaterEqual(report['tree']['p95_ms'], report['tree']['p50_ms'])
        self.assertIsNone(report['token_usage'])

    def test_inverted_scale_and_query_classes(self):
        report = experiment(64, repeats=2)
        self.assertEqual(report['flat']['metrics'], report['inverted']['metrics'])
        self.assertEqual(report['mismatch_trials'], 0)
        self.assertEqual(report['inverted']['postings_visited'], 2 * (64 + 9))
        self.assertEqual(report['inverted']['matched_candidates'], 2 * (64 + 9))
        for name in ('flat', 'cached_flat', 'tree', 'inverted'):
            classes = report[name]['query_classes']
            self.assertEqual({k: v['samples'] for k, v in classes.items()},
                             {'selective': 18, 'broad': 2, 'empty': 4})
            for value in classes.values():
                self.assertGreaterEqual(value['p95_ms'], value['p50_ms'])

    def test_bounds(self):
        for size in (0, True, 10001):
            with self.subTest(size=size), self.assertRaises(ValueError):
                workload(size)
        with self.assertRaises(ValueError):
            experiment(32, repeats=0)
