import unittest
from abstention import filter_candidates, sweep


class AbstentionTests(unittest.TestCase):
    def test_global_gate_filters_fused_candidates_in_order(self):
        self.assertEqual(filter_candidates(['b', 'a', 'c'], {'a': .9, 'b': .7, 'c': .8}, .7), ['a', 'c'])
        self.assertEqual(filter_candidates(['b'], {'b': .7}, .7), [])

    def test_missing_duplicate_and_invalid_scores_are_rejected(self):
        for ranked, scores in [(['x'], {}), (['a', 'a'], {'a': .9}), (['a'], {'a': float('nan')}), (['a'], {'a': True}), (['a'], {'a': 1.1})]:
            with self.subTest(ranked=ranked, scores=scores), self.assertRaises(ValueError):
                filter_candidates(ranked, scores, .8)
        for threshold in (True, -1, 2, float('nan')):
            with self.subTest(threshold=threshold), self.assertRaises(ValueError):
                filter_candidates([], {}, threshold)

    def test_sweep_preserves_tradeoff_and_task_coverage(self):
        labels = {'positive': {'a'}, 'absent': set()}
        ranked = {'positive': ['a'], 'absent': ['b']}
        scores = {'positive': {'a': .81}, 'absent': {'b': .83}}
        result = sweep(labels, ranked, scores, 2, [0, .82, .84])
        self.assertEqual(result[0]['metrics']['hit_at_k'], 1)
        self.assertEqual(result[0]['metrics']['no_answer_accuracy'], 0)
        self.assertEqual(result[1]['metrics']['hit_at_k'], 0)
        self.assertEqual(result[2]['metrics']['no_answer_accuracy'], 1)
        self.assertEqual(result[2]['predictions'], {'positive': [], 'absent': []})
        self.assertEqual(result[2]['abstained_tasks'], 2)
        self.assertEqual(result[0]['metrics']['precision_at_k'], .5)

    def test_reject_incomplete_and_invalid_sweep(self):
        labels = {'q': {'a'}}
        ranked = {'q': ['a']}
        scores = {'q': {'a': .8}}
        for r, s, k, thresholds in [({}, scores, 2, [0]), (ranked, {}, 2, [0]), (ranked, scores, 0, [0]), (ranked, scores, 2, [.8, .8]), (ranked, scores, 2, [])]:
            with self.subTest(r=r, s=s, k=k, thresholds=thresholds), self.assertRaises(ValueError):
                sweep(labels, r, s, k, thresholds)

    def test_no_backfill_or_reordering(self):
        self.assertEqual(filter_candidates(['a'], {'a': .4, 'b': .99}, .5), [])


if __name__ == '__main__':
    unittest.main()
