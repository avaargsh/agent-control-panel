import unittest
from pathlib import Path

from discovery import Capability, rank
from hierarchy import build, search, compare

DIGEST = 'f7d3e084a42b7c804023cf23fa69d685826a49681e7bbff45e5a7f1783b4b0dd'


class HierarchyTests(unittest.TestCase):
    def setUp(self):
        self.corpus = [
            Capability('a', 't', 'read_only', 'alpha common', True),
            Capability('b', 't', 'read_only', 'beta common', True),
            Capability('c', 't', 'read_only', 'gamma other', True),
            Capability('foreign', 'u', 'read_only', 'alpha common', True),
            Capability('write', 't', 'write', 'alpha common', True),
            Capability('stale', 't', 'read_only', 'alpha common', False),
        ]

    def test_full_search_matches_lexical_and_preserves_scope(self):
        index = build(self.corpus, 't', 'read_only', leaf_size=1)
        self.assertEqual(index.eligible_count, 3)
        for query in ('alpha common', 'beta gamma', 'common', 'missing'):
            result = search(index, query, 3, node_budget=100)
            self.assertEqual(result.ids, tuple(rank(self.corpus, query, 't', 'read_only', 3)))
            self.assertFalse(result.truncated)

    def test_deterministic_tree_and_results(self):
        a = build(self.corpus, 't', 'read_only', leaf_size=1)
        b = build(reversed(self.corpus), 't', 'read_only', leaf_size=1)
        self.assertEqual(a, b)
        self.assertEqual(search(a, 'common', 2), search(b, 'common', 2))

    def test_budget_exhaustion_is_not_an_empty_complete_result(self):
        index = build(self.corpus, 't', 'read_only', leaf_size=1)
        result = search(index, 'alpha', 2, node_budget=1)
        self.assertEqual(result.visited_nodes, 1)
        self.assertEqual(result.ids, ())
        self.assertTrue(result.truncated)

    def test_zero_match_prunes_entire_tree(self):
        result = search(build(self.corpus, 't', 'read_only'), 'missing', 2)
        self.assertEqual((result.ids, result.scored_candidates, result.visited_nodes), ((), 0, 0))
        self.assertFalse(result.truncated)

    def test_unsplittable_and_depth_limit_keep_every_candidate(self):
        corpus = [Capability(str(i), 't', 'read_only', 'same', True) for i in range(5)]
        index = build(corpus, 't', 'read_only', leaf_size=1)
        self.assertEqual(search(index, 'same', 5).ids, ('0', '1', '2', '3', '4'))
        index = build(self.corpus, 't', 'read_only', leaf_size=1, max_depth=0)
        self.assertEqual(search(index, 'common', 2).ids, ('a', 'b'))

    def test_invalid_parameters_and_duplicate_ids(self):
        for kwargs in ({'leaf_size': 0}, {'leaf_size': True}, {'max_depth': -1}):
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                build(self.corpus, 't', 'read_only', **kwargs)
        with self.assertRaises(ValueError):
            build(self.corpus + [self.corpus[0]], 't', 'read_only')
        with self.assertRaises(ValueError):
            search(build(self.corpus, 't', 'read_only'), 'alpha', 2, node_budget=0)

    def test_paired_dev_report(self):
        raw = Path(__file__).with_name('synthetic-dev.json').read_bytes()
        report = compare(raw, DIGEST)
        self.assertEqual(report['baseline']['metrics'], report['hierarchy']['metrics'])
        self.assertEqual(report['baseline']['predictions'], report['hierarchy']['predictions'])
        self.assertEqual(report['baseline']['dataset_sha256'], DIGEST)
        self.assertEqual(len(report['hierarchy']['trials']), 8)
        self.assertEqual(report['hierarchy']['truncated_tasks'], [])
        self.assertLess(sum(x['scored_candidates'] for x in report['hierarchy']['trials'].values()),
                        sum(report['baseline']['eligible_counts'].values()))
        with self.assertRaises(ValueError):
            compare(raw + b' ', DIGEST)
