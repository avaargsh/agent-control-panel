import random
import unittest

from discovery import Capability, rank
from inverted import build, search


class InvertedTests(unittest.TestCase):
    def setUp(self):
        self.corpus = [
            Capability('a', 't', 'read_only', 'alpha common', True),
            Capability('b', 't', 'read_only', 'beta common', True),
            Capability('foreign', 'u', 'read_only', 'alpha common', True),
            Capability('write', 't', 'write', 'alpha common', True),
            Capability('stale', 't', 'read_only', 'alpha common', False),
        ]

    def test_scope_and_unique_term_overlap(self):
        index = build(self.corpus, 't', 'read_only')
        self.assertEqual(index.eligible_count, 2)
        result = search(index, 'ALPHA alpha common', 5)
        self.assertEqual(result.ids, ('a', 'b'))
        self.assertEqual(result.matched_candidates, 2)
        self.assertEqual(result.postings_visited, 3)

    def test_no_match_and_empty_scope(self):
        self.assertEqual(search(build(self.corpus, 't', 'read_only'), 'missing', 5).ids, ())
        self.assertEqual(search(build(self.corpus, 'absent', 'read_only'), 'alpha', 5).ids, ())

    def test_duplicates_in_any_scope_rejected(self):
        with self.assertRaises(ValueError):
            build(self.corpus + [self.corpus[2]], 't', 'read_only')

    def test_invalid_scope_and_k(self):
        with self.assertRaises(ValueError):
            build(self.corpus, '', 'read_only')
        index = build(self.corpus, 't', 'read_only')
        for k in (0, True, 101):
            with self.subTest(k=k), self.assertRaises(ValueError):
                search(index, 'common', k)

    def test_exact_parity_against_reference(self):
        rng = random.Random(254)
        vocabulary = ['alpha', 'beta', 'gamma', '库存', '查询', 'metrics']
        corpus = [Capability(str(i), 't' if i % 3 else 'u', 'read_only',
                             ' '.join(rng.choices(vocabulary, k=4)), i % 7 != 0)
                  for i in range(200)]
        index = build(reversed(corpus), 't', 'read_only')
        for _ in range(40):
            query = ' '.join(rng.choices(vocabulary + ['missing'], k=3))
            for k in (1, 5, 100):
                self.assertEqual(list(search(index, query, k).ids),
                                 rank(corpus, query, 't', 'read_only', k))

    def test_sparse_and_broad_queries(self):
        corpus = [Capability(str(i), 't', 'read_only', f'shared item{i}', True)
                  for i in range(1000)]
        index = build(corpus, 't', 'read_only')
        self.assertEqual(search(index, 'item42', 5).postings_visited, 1)
        self.assertEqual(search(index, 'shared', 5).postings_visited, 1000)
        self.assertEqual(list(search(index, 'shared', 5).ids),
                         rank(corpus, 'shared', 't', 'read_only', 5))
