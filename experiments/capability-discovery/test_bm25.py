import hashlib
import unittest
from pathlib import Path

from discovery import Capability
from bm25 import build, search, compare


class BM25Tests(unittest.TestCase):
    def test_rare_term_outranks_common_term(self):
        corpus = [Capability('a', 't', 'read_only', 'common', True),
                  Capability('b', 't', 'read_only', 'rare', True),
                  Capability('c', 't', 'read_only', 'common', True)]
        result = search(build(corpus, 't', 'read_only'), 'common rare', 3)
        self.assertEqual(result.ids, ('b', 'a', 'c'))
        self.assertEqual(result.postings_visited, 3)

    def test_length_normalization_and_query_deduplication(self):
        corpus = [Capability('a', 't', 'read_only', 'term extra extra extra', True),
                  Capability('b', 't', 'read_only', 'term', True)]
        index = build(corpus, 't', 'read_only')
        self.assertEqual(search(index, 'term', 2).ids, ('b', 'a'))
        self.assertEqual(search(index, 'term term', 2), search(index, 'term', 2))

    def test_scope_and_frequency_isolation(self):
        allowed = [Capability('a', 't', 'read_only', 'term', True)]
        excluded = [Capability('x', 'u', 'read_only', 'term', True),
                    Capability('y', 't', 'write', 'term', True),
                    Capability('z', 't', 'read_only', 'term', False)]
        index = build(allowed + excluded, 't', 'read_only')
        self.assertEqual(index.eligible_count, 1)
        self.assertEqual(search(index, 'term', 5), search(build(allowed, 't', 'read_only'), 'term', 5))
        self.assertEqual(search(index, 'missing', 5).ids, ())
        self.assertEqual(search(build(allowed, 'u', 'read_only'), 'term', 5).ids, ())

    def test_duplicate_ids_and_bad_k(self):
        item = Capability('a', 't', 'read_only', 'term', True)
        with self.assertRaises(ValueError):
            build([item, item], 't', 'read_only')
        with self.assertRaises(ValueError):
            build([item], '', 'read_only')
        with self.assertRaises(ValueError):
            search(build([item], 't', 'read_only'), 'term', True)

    def test_deterministic_pairing_with_frozen_dev(self):
        raw = Path(__file__).with_name('synthetic-dev.json').read_bytes()
        digest = hashlib.sha256(raw).hexdigest()
        report = compare(raw, digest)
        self.assertEqual(report, compare(raw, digest))
        self.assertEqual(report['baseline']['dataset_sha256'], digest)
        self.assertEqual(report['bm25']['predictions'].keys(), report['baseline']['predictions'].keys())
        self.assertEqual(report['bm25']['metrics']['positive_count'], 4)
        self.assertEqual(report['bm25']['metrics']['no_answer_accuracy'], 1.0)
        self.assertIsNone(report['bm25']['token_usage'])
        with self.assertRaises(ValueError):
            compare(raw + b' ', digest)
