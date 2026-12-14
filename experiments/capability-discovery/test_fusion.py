import hashlib
import unittest
from pathlib import Path

from discovery import Capability
from fusion import compare, fuse, han_rank

DIGEST = '9c0578bad7008bbc9fb3f7a0f8a0ceaadbd92a6de09ac7f60b87826261ed0f1a'


class FusionTests(unittest.TestCase):
    def test_rrf_rewards_cross_source_agreement(self):
        sources = {'a': ['x', 'z'], 'b': ['y', 'z']}
        self.assertEqual(fuse(sources, {'x', 'y', 'z'}, 3), ['z', 'x', 'y'])
        self.assertEqual(fuse(dict(reversed(list(sources.items()))), {'x', 'y', 'z'}, 2), ['z', 'x'])

    def test_empty_sources_do_not_invent_candidates(self):
        self.assertEqual(fuse({'a': [], 'b': []}, {'x'}, 2), [])
        self.assertEqual(fuse({'a': [], 'b': ['x']}, {'x'}, 2), ['x'])

    def test_invalid_sources_fail_closed(self):
        for sources in ({}, {'a': ['x', 'x']}, {'a': ['foreign']}, {'a': 'x'}, {'': ['x']}):
            with self.subTest(sources=sources), self.assertRaises(ValueError):
                fuse(sources, {'x'}, 2)
        with self.assertRaises(ValueError):
            fuse({'a': ['x']}, {'x'}, True)

    def test_han_bigram_handles_spaces_and_scope(self):
        corpus = [Capability('stock', 't', 'read_only', '库存 查询 仓库 数量', True),
                  Capability('price', 't', 'read_only', '商品 价格 查询', True),
                  Capability('foreign', 'u', 'read_only', '查询仓库库存数量', True),
                  Capability('stale', 't', 'read_only', '查询仓库库存数量', False),
                  Capability('write', 't', 'write', '查询仓库库存数量', True)]
        self.assertEqual(han_rank(corpus, '查询仓库库存数量', 't', 'read_only', 1), ['stock'])
        self.assertEqual(han_rank(corpus, 'weather', 't', 'read_only', 2), [])
        with self.assertRaises(ValueError):
            han_rank(corpus + [corpus[0]], '库存', 't', 'read_only', 2)

    def test_frozen_challenge_retains_misses(self):
        raw = Path(__file__).with_name('challenge-dev.json').read_bytes()
        self.assertEqual(hashlib.sha256(raw).hexdigest(), DIGEST)
        report = compare(raw, DIGEST)
        self.assertEqual(report, compare(raw, DIGEST))
        self.assertEqual(report['dataset_sha256'], DIGEST)
        self.assertEqual(report['evidence_kind'], 'synthetic_dev_lexical_fusion_only')
        for arm in report['methods'].values():
            self.assertEqual(len(arm['predictions']), 16)
            self.assertIsNone(arm['token_usage'])
        fused = report['methods']['rrf']
        self.assertIn('a-zh-stock', fused['predictions']['zh-02'])
        self.assertEqual(fused['predictions']['paraphrase-01'], [])
        self.assertEqual(fused['metrics']['no_answer_count'], 4)
        self.assertEqual(fused['metrics']['no_answer_accuracy'], 0.5)
        with self.assertRaises(ValueError):
            compare(raw + b' ', DIGEST)
