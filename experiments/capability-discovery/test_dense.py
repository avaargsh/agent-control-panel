import hashlib
import json
import unittest

from dense import compare, normalize


def encode(data):
    raw = json.dumps(data, sort_keys=True).encode()
    return raw, hashlib.sha256(raw).hexdigest()


class DenseTests(unittest.TestCase):
    def setUp(self):
        self.data = {'schema': 'acp.discovery-benchmark.v1', 'split': 'dev', 'k': 2,
                     'corpus': [{'id': cid, 'tenant': tenant, 'effect': effect,
                                 'description': description, 'active': active}
                                for cid, tenant, effect, description, active in [
                                    ('a', 't', 'read_only', 'latency', True),
                                    ('b', 't', 'read_only', 'invoice', True),
                                    ('foreign', 'u', 'read_only', 'latency', True),
                                    ('write', 't', 'write', 'latency', True),
                                    ('stale', 't', 'read_only', 'latency', False)]],
                     'tasks': [{'id': 'q', 'tenant': 't', 'effect': 'read_only',
                                'query': 'response time', 'relevant': ['a']},
                               {'id': 'none', 'tenant': 't', 'effect': 'read_only',
                                'query': 'weather', 'relevant': []}]}
        self.raw, self.digest = encode(self.data)
        self.vectors = {'schema': 'acp.discovery-vectors.v1', 'dataset_sha256': self.digest,
                        'model_id': 'test-fixture', 'model_revision': 'synthetic', 'dimension': 2,
                        'capabilities': {'a': [1, 0], 'b': [0, 1], 'foreign': [1, 0],
                                         'write': [1, 0], 'stale': [1, 0]},
                        'queries': {'q': [2, 0], 'none': [-1, -1]}}

    def report(self, threshold=0.0):
        return compare(self.raw, self.digest, *encode(self.vectors), threshold)

    def test_dense_scope_and_fusion(self):
        report = self.report()
        self.assertEqual(report['vector_provenance'], 'unverified_external_vectors')
        self.assertEqual(report['dataset_sha256'], self.digest)
        self.assertEqual(report['methods']['dense']['predictions'], {'q': ['a'], 'none': []})
        self.assertEqual(report['methods']['rrf']['predictions'], {'q': ['a'], 'none': []})
        self.assertEqual(report['methods']['dense']['metrics']['hit_at_k'], 1.0)
        self.assertEqual(report['methods']['dense']['metrics']['no_answer_accuracy'], 1.0)
        self.assertIsNone(report['token_usage'])
        self.assertEqual(report, self.report())

    def test_threshold_is_strict_and_not_fusion_gate(self):
        self.vectors['queries']['q'] = [1, 1]
        self.assertEqual(self.report(0.8)['methods']['dense']['predictions']['q'], [])
        self.data['tasks'][0]['query'] = 'latency'
        self.raw, self.digest = encode(self.data)
        self.vectors['dataset_sha256'] = self.digest
        report = self.report(0.8)
        self.assertEqual(report['methods']['dense']['predictions']['q'], [])
        self.assertEqual(report['methods']['rrf']['predictions']['q'], ['a'])
        with self.assertRaises(ValueError):
            self.report(True)
        with self.assertRaises(ValueError):
            self.report(float('nan'))

    def test_exact_coverage_and_binding(self):
        for field, key in [('capabilities', 'foreign'), ('queries', 'none')]:
            old = self.vectors[field].pop(key)
            with self.assertRaises(ValueError):
                self.report()
            self.vectors[field][key] = old
        self.vectors['dataset_sha256'] = '0' * 64
        with self.assertRaises(ValueError):
            self.report()

    def test_invalid_numeric_vectors(self):
        for vector in ([0, 0], [1], [True, 0], [float('inf'), 1], [float('nan'), 0], ['1', 0], [10**400, 0]):
            with self.subTest(vector=vector), self.assertRaises(ValueError):
                normalize(vector, 2)

    def test_artifact_digest_and_duplicate_keys(self):
        raw, digest = encode(self.vectors)
        with self.assertRaises(ValueError):
            compare(self.raw, self.digest, raw + b' ', digest)
        raw = b'{"schema":"x","schema":"y"}'
        with self.assertRaises(ValueError):
            compare(self.raw, self.digest, raw, hashlib.sha256(raw).hexdigest())
