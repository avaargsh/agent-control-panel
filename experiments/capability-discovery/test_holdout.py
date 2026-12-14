import hashlib
import json
import unittest
from pathlib import Path

from holdout import compare, corpus_digest, query_fingerprint

DEV_PATH = Path(__file__).with_name('challenge-dev.json')
DEV_RAW = DEV_PATH.read_bytes()
DEV_SHA = hashlib.sha256(DEV_RAW).hexdigest()
DEV = json.loads(DEV_RAW)


def encode(value):
    raw = json.dumps(value, sort_keys=True, ensure_ascii=False).encode()
    return raw, hashlib.sha256(raw).hexdigest()


def holdout_tasks():
    return [
        {'id': 'holdout-01', 'tenant': 'a', 'effect': 'read_only',
         'query': 'service p99 latency', 'relevant': ['a-latency']},
        {'id': 'holdout-02', 'tenant': 'a', 'effect': 'read_only',
         'query': 'invoice total due', 'relevant': ['a-invoice']},
        {'id': 'holdout-03', 'tenant': 'b', 'effect': 'read_only',
         'query': 'employee compensation records', 'relevant': ['b-payroll']},
        {'id': 'holdout-none', 'tenant': 'a', 'effect': 'read_only',
         'query': 'lunar eclipse forecast', 'relevant': []},
    ]


def holdout_fixture():
    return {'schema': 'acp.discovery-benchmark.v1', 'split': 'holdout', 'k': DEV['k'],
            'corpus': DEV['corpus'], 'tasks': holdout_tasks()}


class HoldoutTests(unittest.TestCase):
    def setUp(self):
        self.raw, self.digest = encode(holdout_fixture())

    def test_external_holdout_is_evaluated_separately(self):
        report = compare(self.raw, self.digest, DEV_RAW, DEV_SHA)
        self.assertEqual(report['evidence_kind'], 'external_holdout_candidate_unattested')
        self.assertEqual(report['holdout_sha256'], self.digest)
        self.assertEqual(report['dev_sha256'], DEV_SHA)
        self.assertEqual(report['holdout_task_count'], 4)
        self.assertEqual(report['methods']['lexical']['metrics']['positive_count'], 3)
        self.assertEqual(report['methods']['rrf']['metrics']['no_answer_count'], 1)
        self.assertEqual(report['methods']['rrf']['metrics']['no_answer_accuracy'], 1.0)
        self.assertNotIn('dense', report['methods'])
        self.assertEqual(report, compare(self.raw, self.digest, DEV_RAW, DEV_SHA))

    def test_dev_holdout_task_and_query_leakage_rejected(self):
        value = json.loads(self.raw)
        value['tasks'][0]['id'] = DEV['tasks'][0]['id']
        raw, digest = encode(value)
        with self.assertRaises(ValueError):
            compare(raw, digest, DEV_RAW, DEV_SHA)
        value = json.loads(self.raw)
        value['tasks'][0]['query'] = '  QUERY service latency p95 '
        raw, digest = encode(value)
        with self.assertRaises(ValueError):
            compare(raw, digest, DEV_RAW, DEV_SHA)

    def test_corpus_and_k_must_match_frozen_dev(self):
        for change in ('description', 'tenant', 'active'):
            value = json.loads(self.raw)
            value['corpus'][0][change] = 'changed' if change != 'active' else False
            raw, digest = encode(value)
            with self.subTest(change=change), self.assertRaises(ValueError):
                compare(raw, digest, DEV_RAW, DEV_SHA)
        value = json.loads(self.raw)
        value['k'] = 1
        raw, digest = encode(value)
        with self.assertRaises(ValueError):
            compare(raw, digest, DEV_RAW, DEV_SHA)

    def test_digest_split_duplicate_ids_and_ground_truth(self):
        with self.assertRaises(ValueError):
            compare(self.raw + b' ', self.digest, DEV_RAW, DEV_SHA)
        value = json.loads(self.raw)
        value['split'] = 'dev'
        raw, digest = encode(value)
        with self.assertRaises(ValueError):
            compare(raw, digest, DEV_RAW, DEV_SHA)
        value = json.loads(self.raw)
        value['tasks'][1]['id'] = value['tasks'][0]['id']
        raw, digest = encode(value)
        with self.assertRaises(ValueError):
            compare(raw, digest, DEV_RAW, DEV_SHA)
        value = json.loads(self.raw)
        value['tasks'][0]['relevant'] = ['b-payroll']
        raw, digest = encode(value)
        with self.assertRaises(ValueError):
            compare(raw, digest, DEV_RAW, DEV_SHA)

    def test_optional_dense_vectors_are_bound_to_holdout(self):
        value = holdout_fixture()
        vectors = {'schema': 'acp.discovery-vectors.v1', 'dataset_sha256': self.digest,
                   'model_id': 'test-fixture', 'model_revision': 'synthetic', 'dimension': 2,
                   'capabilities': {row['id']: ([1, 0] if row['id'] == 'a-latency'
                                                   else [0, 1] if row['id'] == 'a-invoice'
                                                   else [-1, 0]) for row in value['corpus']},
                   'queries': {'holdout-01': [1, 0], 'holdout-02': [0, 1],
                               'holdout-03': [-1, 0], 'holdout-none': [0, 1]}}
        vector_raw, vector_sha = encode(vectors)
        report = compare(self.raw, self.digest, DEV_RAW, DEV_SHA, vector_raw, vector_sha)
        self.assertEqual(report['methods']['dense']['metrics']['hit_at_k'], 1.0)
        self.assertIn('a-latency', report['methods']['hybrid_rrf']['predictions']['holdout-01'])
        self.assertEqual(report['vector_provenance'], 'unverified_external_vectors')
        vectors['dataset_sha256'] = DEV_SHA
        vector_raw, vector_sha = encode(vectors)
        with self.assertRaises(ValueError):
            compare(self.raw, self.digest, DEV_RAW, DEV_SHA, vector_raw, vector_sha)

    def test_fingerprints_are_stable(self):
        self.assertEqual(query_fingerprint(' A  B '), query_fingerprint('a b'))
        self.assertEqual(len(corpus_digest(DEV['corpus'])), 64)


if __name__ == '__main__':
    unittest.main()
