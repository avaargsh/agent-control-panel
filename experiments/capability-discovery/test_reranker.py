import hashlib
import json
import unittest

from discovery import evaluate
from reranker import compare


def encode(value):
    raw = json.dumps(value, sort_keys=True).encode()
    return raw, hashlib.sha256(raw).hexdigest()


class RerankerTests(unittest.TestCase):
    def setUp(self):
        self.data = {'schema': 'acp.discovery-benchmark.v1', 'split': 'dev', 'k': 2,
                     'corpus': [dict(id=cid, tenant=tenant, effect=effect,
                                     description=desc, active=active)
                                for cid, tenant, effect, desc, active in [
                                    ('a', 't', 'read_only', 'latency', True),
                                    ('b', 't', 'read_only', 'invoice', True),
                                    ('foreign', 'u', 'read_only', 'private', True),
                                    ('write', 't', 'write', 'delete', True),
                                    ('stale', 't', 'read_only', 'old', False)]],
                     'tasks': [dict(id=tid, tenant='t', effect='read_only', query=query, relevant=labels)
                               for tid, query, labels in [('q', 'response time', ['a']),
                                                          ('n', 'weather', []), ('e', 'unknown', [])]]}
        self.raw, self.sha = encode(self.data)
        ranked = {'q': ['b', 'a'], 'n': ['b'], 'e': []}
        labels = {t['id']: set(t['relevant']) for t in self.data['tasks']}
        self.report = {'evidence_kind': 'external_vector_dev_only', 'dataset_sha256': self.sha, 'k': 2,
                       'model_id': 'fixture', 'model_revision': 'test',
                       'methods': {'rrf': {'predictions': ranked, 'metrics': evaluate(labels, ranked, 2)}},
                       'dense_trials': {tid: {'eligible_count': 2, 'scores': {'a': .8, 'b': .9}}
                                        for tid in ranked}}

    def run_report(self, scorer, thresholds=(0,)):
        return compare(self.raw, self.sha, *encode(self.report), scorer, thresholds)

    def test_only_existing_scoped_candidates_scored_and_no_backfill(self):
        calls = []
        def scorer(pairs):
            calls.extend(pairs)
            return [2.0 if pair == ('response time', 'latency') else -1.0 for pair in pairs]
        result = self.run_report(scorer)
        self.assertEqual(calls, [('response time', 'invoice'), ('response time', 'latency'), ('weather', 'invoice')])
        self.assertEqual(result['reranked']['predictions'], {'q': ['a', 'b'], 'n': ['b'], 'e': []})
        self.assertEqual(result['sweep'][0]['predictions'], {'q': ['a'], 'n': [], 'e': []})
        self.assertEqual(result['sweep'][0]['metrics']['no_answer_accuracy'], 1.0)
        self.assertEqual(result['scored_pairs'], 3)
        self.assertIsNone(result['selected_threshold'])

    def test_stable_tie_and_strict_threshold(self):
        result = self.run_report(lambda pairs: [0.0] * len(pairs))
        self.assertEqual(result['reranked']['predictions']['q'], ['b', 'a'])
        self.assertEqual(result['sweep'][0]['predictions']['q'], [])

    def test_bad_outputs_fail_closed(self):
        for scorer in (lambda pairs: [], lambda pairs: [float('nan')] * len(pairs),
                       lambda pairs: [True] * len(pairs), lambda pairs: [float('inf')] * len(pairs)):
            with self.subTest(scorer=scorer), self.assertRaises(ValueError):
                self.run_report(scorer)

    def test_out_of_scope_report_never_invokes_scorer(self):
        self.report['methods']['rrf']['predictions']['q'] = ['foreign']
        with self.assertRaises(ValueError):
            self.run_report(lambda pairs: self.fail('scorer invoked before validation'))

    def test_bad_thresholds_rejected(self):
        for thresholds in ((), (0, 0), (True,), (float('inf'),)):
            with self.subTest(thresholds=thresholds), self.assertRaises(ValueError):
                self.run_report(lambda pairs: self.fail('scorer invoked before validation'), thresholds)
