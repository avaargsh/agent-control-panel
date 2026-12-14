import hashlib
import json
import unittest

from discovery import evaluate
from pair_mining import mine


def pack(value):
    raw = json.dumps(value, sort_keys=True).encode()
    return raw, hashlib.sha256(raw).hexdigest()


class PairMiningTests(unittest.TestCase):
    def setUp(self):
        self.data = dict(schema='acp.discovery-benchmark.v1', split='dev', k=2,
                         corpus=[dict(id=cid, tenant=tenant, effect=effect, description=desc, active=active)
                                 for cid, tenant, effect, desc, active in [
                                     ('a', 't', 'read_only', 'invoice', True),
                                     ('b', 't', 'read_only', 'latency', True),
                                     ('foreign', 'u', 'read_only', 'private', True),
                                     ('stale', 't', 'read_only', 'old', False)]],
                         tasks=[dict(id='p', tenant='t', effect='read_only', query='bill', relevant=['a']),
                                dict(id='n', tenant='t', effect='read_only', query='weather', relevant=[])])
        self.ranked = {'p': ['b', 'a'], 'n': ['b']}
        self.scores = {'p': {'a': -5, 'b': -3}, 'n': {'b': -2}}

    def inputs(self):
        dataset = pack(self.data)
        labels = {t['id']: set(t['relevant']) for t in self.data['tasks']}
        report = dict(evidence_kind='public_dev_reranker_diagnostic_only',
                      dataset_sha256=dataset[1], k=2, model_id='fixture',
                      model_revision='v1', score_kind='raw_logit_not_probability',
                      selected_threshold=None, scored_pairs=sum(map(len, self.ranked.values())),
                      scores=self.scores,
                      reranked=dict(predictions=self.ranked,
                                    metrics=evaluate(labels, self.ranked, 2)))
        return dataset, pack(report)

    def test_scored_hard_negative_and_no_answer_rows(self):
        result = mine(*self.inputs())
        self.assertEqual(result['evidence_kind'], 'synthetic_dev_training_candidates_review_required')
        self.assertEqual(result['counts']['positive'], 1)
        self.assertEqual(result['counts']['hard_negative'], 1)
        self.assertEqual(result['counts']['no_answer_negative'], 1)
        self.assertEqual(result['counts']['positive_outranked_tasks'], 1)
        self.assertEqual(result['counts']['unique_text_pairs'], 3)
        self.assertEqual(result, mine(*self.inputs()))
        self.assertFalse(result['training_approved'])

    def test_missing_positive_is_retained_without_fabricated_logit(self):
        self.ranked['p'] = ['b']
        self.scores['p'].pop('a')
        result = mine(*self.inputs())
        positive = next(row for row in result['pairs'] if row['label'] == 1)
        self.assertIsNone(positive['provenance'][0]['logit'])
        self.assertIsNone(positive['provenance'][0]['rank'])
        self.assertEqual(result['counts']['unretrieved_positive'], 1)

    def test_non_dev_splits_rejected(self):
        for split in ('calibration', 'holdout'):
            self.data['split'] = split
            with self.subTest(split=split), self.assertRaises(ValueError):
                mine(*self.inputs())

    def test_scope_and_score_validation(self):
        for cid in ('foreign', 'stale'):
            self.ranked['n'] = [cid]
            self.scores['n'] = {cid: 10}
            with self.subTest(cid=cid), self.assertRaises(ValueError):
                mine(*self.inputs())
        self.ranked['n'] = ['b']
        for score in (float('nan'), True, float('inf')):
            self.scores['n'] = {'b': score}
            with self.subTest(score=score), self.assertRaises(ValueError):
                mine(*self.inputs())

    def test_digest_and_metrics_validation(self):
        dataset, report = self.inputs()
        with self.assertRaises(ValueError):
            mine(dataset, (report[0] + b' ', report[1]))
        value = json.loads(report[0])
        value['reranked']['metrics']['hit_at_k'] = 0
        with self.assertRaises(ValueError):
            mine(dataset, pack(value))

    def test_identical_text_pairs_dedup_and_conflicts(self):
        self.data['tasks'].append(dict(id='p2', tenant='t', effect='read_only',
                                       query='bill', relevant=['a']))
        self.ranked['p2'] = ['a']
        self.scores['p2'] = {'a': -4}
        result = mine(*self.inputs())
        self.assertEqual(result['counts']['positive'], 2)
        self.assertEqual(result['counts']['unique_text_pairs'], 3)
        positive = next(row for row in result['pairs'] if row['label'] == 1)
        self.assertEqual(len(positive['provenance']), 2)
        self.data['tasks'][-1]['relevant'] = []
        with self.assertRaises(ValueError):
            mine(*self.inputs())
