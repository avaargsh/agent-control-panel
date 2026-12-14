import hashlib
import json
import unittest

from calibration import partition, score_rows
from model_artifact import produce
from score_pipeline import generate


def pack(value):
    raw = json.dumps(value, sort_keys=True).encode()
    return raw, hashlib.sha256(raw).hexdigest()


class ScorePipelineTests(unittest.TestCase):
    def setUp(self):
        self.data = dict(schema='acp.discovery-benchmark.v1', split='calibration', k=2,
                         corpus=[dict(id=cid, tenant=tenant, effect=effect, description=desc, active=active)
                                 for cid, tenant, effect, desc, active in [
                                     ('a', 't', 'read_only', 'invoice', True),
                                     ('b', 't', 'read_only', 'latency', True),
                                     ('foreign', 'u', 'read_only', 'private', True),
                                     ('stale', 't', 'read_only', 'old', False)]],
                         tasks=[dict(id='p', tenant='t', effect='read_only', query='invoice', relevant=['a']),
                                dict(id='n', tenant='t', effect='read_only', query='weather', relevant=[])])
        self.manifest = dict(schema='acp.local-model-manifest.v1', files={})
        self.config = dict(model_id='test-reranker', model_revision='fixture',
                           manifest_sha256='a'*64,
                           runtime=dict(device='cpu', dtype='float32', max_length=512,
                                        batch_size=8, torch='test', transformers='test'))
        self.refresh()

    def refresh(self):
        self.dataset = pack(self.data)
        def encoder(texts):
            return [[1, 0] if 'invoice' in s else [0, 1] for s in texts]
        raw, receipt = produce(*self.dataset, encoder, 'test-embedding', 'fixture',
                               self.manifest, 'query: ', 'passage: ', 8)
        self.vectors = raw, hashlib.sha256(raw).hexdigest()
        receipt.update(runtime=dict(device='cpu', dtype='float32', pooling='attention_mask_mean',
                                    max_length=512, torch='test', transformers='test'))
        self.receipt = pack(receipt)

    def run_pipeline(self, scorer, config=None):
        return generate(self.dataset, self.vectors, self.receipt, config or self.config, scorer)

    def test_calibration_artifact_consumed_by_existing_validator(self):
        calls = []
        def scorer(pairs):
            calls.extend(pairs)
            return [2.0 if q == d else -1.0 for q, d in pairs]
        artifact, pipeline = self.run_pipeline(scorer)
        self.assertEqual(artifact['dataset_sha256'], self.dataset[1])
        part = partition(self.dataset, 'calibration')
        rows = score_rows(pack(artifact), self.dataset, part, artifact['pipeline_sha256'])
        self.assertEqual(rows['p']['ranked'][0], 'a')
        self.assertTrue(all(d in ('invoice', 'latency') for _, d in calls))
        self.assertEqual(len(calls), 2)
        self.assertEqual(pipeline['schema'], 'acp.discovery-score-pipeline.v1')

    def test_same_pipeline_across_splits_but_config_changes_digest(self):
        a, _ = self.run_pipeline(lambda pairs: [1.0]*len(pairs))
        self.data['split'] = 'holdout'
        self.data['tasks'][0]['id'] = 'holdout-p'
        self.data['tasks'][0]['query'] = 'billing invoice'
        self.refresh()
        b, _ = self.run_pipeline(lambda pairs: [1.0]*len(pairs))
        self.assertEqual(a['pipeline_sha256'], b['pipeline_sha256'])
        self.assertNotEqual(a['dataset_sha256'], b['dataset_sha256'])
        config = dict(self.config, model_revision='other')
        c, _ = self.run_pipeline(lambda pairs: [1.0]*len(pairs), config)
        self.assertNotEqual(b['pipeline_sha256'], c['pipeline_sha256'])

    def test_receipt_binding_validated_before_scoring(self):
        receipt = json.loads(self.receipt[0])
        for field in ('dataset_sha256', 'vectors_sha256', 'model_id', 'model_revision'):
            bad = dict(receipt, **{field: 'wrong'})
            self.receipt = pack(bad)
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.run_pipeline(lambda pairs: self.fail('scored invalid input'))

    def test_reject_bad_scores(self):
        for scorer in (lambda pairs: [], lambda pairs: [float('nan')]*len(pairs),
                       lambda pairs: [True]*len(pairs)):
            with self.subTest(scorer=scorer), self.assertRaises(ValueError):
                self.run_pipeline(scorer)

    def test_stable_ties_and_label_independence(self):
        a, _ = self.run_pipeline(lambda pairs: [0.0]*len(pairs))
        self.data['tasks'][0]['relevant'] = ['b']
        self.refresh()
        b, _ = self.run_pipeline(lambda pairs: [0.0]*len(pairs))
        self.assertEqual(a['tasks'], b['tasks'])
        self.assertEqual(a['pipeline_sha256'], b['pipeline_sha256'])
