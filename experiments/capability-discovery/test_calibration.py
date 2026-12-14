import hashlib
import json
import unittest

from calibration import fit, evaluate_holdout

PIPELINE = 'a' * 64
CORPUS = [
    dict(id='a', tenant='t', effect='read_only', description='invoice', active=True),
    dict(id='b', tenant='t', effect='read_only', description='latency', active=True),
    dict(id='foreign', tenant='u', effect='read_only', description='private', active=True),
]


def pack(value):
    raw = json.dumps(value, sort_keys=True).encode()
    return raw, hashlib.sha256(raw).hexdigest()


def dataset(split, prefix):
    return dict(schema='acp.discovery-benchmark.v1', split=split, k=2, corpus=CORPUS,
                tasks=[dict(id=prefix+'-p', tenant='t', effect='read_only',
                            query=prefix+' invoice', relevant=['a']),
                       dict(id=prefix+'-n', tenant='t', effect='read_only',
                            query=prefix+' weather', relevant=[])])


def scores(bundle, prefix, pos=2.0, neg=-1.0):
    return dict(schema='acp.discovery-calibration-scores.v1', dataset_sha256=bundle[1],
                pipeline_sha256=PIPELINE, score_kind='raw_relevance_logit',
                tasks={prefix+'-p': dict(ranked=['a', 'b'], scores={'a': pos, 'b': -2.0}),
                       prefix+'-n': dict(ranked=['b'], scores={'b': neg})})


class CalibrationTests(unittest.TestCase):
    def setUp(self):
        self.dev = pack(dataset('dev', 'dev'))
        self.cal = pack(dataset('calibration', 'cal'))
        self.cal_scores = pack(scores(self.cal, 'cal'))
        self.holdout = pack(dataset('holdout', 'holdout'))
        self.holdout_scores = pack(scores(self.holdout, 'holdout'))

    def fit(self, **kwargs):
        return fit(self.dev, self.cal, self.cal_scores, PIPELINE, [-2, 0, 3], **kwargs)

    def evaluate(self, policy):
        return evaluate_holdout(self.dev, self.cal, self.cal_scores, pack(policy),
                                self.holdout, self.holdout_scores, PIPELINE)

    def test_select_and_freeze_then_evaluate(self):
        policy = self.fit(min_recall=1, min_no_answer=1)
        self.assertEqual(policy['status'], 'CALIBRATED')
        self.assertEqual(policy['threshold'], 0)
        self.assertEqual(policy['calibration_sha256'], self.cal[1])
        report = self.evaluate(policy)
        self.assertEqual(report['metrics']['recall_at_k'], 1)
        self.assertEqual(report['metrics']['no_answer_accuracy'], 1)
        self.assertEqual(report['predictions'], {'holdout-p': ['a'], 'holdout-n': []})
        self.assertEqual(report['evidence_kind'], 'external_holdout_calibration_unattested')
        self.assertEqual(policy, self.fit(min_recall=1, min_no_answer=1))

    def test_infeasible_floors_hold(self):
        self.cal_scores = pack(scores(self.cal, 'cal', pos=-1, neg=2))
        policy = self.fit(min_recall=1, min_no_answer=1)
        self.assertEqual(policy['status'], 'HOLD')
        self.assertIsNone(policy['threshold'])
        with self.assertRaises(ValueError):
            self.evaluate(policy)

    def test_cannot_tune_on_dev_or_overlapping_tasks(self):
        for field in ('id', 'query'):
            data = dataset('calibration', 'cal')
            data['tasks'][0][field] = dataset('dev', 'dev')['tasks'][0][field]
            bundle = pack(data)
            with self.assertRaises(ValueError):
                fit(self.dev, bundle, pack(scores(bundle, 'cal')), PIPELINE, [0], 1, 1)
        with self.assertRaises(ValueError):
            fit(self.dev, self.dev, self.cal_scores, PIPELINE, [0], 1, 1)

    def test_holdout_overlap_or_corpus_drift_rejected(self):
        policy = self.fit(min_recall=1, min_no_answer=1)
        for data in (dataset('holdout', 'cal'), dataset('holdout', 'dev')):
            self.holdout = pack(data)
            with self.assertRaises(ValueError):
                self.evaluate(policy)
        data = dataset('holdout', 'holdout')
        data['corpus'] = [dict(row) for row in CORPUS]
        data['corpus'][0]['description'] = 'changed'
        self.holdout = pack(data)
        with self.assertRaises(ValueError):
            self.evaluate(policy)

    def test_policy_mutation_and_pipeline_mismatch_rejected(self):
        policy = self.fit(min_recall=1, min_no_answer=1)
        policy['threshold'] = -2
        with self.assertRaises(ValueError):
            self.evaluate(policy)
        policy = self.fit(min_recall=1, min_no_answer=1)
        artifact = scores(self.holdout, 'holdout')
        artifact['pipeline_sha256'] = 'b' * 64
        self.holdout_scores = pack(artifact)
        with self.assertRaises(ValueError):
            self.evaluate(policy)

    def test_score_coverage_scope_and_numeric_validation(self):
        for mode in ('foreign', 'missing', 'duplicate', 'nan', 'extra', 'wrong_digest'):
            artifact = scores(self.cal, 'cal')
            row = artifact['tasks']['cal-p']
            if mode == 'foreign':
                row['ranked'] = ['foreign']
                row['scores'] = {'foreign': 9}
            elif mode == 'missing':
                row['scores'].pop('a')
            elif mode == 'duplicate':
                row['ranked'] = ['a', 'a']
            elif mode == 'nan':
                row['scores']['a'] = float('nan')
            elif mode == 'extra':
                artifact['tasks']['extra'] = row
            else:
                artifact['dataset_sha256'] = 'b' * 64
            with self.subTest(mode=mode), self.assertRaises(ValueError):
                fit(self.dev, self.cal, pack(artifact), PIPELINE, [0], 1, 1)

    def test_invalid_grid_and_missing_class_rejected(self):
        for grid in ([], [0, 0], [True], [float('inf')]):
            with self.assertRaises(ValueError):
                fit(self.dev, self.cal, self.cal_scores, PIPELINE, grid, 1, 1)
        data = dataset('calibration', 'cal')
        data['tasks'] = data['tasks'][:1]
        bundle = pack(data)
        with self.assertRaises(ValueError):
            fit(self.dev, bundle, pack(scores(bundle, 'cal')), PIPELINE, [0], 1, 1)
