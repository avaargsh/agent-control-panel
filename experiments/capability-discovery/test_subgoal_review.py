import hashlib
import json
import unittest
from pathlib import Path
from discovery import evaluate
from subgoal_review import diagnose


def pack(value):
    raw = json.dumps(value, sort_keys=True).encode()
    return raw, hashlib.sha256(raw).hexdigest()


class SubgoalReviewTests(unittest.TestCase):
    def setUp(self):
        raw = Path(__file__).with_name('challenge-dev.json').read_bytes()
        self.dataset = raw, hashlib.sha256(raw).hexdigest()
        data = json.loads(raw)
        self.labels = {t['id']: set(t['relevant']) for t in data['tasks']}
        self.proposal = dict(schema='acp.discovery-subgoal-candidate.v1', dataset_sha256=self.dataset[1],
                             approval_status='UNREVIEWED', tasks={t['id']: [[c] for c in t['relevant']] for t in data['tasks']})
        self.proposal['tasks']['zh-01'] = [['a-stock', 'a-zh-stock']]
        self.predictions = {tid: sorted(ids) for tid, ids in self.labels.items()}

    def run_report(self):
        report = dict(dataset_sha256=self.dataset[1], k=2, evidence_kind='public_dev_reranker_diagnostic_only',
                      reranked=dict(predictions=self.predictions, metrics=evaluate(self.labels, self.predictions, 2)))
        return diagnose(self.dataset, pack(self.proposal), pack(report))

    def test_alias_alternatives_count_once(self):
        self.predictions['zh-01'] = ['a-stock', 'a-zh-stock']
        r = self.run_report()
        self.assertEqual(r['tasks']['zh-01']['covered_subgoals'], 1)
        self.assertEqual(r['tasks']['zh-01']['required_subgoals'], 1)
        self.assertEqual(r['approval_status'], 'UNREVIEWED')
        self.assertFalse(r['training_approved'])

    def test_partial_composite_not_complete(self):
        self.predictions['cross-01'] = ['a-sales']
        r = self.run_report()
        self.assertEqual(r['tasks']['cross-01']['covered_subgoals'], 1)
        self.assertFalse(r['tasks']['cross-01']['all_subgoals_covered'])
        self.assertEqual(r['candidate_metrics']['complete_positive_tasks'], 11)

    def test_scope_and_duplicate_goals_rejected(self):
        for groups in ([['a-stock', 'b-payroll']], [['a-stock'], ['a-stock', 'a-zh-stock']], [['a-stock']], [[]]):
            self.proposal['tasks']['zh-01'] = groups
            with self.subTest(groups=groups), self.assertRaises(ValueError):
                self.run_report()

    def test_no_answer_and_unreviewed_preserved(self):
        self.proposal['tasks']['absent-01'] = [['a-sales']]
        with self.assertRaises(ValueError):
            self.run_report()
        self.proposal['tasks']['absent-01'] = []
        self.proposal['approval_status'] = 'APPROVED'
        with self.assertRaises(ValueError):
            self.run_report()

    def test_out_of_scope_prediction_rejected(self):
        self.predictions['hard-01'] = ['b-latency']
        with self.assertRaises(ValueError):
            self.run_report()
