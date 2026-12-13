import hashlib
import unittest
from pathlib import Path

from challenge import diagnose

RAW = Path(__file__).with_name('challenge-dev.json').read_bytes()
DIGEST = hashlib.sha256(RAW).hexdigest()


class ChallengeTests(unittest.TestCase):
    def test_complete_paired_reports_and_strata(self):
        report = diagnose(RAW, DIGEST)
        self.assertEqual(report['dataset_sha256'], DIGEST)
        self.assertEqual(report['evidence_kind'], 'synthetic_challenge_dev_only')
        self.assertEqual(set(report['methods']), {'lexical', 'tree', 'bm25'})
        for result in report['methods'].values():
            self.assertEqual(len(result['tasks']), 16)
            self.assertEqual(set(result['strata']), {'hard', 'paraphrase', 'cross', 'zh', 'scope', 'absent'})
            self.assertEqual(sum(s['task_count'] for s in result['strata'].values()), 16)
            self.assertEqual(result['metrics']['no_answer_count'], 4)
            self.assertEqual(result['metrics']['positive_count'], 12)

    def test_failures_are_retained_not_filtered(self):
        report = diagnose(RAW, DIGEST)
        for result in report['methods'].values():
            self.assertEqual(result['tasks']['paraphrase-01']['missing'], ['a-latency'])
            self.assertEqual(result['tasks']['paraphrase-01']['outcome'], 'miss')
            self.assertEqual(result['tasks']['absent-01']['outcome'], 'correct_empty')
            self.assertEqual(result['tasks']['absent-03']['outcome'], 'false_positive')
            self.assertTrue(result['tasks']['absent-03']['extra'])
            self.assertEqual(result['tasks']['scope-01']['retrieved'], ['b-latency'])
            self.assertEqual(result['tasks']['scope-02']['retrieved'], ['a-restart'])

    def test_digest_failure(self):
        with self.assertRaises(ValueError):
            diagnose(RAW + b' ', DIGEST)

    def test_unknown_stratum_rejected(self):
        raw = RAW.replace(b'hard-01', b'unknown-01')
        with self.assertRaises(ValueError):
            diagnose(raw, hashlib.sha256(raw).hexdigest())

    def test_deterministic_report(self):
        self.assertEqual(diagnose(RAW, DIGEST), diagnose(RAW, DIGEST))
