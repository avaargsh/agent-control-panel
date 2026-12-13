import hashlib
import json
import unittest
from pathlib import Path

from benchmark import run

RAW = Path(__file__).with_name('synthetic-dev.json').read_bytes()


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def changed(edit):
    data = json.loads(RAW)
    edit(data)
    raw = json.dumps(data).encode()
    return raw, digest(raw)


class BenchmarkTests(unittest.TestCase):
    def test_frozen_dev_report(self):
        report = run(RAW, digest(RAW))
        self.assertEqual(report['dataset_sha256'], digest(RAW))
        self.assertEqual(report['evidence_kind'], 'synthetic_dev_only')
        self.assertEqual(len(report['predictions']), 8)
        self.assertEqual(report['metrics']['positive_count'], 4)
        self.assertEqual(report['metrics']['no_answer_count'], 4)
        self.assertEqual(report['metrics']['hit_at_k'], 1.0)
        self.assertEqual(report['metrics']['no_answer_accuracy'], 1.0)
        self.assertIsNone(report['token_usage'])
        self.assertEqual(report, run(RAW, digest(RAW)))

    def test_wrong_digest_and_duplicate_keys_rejected(self):
        with self.assertRaises(ValueError):
            run(RAW + b' ', digest(RAW))
        raw = b'{"schema":"x","schema":"y"}'
        with self.assertRaises(ValueError):
            run(raw, digest(raw))

    def test_bad_task_labels_rejected(self):
        for target in ('foreign', 'write', 'stale', 'unknown'):
            with self.subTest(target=target), self.assertRaises(ValueError):
                run(*changed(lambda d: d['tasks'][0].update(relevant=[target])))

    def test_duplicate_tasks_and_capabilities_rejected(self):
        for key in ('tasks', 'corpus'):
            with self.subTest(key=key), self.assertRaises(ValueError):
                run(*changed(lambda d: d[key].append(d[key][0])))

    def test_malformed_fields_rejected(self):
        edits = [lambda d: d.update(k=True), lambda d: d['corpus'][0].update(active=1),
                 lambda d: d['tasks'][0].update(tenant=''), lambda d: d.update(extra=1),
                 lambda d: d['tasks'][0].update(relevant=['metrics', 'metrics']),
                 lambda d: d.update(tasks=[])]
        for edit in edits:
            with self.subTest(edit=edit), self.assertRaises(ValueError):
                run(*changed(edit))

    def test_public_fixture_cannot_claim_holdout(self):
        with self.assertRaises(ValueError):
            run(*changed(lambda d: d.update(split='holdout')))
