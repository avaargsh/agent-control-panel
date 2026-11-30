import pathlib
import subprocess
import unittest
from unittest.mock import patch

import worker_recovery as stage


class WorkerRecoveryTest(unittest.TestCase):
    def completed(self, stdout='', returncode=0):
        return subprocess.CompletedProcess([], returncode, stdout, '')

    def test_exact_checkout_and_named_passes(self):
        output = '\n'.join(f'    --- PASS: {stage.TEST}/{name} (1.00s)' for name in ('committed', 'unknown'))
        with patch.object(stage.subprocess, 'run', side_effect=[self.completed(stage.RUNTIME_SHA+'\n'), self.completed(), self.completed('go1.26.11\n'), self.completed(output)]) as run:
            stage.run_worker(pathlib.Path('/tmp/runtime'), 'http://127.0.0.1:12345/v1/chat/completions')
        self.assertEqual(run.call_count, 4)
        self.assertEqual(run.call_args.kwargs['env']['TEST_DATABASE_URL'], stage.TEST_DATABASE_URL)
        self.assertEqual(run.call_args.args[0][-1], './internal/store/postgres')

    def test_wrong_head_and_dirty_checkout_never_run_go(self):
        for responses in ([self.completed('wrong')], [self.completed(stage.RUNTIME_SHA), self.completed(' M go.mod')]):
            with self.subTest(responses=responses), patch.object(stage.subprocess, 'run', side_effect=responses) as run:
                with self.assertRaises(RuntimeError):
                    stage.run_worker(pathlib.Path('/tmp/runtime'), 'http://127.0.0.1:12345/v1/chat/completions')
                self.assertEqual(run.call_count, len(responses))

    def test_v21_pin_rejects_previous_v20_checkout(self):
        self.assertEqual(stage.RUNTIME_SHA, '1695f349454336699b6c5a1de2ffbc775ac4afae')
        with patch.object(stage.subprocess, 'run', return_value=self.completed('1dc451752a56ccc96231328ababd9bfaa8e93f2e')) as run:
            with self.assertRaisesRegex(RuntimeError, 'verified source pin'):
                stage.run_worker(pathlib.Path('/tmp/runtime'), 'http://127.0.0.1:12345/v1/chat/completions')
            self.assertEqual(run.call_count, 1)

    def test_skipped_and_failed_test_rejected(self):
        for response in (self.completed('--- SKIP: '+stage.TEST), self.completed('failed', 1)):
            with self.subTest(response=response), patch.object(stage.subprocess, 'run', side_effect=[self.completed(stage.RUNTIME_SHA), self.completed(), self.completed('go1.26.11'), response]):
                with self.assertRaises(RuntimeError):
                    stage.run_worker(pathlib.Path('/tmp/runtime'), 'http://127.0.0.1:12345/v1/chat/completions')

    def test_gateway_count_and_success(self):
        record = 'http.path=/v1/chat/completions http.status=200 gen_ai.usage.output_tokens=3 duration=0.1'
        self.assertTrue(stage.model_records_complete([record, record]))
        for records in ([], [record], [record]*3, [record, record.replace('200','503')], [record, record.replace('gen_ai.usage.output_tokens=3','')]):
            self.assertFalse(stage.model_records_complete(records))

    def test_remote_endpoint_rejected_before_subprocess(self):
        with patch.object(stage.subprocess, 'run') as run:
            with self.assertRaises(ValueError):
                stage.run_worker(pathlib.Path('/tmp/runtime'), 'http://example.org:12345/v1/chat/completions')
            run.assert_not_called()
