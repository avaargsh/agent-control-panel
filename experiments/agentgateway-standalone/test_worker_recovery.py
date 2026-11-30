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
        output += '\nReplacement Worker reused one durable v20 model receipt (19 generated tokens); business Run remains QUEUED.\n'
        with patch.object(stage.subprocess, 'run', side_effect=[self.completed(stage.RUNTIME_SHA+'\n'), self.completed(), self.completed('go1.26.11\n'), self.completed(output)]) as run:
            tokens = stage.run_worker(pathlib.Path('/tmp/runtime'), 'http://127.0.0.1:12345/v1/chat/completions')
        self.assertEqual(tokens, 19)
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

    def test_receipt_tokens(self):
        good = '    coding_worker_model_integration_test.go:224: Replacement Worker reused one durable v20 model receipt (19 generated tokens); business Run remains QUEUED.\n'
        self.assertEqual(stage.committed_receipt_tokens(good), 19)
        for bad in ('', good+good, good.replace('(19 ', '(25 '), good.replace('(19 ', '(0 ')):
            with self.subTest(bad=bad), self.assertRaises(RuntimeError):
                stage.committed_receipt_tokens(bad)

    def test_gateway_count_and_success(self):
        def record(tokens):
            return f'http.path=/v1/chat/completions http.status=200 gen_ai.usage.output_tokens={tokens} duration=0.1'
        self.assertTrue(stage.model_records_complete([record(19), record(20)], 19))
        for records in ([], [record(19)], [record(19)]*3, [record(20),record(19)], [record(19),record(25)], [record(19),record(0)], [record(19),record(20).replace('200','503')], [record(19),record(20)+' gen_ai.usage.output_tokens=20'], [record(19),record(20).replace('http.status=200','xhttp.status=200')]):
            with self.subTest(records=records):
                self.assertFalse(stage.model_records_complete(records, 19))

    def test_remote_endpoint_rejected_before_subprocess(self):
        with patch.object(stage.subprocess, 'run') as run:
            with self.assertRaises(ValueError):
                stage.run_worker(pathlib.Path('/tmp/runtime'), 'http://example.org:12345/v1/chat/completions')
            run.assert_not_called()
