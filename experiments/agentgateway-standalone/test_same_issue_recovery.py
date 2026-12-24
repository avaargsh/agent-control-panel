import pathlib
import subprocess
import unittest
from unittest.mock import patch

import same_issue_recovery as stage


class SameIssueRecoveryTest(unittest.TestCase):
    def setUp(self):
        self.env = {key: 'fixture' for key in stage.REQUIRED_ENV}
        for key in (*stage.BINARY_ENV, stage.GOAL_ACL_ENV):
            self.env[key] = '/tmp/' + key
        self.env.update(ACP_DATABASE_URL='postgres://postgres:fixture@127.0.0.1:5432/acp72_disposable?sslmode=disable',
                        ACP_RUNTIME_DATABASE_URL='postgres://postgres:fixture@127.0.0.1:5432/runtime72_disposable?sslmode=disable',
                        ACP_REAL_IDP_ISSUER='https://127.0.0.1:8443/realms/acp-ci',
                        ACP_REAL_IDP_CA='/tmp/fixture-ca.pem', UNRELATED_SECRET='never-forward')
        self.run_id = '12345678-1234-4234-8234-123456789abc'
        self.binding = (f'    ACP_SAME_RUN_INSTALLED_GOAL_PASS: run_intent_id=aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa '
                        f'run_id={self.run_id} request_digest=sha256:{"a"*64} status=ACCEPTED\n')
        self.tool_binding = (f'ACP_SAME_RUN_RUNTIME_MCP_PASS: run_id={self.run_id} '
                             f'attempt_id=bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb '
                             f'turn_id=cccccccc-cccc-4ccc-8ccc-cccccccccccc issue_digest=sha256:{"d"*64} tool_execution_id=eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee')
        self.output = (self.binding + '    '+self.tool_binding+'\n' + f'    ACP_SAME_RUN_MODEL_RECOVERY_PASS: {self.run_id}\n'
                       f'    EXTERNAL_ISSUE_MODEL_RECOVERY_PASS: same Run {self.run_id}; one request and receipt; business state unchanged\n'
                       '    Replacement Worker reused one durable v20 model receipt (19 generated tokens); business Run remains QUEUED.\n'
                       '--- PASS: TestDisposableIssueGoalLostACK (1.00s)\n')

    def run_stage(self):
        return stage.run_same_issue(pathlib.Path('/tmp/acp.test'), 'http://127.0.0.1:12345/v1/chat/completions', self.env)

    def test_success_and_minimal_environment(self):
        with patch.object(stage.subprocess, 'run', return_value=subprocess.CompletedProcess([], 0, self.output, '')) as run:
            self.assertEqual(self.run_stage(), (self.run_id, 19, self.binding.strip(), self.tool_binding))
        self.assertEqual(run.call_args.args[0], ['/tmp/acp.test', '-test.v', '-test.run=^TestDisposableIssueGoalLostACK$'])
        self.assertNotIn('UNRELATED_SECRET', run.call_args.kwargs['env'])
        self.assertEqual(run.call_args.kwargs['env']['ACP_DISPOSABLE_ISSUE_MODEL_URL'], 'http://127.0.0.1:12345/v1/chat/completions')

    def test_incomplete_or_conflicting_evidence(self):
        for output in (self.output.replace('--- PASS:', '--- SKIP:'), self.output.replace('same Run '+self.run_id, 'same Run '+ '0'*36), self.output+self.output, self.output.replace('(19 ', '(25 ')):
            with self.subTest(output=output), patch.object(stage.subprocess, 'run', return_value=subprocess.CompletedProcess([], 0, output, '')):
                with self.assertRaises(RuntimeError):
                    self.run_stage()

    def test_missing_or_mismatched_installed_goal_binding(self):
        for output in (self.output.replace(self.binding, ''), self.output + self.binding,
                       self.output.replace(self.binding, self.binding.replace(self.run_id, 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa')),
                       self.output.replace('status=ACCEPTED', 'status=PENDING'),
                       self.output.replace('sha256:', 'sha512:'),
                       self.output + '    ACP_SAME_RUN_INSTALLED_GOAL_PASS: malformed\n'):
            with self.subTest(output=output), patch.object(stage.subprocess, 'run', return_value=subprocess.CompletedProcess([], 0, output, '')):
                with self.assertRaisesRegex(RuntimeError, 'installed Goal'):
                    self.run_stage()

    def test_missing_or_mismatched_mcp_binding(self):
        for output in (self.output.replace(self.tool_binding, ''), self.output + self.tool_binding,
                       self.output.replace(self.tool_binding, self.tool_binding.replace(self.run_id, 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa')),
                       self.output.replace('issue_digest=sha256', 'issue_digest=sha512'),
                       self.output.replace(' tool_execution_id=eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee', ''),
                       self.output.replace('eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee', '00000000-0000-0000-0000-000000000000')):
            with self.subTest(output=output), patch.object(stage.subprocess, 'run', return_value=subprocess.CompletedProcess([], 0, output, '')):
                with self.assertRaisesRegex(RuntimeError, 'Runtime Issue MCP'):
                    self.run_stage()

    def test_missing_or_nonlocal_fixture_denied(self):
        for key, value in (('ACP_RUNTIME_DATABASE_URL', 'postgres://localhost:5432/runtime72_disposable'), ('ACP_REAL_IDP_ISSUER', 'https://example.org:8443/realms/acp-ci'), ('ACP_RUNTIME_API_BIN', 'relative'), ('ACP_REAL_RUNNER_SECRET', ''), ('ACP_DISPOSABLE_ISSUE_GOAL_API_BIN', ''), (stage.GOAL_ACL_ENV, 'relative')):
            original = self.env[key]
            self.env[key] = value
            with self.subTest(key=key), patch.object(stage.subprocess, 'run') as run:
                with self.assertRaises(ValueError):
                    self.run_stage()
                run.assert_not_called()
            self.env[key] = original

    def test_failed_child_does_not_claim_success(self):
        with patch.object(stage.subprocess, 'run', return_value=subprocess.CompletedProcess([], 1, self.output, 'fixture secret')):
            with self.assertRaisesRegex(RuntimeError, 'exit 1'):
                self.run_stage()

    def test_failed_child_reports_controlled_stage_only(self):
        for diagnostic, stage_name in (
            ('disposable public Issue identity unavailable: private-data', 'PUBLIC_ISSUE'),
            ('actual issuer token creation failed: 401 private-data', 'ISSUER_TOKEN'),
            ('real identity admission binding failed: private-data', 'ISSUER_IDENTITY'),
            ('GoalSubmit HTTP 403, want 201 private-data', 'GOAL_SUBMIT'),
            ('installed Goal CLI failed: HOLD_DIRECTORY', 'INSTALLED_GOAL_CLI_HOLD_DIRECTORY'),
            ('installed Goal CLI failed: SUBMIT_HTTP_403', 'INSTALLED_GOAL_CLI_SUBMIT_HTTP_403'),
            ('installed Goal CLI failed: SUBMIT_HTTP_403 private-data', 'INSTALLED_GOAL'),
            ('external Issue Temporal probe failed: private-data', 'RUNTIME_RECOVERY'),
            ('unrecognized private-data', 'UNCLASSIFIED'),
        ):
            output = '    disposable_issue_recovery_test.go:42: ' + diagnostic
            with self.subTest(stage=stage_name), patch.object(stage.subprocess, 'run', return_value=subprocess.CompletedProcess([], 1, output, 'secret-stderr')):
                with self.assertRaisesRegex(RuntimeError, f'stage={stage_name}') as err:
                    self.run_stage()
                self.assertNotIn('private-data', str(err.exception))
                self.assertNotIn('secret-stderr', str(err.exception))

    def test_public_issue_failure_reports_bounded_category_and_status(self):
        prefix = "    disposable_issue_recovery_test.go:79: disposable public Issue identity unavailable: "
        cause = "GitHub Issue source unavailable: issue "
        for suffix, expected in (
            ("http_status HTTP 429 rate_remaining=0 retry_after_seconds=10", "PUBLIC_ISSUE_HTTP_STATUS_429"),
            ("invalid_body HTTP 200", "PUBLIC_ISSUE_INVALID_BODY_200"),
            ("transport", "PUBLIC_ISSUE_TRANSPORT"),
            ("http_status HTTP 403 unexpected-private-data", "PUBLIC_ISSUE"),
            ("http_status HTTP 999", "PUBLIC_ISSUE"),
        ):
            with self.subTest(suffix=suffix):
                self.assertEqual(stage.failure_stage(prefix + cause + suffix), expected)

    def test_same_cpu_fixture_only_forwards_local_fixture_configuration(self):
        output = (
            f'ACP_SAME_RUN_MODEL_RECOVERY_PASS: {self.run_id}\n'
            f'EXTERNAL_ISSUE_MODEL_RECOVERY_PASS: same Run {self.run_id}; one request and receipt; business state unchanged\n'
            'ACP_SAME_RUN_RECEIPT_READBACK_PASS: exact binding\n'
            'Replacement Worker reused one durable v20 model receipt (19 generated tokens); business Run remains QUEUED.\n'
            '--- PASS: TestCrossServiceSameRunCPUModelRecoveryWithLocalGateway (1.0s)\n')
        self.env['ACP_REAL_IDP_SECRET'] = 'never-forward'
        endpoint = 'http://127.0.0.1:12345/v1/chat/completions'
        def invoke():
            return stage.run_same_cpu_fixture(pathlib.Path('/tmp/acp.test'), endpoint, self.env)
        with patch.object(stage.subprocess, 'run', return_value=subprocess.CompletedProcess([], 0, output, '')) as run:
            self.assertEqual(invoke(), (self.run_id, 19))
        forwarded = run.call_args.kwargs['env']
        self.assertEqual(forwarded['ACP_SAME_RUN_CPU_MODEL_FIXTURE'], '1')
        self.assertNotIn('ACP_REAL_IDP_SECRET', forwarded)
        self.assertNotIn('ACP_DISPOSABLE_ISSUE_GOAL_API_BIN', forwarded)
        self.assertNotIn('ACP_DISPOSABLE_ISSUE_MCP_URL', forwarded)
        for invalid in (output.replace('--- PASS:', '--- SKIP:'),
                        output.replace('ACP_SAME_RUN_RECEIPT_READBACK_PASS:', 'missing'),
                        output.replace('(19 ', '(25 '),
                        output.replace('same Run '+self.run_id, 'same Run '+ '0'*36),
                        output+output, output+self.binding, output+self.tool_binding):
            with self.subTest(invalid=invalid), patch.object(stage.subprocess, 'run', return_value=subprocess.CompletedProcess([], 0, invalid, '')):
                with self.assertRaises(RuntimeError):
                    invoke()
        with patch.object(stage.subprocess, 'run') as run:
            with self.assertRaises(ValueError):
                stage.run_same_cpu_fixture(pathlib.Path('/tmp/acp.test'), 'https://example.invalid/v1/chat/completions', self.env)
            run.assert_not_called()

    def test_one_gateway_record(self):
        good = 'http.path=/v1/chat/completions http.status=200 gen_ai.usage.output_tokens=19 duration=0.1'
        self.assertTrue(stage.single_model_record([good], 19))
        for lines in ([], [good, good], [good.replace('19', '18')], [good.replace('200', '503')], [good+' gen_ai.usage.output_tokens=19']):
            self.assertFalse(stage.single_model_record(lines, 19))

    def test_diagnostic_trace_matches_go_probe_domain(self):
        # Fixed vector from the existing Go helper's SHA-256 framing.
        self.assertEqual(stage.diagnostic_trace_id(self.run_id).hex(), '0ce53b0334da1906325ddd985832af50')
        for bad in ('', self.run_id.upper(), self.run_id+'\n', 'not-a-run', None):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                stage.diagnostic_trace_id(bad)

    def test_recovered_run_mcp_trace_log_gate(self):
        trace_id = stage.diagnostic_trace_id(self.run_id).hex()
        model = (f'ACP_SAME_RUN_GATEWAY_RECOVERY_PASS: {self.run_id}; one model request; '
                 'committed output tokens=19; model activity recovered')
        mcp = (f'ACP_SAME_RUN_GATEWAY_MCP_TRACE_PASS: run_id={self.run_id} trace_id={trace_id} '
               'calls=1 scope=synthetic-read-only runtime_dispatch=false')
        self.assertEqual(stage.verify_gateway_recovery_log(['unrelated', self.binding.strip(), model, self.tool_binding, mcp]), (self.run_id, trace_id))
        other = '12345678-1234-4234-8234-123456789abd'
        for lines in ([model, mcp], [model, self.binding.strip(), mcp],
                      [self.binding.strip(), self.binding.strip(), model, mcp],
                      [self.binding.strip().replace(self.run_id, other), model, mcp]):
            with self.subTest(goal_binding=lines), self.assertRaises(ValueError):
                stage.verify_gateway_recovery_log(lines)
        for name, lines in (
            ('missing-model', [mcp]),
            ('missing-mcp', [model]),
            ('duplicate-model', [model, model, mcp]),
            ('duplicate-mcp', [model, mcp, mcp]),
            ('malformed-duplicate', [model, mcp, '  ACP_SAME_RUN_GATEWAY_MCP_TRACE_PASS: malformed']),
            ('out-of-order', [mcp, model]),
            ('wrong-run', [model, mcp.replace(self.run_id, other)]),
            ('wrong-trace', [model, mcp.replace(trace_id, 'f'*32)]),
            ('wrong-call-count', [model, mcp.replace('calls=1', 'calls=2')]),
            ('wrong-scope', [model, mcp.replace('synthetic-read-only', 'business')]),
            ('runtime-dispatch', [model, mcp.replace('runtime_dispatch=false', 'runtime_dispatch=true')]),
            ('bad-token-count', [model.replace('tokens=19', 'tokens=25'), mcp]),
            ('unrecognized-suffix', [model, mcp+' extra']),
        ):
            with self.subTest(name=name), self.assertRaises(ValueError):
                stage.verify_gateway_recovery_log([self.binding.strip(), *lines[:-1], self.tool_binding, *lines[-1:]])

    def test_mcp_log_requires_exactly_one_bound_tool(self):
        model = f'ACP_SAME_RUN_GATEWAY_RECOVERY_PASS: {self.run_id}; one model request; committed output tokens=19; model activity recovered'
        mcp = (f'ACP_SAME_RUN_GATEWAY_MCP_TRACE_PASS: run_id={self.run_id} trace_id={stage.diagnostic_trace_id(self.run_id).hex()} '
               'calls=1 scope=synthetic-read-only runtime_dispatch=false')
        for tools in ([], [self.tool_binding, self.tool_binding], [self.tool_binding.replace(self.run_id, 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa')],
                      [self.tool_binding.replace('issue_digest=sha256', 'issue_digest=sha512')]):
            with self.subTest(tools=tools), self.assertRaises(ValueError):
                stage.verify_gateway_recovery_log([self.binding.strip(), model, *tools, mcp])
