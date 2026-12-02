import pathlib
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import prepare_same_issue_issuer as launcher


class SameIssueLauncherTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = pathlib.Path(self.tmp.name)
        self.env = {
            'PATH': '/usr/bin:/bin', 'HOME': '/tmp', 'UNRELATED_SECRET': 'private',
            'ACP_DATABASE_URL': 'postgres://postgres:fixture@127.0.0.1:5432/acp72_disposable?sslmode=disable',
            'ACP_RUNTIME_DATABASE_URL': 'postgres://postgres:fixture@127.0.0.1:5432/runtime72_disposable?sslmode=disable',
        }
        self.assets = {}
        for key in launcher.ASSET_ENV:
            path = self.root / (key + ' with space')
            path.write_text('fixture')
            path.chmod(0o700)
            self.assets[key] = str(path)
        for key in launcher.BINARY_ENV:
            self.env[key] = self.assets[key]

    def test_environment_is_explicit_and_pgtest_derived(self):
        env = launcher.launch_environment(self.env, self.assets)
        self.assertEqual(env['PGTEST_DSN'], self.env['ACP_DATABASE_URL'])
        self.assertNotIn('UNRELATED_SECRET', env)
        self.assertNotIn('RUNNER_TEMP', env)
        for key in launcher.ASSET_ENV:
            self.assertEqual(env[key], self.assets[key])

    def test_reject_remote_database_and_docker_overrides(self):
        for key, value in (
            ('ACP_RUNTIME_DATABASE_URL', 'postgres://postgres@remote:5432/runtime72_disposable?sslmode=disable'),
            ('ACP_DATABASE_URL', 'postgres://postgres@127.0.0.1:5432/shared?sslmode=disable'),
            ('ACP_DATABASE_URL', 'postgres://postgres@127.0.0.1:invalid/acp72_disposable?sslmode=disable'),
            ('DOCKER_HOST', 'ssh://remote'),
            ('DOCKER_CONTEXT', 'remote'),
            ('DOCKER_CONFIG', '/tmp/other-config'),
        ):
            with self.subTest(key=key), self.assertRaises(ValueError):
                launcher.launch_environment({**self.env, key: value}, self.assets)

    def test_reject_missing_relative_and_non_executable_assets(self):
        key = 'ACP_RUNTIME_API_BIN'
        for path in ('relative', str(self.root / 'missing')):
            with self.subTest(path=path), self.assertRaises(ValueError):
                launcher.launch_environment(self.env, {**self.assets, key: path})
        pathlib.Path(self.assets[key]).chmod(0o600)
        with self.assertRaises(ValueError):
            launcher.launch_environment(self.env, self.assets)

    def test_remote_context_stops_before_issuer(self):
        with patch.object(launcher.os, 'geteuid', return_value=1000), \
             patch.object(launcher.subprocess, 'run', return_value=subprocess.CompletedProcess([], 0, 'ssh://remote\n')) as run:
            with self.assertRaises(ValueError):
                launcher.execute('validated script', self.env)
            self.assertEqual(run.call_count, 1)

    def test_launch_calls_same_script_with_no_ci_path_assumption(self):
        with patch.object(launcher.os, 'geteuid', return_value=1000), \
             patch.object(launcher.subprocess, 'run', side_effect=[
                 subprocess.CompletedProcess([], 0, 'unix:///var/run/docker.sock\n'),
                 subprocess.CompletedProcess([], 0),
                 subprocess.CompletedProcess([], 0),
             ]) as run:
            launcher.execute('validated script', self.env)
            self.assertEqual(run.call_args_list[1].args[0], ['bash', '-n', '-s'])
            self.assertEqual(run.call_args.args[0], ['bash', '-s'])
            self.assertEqual(run.call_args.kwargs['input'], 'validated script')
            self.assertEqual(run.call_args.kwargs['env'], self.env)
        self.assertNotIn('RUNNER_TEMP', launcher.TAIL)
        self.assertIn('same_issue_recovery.py', launcher.TAIL)

    def test_wrong_pinned_bytes_never_adapt(self):
        with self.assertRaisesRegex(ValueError, 'unexpected pinned issuer'):
            launcher.adapt_issuer(b'not the pinned source')


if __name__ == '__main__':
    unittest.main()
