import hashlib
import io
import os
import pathlib
import subprocess
import tarfile
import tempfile
import unittest
from unittest.mock import patch

import prepare_native_assets as assets


class PrepareNativeAssetsTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = pathlib.Path(self.tmp.name)

    def test_fetch_checks_exact_bytes_and_https_only(self):
        target = self.root / 'download'
        data = b'approved fixture'
        digest = hashlib.sha256(data).hexdigest()

        def download(command, **kwargs):
            self.assertEqual(command[:2], ['curl', '--disable'])
            self.assertIn('--proto-redir', command)
            self.assertEqual(command[command.index('--proto-redir') + 1], '=https')
            pathlib.Path(command[command.index('--output') + 1]).write_bytes(data)
            return subprocess.CompletedProcess(command, 0)

        with patch.object(assets.subprocess, 'run', side_effect=download):
            assets.fetch('https://example.invalid/asset', target, digest)
            self.assertEqual(target.read_bytes(), data)
            with self.assertRaisesRegex(ValueError, 'checksum'):
                assets.fetch('https://example.invalid/asset', target, '0' * 64)

    def test_existing_destination_is_never_overwritten(self):
        out = self.root / 'already'
        out.mkdir()
        sentinel = out / 'sentinel'
        sentinel.write_text('keep')
        with patch.object(assets, 'fetch') as fetch:
            with self.assertRaises(FileExistsError):
                assets.prepare(out, with_temporal=True)
            fetch.assert_not_called()
        self.assertEqual(sentinel.read_text(), 'keep')

    def test_failed_download_never_extracts_or_runs_pip(self):
        out = self.root / 'failed'
        with patch.object(assets, 'fetch', side_effect=ValueError('checksum mismatch')), \
             patch.object(assets.subprocess, 'run') as run:
            with self.assertRaisesRegex(ValueError, 'checksum'):
                assets.prepare(out, with_temporal=True)
            run.assert_not_called()
        self.assertFalse(out.exists())

    def make_archive(self, target, names):
        with tarfile.open(target, 'w:gz') as archive:
            for name in names:
                body = b'fixture'
                member = tarfile.TarInfo(name)
                member.size = len(body)
                member.mode = 0o755
                archive.addfile(member, io.BytesIO(body))

    def test_actual_extraction_and_fixed_layout(self):
        for with_temporal in (False, True):
            out = self.root / ('all' if with_temporal else 'model')

            def fetch(url, path, digest):
                if path.name == 'llama.tar.gz':
                    self.make_archive(path, ['llama-bin/llama-server'])
                elif path.name == 'temporal.tar.gz':
                    self.make_archive(path, ['temporal'])
                else:
                    path.write_bytes(b'fixture')

            real_run = subprocess.run
            calls = []

            def run(command, **kwargs):
                calls.append(command)
                if command[0] == 'tar':
                    return real_run(command, **kwargs)
                if command[1:3] == ['-m', 'venv']:
                    python = out / 'venv/bin/python'
                    python.parent.mkdir(parents=True)
                    python.write_bytes(b'fixture')
                    python.chmod(0o700)
                return subprocess.CompletedProcess(command, 0)

            with patch.object(assets, 'fetch', side_effect=fetch), \
                 patch.object(assets.subprocess, 'run', side_effect=run):
                assets.prepare(out, with_temporal=with_temporal)
            server = pathlib.Path((out / 'llama-server.path').read_text().strip())
            self.assertEqual(server, out / 'llama/llama-bin/llama-server')
            self.assertTrue(os.access(server, os.X_OK))
            self.assertTrue(os.access(out / 'agentgateway', os.X_OK))
            self.assertEqual((out / 'temporal').exists(), with_temporal)
            self.assertEqual(calls[-1][1:4], ['-m', 'pip', 'install'])
            self.assertIn('mcp==1.29.0', calls[-1])

    def test_duplicate_or_missing_llama_server_rejected(self):
        for names in (['other'], ['a/llama-server', 'b/llama-server']):
            out = self.root / 'invalid'
            def fetch(url, path, digest):
                if path.name == 'llama.tar.gz':
                    self.make_archive(path, names)
                else:
                    path.write_bytes(b'fixture')
            with self.subTest(names=names), patch.object(assets, 'fetch', side_effect=fetch):
                with self.assertRaisesRegex(ValueError, 'llama-server'):
                    assets.prepare(out, with_temporal=False)
            self.assertFalse(out.exists())


if __name__ == '__main__':
    unittest.main()
