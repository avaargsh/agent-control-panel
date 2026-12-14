import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from model_artifact import snapshot, verify, produce


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


class ModelArtifactTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        for name, data in [('config.json', b'{}'), ('tokenizer.json', b'{}'),
                           ('model.safetensors', b'test-only-not-model-weights')]:
            (self.root / name).write_bytes(data)
        self.manifest = snapshot(self.root)
        self.raw = Path(__file__).with_name('challenge-dev.json').read_bytes()

    def test_exact_manifest_and_mutation(self):
        verify(self.root, self.manifest)
        (self.root / 'tokenizer.json').write_bytes(b'changed')
        with self.assertRaises(ValueError):
            verify(self.root, self.manifest)

    def test_extra_file_and_symlink_rejected(self):
        (self.root / 'extra.json').write_bytes(b'{}')
        with self.assertRaises(ValueError):
            verify(self.root, self.manifest)
        (self.root / 'extra.json').unlink()
        (self.root / 'alias.json').symlink_to(self.root / 'config.json')
        with self.assertRaises(ValueError):
            snapshot(self.root)

    def test_pickle_and_missing_weights_rejected(self):
        (self.root / 'pytorch_model.bin').write_bytes(b'unsafe')
        with self.assertRaises(ValueError):
            snapshot(self.root)
        (self.root / 'pytorch_model.bin').unlink()
        (self.root / 'model.safetensors').unlink()
        with self.assertRaises(ValueError):
            snapshot(self.root)

    def test_producer_contract_without_exposing_labels(self):
        calls = []
        def encoder(texts):
            calls.extend(texts)
            return [[1.0, 2.0] for _ in texts]
        artifact, receipt = produce(self.raw, sha(self.raw), encoder,
                                    'fixture', 'test', self.manifest, 'query: ', 'passage: ', 4)
        data = json.loads(artifact)
        dataset = json.loads(self.raw)
        self.assertEqual(set(data['capabilities']), {c['id'] for c in dataset['corpus']})
        self.assertEqual(set(data['queries']), {t['id'] for t in dataset['tasks']})
        self.assertEqual(receipt['vectors_sha256'], sha(artifact))
        self.assertEqual(receipt['evidence_kind'], 'unattested_local_encoder_output')
        self.assertEqual(len(calls), len(dataset['corpus']) + len(dataset['tasks']))
        self.assertTrue(all(s.startswith(('query: ', 'passage: ')) for s in calls))
        self.assertEqual(data['dimension'], 2)

    def test_invalid_output_and_dataset_digest_rejected(self):
        for encoder in (lambda texts: [], lambda texts: [[0, 0] for _ in texts],
                        lambda texts: [[float('nan'), 1] for _ in texts]):
            with self.subTest(encoder=encoder), self.assertRaises(ValueError):
                produce(self.raw, sha(self.raw), encoder, 'fixture', 'test',
                        self.manifest, '', '', 4)
        with self.assertRaises(ValueError):
            produce(self.raw, '0'*64, lambda texts: [], 'fixture', 'test',
                    self.manifest, '', '', 4)


if __name__ == '__main__':
    unittest.main()
