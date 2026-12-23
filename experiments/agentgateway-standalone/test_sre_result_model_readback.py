import json
import pathlib
import tempfile
import unittest
from unittest.mock import patch
from types import SimpleNamespace

import sre_result_model_readback as readback


class ReadbackTest(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = pathlib.Path(self.directory.name)
        self.config = {
            "schema": "acp.sre-result-model-readback.v1",
            "cli": "/bin/true",
            "manifest": str(self.root / "manifest.json"),
            "bearer_file": str(self.root / "bearer"),
            "environment": {key: "fixture" for key in readback.ENV_KEYS},
            "expected": {"run_intent_id": "11111111-1111-4111-8111-111111111111",
                         "run_id": "22222222-2222-4222-8222-222222222222",
                         "operation_id": "33333333-3333-4333-8333-333333333333",
                         "evidence_digest": "a" * 64},
            "receipt": str(self.root / "receipt.json"),
        }
        self.config["environment"]["ACP_DEV_ACCEPT_ENABLE"] = "true"
        self.good = {"schema": "acp.dev.sre-reference/v1", "status": "ACCEPTED", "run_status": "SUCCEEDED",
                     "run_id": self.config["expected"]["run_id"], "run_intent_id": self.config["expected"]["run_intent_id"],
                     "known_read_result": {"operation_id": self.config["expected"]["operation_id"],
                                           "evidence_digest": self.config["expected"]["evidence_digest"],
                                           "value": "0.075", "observed_at": "2026-12-24T00:00:00Z"}}

    def test_exact_fact_and_denial(self):
        with patch.object(readback.subprocess, "run", return_value=SimpleNamespace(returncode=0, stdout=json.dumps(self.good).encode())):
            self.assertEqual(readback.status(self.config)["value"], "0.075")
        with patch.object(readback.subprocess, "run", return_value=SimpleNamespace(returncode=1, stdout=b"")):
            with self.assertRaisesRegex(ValueError, "authorized result unavailable"):
                readback.status(self.config)
        self.good["known_read_result"]["evidence_digest"] = "b" * 64
        with patch.object(readback.subprocess, "run", return_value=SimpleNamespace(returncode=0, stdout=json.dumps(self.good).encode())):
            with self.assertRaisesRegex(ValueError, "mismatch"):
                readback.status(self.config)

    def test_local_route_and_reservation(self):
        self.assertEqual(readback.route("http://127.0.0.1:9812/v1/chat/completions"), "http://127.0.0.1:9812/v1/chat/completions")
        for url in ("https://example.org/v1/chat/completions", "http://localhost:9812/v1/chat/completions",
                    "http://127.0.0.1:9812/v1/chat/completions?x=1"):
            with self.assertRaises(ValueError):
                readback.route(url)
        p = self.root / "reserved"
        readback.reserve(p, b"first")
        with self.assertRaises(FileExistsError):
            readback.reserve(p, b"again")
        self.assertEqual(p.read_bytes(), b"first")

    def test_private_duplicate_json_rejected(self):
        path = self.root / "bad.json"
        path.write_text('{"schema":"one","schema":"two"}')
        path.chmod(0o600)
        with self.assertRaisesRegex(ValueError, "duplicate"):
            readback.load_config(path)


if __name__ == "__main__":
    unittest.main()
