"""Offline boundary regressions; live source acceptance is separate."""

import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from sre_observation_mcp import Observation, loopback


class ObservationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.alert = self.root / "alert.json"
        self.plan = self.root / "plan.json"
        self.alert.write_bytes(b"alert")
        self.plan.write_bytes(b"plan")
        self.args = SimpleNamespace(
            binary=self.root / "sre-agent",
            alert_file=self.alert,
            plan=self.plan,
            alert_sha256=hashlib.sha256(b"alert").hexdigest(),
            plan_sha256=hashlib.sha256(b"plan").hexdigest(),
            output=self.root / "result.json",
            cluster="cluster",
            namespace="ns",
            deployment="app",
            kube_api="https://127.0.0.1:6443",
            prometheus="http://127.0.0.1:9090",
            query="max(test_metric)",
            kube_token_file=self.root / "token",
            ca_file=self.root / "ca.pem",
        )
        for file in (self.args.binary, self.args.kube_token_file, self.args.ca_file):
            file.touch(mode=0o600)
        self.bundle = b'{"fixture":"offline only"}'
        self.review = {
            "schema_version": "sre.alert-evidence-review/v1",
            "status": "STRUCTURALLY_LINKED",
            "raw_alert_sha256": self.args.alert_sha256,
            "plan_file_sha256": self.args.plan_sha256,
            "canonical_bundle_sha256": "a" * 64,
            "evidence_count": 2,
            "source_authenticated": False,
            "authorizes_execution": False,
            "root_cause_verified": False,
            "recovery_verified": False,
        }

    def fake_cli(self, binary, args):
        self.assertEqual(binary, str(self.args.binary))
        if args[0] == "investigate-alert":
            # Both calls must use the captured bytes, not the mutating originals.
            self.assertEqual(Path(args[args.index("--alert-file") + 1]).read_bytes(), b"alert")
            self.assertEqual(Path(args[args.index("--plan") + 1]).read_bytes(), b"plan")
            out = Path(args[args.index("--out") + 1])
            out.write_bytes(self.bundle)
            out.chmod(0o600)
            return b""
        self.assertEqual(args[0], "verify-alert-evidence")
        return json.dumps(self.review).encode()

    def test_exact_loopback_endpoints(self):
        self.assertEqual(loopback("https://127.0.0.1:443", True), "https://127.0.0.1:443")
        for url in (
            "http://127.0.0.1:443",
            "https://localhost:443",
            "https://127.0.0.1:443/",
            "https://127.0.0.1:443?x=y",
            "https://127.0.0.1:443@other:443",
            "https://127.0.0.2:443",
            "https://[::1]:443",
            "https://example.com:443",
        ):
            with self.subTest(url=url), self.assertRaises(ValueError):
                loopback(url, True)

    def test_input_pin_and_output_directory(self):
        self.args.alert_sha256 = "b" * 64
        with self.assertRaises(ValueError):
            Observation(self.args)
        self.args.alert_sha256 = hashlib.sha256(b"alert").hexdigest()
        self.root.chmod(0o755)
        with self.assertRaises(ValueError):
            Observation(self.args)
        self.root.chmod(0o700)

    def test_success_pins_inputs_and_create_only(self):
        obs = Observation(self.args)
        self.alert.write_bytes(b"changed input")
        self.plan.write_bytes(b"changed plan")
        with patch("sre_observation_mcp.run_cli", side_effect=self.fake_cli) as cli:
            receipt = obs.collect()
            with self.assertRaises(ValueError):
                obs.collect()
            self.assertEqual(cli.call_count, 2)
        self.assertEqual(self.args.output.read_bytes(), self.bundle)
        self.assertEqual(receipt["bundle_file_sha256"], hashlib.sha256(self.bundle).hexdigest())
        self.assertFalse(receipt["authorizes_execution"])
        self.assertFalse(receipt["source_authenticated"])
        self.assertNotIn("fixture", json.dumps(receipt))
        self.assertEqual(self.args.output.stat().st_mode & 0o777, 0o600)

    def test_failure_reservation_survives_new_process_configuration(self):
        with patch(
            "sre_observation_mcp.run_cli",
            side_effect=subprocess.TimeoutExpired("cli", 25),
        ) as cli:
            with self.assertRaises(subprocess.TimeoutExpired):
                Observation(self.args).collect()
            with self.assertRaises(FileExistsError):
                Observation(self.args).collect()
            self.assertEqual(cli.call_count, 1)
        self.assertFalse(self.args.output.exists())
        self.assertTrue(self.args.output.with_name("result.json.attempt").is_file())

    def test_bad_review_never_publishes(self):
        self.review["authorizes_execution"] = True
        with patch("sre_observation_mcp.run_cli", side_effect=self.fake_cli):
            with self.assertRaises(ValueError):
                Observation(self.args).collect()
        self.assertFalse(self.args.output.exists())

    def test_existing_output_never_replaced(self):
        self.args.output.write_bytes(b"existing")
        with self.assertRaises(ValueError):
            Observation(self.args)
        self.assertEqual(self.args.output.read_bytes(), b"existing")


if __name__ == "__main__":
    unittest.main()
