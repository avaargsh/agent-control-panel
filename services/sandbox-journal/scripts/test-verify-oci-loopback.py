import importlib.util
from pathlib import Path
import socket
import subprocess
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location(
    "oci_loopback", Path(__file__).with_name("verify-oci-loopback.py"))
probe = importlib.util.module_from_spec(spec)
spec.loader.exec_module(probe)


class HostLoopbackTest(unittest.TestCase):
    def test_fixed_command_and_positive_controls(self):
        with patch.object(probe.subprocess, "run", return_value=subprocess.CompletedProcess([], 0)) as run:
            probe.verify("fixture-image", "fixture-container", ["--network=none"])
        argv = run.call_args.args[0]
        self.assertEqual(argv[:4], ["docker", "run", "--name", "fixture-container"])
        self.assertIn("--network=none", argv)
        self.assertTrue(any(x.startswith("CANARY_LOOPBACK_PORT=") for x in argv))
        self.assertEqual(argv[-2:], ["fixture-image", "network"])

    def test_container_failure_is_not_success(self):
        with patch.object(probe.subprocess, "run", return_value=subprocess.CompletedProcess([], 1)):
            with self.assertRaises(probe.Hold):
                probe.verify("fixture-image", "fixture-container", ["--network=none"])

    def test_unexpected_connection_is_rejected(self):
        def reached_host(argv, **kwargs):
            entry = next(x for x in argv if x.startswith("CANARY_LOOPBACK_PORT="))
            with socket.create_connection(("127.0.0.1", int(entry.split("=", 1)[1])), timeout=1):
                pass
            return subprocess.CompletedProcess(argv, 0)

        with patch.object(probe.subprocess, "run", side_effect=reached_host):
            with self.assertRaises(probe.Hold):
                probe.verify("fixture-image", "fixture-container", ["--network=none"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
