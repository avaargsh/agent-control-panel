"""Evidence checks for the fixed OCI memory probe. No Docker daemon required."""
from contextlib import redirect_stderr
import importlib.util
import io
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location(
    "oci_memory", Path(__file__).with_name("verify-oci-memory.py"))
probe = importlib.util.module_from_spec(spec)
spec.loader.exec_module(probe)


class MemoryEvidenceTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        for name, content in (("input", b"readonly-test-input\n"),
                              ("owner-private", b"synthetic-private-data\n")):
            (self.root / name).mkdir()
            (self.root / name / "fixture").write_bytes(content)
        self.log = self.root / "memory.log"
        self.log.write_bytes(b"OCI_KERNEL_PROFILE_PASS\nOCI_MEMORY_PRESSURE_BEGIN\n")
        inspect = patch.object(probe.subprocess, "check_output", return_value=b"true|137\n")
        self.inspect = inspect.start()
        self.addCleanup(inspect.stop)
        sleep = patch.object(probe.time, "sleep")
        self.sleep = sleep.start()
        self.addCleanup(sleep.stop)

    def check_hold(self, reason, code="137"):
        output = io.StringIO()
        with redirect_stderr(output):
            self.assertFalse(probe.verify(self.root, "test-container", code))
        line = output.getvalue()
        self.assertTrue(line.startswith("OCI_MEMORY_HOLD "))
        self.assertIn(reason, line)
        self.assertEqual(line.count("\n"), 1)
        self.assertLess(len(line), 200)
        for forbidden in ("sensitive", "_PASS", str(self.root)):
            self.assertNotIn(forbidden, line)

    def test_exact_evidence(self):
        self.assertTrue(probe.verify(self.root, "test-container", "137"))
        self.assertEqual(self.inspect.call_args.args[0],
                         ["docker", "inspect", "--format",
                          "{{.State.OOMKilled}}|{{.State.ExitCode}}", "test-container"])
        self.assertEqual(self.inspect.call_args.kwargs["stderr"], subprocess.DEVNULL)

    def test_late_daemon_oom_metadata(self):
        self.inspect.side_effect = [b"false|137\n", b"false|137\n", b"true|137\n"]
        self.assertTrue(probe.verify(self.root, "test-container", "137"))
        self.assertEqual(self.inspect.call_count, 3)

    def test_no_retry_without_real_pressure(self):
        self.log.write_bytes(b"OCI_KERNEL_PROFILE_PASS\n")
        self.inspect.return_value = b"false|137\n"
        self.check_hold("pressure=0")
        self.assertEqual(self.inspect.call_count, 1)

    def test_timeout_is_not_oom(self):
        self.check_hold("run_exit=124", "124")
        self.sleep.assert_not_called()

    def test_sigkill_without_daemon_oom(self):
        self.inspect.return_value = b"false|137\n"
        self.check_hold("oom=false daemon_exit=137")
        self.assertEqual(self.inspect.call_count, 7)
        self.assertEqual(self.sleep.call_count, 6)

    def test_delayed_metadata_does_not_excuse_fixture_drift(self):
        def delayed(*args, **kwargs):
            if self.inspect.call_count == 1:
                return b"false|137\n"
            (self.root / "input" / "fixture").write_bytes(b"drift")
            return b"true|137\n"
        self.inspect.side_effect = delayed
        self.check_hold("input_ok=0")

    def test_daemon_exit_mismatch(self):
        self.inspect.return_value = b"true|1\n"
        self.check_hold("oom=true daemon_exit=1")

    def test_inspect_failure_or_malformed_output(self):
        self.inspect.return_value = b"true|137\nsensitive\n"
        self.check_hold("oom=unknown daemon_exit=unknown")
        self.inspect.side_effect = subprocess.CalledProcessError(1, "sensitive")
        self.check_hold("oom=unknown daemon_exit=unknown")
        self.inspect.side_effect = subprocess.TimeoutExpired("sensitive", 5)
        self.check_hold("oom=unknown daemon_exit=unknown")

    def test_exact_markers_required(self):
        self.log.write_bytes(b"OCI_KERNEL_PROFILE_PASS\nsensitive OCI_MEMORY_PRESSURE_BEGIN\n")
        self.check_hold("profile=1 pressure=0")
        self.log.write_bytes(b"OCI_MEMORY_PRESSURE_BEGIN\n")
        self.check_hold("profile=0 pressure=1")

    def test_fixture_drift_and_unavailable_input(self):
        (self.root / "owner-private" / "fixture").write_bytes(b"sensitive\n")
        self.check_hold("input_ok=1 private_ok=0")
        (self.root / "input" / "fixture").unlink()
        self.check_hold("input_ok=0 private_ok=0")


if __name__ == "__main__":
    unittest.main(verbosity=2)
