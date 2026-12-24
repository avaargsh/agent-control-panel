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

    def test_diagnostics_never_override_false_oom(self):
        cid = b"a" * 64
        raw = (b"100000000000|start|" + cid + b"||\n"
               b"102000000000|die|" + cid + b"|137|\n"
               b"103000000000|oom|" + cid + b"||\n")
        self.inspect.side_effect = [b"false|137\n"] * 7 + [cid+b"\n", raw]
        with patch.object(probe.time, "time", return_value=104):
            output = io.StringIO()
            with redirect_stderr(output):
                self.assertFalse(probe.verify(self.root, "test-container", "137", "99"))
        self.assertIn("oom=false", output.getvalue())
        self.assertIn("oom=1 kill=0 die=1 die137=1", output.getvalue())
        self.assertIn("oom_order=after", output.getvalue())
        self.assertNotIn(cid.decode(), output.getvalue())

    def test_sigkill_events_without_oom(self):
        cid = b"a" * 64
        raw = (b"100000000000|start|" + cid + b"||\n"
               b"101000000000|kill|" + cid + b"||9\n"
               b"102000000000|die|" + cid + b"|137|\n")
        self.inspect.side_effect = [cid,raw]
        with patch.object(probe.time, "time", return_value=104):
            result=probe.diagnose_events("test-container", "99")
        self.assertIn("oom=0 kill=1 die=1 die137=1 kill9=1", result)
        self.assertIn("history_may_be_incomplete=1", result)
        args=self.inspect.call_args.args[0]
        self.assertIn("container="+cid.decode(),args)
        self.assertIn("type=container",args)
        self.assertEqual(self.inspect.call_args.kwargs["timeout"],5)

    def test_diagnostics_foreign_event_or_malformed_refused(self):
        cid = b"a" * 64
        for raw in (b"100000000000|oom|"+b"b"*64+b"||\n", b"sensitive\n",
                    b"90000000000|die|"+cid+b"|137|\n", b"x"*65537):
            self.inspect.side_effect=[cid,raw]
            with patch.object(probe.time,"time",return_value=104):
                self.assertEqual(probe.diagnose_events("test-container","99"),
                                 "OCI_MEMORY_EVENTS unavailable")
        self.inspect.side_effect=[b"not-an-id"]
        with patch.object(probe.time,"time",return_value=104):
            self.assertEqual(probe.diagnose_events("test-container","99"),
                             "OCI_MEMORY_EVENTS unavailable")

    def test_diagnostics_unavailable_and_invalid_window(self):
        with patch.object(probe.time,"time",return_value=104):
            self.inspect.side_effect=subprocess.TimeoutExpired("sensitive",5)
            self.assertEqual(probe.diagnose_events("test-container","99"),
                             "OCI_MEMORY_EVENTS unavailable")
            self.assertEqual(probe.diagnose_events("test-container","invalid"),
                             "OCI_MEMORY_EVENTS unavailable")
            self.assertEqual(probe.diagnose_events("test-container","1"),
                             "OCI_MEMORY_EVENTS unavailable")

    def test_pass_does_not_run_diagnostics(self):
        self.assertTrue(probe.verify(self.root,"test-container","137","99"))
        self.assertEqual(self.inspect.call_count,1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
