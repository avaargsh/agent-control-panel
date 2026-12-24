"""Observer contract tests against disposable file fixtures; no Docker claims."""
import importlib.util
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location(
    "oci_cgroup", Path(__file__).with_name("observe-oci-memory-cgroup.py"))
probe = importlib.util.module_from_spec(spec)
spec.loader.exec_module(probe)
CID = "a" * 64
PID = "123"


class MemoryCgroupTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.proc = self.root / "proc"
        self.cg = self.root / "cgroup"
        self.leaf = self.cg / "system.slice" / f"docker-{CID}.scope"
        self.leaf.mkdir(parents=True)
        (self.proc / PID).mkdir(parents=True)
        self.procfile = self.proc / PID / "cgroup"
        self.procfile.write_text(f"0::/system.slice/docker-{CID}.scope\n")
        (self.leaf / "cgroup.procs").write_text(PID + "\n")
        self.events = self.leaf / "memory.events.local"
        self.events.write_bytes(b"low 0\nmax 10\noom 1\noom_kill 1\n")

    def test_parse_known_counters_only(self):
        self.assertEqual(probe.parse_events(self.events.read_bytes()), (10, 1, 1))
        for bad in (b"max 1\noom 0\n", b"max -1\noom 0\noom_kill 0\n",
                    b"max 1\nmax 2\noom 0\noom_kill 1\n",
                    b"max 1\noom 0\noom_kill 0", b"x"*4097):
            self.assertIsNone(probe.parse_events(bad))

    def test_exact_leaf_fd_pins_even_after_path_replacement(self):
        fd = probe.open_exact_events(PID, CID, self.cg, self.proc)
        self.assertIsNotNone(fd)
        try:
            self.events.rename(self.leaf / "old")
            self.events.write_bytes(b"max 99\noom 99\noom_kill 99\n")
            self.assertEqual(probe.parse_events(probe.read_fd(fd)), (10, 1, 1))
        finally:
            os.close(fd)

    def test_other_container_parent_and_traversal_rejected(self):
        for path in ("/system.slice", f"/system.slice/docker-{'b'*64}.scope",
                     f"/system.slice/../docker-{CID}.scope", f"/system.slice/docker-{CID}.scope/child"):
            self.procfile.write_text("0::" + path + "\n")
            self.assertIsNone(probe.open_exact_events(PID, CID, self.cg, self.proc))

    def test_missing_pid_membership_and_symlink_rejected(self):
        members = self.leaf / "cgroup.procs"
        members.write_text("456\n")
        self.assertIsNone(probe.open_exact_events(PID, CID, self.cg, self.proc))
        members.write_text(PID + "\n")
        self.events.rename(self.leaf / "old")
        self.events.symlink_to(self.leaf / "old")
        self.assertIsNone(probe.open_exact_events(PID, CID, self.cg, self.proc))

    def test_path_drift_after_open_rejected(self):
        parts = ["system.slice", f"docker-{CID}.scope"]
        with patch.object(probe, "pid_cgroup", side_effect=[parts, None]):
            self.assertIsNone(probe.open_exact_events(PID, CID, self.cg, self.proc))

    def test_bounded_summary_and_no_implicit_verdict(self):
        fd = os.open(self.events, os.O_RDONLY)
        with patch.object(probe, "find_events", return_value=(fd, PID, CID)), \
             patch.object(probe, "pid_cgroup", return_value=None):
            line = probe.observe("acp-sandbox-oci-memory-test")
        self.assertEqual(line, "OCI_MEMORY_CGROUP samples=1 first_max=10 last_max=10 "
                         "first_oom=1 last_oom=1 first_oom_kill=1 last_oom_kill=1 "
                         "history_may_be_incomplete=1")
        self.assertNotIn("PASS", line)
        with patch.object(probe, "find_events", return_value=None):
            self.assertEqual(probe.observe("acp-sandbox-oci-memory-test"), probe.UNAVAILABLE)
        with patch.object(probe, "find_events") as find:
            self.assertEqual(probe.observe("unrelated-container"), probe.UNAVAILABLE)
            find.assert_not_called()

if __name__ == "__main__":
    unittest.main()
