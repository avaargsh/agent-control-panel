"""Observer contract tests against disposable file fixtures; no Docker claims."""
import importlib.util
import json
import subprocess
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


class KernelEvidenceTest(unittest.TestCase):
    task = f"/system.slice/docker-{CID}.scope"
    start, end = 100, 110

    def line(self, message, stamp="105000000", transport="kernel"):
        return json.dumps({"MESSAGE": message, "_TRANSPORT": transport,
                           "__REALTIME_TIMESTAMP": stamp}).encode() + b"\n"

    def test_only_exact_victim_records_are_classified(self):
        local = f"oom-kill:constraint=CONSTRAINT_MEMCG,oom_memcg={self.task},task_memcg={self.task},task=synthetic,pid=7"
        ancestor = f"oom-kill:constraint=CONSTRAINT_MEMCG,oom_memcg=/system.slice,task_memcg={self.task},task=synthetic"
        global_ = f"oom-kill:constraint=CONSTRAINT_NONE,global_oom,task_memcg={self.task},task=synthetic"
        other = f"oom-kill:constraint=CONSTRAINT_MEMCG,oom_memcg={self.task},task_memcg={self.task}suffix"
        raw = b"".join(map(self.line, (local, ancestor, global_, other)))
        self.assertEqual(probe.kernel_summary(raw, CID, self.start, self.end),
                         "OCI_MEMORY_KERNEL leaf_memcg=1 ancestor_memcg=1 global_oom=1 unclassified=1 "
                         "history_may_be_incomplete=1")
        for value in (local + f",task_memcg={self.task}",
                      f"oom-kill:constraint=CONSTRAINT_NONE,task_memcg={self.task}",
                      f"oom-kill:constraint=CONSTRAINT_MEMCG,oom_memcg=/other,task_memcg={self.task}"):
            self.assertEqual(probe.classify_kernel_record(value, CID), "unclassified")

    def test_invalid_or_missing_history_is_not_negative_proof(self):
        msg = f"oom-kill:constraint=CONSTRAINT_NONE,global_oom,task_memcg={self.task}"
        for raw in (b"", b"x"*65537, self.line(msg, "99000000"),
                    self.line(msg, "110000000"), self.line(msg, transport="stdout"),
                    self.line("other container"), self.line(msg)*33, b'{"MESSAGE":"secret","MESSAGE":"other"}'):
            self.assertEqual(probe.kernel_summary(raw, CID, self.start, self.end),
                             probe.KERNEL_UNAVAILABLE)

    def test_query_is_unprivileged_exact_id_and_window(self):
        msg = f"oom-kill:constraint=CONSTRAINT_NONE,global_oom,task_memcg={self.task}"
        with patch.object(probe.time, "time", return_value=109), \
             patch.object(probe.subprocess, "check_output", side_effect=[CID.encode(), self.line(msg)]) as run:
            result = probe.observe_kernel("acp-sandbox-oci-memory-test", "100")
        self.assertIn("global_oom=1", result)
        args = run.call_args.args[0]
        self.assertEqual(args[0], "journalctl")
        self.assertIn("--kernel", args)
        self.assertIn("--since=@100", args)
        self.assertIn("--until=@110", args)
        self.assertIn("--grep=oom-kill:constraint=.*" + CID, args)
        self.assertIn("--lines=32", args)
        self.assertNotIn("synthetic", result)
        self.assertNotIn(CID, result)
        self.assertNotIn("PASS", result)

    def test_no_query_for_invalid_scope_or_failed_identity(self):
        with patch.object(probe.time, "time", return_value=109), \
             patch.object(probe.subprocess, "check_output", return_value=b"invalid") as run:
            self.assertEqual(probe.observe_kernel("other", "100"), probe.KERNEL_UNAVAILABLE)
            self.assertEqual(probe.observe_kernel("acp-sandbox-oci-memory-test", "1"), probe.KERNEL_UNAVAILABLE)
            run.assert_not_called()
            self.assertEqual(probe.observe_kernel("acp-sandbox-oci-memory-test", "100"),
                             probe.KERNEL_UNAVAILABLE)
            self.assertEqual(run.call_count, 1)
        with patch.object(probe.time, "time", return_value=109), \
             patch.object(probe.subprocess, "check_output",
                          side_effect=[CID.encode(), subprocess.CalledProcessError(1, "journalctl")]):
            self.assertEqual(probe.observe_kernel("acp-sandbox-oci-memory-test", "100"),
                             probe.KERNEL_UNAVAILABLE)

if __name__ == "__main__":
    unittest.main()
