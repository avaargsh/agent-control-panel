#!/usr/bin/env python3
"""Read-only tests for the disposable OCI lifecycle fixture, no Docker calls."""
import copy
import importlib.util
from pathlib import Path
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location(
    "oci_lifecycle", Path(__file__).with_name("verify-oci-lifecycle.py"))
oci = importlib.util.module_from_spec(spec)
spec.loader.exec_module(oci)


class LifecycleBindingTest(unittest.TestCase):
    def setUp(self):
        nonce = "a" * 32
        scope = oci.scope(nonce)
        self.live = {
            "Id": "b" * 64, "Image": "sha256:" + "c" * 64,
            "Name": "/acp-sandbox-oci-life-" + nonce, "RestartCount": 0,
            "Path": "/probe", "Args": ["lifecycle"],
            "Config": {"Labels": {"acp.oci.fixture": oci.FIXTURE,
                                  "acp.oci.binding": oci.digest(oci.canonical(scope))},
                       "User": "65532:65532", "Env": ["GOMAXPROCS=1"]},
            "HostConfig": {"RestartPolicy": {"Name": "no"}, "Memory": 67108864,
                           "NetworkMode": "none", "Privileged": False, "OomKillDisable": None},
            "Mounts": [{"Destination": "/input", "RW": False}],
            "State": {"Status": "created", "Running": False, "Paused": False,
                      "Restarting": False, "Dead": False, "Pid": 0,
                      "StartedAt": "0001-01-01T00:00:00Z",
                      "FinishedAt": "0001-01-01T00:00:00Z"},
        }
        self.binding = {"scope": scope, "nonce": nonce, "engine": "engine-1",
                        "image": self.live["Image"], "id": self.live["Id"],
                        "execution_spec_schema": oci.EXECUTION_SPEC_SCHEMA,
                        "execution_spec_digest": oci.execution_spec_digest(self.live)}
        engine = patch.object(oci, "local_engine", return_value="engine-1")
        engine.start()
        self.addCleanup(engine.stop)

    def test_runtime_scope_requires_canonical_receipt_identity(self):
        env = {"GUARD_RUNTIME_TENANT": "tenant-1",
               "GUARD_RUNTIME_RUN": "11111111-1111-4111-8111-111111111111",
               "ACP_OCI_RUNTIME_ATTEMPT": "22222222-2222-4222-8222-222222222222"}
        with patch.dict(oci.os.environ, env):
            binding = copy.deepcopy(self.binding)
            live = copy.deepcopy(self.live)
            binding["scope"] = oci.runtime_scope(binding["nonce"])
            live["Config"]["Labels"]["acp.oci.binding"] = oci.digest(oci.canonical(binding["scope"]))
            binding["execution_spec_digest"] = oci.execution_spec_digest(live)
            oci.validate_binding(binding, live)
            self.assertNotEqual(binding["scope"], oci.scope(binding["nonce"]))
            with patch.dict(oci.os.environ, {"ACP_OCI_RUNTIME_ATTEMPT": "33333333-3333-4333-8333-333333333333"}):
                with self.assertRaisesRegex(oci.Hold, "scope or engine mismatch"):
                    oci.validate_binding(binding, live)
            with patch.dict(oci.os.environ, {"GUARD_RUNTIME_RUN": "run-fake"}):
                with self.assertRaises(ValueError):
                    oci.runtime_scope(binding["nonce"])

    def test_same_object_accepts_state_only_change(self):
        oci.validate_binding(self.binding, self.live)
        oci.validate_never_started(self.live)
        running = copy.deepcopy(self.live)
        running["State"]["Running"] = True
        running["State"]["Pid"] = 42
        oci.validate_binding(self.binding, running)

    def test_oom_policy_default_and_false_are_equivalent(self):
        before = copy.deepcopy(self.live)
        after = copy.deepcopy(self.live)
        after["HostConfig"]["OomKillDisable"] = False
        self.assertEqual(oci.execution_spec_digest(before), oci.execution_spec_digest(after))
        self.assertIsNone(before["HostConfig"]["OomKillDisable"])
        oci.validate_binding(self.binding, after)
        self.assertEqual(oci.oom_policy_form(before["HostConfig"]), "null")
        self.assertEqual(oci.oom_policy_form(after["HostConfig"]), "false")

    def test_oom_policy_disable_or_ambiguous_values_denied(self):
        for value in (True, 0, 1, "false", [], {}):
            with self.subTest(value=value):
                drift = copy.deepcopy(self.live)
                drift["HostConfig"]["OomKillDisable"] = value
                with self.assertRaisesRegex(oci.Hold, "OOM kill policy"):
                    oci.execution_spec_digest(drift)
        missing = copy.deepcopy(self.live)
        del missing["HostConfig"]["OomKillDisable"]
        with self.assertRaisesRegex(oci.Hold, "OOM kill policy"):
            oci.execution_spec_digest(missing)

    def test_oom_normalization_does_not_mask_other_drift(self):
        drift = copy.deepcopy(self.live)
        drift["HostConfig"]["OomKillDisable"] = False
        drift["HostConfig"]["Memory"] *= 2
        with self.assertRaisesRegex(oci.Hold, "configuration mismatch"):
            oci.validate_binding(self.binding, drift)

    def test_unknown_spec_schema_denied(self):
        old = dict(self.binding)
        old["execution_spec_schema"] = "unknown"
        with self.assertRaisesRegex(oci.Hold, "execution configuration schema"):
            oci.validate_binding(old, self.live)
        del old["execution_spec_schema"]
        with self.assertRaisesRegex(oci.Hold, "binding shape"):
            oci.validate_binding(old, self.live)

    def test_configuration_drift_denied(self):
        for key, field, value in (
            ("Config", "User", "0:0"),
            ("Config", "Env", ["GOMAXPROCS=8"]),
            ("HostConfig", "Memory", 134217728),
            ("HostConfig", "NetworkMode", "bridge"),
            ("HostConfig", "Privileged", True),
            ("Mounts", 0, {"Destination": "/input", "RW": True}),
            ("Args", 0, "cpu-pids"),
        ):
            with self.subTest(key=key, field=field):
                drift = copy.deepcopy(self.live)
                drift[key][field] = value
                with self.assertRaisesRegex(oci.Hold, "configuration mismatch"):
                    oci.validate_binding(self.binding, drift)
        drift = copy.deepcopy(self.live)
        drift["Path"] = "/different"
        with self.assertRaisesRegex(oci.Hold, "configuration mismatch"):
            oci.validate_binding(self.binding, drift)

    def test_drift_diagnostics_report_fields_not_values(self):
        drift = copy.deepcopy(self.live)
        drift["Config"]["Env"] = ["SECRET_TOKEN=synthetic-value"]
        drift["HostConfig"]["Memory"] = 134217728
        drift["Mounts"][0]["Destination"] = "/private/synthetic"
        self.assertEqual(oci.configuration_drift_fields(self.live, drift),
                         ["Config.Env", "HostConfig.Memory", "Mounts"])
        self.assertEqual(oci.configuration_drift_fields(self.live, self.live), [])
        # A diagnostic result is never used as an authorization decision.
        with self.assertRaisesRegex(oci.Hold, "configuration mismatch"):
            oci.validate_binding(self.binding, drift)

    def test_missing_configuration_denied(self):
        for key in ("Config", "HostConfig", "Mounts", "Path", "Args"):
            with self.subTest(key=key):
                drift = copy.deepcopy(self.live)
                del drift[key]
                with self.assertRaises(oci.Hold):
                    oci.execution_spec_digest(drift)

    def test_non_original_start_state_denied(self):
        for key, value in (("Status", "exited"), ("Running", True),
                           ("Paused", True), ("Restarting", True), ("Dead", True),
                           ("Pid", 42), ("StartedAt", "2026-12-03T00:00:00Z"),
                           ("FinishedAt", "2026-12-03T00:00:00Z")):
            with self.subTest(key=key):
                drift = copy.deepcopy(self.live)
                drift["State"][key] = value
                with self.assertRaises(oci.Hold):
                    oci.validate_never_started(drift)
        drift = copy.deepcopy(self.live)
        drift["RestartCount"] = 1
        with self.assertRaises(oci.Hold):
            oci.validate_never_started(drift)

    def test_retire_guard_fixture_removes_only_exact_never_started_id(self):
        with patch.object(oci, "inspect", return_value=self.live), \
             patch.object(oci, "docker", return_value=self.binding["id"]) as docker, \
             patch.object(oci, "present", return_value=False):
            oci.retire_guard_fixture(self.binding)
            docker.assert_called_once_with("container", "rm", self.binding["id"])

    def test_retire_guard_fixture_denies_started_or_changed_object(self):
        started = copy.deepcopy(self.live)
        started["State"]["Status"] = "exited"
        drifted = copy.deepcopy(self.live)
        drifted["HostConfig"]["Memory"] = 134217728
        for live in (started, drifted):
            with self.subTest(live=live), patch.object(oci, "inspect", return_value=live), \
                 patch.object(oci, "docker") as docker:
                with self.assertRaises(oci.Hold):
                    oci.retire_guard_fixture(self.binding)
                docker.assert_not_called()

    def test_retire_guard_fixture_requires_verified_absence(self):
        with patch.object(oci, "inspect", return_value=self.live), \
             patch.object(oci, "docker", return_value=self.binding["id"]), \
             patch.object(oci, "present", return_value=True):
            with self.assertRaisesRegex(oci.Hold, "still present"):
                oci.retire_guard_fixture(self.binding)

    def test_old_receipt_cannot_be_adopted(self):
        old = dict(self.binding)
        del old["execution_spec_digest"]
        with self.assertRaisesRegex(oci.Hold, "binding shape"):
            oci.validate_binding(old, self.live)


if __name__ == "__main__":
    unittest.main(verbosity=2)
