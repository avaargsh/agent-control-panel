"""Offline contracts; the workflow also runs the actual process stack twice."""
import importlib.util
import os
from pathlib import Path
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location("execution_preview", Path(__file__).with_name("execution-preview.py"))
preview = importlib.util.module_from_spec(spec)
spec.loader.exec_module(preview)


class PreviewContracts(unittest.TestCase):
    def test_stale_poller_is_not_ready(self):
        response = {"pollers": [{"identity": "42@old@"}, {"identity": "1234@host@"}]}
        self.assertFalse(preview.current_poller(response, "123@"))
        self.assertTrue(preview.current_poller(response, "1234@"))
        self.assertFalse(preview.current_poller({"pollers": []}, "1234@"))

    def test_deployment_settings_are_not_inherited(self):
        original = {"PATH": "/bin", "GOCACHE": "/cache", "PGHOST": "production",
                    "PGPASSWORD": "secret", "RUNTIME_DATABASE_URL": "external",
                    "ACP_GOAL_ENV": "production", "TEMPORAL_ADDRESS": "external",
                    "DECISION_PLUGIN_URL": "external", "OTEL_EXPORTER_OTLP_ENDPOINT": "external",
                    "DATABASE_URL": "external", "LISTEN_ADDR": "0.0.0.0:8080",
                    "HTTP_PROXY": "external", "https_proxy": "external"}
        with patch.dict(os.environ, original, clear=True):
            self.assertEqual(preview.clean_env(), {"PATH": "/bin", "GOCACHE": "/cache"})


if __name__ == "__main__":
    unittest.main()
