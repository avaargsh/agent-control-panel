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

    def test_goal_settings_allow_only_explicit_identity_and_scope(self):
        original = {"ACP_GOAL_" + key: "value" for key in preview.GOAL_SETTINGS}
        original.update(ACP_GOAL_OAUTH_CA_FILE="/private/ca",
                        ACP_GOAL_OAUTH_CLIENT_SECRET_FILE="/private/secret",
                        ACP_GOAL_ENV="production", ACP_GOAL_LISTEN_ADDR="0.0.0.0:443",
                        ACP_GOAL_PG_DSN_FILE="/external/db",
                        ACP_GOAL_GITHUB_READ_TOKEN_FILE="/external/token")
        with patch.dict(os.environ, original, clear=True):
            selected = preview.goal_settings()
            self.assertEqual(selected["ACP_GOAL_ENV"], "development")
            for key in ("ACP_GOAL_LISTEN_ADDR", "ACP_GOAL_PG_DSN_FILE", "ACP_GOAL_GITHUB_READ_TOKEN_FILE"):
                self.assertNotIn(key, selected)
            self.assertNotIn("ACP_GOAL_ALLOW_UNPROTECTED_TEST_BRANCH", selected)
            os.environ["ACP_GOAL_ALLOW_UNPROTECTED_TEST_BRANCH"] = "true"
            self.assertEqual(preview.goal_settings()["ACP_GOAL_ALLOW_UNPROTECTED_TEST_BRANCH"], "true")
            del os.environ["ACP_GOAL_OAUTH_ISSUER"]
            with self.assertRaisesRegex(RuntimeError, "ACP_GOAL_OAUTH_ISSUER"):
                preview.goal_settings()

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
