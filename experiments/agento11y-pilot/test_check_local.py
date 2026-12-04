import json
import unittest
from unittest.mock import patch

import check_local as pilot


class CheckLocalTest(unittest.TestCase):
    def test_isolation_denies_root(self):
        with patch.object(pilot.os, "geteuid", return_value=0):
            with self.assertRaisesRegex(RuntimeError, "root"):
                pilot.require_isolated()

    def test_isolation_denies_nonloopback(self):
        with patch.object(pilot.os, "geteuid", return_value=1000), patch.object(
                pilot.socket, "if_nameindex", return_value=[(1, "lo"), (2, "eth0")]):
            with self.assertRaisesRegex(RuntimeError, "loopback-only"):
                pilot.require_isolated()

    def test_isolation_allows_only_loopback_nonroot(self):
        with patch.object(pilot.os, "geteuid", return_value=1000), patch.object(
                pilot.socket, "if_nameindex", return_value=[(1, "lo")]):
            pilot.require_isolated()

    def test_http_rejects_nonloopback_before_connect(self):
        for endpoint in ("https://127.0.0.1:8765", "http://example.com:8765",
                         "http://127.0.0.1:8765/?token=secret",
                         "http://user@127.0.0.1:8765"):
            with self.subTest(endpoint=endpoint), patch.object(
                    pilot.http.client, "HTTPConnection") as connect:
                with self.assertRaisesRegex(RuntimeError, "non-loopback"):
                    pilot.json_request(endpoint, "/healthz")
                connect.assert_not_called()

    def test_missing_and_wrong_guard_action_rejected(self):
        data = {"schema_version": 1, "scope": "local", "errors": [],
                "response": {"action": "allow"}}
        with patch.object(pilot, "cli", return_value=json.dumps(data).encode()):
            with self.assertRaisesRegex(RuntimeError, "unexpected guard action"):
                pilot.guard_check(None, {}, "synthetic", "deny", 1)


if __name__ == "__main__":
    unittest.main()
