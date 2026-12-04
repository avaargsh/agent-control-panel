import json
import tempfile
import unittest
from pathlib import Path

from validate_receipt import ReceiptError, load_receipt, validate_receipt

PINNED = "a2ac0a3017c9bcfb2fff4a86672627d77c4eabb7"


def valid_receipt():
    return {
        "schema_version": 1,
        "source_commit": PINNED,
        "agent": "codex",
        "agento11y_version": "0.58.0",
        "agent_version": "codex 1.2.3",
        "os_family": "linux",
        "verified_at": "2026-12-04T03:00:00Z",
        "local_only": True,
        "cloud_forwarding": False,
        "cloud_endpoint_configured": False,
        "cloud_credentials_present": False,
        "otlp_endpoint_configured": False,
        "otlp_credentials_present": False,
        "guards_enabled": False,
        "loopback_only": True,
        "completed_conversations": 1,
        "generations": 1,
        "tool_call_proposals": 1,
        "tool_executions": 1,
        "usage_state": "reported_positive",
        "raw_content_shared": False,
        "raw_artifacts_shared": False,
        "operator_attested": True,
    }


class ReceiptValidationTest(unittest.TestCase):
    def test_accepts_a_minimal_sanitized_local_receipt(self):
        self.assertTrue(validate_receipt(valid_receipt()))

    def test_rejects_raw_transcript_fields_and_unknown_metadata(self):
        for field in ("prompt", "transcript", "session_id", "tool_arguments",
                      "tool_output", "workspace_path", "api_key"):
            receipt = valid_receipt()
            receipt[field] = "must-not-be-in-a-receipt"
            with self.subTest(field=field), self.assertRaises(ReceiptError):
                validate_receipt(receipt)

    def test_rejects_cloud_or_guard_enabled_capture(self):
        for field in ("local_only", "loopback_only", "operator_attested"):
            receipt = valid_receipt()
            receipt[field] = False
            with self.subTest(field=field), self.assertRaises(ReceiptError):
                validate_receipt(receipt)
        for field in ("cloud_forwarding", "cloud_endpoint_configured",
                      "cloud_credentials_present", "otlp_endpoint_configured",
                      "otlp_credentials_present", "guards_enabled",
                      "raw_content_shared", "raw_artifacts_shared"):
            receipt = valid_receipt()
            receipt[field] = True
            with self.subTest(field=field), self.assertRaises(ReceiptError):
                validate_receipt(receipt)

    def test_requires_a_real_observed_tool_execution(self):
        for field in ("completed_conversations", "generations",
                      "tool_call_proposals", "tool_executions"):
            receipt = valid_receipt()
            receipt[field] = 0
            with self.subTest(field=field), self.assertRaises(ReceiptError):
                validate_receipt(receipt)

    def test_rejects_boolean_values_as_numeric_counts(self):
        receipt = valid_receipt()
        receipt["tool_executions"] = True
        with self.assertRaises(ReceiptError):
            validate_receipt(receipt)

    def test_preserves_missing_vs_explicit_zero_usage_states(self):
        for state in ("reported_positive", "reported_zero", "not_reported", "unknown"):
            receipt = valid_receipt()
            receipt["usage_state"] = state
            self.assertTrue(validate_receipt(receipt))
        receipt = valid_receipt()
        receipt["usage_state"] = "zero_or_missing"
        with self.assertRaises(ReceiptError):
            validate_receipt(receipt)

    def test_rejects_wrong_upstream_pin_and_timezone_free_timestamp(self):
        receipt = valid_receipt()
        receipt["source_commit"] = "0" * 40
        with self.assertRaises(ReceiptError):
            validate_receipt(receipt)
        receipt = valid_receipt()
        receipt["verified_at"] = "2026-12-04T03:00:00"
        with self.assertRaises(ReceiptError):
            validate_receipt(receipt)

    def test_rejects_non_string_discriminators(self):
        for field, value in (("agent", []), ("os_family", {}), ("usage_state", [])):
            receipt = valid_receipt()
            receipt[field] = value
            with self.subTest(field=field), self.assertRaises(ReceiptError):
                validate_receipt(receipt)

    def test_loader_rejects_duplicate_json_keys_and_oversized_receipts(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "receipt.json"
            path.write_text('{"schema_version":1,"schema_version":1}')
            with self.assertRaises(ReceiptError):
                load_receipt(path)
            path.write_bytes(b" " * (16 * 1024 + 1))
            with self.assertRaises(ReceiptError):
                load_receipt(path)
            path.write_text(json.dumps(valid_receipt()))
            self.assertTrue(validate_receipt(load_receipt(path)))


if __name__ == "__main__":
    unittest.main()
