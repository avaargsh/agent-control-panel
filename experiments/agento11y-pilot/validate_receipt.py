#!/usr/bin/env python3
"""Validate a strict, non-sensitive receipt for one local-only agent capture."""
import argparse
from datetime import datetime
import json
from pathlib import Path
import sys

PINNED_SOURCE = "a2ac0a3017c9bcfb2fff4a86672627d77c4eabb7"
MAX_RECEIPT_BYTES = 16 * 1024
REQUIRED_FIELDS = {
    "schema_version", "source_commit", "agent", "agento11y_version",
    "agent_version", "os_family", "verified_at", "local_only",
    "cloud_forwarding", "cloud_endpoint_configured",
    "cloud_credentials_present", "otlp_endpoint_configured",
    "otlp_credentials_present", "guards_enabled", "loopback_only",
    "completed_conversations", "generations", "tool_call_proposals",
    "tool_executions", "usage_state", "raw_content_shared",
    "raw_artifacts_shared", "operator_attested",
}
REQUIRED_TRUE = {"local_only", "loopback_only", "operator_attested"}
REQUIRED_FALSE = {
    "cloud_forwarding", "cloud_endpoint_configured",
    "cloud_credentials_present", "otlp_endpoint_configured",
    "otlp_credentials_present", "guards_enabled",
    "raw_content_shared", "raw_artifacts_shared",
}
USAGE_STATES = {"reported_positive", "reported_zero", "not_reported", "unknown"}


class ReceiptError(ValueError):
    """The receipt is incomplete, unsafe, or contains unapproved fields."""


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ReceiptError("duplicate JSON key")
        result[key] = value
    return result


def _invalid_constant(_value):
    raise ReceiptError("non-standard JSON constant")


def load_receipt(path):
    """Load a small JSON receipt; reject duplicate keys and non-standard JSON."""
    try:
        raw = Path(path).read_bytes()
    except OSError:
        raise ReceiptError("receipt file could not be read") from None
    if len(raw) > MAX_RECEIPT_BYTES:
        raise ReceiptError("receipt exceeds size limit")
    try:
        value = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=_unique_object,
            parse_constant=_invalid_constant,
        )
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError):
        raise ReceiptError("receipt is not valid bounded JSON") from None
    if type(value) is not dict:
        raise ReceiptError("receipt must be a JSON object")
    return value


def validate_receipt(receipt):
    """Validate only allowlisted, non-content metadata for one real Codex turn."""
    if type(receipt) is not dict:
        raise ReceiptError("receipt must be an object")
    if set(receipt) != REQUIRED_FIELDS:
        raise ReceiptError("receipt fields do not match the strict allowlist")
    if type(receipt["schema_version"]) is not int or receipt["schema_version"] != 1:
        raise ReceiptError("unsupported receipt schema version")
    if not isinstance(receipt["source_commit"], str) or receipt["source_commit"] != PINNED_SOURCE:
        raise ReceiptError("receipt does not match the pinned upstream source")
    if (not isinstance(receipt["agent"], str) or receipt["agent"] != "codex"
            or not isinstance(receipt["os_family"], str) or receipt["os_family"] != "linux"):
        raise ReceiptError("receipt must describe the documented Linux Codex run")

    for field in ("agento11y_version", "agent_version"):
        value = receipt[field]
        if not isinstance(value, str) or not value.strip() or len(value) > 128:
            raise ReceiptError("invalid version metadata")

    verified_at = receipt["verified_at"]
    if not isinstance(verified_at, str) or len(verified_at) > 64 or "T" not in verified_at:
        raise ReceiptError("invalid verification timestamp")
    try:
        parsed = datetime.fromisoformat(verified_at.replace("Z", "+00:00"))
    except ValueError:
        raise ReceiptError("invalid verification timestamp") from None
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ReceiptError("verification timestamp must include a timezone")

    for field in REQUIRED_TRUE:
        if type(receipt[field]) is not bool or receipt[field] is not True:
            raise ReceiptError("required local-only safety assertion is false")
    for field in REQUIRED_FALSE:
        if type(receipt[field]) is not bool or receipt[field] is not False:
            raise ReceiptError("forbidden forwarding, credential, Guard, or sharing flag")

    for field in ("completed_conversations", "generations",
                  "tool_call_proposals", "tool_executions"):
        value = receipt[field]
        if type(value) is not int or value < 1 or value > 1000:
            raise ReceiptError("capture counts must be positive bounded integers")
    if receipt["completed_conversations"] != 1:
        raise ReceiptError("receipt must describe exactly one completed conversation")
    usage_state = receipt["usage_state"]
    if not isinstance(usage_state, str) or usage_state not in USAGE_STATES:
        raise ReceiptError("usage state must preserve missing versus explicit zero")
    return True


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("receipt", help="path to the sanitized JSON receipt")
    args = parser.parse_args(argv)
    try:
        validate_receipt(load_receipt(args.receipt))
    except (ReceiptError, OSError) as error:
        print("FAIL: " + str(error), file=sys.stderr)
        return 1
    print("PASS: sanitized local-agent receipt schema v1")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
