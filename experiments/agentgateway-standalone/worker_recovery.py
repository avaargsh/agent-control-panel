"""Opt-in disposable Runtime/Gateway integration; no production dispatch."""
import hashlib
import os
import re
import subprocess
from urllib.parse import urlsplit

RUNTIME_SHA = "1bb28f00db0b8cf18cd0b5ec3d334d6173e8a789"
MODEL_SHA256 = "ed5fa30c487b282ec156c29062f1222e5c20875a944ac98289dbd242e947f747"
TEST_DATABASE_URL = "postgres://postgres:postgres@127.0.0.1:5432/agent_runtime_test?sslmode=disable"
TEST = "TestCodingWorkerRecordsFixedModelReceipt"


def verify_weights(path):
    with path.open("rb") as handle:
        digest = hashlib.file_digest(handle, "sha256").hexdigest()
    if digest != MODEL_SHA256:
        raise RuntimeError("real Worker stage requires the pinned test GGUF")


def run_worker(checkout, endpoint):
    url = urlsplit(endpoint)
    if (url.scheme != "http" or url.hostname != "127.0.0.1" or not url.port
            or url.username is not None or url.password is not None
            or url.query or url.fragment or url.path != "/v1/chat/completions"
            or endpoint != f"http://127.0.0.1:{url.port}/v1/chat/completions"):
        raise ValueError("Worker stage requires its exact loopback Gateway endpoint")
    env = {key: os.environ[key] for key in ("PATH", "HOME", "LANG", "GOCACHE", "GOMODCACHE", "GOTMPDIR", "RUNTIME_ISSUE_TEMPORAL_CLI") if key in os.environ}
    env.update(GOTOOLCHAIN="local", TEST_DATABASE_URL=TEST_DATABASE_URL,
               RUNTIME_TEMPORAL_INTEGRATION="1", RUNTIME_CODING_MODEL_TEST="1",
               RUNTIME_CODING_MODEL_URL=endpoint)

    def execute(args, timeout):
        result = subprocess.run(args, cwd=checkout, env=env, capture_output=True,
                                text=True, timeout=timeout)
        if result.returncode != 0:
            raise RuntimeError(f"Worker stage command failed: {args[0]} (exit {result.returncode})")
        return result.stdout

    if execute(["git", "rev-parse", "HEAD"], 10).strip() != RUNTIME_SHA:
        raise RuntimeError("Runtime checkout does not match the verified source pin")
    if execute(["git", "status", "--porcelain", "--untracked-files=all"], 10).strip():
        raise RuntimeError("Runtime checkout must be clean")
    if execute(["go", "env", "GOVERSION"], 10).strip() != "go1.27.5":
        raise RuntimeError("Runtime stage requires Go 1.27.5")
    output = execute(["go", "test", "-race", "-count=1", "-v", "-run", f"^{TEST}$",
                      "./internal/store/postgres"], 240)
    for name in ("committed", "unknown"):
        if not re.search(rf"^\s*--- PASS: {TEST}/{name} \(", output, re.MULTILINE):
            raise RuntimeError(f"missing executed Worker PASS: {name}")
    tokens = committed_receipt_tokens(output)
    print(output, end="" if output.endswith("\n") else "\n")
    return tokens


def committed_receipt_tokens(output):
    counts = re.findall(
        r"Replacement Worker reused one durable v20 model receipt \(([1-9][0-9]*) generated tokens\); business Run remains QUEUED\.",
        output,
    )
    if len(counts) != 1 or len(counts[0]) > 2 or not 1 <= int(counts[0]) <= 24:
        raise RuntimeError("missing or invalid committed Runtime receipt token count")
    return int(counts[0])


def model_records_complete(lines, committed_tokens):
    records = [line for line in lines if re.search(r"(?:^|\s)http\.path=/v1/chat/completions(?:\s|$)", line)]
    if len(records) != 2 or not 1 <= committed_tokens <= 24:
        return False
    counts = []
    for line in records:
        statuses = re.findall(r"(?:^|\s)http\.status=(\S+)", line)
        tokens = re.findall(r"(?:^|\s)gen_ai\.usage\.output_tokens=(\S+)", line)
        if statuses != ["200"] or len(tokens) != 1 or not re.fullmatch(r"[1-9][0-9]?", tokens[0]):
            return False
        count = int(tokens[0])
        if count > 24:
            return False
        counts.append(count)
    # The committed scenario finishes before the UNKNOWN scenario starts.
    return counts[0] == committed_tokens
