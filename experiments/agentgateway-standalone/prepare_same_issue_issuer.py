"""Reuse the exact previously tested disposable issuer provisioning prefix."""
import hashlib
import pathlib
import sys

ISSUER_BLOB = "3b1fb44c4335b69a9a6caa9e5a340e01bf46ae61"
BOUNDARY = 'if [[ "$mode" == golden-path ]]; then'
HOST = "https://localhost:8443"
TAIL = r'''# Keep the pinned disposable issuer alive throughout the native smoke.
lab="$RUNNER_TEMP/acp-native-worker"
"$lab/venv/bin/python" experiments/agentgateway-standalone/model_mcp_smoke.py \
  --gateway "$lab/agentgateway" --llama-server "$(cat "$lab/llama-server.path")" \
  --weights "$lab/model.gguf" --acp-issue-test-bin "$RUNNER_TEMP/same-issue-acp.test" \
  | tee "$lab/same-issue.log"
grep -Eq '^ACP_SAME_RUN_GATEWAY_RECOVERY_PASS: [0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}; one model request; committed output tokens=([1-9]|1[0-9]|2[0-4]); no MCP calls$' "$lab/same-issue.log"
'''


def adapt_issuer(raw):
    blob = hashlib.sha1(b"blob " + str(len(raw)).encode("ascii") + b"\0" + raw).hexdigest()
    if blob != ISSUER_BLOB:
        raise ValueError("unexpected pinned issuer source")
    source = raw.decode("utf-8")
    if source.count(BOUNDARY) != 1 or source.count(HOST) != 2:
        raise ValueError("unexpected issuer source structure")
    return source.split(BOUNDARY)[0].replace(HOST, "https://127.0.0.1:8443") + TAIL


if __name__ == "__main__":
    pathlib.Path(sys.argv[2]).write_text(adapt_issuer(pathlib.Path(sys.argv[1]).read_bytes()))
