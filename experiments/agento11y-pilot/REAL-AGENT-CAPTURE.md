# Real-agent capture acceptance runbook (manual, non-production)

**Status: procedure only — no real user session has been captured by CI.**

This runbook is the next human-operated acceptance step for ACP #231. It is deliberately separate from the synthetic GitHub Actions pilot. It does not authorize production ingestion, cloud forwarding, or protected tool execution.

## Safety boundary

Use a disposable Linux VM or a dedicated OS account with a fresh home directory. Use a disposable test workspace containing no source code, credentials, customer data, or private repositories. If the test account needs model-provider authentication, sign in independently in that disposable account. **Do not copy an existing Codex home, Claude credentials, API keys, browser profiles, or agent history into it.** If a separate test login is unavailable, stop; do not reuse a credential-bearing home for this acceptance.

Important upstream behavior at the pinned source:

- AGENTO11Y_LOCAL=true selects the local viewer/receiver and does not require Grafana Cloud credentials.
- Local mode stores full conversation content. AGENTO11Y_CONTENT_CAPTURE_MODE=metadata_only does **not** make the local copy metadata-only; it controls the forwarded Cloud copy.
- Guard hooks are off by default. When enabled, Guard checks can send submitted messages and tool arguments to AGENTO11Y_ENDPOINT, independent of content-capture mode. Keep Guards disabled for this real-session capture.
- A local Guard allow/deny is not EngageGuard authorization and does not authorize a protected effect.

Do not configure a Grafana endpoint, tenant ID, Cloud token, OTLP endpoint, or OTLP headers. Do not enable Cloud forwarding.

## 1. Build the pinned upstream binary

Use the exact source revision already used by the synthetic pilot:

**grafana/agento11y @ a2ac0a3017c9bcfb2fff4a86672627d77c4eabb7**

~~~bash
git clone https://github.com/grafana/agento11y.git
git -C agento11y checkout a2ac0a3017c9bcfb2fff4a86672627d77c4eabb7
cd agento11y/plugins/agento11y

mkdir -p "$HOME/.local/bin"
GOTOOLCHAIN=local GOWORK=off go mod download
GOTOOLCHAIN=local GOWORK=off go mod verify
GOTOOLCHAIN=local GOWORK=off go build -mod=readonly -o "$HOME/.local/bin/agento11y" ./cmd/agento11y

"$HOME/.local/bin/agento11y" --version
~~~

Use the Go toolchain required by the pinned source (the pilot CI uses Go 1.27.4). Do not substitute @latest or an unpinned installer for this acceptance.

## 2. Start with local-only settings

In the disposable account, set the following for the launcher:

~~~bash
export PATH="$HOME/.local/bin:$PATH"
export AGENTO11Y_LOCAL=true
export AGENTO11Y_LOCAL_FORWARD=false
export AGENTO11Y_AUTO_UPDATE=false
export AGENTO11Y_GUARDS_ENABLED=false

unset AGENTO11Y_ENDPOINT
unset AGENTO11Y_AUTH_TENANT_ID
unset AGENTO11Y_AUTH_TOKEN
unset AGENTO11Y_OTEL_EXPORTER_OTLP_ENDPOINT
unset AGENTO11Y_OTEL_AUTH_TOKEN
unset OTEL_EXPORTER_OTLP_HEADERS
~~~

Run **agento11y codex** and explicitly choose **Local only** if prompted. Do not choose Grafana Cloud. On first install, review the Codex /hooks page and trust the five agento11y-codex@agento11y hooks only after confirming the plugin source and local-only settings.

Keep the local viewer bound to loopback. Do not expose port 8765 to a LAN, public interface, reverse proxy, or tunnel.

## 3. Run one harmless completed turn

Create an empty temporary directory and start Codex from that directory. Launch it through the pinned agento11y wrapper with Codex's native OS-enforced workspace sandbox and approval prompt:

~~~bash
agento11y codex --sandbox workspace-write --ask-for-approval on-request
~~~

The wrapper forwards these arguments to Codex at the pinned source. Codex documents workspace-write as limiting writes to the active workspace, with network access disabled by default. Do not use --add-dir, --yolo, danger-full-access, or enable sandbox network access. The prompt below is not a security boundary; the OS-enforced sandbox and disposable account are. If the installed Codex CLI does not support these flags, stop and verify its official command reference rather than dropping the sandbox.

Submit only this test request:

> This is a local telemetry smoke test. Work only in the current empty directory. Create a file named smoke.txt containing exactly "agento11y local capture smoke test", read it back, and report whether the contents match. Do not inspect parent directories, access other files, use network tools, or include any credentials or private data.

Allow the turn to complete normally. Do not terminate Codex mid-turn; the plugin exports completed turns. Exit Codex normally after the turn.

## 4. Verify locally, without exporting raw data

Open the local viewer at http://127.0.0.1:8765 and verify:

- Exactly one new completed Codex conversation is present for the smoke test.
- The generation is present and has the expected agent identity.
- At least one tool-call proposal is visible if Codex used a tool.
- A separate tool-execution observation exists only if a tool actually ran; do not infer execution from a proposal.
- Token usage is shown as **missing/unknown** when the source did not report it, not silently converted to a measured zero.
- No Cloud destination or forwarding is configured.

A failed or empty capture is a failed acceptance, not a reason to manufacture fixture records. If Codex did not invoke a tool, repeat only with another harmless file operation in the same disposable workspace.

## 5. Produce a sanitized acceptance receipt

Share only a small text receipt containing:

- Exact agento11y source SHA and binary version.
- OS and Codex CLI version.
- Confirmation that Local only was selected, Cloud/OTLP endpoints were unset, forwarding was false, and Guards were disabled.
- Count of completed conversations, generations, tool-call proposals, and separately observed tool executions.
- Whether source-reported token usage was present, absent, or zero.
- Pass/fail for the local-only and loopback checks.

Do **not** share the local database, JSONL files, transcript, prompts, tool arguments/results, debug log, environment dump, home directory, or authentication files. Do not upload screenshots containing conversation text. Inspect the receipt for secrets before attaching it to ACP #231.

The repository includes a strict allowlist validator. Save the receipt using only the fields below, then run the validator before sharing it:

~~~json
{
  "schema_version": 1,
  "source_commit": "a2ac0a3017c9bcfb2fff4a86672627d77c4eabb7",
  "agent": "codex",
  "agento11y_version": "<exact output of agento11y --version>",
  "agent_version": "codex <version>",
  "os_family": "linux",
  "verified_at": "2026-12-04T03:00:00Z",
  "local_only": true,
  "cloud_forwarding": false,
  "cloud_endpoint_configured": false,
  "cloud_credentials_present": false,
  "otlp_endpoint_configured": false,
  "otlp_credentials_present": false,
  "guards_enabled": false,
  "loopback_only": true,
  "completed_conversations": 1,
  "generations": 1,
  "tool_call_proposals": 1,
  "tool_executions": 1,
  "usage_state": "not_reported",
  "raw_content_shared": false,
  "raw_artifacts_shared": false,
  "operator_attested": true
}
~~~

~~~bash
# Run from the ACP repository root.
python3 experiments/agento11y-pilot/validate_receipt.py /path/to/receipt.json
~~~

The validator rejects unknown fields (including prompts, session IDs, paths and tool content), duplicate JSON keys, oversized input, unpinned source revisions, unsafe forwarding/Guard flags, and missing-versus-zero ambiguity. A PASS validates the receipt shape and operator assertions; it is not cryptographic proof that a real capture occurred.

## Acceptance interpretation

This run can establish that the pinned upstream plugin captured one real, user-authorized Codex turn into a local-only store. It does **not** establish dynamic tenant authentication, shared-backend authorization, durable delivery, cross-tenant isolation, production key custody, authoritative billing, or production readiness. External session and tool identifiers remain external observations; do not synthesize Runtime Run/Attempt/Permit/Receipt identities.

After verification, stop the local daemon and remove the disposable account/home using the operating system's account-management tools. Retain only the sanitized receipt.