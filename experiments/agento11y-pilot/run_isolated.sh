#!/usr/bin/env bash
# Invoked unprivileged in an isolated Linux network namespace after compilation.
set -euo pipefail
workspace=$1
bin_dir=$2
upstream="$workspace/upstream-agento11y"

# Check the isolation precondition *before* running any upstream executable.
PYTHONPATH="$workspace/experiments/agento11y-pilot" python3 -c 'import check_local; check_local.require_isolated()'
cd "$upstream/plugins/agento11y/internal/local"
"$bin_dir/agento11y-local.test" -test.v -test.count=1 -test.timeout=4m \
  -test.run '^(TestServer_Forwarding_OffByDefault|TestServer_HookEvaluate_FailModes|TestServer_HookEvaluate_RelayIsRedacted|TestServer_Guards_MalformedFileAllows|TestServer_Guards_UncompilableRuleSkippedSiblingsEnforce|TestServer_Guards_ExtraPacksDeny|TestServer_Guards_FilePackDeniesEnvAcrossTools|TestServer_Guards_SecretPackRedacts|TestGenerationSpanSDKToLocalStore|TestServerProjectsToolSpans|TestToolSpansDedupeGloballyAcrossConversationChangesAndRestart)$'
cd "$upstream/plugins/agento11y/internal/entry"
"$bin_dir/agento11y-entry.test" -test.v -test.count=1 -test.timeout=4m \
  -test.run '^TestGuardsMainRunIsReadOnlyAndOffline$'
"$bin_dir/agento11y-entry.test" -test.v -test.count=1 -test.timeout=4m \
  -test.run '^TestGoldenIntegration$/^codex-basic$'
cd "$workspace"
python3 experiments/agento11y-pilot/check_local.py --binary "$bin_dir/agento11y" --upstream "$upstream" "${@:3}"
