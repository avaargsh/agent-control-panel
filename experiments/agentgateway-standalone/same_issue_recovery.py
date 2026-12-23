"""Opt-in same-admission model recovery on a preprovisioned disposable host."""
import hashlib
import pathlib
import re
import subprocess
import sys
from urllib.parse import urlsplit

BINARY_ENV = ('ACP_RUNTIME_API_BIN', 'ACP_DISPOSABLE_ISSUE_TEMPORAL_TEST_BIN',
              'ACP_DISPOSABLE_ISSUE_TEMPORAL_CLI', 'ACP_DISPOSABLE_ISSUE_GOAL_API_BIN',
              'ACP_DISPOSABLE_ISSUE_GOAL_CLI_BIN')
GOAL_ACL_ENV = 'ACP_DISPOSABLE_ISSUE_GOAL_ROLE_SQL'
REQUIRED_ENV = (*BINARY_ENV, GOAL_ACL_ENV, 'ACP_DATABASE_URL', 'ACP_RUNTIME_DATABASE_URL',
                'ACP_REAL_IDP_ISSUER', 'ACP_REAL_IDP_CA', 'ACP_REAL_RUNNER_SECRET',
                'ACP_REAL_IDP_SECRET')
UUID = r'[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}'
GOAL_PREFIX = 'ACP_SAME_RUN_INSTALLED_GOAL_PASS:'
GOAL_BINDING = re.compile(
    rf'{GOAL_PREFIX} run_intent_id=({UUID}) run_id=({UUID}) request_digest=sha256:[0-9a-f]{{64}} status=ACCEPTED')


TOOL_PREFIX = 'ACP_SAME_RUN_RUNTIME_MCP_PASS:'
TOOL_BINDING = re.compile(
    rf'{TOOL_PREFIX} run_id=({UUID}) attempt_id=({UUID}) turn_id=({UUID}) issue_digest=(sha256:[0-9a-f]{{64}}) tool_execution_id=((?!00000000-0000-0000-0000-000000000000){UUID})')


def diagnostic_trace_id(run_id):
    """Same domain-separated diagnostic trace as the existing Go probe."""
    if not isinstance(run_id, str) or re.fullmatch(UUID, run_id) is None:
        raise ValueError('invalid recovered Runtime Run identity')
    trace_id = hashlib.sha256(b'acp-gateway-trace-probe/v1\x00' + run_id.encode('ascii')).digest()[:16]
    if not any(trace_id):
        raise ValueError('invalid diagnostic trace identity')
    return trace_id


def verify_gateway_recovery_log(lines):
    """Require the actual recovery and diagnostic MCP markers to bind one Run."""
    model_prefix = 'ACP_SAME_RUN_GATEWAY_RECOVERY_PASS:'
    mcp_prefix = 'ACP_SAME_RUN_GATEWAY_MCP_TRACE_PASS:'
    goal = [(index, line) for index, line in enumerate(lines) if line.lstrip().startswith(GOAL_PREFIX)]
    model = [(index, line) for index, line in enumerate(lines) if line.lstrip().startswith(model_prefix)]
    mcp = [(index, line) for index, line in enumerate(lines) if line.lstrip().startswith(mcp_prefix)]
    tool = [(index, line) for index, line in enumerate(lines) if line.lstrip().startswith(TOOL_PREFIX)]
    if len(goal) != 1 or len(model) != 1 or len(tool) != 1 or len(mcp) != 1 or not goal[0][0] < model[0][0] < tool[0][0] < mcp[0][0]:
        raise ValueError('missing, duplicate or out-of-order same-Run Gateway evidence')
    recovered = re.fullmatch(
        rf'{model_prefix} ({UUID}); one model request; committed output tokens=([1-9]|1[0-9]|2[0-4]); model activity recovered',
        model[0][1])
    correlated = re.fullmatch(
        rf'{mcp_prefix} run_id=({UUID}) trace_id=([0-9a-f]{{32}}) calls=1 scope=synthetic-read-only runtime_dispatch=false',
        mcp[0][1])
    binding = GOAL_BINDING.fullmatch(goal[0][1])
    tool_binding = TOOL_BINDING.fullmatch(tool[0][1])
    if (binding is None or recovered is None or correlated is None or tool_binding is None
            or tool_binding[1] != recovered[1]
            or binding[2] != recovered[1]
            or correlated[1] != recovered[1]
            or correlated[2] != diagnostic_trace_id(recovered[1]).hex()):
        raise ValueError('same-Run Gateway evidence is malformed or mismatched')
    return recovered[1], correlated[2]


def failure_stage(output):
    # Only classify known Go test diagnostics. Never emit child text, source
    # bodies, URLs, credentials or unrecognized error strings.
    prefixes = (
        ('disposable public Issue identity unavailable', 'PUBLIC_ISSUE'),
        ('actual issuer token endpoint unavailable', 'ISSUER_TOKEN'),
        ('actual issuer token creation failed', 'ISSUER_TOKEN'),
        ('real identity admission binding failed', 'ISSUER_IDENTITY'),
        ('GoalSubmit HTTP', 'GOAL_SUBMIT'),
        ('installed Goal', 'INSTALLED_GOAL'),
        ('external Issue Temporal probe failed', 'RUNTIME_RECOVERY'),
    )
    for line in output.splitlines():
        match = re.match(r'^\s*[a-zA-Z0-9_]+_test\.go:[0-9]+: (.*)$', line)
        if match:
            diagnostic = match.group(1)
            cli = re.fullmatch(r'installed Goal CLI failed: (HOLD_DIRECTORY|SUBMIT_TRANSPORT|SUBMIT_HTTP_[45][0-9]{2}|PREPARE|SUBMIT|STATUS|UNKNOWN)', diagnostic)
            if cli:
                return f'INSTALLED_GOAL_CLI_{cli[1]}'
            issue_prefix = ('disposable public Issue identity unavailable: '
                            'GitHub Issue source unavailable: issue ')
            if diagnostic == issue_prefix + 'transport':
                return 'PUBLIC_ISSUE_TRANSPORT'
            issue = re.fullmatch(re.escape(issue_prefix) +
                                 r'(http_status|invalid_media|invalid_body) HTTP ([1-5][0-9]{2})'
                                 r'(?: rate_remaining=[0-9]{1,10})?(?: retry_after_seconds=[0-9]{1,5})?',
                                 diagnostic)
            if issue:
                return f'PUBLIC_ISSUE_{issue.group(1).upper()}_{issue.group(2)}'
            for prefix, stage in prefixes:
                if diagnostic.startswith(prefix):
                    return stage
    return 'UNCLASSIFIED'


def validate_database_urls(source_env):
    for key, name in (('ACP_DATABASE_URL', 'acp72_disposable'),
                      ('ACP_RUNTIME_DATABASE_URL', 'runtime72_disposable')):
        try:
            url = urlsplit(source_env.get(key, ''))
            valid = (url.scheme == 'postgres' and url.hostname == '127.0.0.1' and url.port
                     and url.path == '/' + name and url.query == 'sslmode=disable' and not url.fragment)
        except ValueError:
            valid = False
        if not valid:
            raise ValueError('same-Run stage requires dedicated loopback databases')


def run_same_issue(binary, endpoint, source_env):
    if not binary.is_absolute() or any(not source_env.get(key) for key in REQUIRED_ENV):
        raise ValueError('same-Run stage requires the preprovisioned disposable fixture')
    if any(not pathlib.Path(source_env[key]).is_absolute() for key in (*BINARY_ENV, GOAL_ACL_ENV, 'ACP_REAL_IDP_CA')):
        raise ValueError('same-Run fixture paths must be absolute')
    validate_database_urls(source_env)
    issuer = urlsplit(source_env['ACP_REAL_IDP_ISSUER'])
    if (issuer.scheme != 'https' or issuer.hostname != '127.0.0.1' or not issuer.port
            or issuer.path != '/realms/acp-ci' or issuer.username is not None
            or issuer.query or issuer.fragment):
        raise ValueError('same-Run stage requires the isolated loopback issuer')
    route = urlsplit(endpoint)
    if (route.scheme != 'http' or route.hostname != '127.0.0.1' or not route.port
            or endpoint != f'http://127.0.0.1:{route.port}/v1/chat/completions'):
        raise ValueError('same-Run stage requires the exact loopback Gateway route')
    env = {key: source_env[key] for key in ('PATH', 'HOME', 'TMPDIR', 'LANG', *REQUIRED_ENV)
           if key in source_env}
    env.update(ACP_CROSS_SERVICE='1', ACP_DISPOSABLE_ISSUE_RECOVERY='1', ACP_REAL_IDP='1',
               ACP_DISPOSABLE_ISSUE_MODEL_URL=endpoint,
               ACP_DISPOSABLE_ISSUE_MCP_URL=f'http://127.0.0.1:{route.port}/mcp',
               ACP_DISPOSABLE_ISSUE_MCP_PYTHON=sys.executable,
               ACP_DISPOSABLE_ISSUE_MCP_SCRIPT=str(pathlib.Path(__file__).with_name('issue_mcp_client.py').resolve()))
    result = subprocess.run([str(binary), '-test.v', '-test.run=^TestDisposableIssueGoalLostACK$'],
                            env=env, capture_output=True, text=True, timeout=220)
    if result.returncode != 0:
        raise RuntimeError(f'same-Run fixture failed (exit {result.returncode}; stage={failure_stage(result.stdout)})')
    output = result.stdout
    if not re.search(r'^--- PASS: TestDisposableIssueGoalLostACK \(', output, re.MULTILINE):
        raise RuntimeError('missing executed ACP Issue test PASS')
    acp = re.findall(rf'\bACP_SAME_RUN_MODEL_RECOVERY_PASS: ({UUID})\s*$', output, re.MULTILINE)
    runtime = re.findall(rf'\bEXTERNAL_ISSUE_MODEL_RECOVERY_PASS: same Run ({UUID}); one request and receipt; business state unchanged\s*$', output, re.MULTILINE)
    if len(acp) != 1 or runtime != acp:
        raise RuntimeError('missing or conflicting same-Run identities')
    # An old owner-backed in-process admission PASS is not sufficient.
    installed = re.findall(r'\bACP_SAME_RUN_INSTALLED_GOAL_PASS:[^\n]*', output)
    binding = GOAL_BINDING.fullmatch(installed[0]) if len(installed) == 1 else None
    if binding is None or binding[2] != acp[0]:
        raise RuntimeError('missing or conflicting installed Goal recovery binding')
    tool = re.findall(r'\bACP_SAME_RUN_RUNTIME_MCP_PASS:[^\n]*', output)
    tool_binding = TOOL_BINDING.fullmatch(tool[0]) if len(tool) == 1 else None
    if tool_binding is None or tool_binding[1] != acp[0]:
        raise RuntimeError('missing or conflicting Runtime Issue MCP binding')
    counts = re.findall(r'Replacement Worker reused one durable v20 model receipt \(([1-9][0-9]?) generated tokens\); business Run remains QUEUED\.', output)
    if len(counts) != 1 or not 1 <= int(counts[0]) <= 24:
        raise RuntimeError('missing or invalid committed receipt token count')
    return acp[0], int(counts[0]), binding[0], tool_binding[0]



def run_same_cpu_fixture(binary, endpoint, source_env):
    """Synthetic admitted input, actual local Gateway model; no source/tool authority."""
    keys = ('ACP_DATABASE_URL', 'ACP_RUNTIME_DATABASE_URL', *BINARY_ENV[:3])
    if not binary.is_absolute() or any(not source_env.get(key) for key in keys):
        raise ValueError('same-Run CPU stage requires dedicated fixture binaries/databases')
    if any(not pathlib.Path(source_env[key]).is_absolute() for key in BINARY_ENV[:3]):
        raise ValueError('same-Run CPU fixture paths must be absolute')
    validate_database_urls(source_env)
    route = urlsplit(endpoint)
    if (route.scheme != 'http' or route.hostname != '127.0.0.1' or not route.port
            or endpoint != f'http://127.0.0.1:{route.port}/v1/chat/completions'):
        raise ValueError('same-Run CPU stage requires the exact loopback Gateway route')
    env = {key: source_env[key] for key in ('PATH', 'HOME', 'TMPDIR', 'LANG', *keys)
           if key in source_env}
    env.update(ACP_CROSS_SERVICE='1', ACP_SAME_RUN_CPU_MODEL_FIXTURE='1',
               ACP_DISPOSABLE_ISSUE_MODEL_URL=endpoint)
    name = 'TestCrossServiceSameRunCPUModelRecoveryWithLocalGateway'
    result = subprocess.run([str(binary), '-test.v', '-test.count=1', '-test.run=^'+name+'$'],
                            env=env, capture_output=True, text=True, timeout=220)
    if result.returncode != 0:
        raise RuntimeError(f'same-Run CPU fixture failed (exit {result.returncode}; stage={failure_stage(result.stdout)})')
    output = result.stdout
    if not re.search(r'^--- PASS: '+name+r' \(', output, re.MULTILINE):
        raise RuntimeError('missing executed ACP CPU model test PASS')
    acp = re.findall(rf'\bACP_SAME_RUN_MODEL_RECOVERY_PASS: ({UUID})\s*$', output, re.MULTILINE)
    runtime = re.findall(rf'\bEXTERNAL_ISSUE_MODEL_RECOVERY_PASS: same Run ({UUID}); one request and receipt; business state unchanged\s*$', output, re.MULTILINE)
    counts = re.findall(r'Replacement Worker reused one durable v20 model receipt \(([1-9][0-9]?) generated tokens\); business Run remains QUEUED\.', output)
    if (len(acp) != 1 or runtime != acp or len(counts) != 1 or not 1 <= int(counts[0]) <= 24
            or output.count('ACP_SAME_RUN_RECEIPT_READBACK_PASS:') != 1):
        raise RuntimeError('missing or inconsistent same-Run CPU model receipt')
    if GOAL_PREFIX in output or TOOL_PREFIX in output:
        raise RuntimeError('CPU fixture unexpectedly claims live Goal/tool authority')
    return acp[0], int(counts[0])


def single_model_record(lines, committed_tokens):
    records = [line for line in lines if re.search(r'(?:^|\s)http\.path=/v1/chat/completions(?:\s|$)', line)]
    if len(records) != 1 or not 1 <= committed_tokens <= 24:
        return False
    statuses = re.findall(r'(?:^|\s)http\.status=(\S+)', records[0])
    counts = re.findall(r'(?:^|\s)gen_ai\.usage\.output_tokens=(\S+)', records[0])
    return statuses == ['200'] and counts == [str(committed_tokens)]

if __name__ == '__main__':
    if len(sys.argv) != 2:
        raise SystemExit('usage: same_issue_recovery.py <same-issue-log>')
    try:
        run_id, trace_id = verify_gateway_recovery_log(pathlib.Path(sys.argv[1]).read_text().splitlines())
    except (OSError, ValueError):
        raise SystemExit('same-Run Gateway model/MCP evidence rejected')
    print(f'ACP_SAME_RUN_GATEWAY_MCP_TRACE_LOG_PASS: run_id={run_id} trace_id={trace_id}')
