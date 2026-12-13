"""Run the pinned disposable issuer and same-Run recovery on a local host."""
import argparse
import hashlib
import os
import pathlib
import subprocess

from same_issue_recovery import BINARY_ENV, GOAL_ACL_ENV, validate_database_urls

ISSUER_BLOB = "3b1fb44c4335b69a9a6caa9e5a340e01bf46ae61"
BOUNDARY = 'if [[ "$mode" == golden-path ]]; then'
HOST = "https://localhost:8443"
ASSET_ENV = (*BINARY_ENV, GOAL_ACL_ENV, 'ACP_RECOVERY_PYTHON', 'ACP_RECOVERY_GATEWAY',
             'ACP_RECOVERY_LLAMA_SERVER', 'ACP_RECOVERY_WEIGHTS', 'ACP_RECOVERY_TEST_BIN')
TAIL = r'''# Keep the pinned disposable issuer alive throughout the native smoke.
# The issuer's existing EXIT trap removes its own root and container.
log="$root/same-issue.log"
(umask 077; : > "$log")
"$ACP_RECOVERY_PYTHON" experiments/agentgateway-standalone/model_mcp_smoke.py \
  --gateway "$ACP_RECOVERY_GATEWAY" --llama-server "$ACP_RECOVERY_LLAMA_SERVER" \
  --weights "$ACP_RECOVERY_WEIGHTS" --acp-issue-test-bin "$ACP_RECOVERY_TEST_BIN" \
  | tee "$log"
"$ACP_RECOVERY_PYTHON" experiments/agentgateway-standalone/same_issue_recovery.py "$log"
'''


def adapt_issuer(raw):
    blob = hashlib.sha1(b"blob " + str(len(raw)).encode("ascii") + b"\0" + raw).hexdigest()
    if blob != ISSUER_BLOB:
        raise ValueError("unexpected pinned issuer source")
    source = raw.decode("utf-8")
    if source.count(BOUNDARY) != 1 or source.count(HOST) != 2:
        raise ValueError("unexpected issuer source structure")
    return source.split(BOUNDARY)[0].replace(HOST, "https://127.0.0.1:8443") + TAIL


def launch_environment(source_env, assets):
    # Reject rather than silently changing the selected Docker daemon.
    if any(source_env.get(key) for key in ('DOCKER_HOST', 'DOCKER_CONTEXT', 'DOCKER_CONFIG')):
        raise ValueError('require default local Docker context without overrides')
    validate_database_urls(source_env)
    env = {key: source_env[key] for key in ('PATH', 'HOME', 'LANG', 'TMPDIR', 'GITHUB_ACTIONS',
                                           'ACP_DATABASE_URL', 'ACP_RUNTIME_DATABASE_URL')
           if key in source_env}
    for key in ASSET_ENV:
        raw = assets.get(key, '')
        path = pathlib.Path(raw)
        access = os.R_OK if key in ('ACP_RECOVERY_WEIGHTS', GOAL_ACL_ENV) else os.X_OK
        if not path.is_absolute() or not path.is_file() or not os.access(path, access):
            raise ValueError(f'{key} requires an absolute accessible fixture file')
        env[key] = raw
    env['PGTEST_DSN'] = env['ACP_DATABASE_URL']
    return env


def execute(script, env):
    if os.geteuid() == 0:
        raise ValueError('run the disposable acceptance as a non-root operator')
    root = pathlib.Path(__file__).resolve().parents[2]
    context = subprocess.run(
        ['docker', 'context', 'inspect', '--format', '{{.Endpoints.docker.Host}}'],
        env=env, cwd=root, text=True, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, check=True,
    )
    endpoint = context.stdout.strip()
    if not endpoint.startswith('unix:///') or '\n' in endpoint or '\r' in endpoint:
        raise ValueError('require a local Unix Docker context')
    subprocess.run(['bash', '-n', '-s'], input=script, env=env, cwd=root, text=True, check=True)
    # No shell interpolation of operator arguments, no reusable credential file.
    subprocess.run(['bash', '-s'], input=script, env=env, cwd=root, text=True, check=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('issuer_script', type=pathlib.Path,
                        help='exact previously accepted issuer script (pinned Git blob)')
    args = parser.parse_args()
    try:
        script = adapt_issuer(args.issuer_script.read_bytes())
        env = launch_environment(os.environ, os.environ)
        execute(script, env)
    except ValueError as exc:
        raise SystemExit(f'same-Run acceptance preflight rejected: {exc}') from None
    except (OSError, subprocess.CalledProcessError):
        raise SystemExit('same-Run acceptance could not complete; inspect bounded stage diagnostics') from None


if __name__ == '__main__':
    main()
