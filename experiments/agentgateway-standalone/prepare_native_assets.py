"""Prepare the exact disposable Linux/amd64 model and optional Temporal assets."""
import argparse
import hashlib
import os
import pathlib
import platform
import shutil
import subprocess
import sys

MODEL_ASSETS = (
    ('agentgateway', 'https://github.com/agentgateway/agentgateway/releases/download/v1.7.0/agentgateway-linux-amd64',
     '1b2fc01a2de29ca113bbb6258b5cae7b1eb3c724071c09d687a449132f2f42f8'),
    ('llama.tar.gz', 'https://github.com/ggml-org/llama.cpp/releases/download/b12843/llama-b12843-bin-ubuntu-x64.tar.gz',
     '742c6c06c363a6f58812d3bef9862a98d3c204ee167cc22edfaa9b1b9e9d386f'),
    ('model.gguf', 'https://huggingface.co/unsloth/SmolLM2-135M-Instruct-GGUF/resolve/9e6855bc4be717fca1ef21360a1db4b29d5c559a/SmolLM2-135M-Instruct-Q4_K_M.gguf',
     'ed5fa30c487b282ec156c29062f1222e5c20875a944ac98289dbd242e947f747'),
)
TEMPORAL_ASSET = (
    'temporal.tar.gz', 'https://github.com/temporalio/cli/releases/download/v1.10.0/temporal_cli_1.10.0_linux_amd64.tar.gz',
    '521f461f3d108902763bb71e85cd0fd382dc9357b59604ae03da6ae734d16890',
)
PYTHON_REQUIREMENTS = ('mcp==1.29.0', 'uvicorn==0.52.1', 'httpx==0.28.1', 'opentelemetry-proto==1.39.0')


def fetch(url, path, digest):
    subprocess.run(['curl', '--disable', '--fail', '--silent', '--show-error', '--location',
                    '--retry', '2', '--connect-timeout', '15', '--max-time', '180',
                    '--proto', '=https', '--proto-redir', '=https', '--output', str(path), url],
                   check=True)
    with path.open('rb') as stream:
        actual = hashlib.file_digest(stream, 'sha256').hexdigest()
    if actual != digest:
        raise ValueError(f'asset checksum mismatch: {path.name}')


def prepare(output, *, with_temporal):
    if platform.system() != 'Linux' or platform.machine() != 'x86_64':
        raise ValueError('native assets require Linux/amd64')
    if not output.is_absolute() or output.name in ('', '.', '..'):
        raise ValueError('use an absolute new asset directory')
    # Never consume, overwrite or clean an existing directory. The venv is
    # created at its final path because its scripts embed that path.
    output.mkdir(mode=0o700)
    try:
        downloads = (*MODEL_ASSETS, TEMPORAL_ASSET) if with_temporal else MODEL_ASSETS
        # Verify every selected archive before extracting or executing anything.
        for name, url, digest in downloads:
            fetch(url, output / name, digest)
        (output / 'agentgateway').chmod(0o700)
        llama = output / 'llama'
        llama.mkdir()
        subprocess.run(['tar', '--no-same-owner', '-xzf', str(output / 'llama.tar.gz'),
                        '-C', str(llama)], check=True)
        servers = [p for p in llama.rglob('llama-server') if p.is_file() and not p.is_symlink()]
        if len(servers) != 1 or not os.access(servers[0], os.X_OK):
            raise ValueError('expected exactly one executable llama-server in the verified archive')
        (output / 'llama-server.path').write_text(str(servers[0]) + '\n')
        if with_temporal:
            subprocess.run(['tar', '--no-same-owner', '-xzf', str(output / 'temporal.tar.gz'),
                            '-C', str(output), 'temporal'], check=True)
            temporal = output / 'temporal'
            if not temporal.is_file() or temporal.is_symlink() or not os.access(temporal, os.X_OK):
                raise ValueError('expected executable temporal in the verified archive')
        subprocess.run([sys.executable, '-m', 'venv', str(output / 'venv')], check=True)
        subprocess.run([str(output / 'venv/bin/python'), '-m', 'pip', 'install',
                        '--disable-pip-version-check', *PYTHON_REQUIREMENTS], check=True)
    except BaseException:
        # Only this invocation's exclusively created directory is disposable.
        shutil.rmtree(output)
        raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('output', type=pathlib.Path, help='absolute nonexistent destination directory')
    parser.add_argument('--with-temporal', action='store_true', help='also prepare the same-Run Temporal CLI')
    args = parser.parse_args()
    try:
        prepare(args.output, with_temporal=args.with_temporal)
    except (OSError, ValueError, subprocess.CalledProcessError) as exc:
        raise SystemExit(f'native asset preparation failed: {exc}') from None
    print('ACP_NATIVE_ASSETS_PREPARED: verified public archives; fixture only; no service started')


if __name__ == '__main__':
    main()
