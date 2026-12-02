#!/usr/bin/env python3
"""Build the exact Linux/amd64 ACP/Runtime application install preview."""
import argparse
import gzip
import importlib.util
import os
from pathlib import Path
import shutil
import sys
import tarfile
import tempfile

sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location("execution_preview", Path(__file__).with_name("execution-preview.py"))
preview = importlib.util.module_from_spec(spec)
spec.loader.exec_module(preview)
ARCHIVE = "execution-install.tar.gz"


def identity(repo, env):
    if preview.run(["git", "status", "--porcelain", "--untracked-files=all"], env=env, cwd=repo):
        raise RuntimeError("package requires clean source checkouts")
    return (preview.run(["git", "rev-parse", "HEAD"], env=env, cwd=repo),
            preview.run(["git", "rev-parse", "HEAD^{tree}"], env=env, cwd=repo))


def package(runtime, output):
    if output.exists() or output.is_symlink():
        raise RuntimeError("package output must be a new directory")
    # Only package producer-owned outputs, not a development state directory.
    env = {**preview.clean_env(), "CGO_ENABLED": "0", "GOOS": "linux", "GOARCH": "amd64",
           "GOAMD64": "v1", "GOFLAGS": "", "GOENV": "off"}
    acp = identity(preview.ROOT, env)
    runtime_id = identity(runtime, env)
    if runtime_id[0] != preview.RUNTIME_SHA:
        raise RuntimeError("Runtime checkout differs from package pin")
    with tempfile.TemporaryDirectory(prefix="acp-execution-package-", dir=output.parent) as work:
        root = Path(work) / "install"
        root.mkdir()
        preview.build_binaries(runtime, root / "bin", env, True)
        if identity(preview.ROOT, env) != acp or identity(runtime, env) != runtime_id:
            raise RuntimeError("package sources changed during build")
        for name in ("deploy/dev/execution-preview.py", "deploy/dev/goal-db-role.sql",
                     "docs/examples/issue-goal.example.json"):
            dest = root / name
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(preview.ROOT / name, dest)
        shutil.copyfile(preview.ROOT / "deploy/dev/EXECUTION-INSTALL.md", root / "README.md")
        (root / "BUILD-INFO.txt").write_text(preview.install_info(*acp))
        (root / "SHA256SUMS").write_text("".join(
            f"{preview.file_sha256(root / name)}  {name}\n" for name in preview.INSTALL_FILES))
        preview.verify_install(root)
        archive = Path(work) / ARCHIVE
        # Explicit regular-file allowlist; never add the source tree or state.
        with archive.open("wb") as raw, gzip.GzipFile(fileobj=raw, filename="", mode="wb", compresslevel=6, mtime=0) as compressed:
            with tarfile.open(fileobj=compressed, mode="w") as tar:
                for name in preview.INSTALL_ENTRIES:
                    with (root / name).open("rb") as stream:
                        member = tarfile.TarInfo(name)
                        member.mode = 0o755 if name.startswith("bin/") else 0o644
                        member.size = (root / name).stat().st_size
                        tar.addfile(member, stream)
        checksum = Path(work) / (ARCHIVE + ".sha256")
        checksum.write_text(f"{preview.file_sha256(archive)}  {ARCHIVE}\n")
        output.mkdir(mode=0o700)
        try:
            archive.rename(output / ARCHIVE)
            checksum.rename(output / checksum.name)
        except BaseException:
            shutil.rmtree(output)
            raise
    print(f"ACP_EXECUTION_PACKAGE_PASS acp_commit={acp[0]} acp_tree={acp[1]} "
          f"runtime_commit={runtime_id[0]} production=false dispatch=false", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runtime-source", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    os.umask(0o077)
    try:
        package(args.runtime_source.resolve(), args.output.absolute())
    except (OSError, RuntimeError, ValueError) as exc:
        parser.exit(1, f"execution package failed: {exc}\n")


if __name__ == "__main__":
    main()
