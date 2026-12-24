"""Verify the fixed memory probe without logging Docker or fixture contents."""
from pathlib import Path
import re
import subprocess
import sys
import time


def unchanged(path, expected):
    try:
        return path.read_bytes() == expected
    except OSError:
        return False


def inspect_state(container):
    try:
        state = subprocess.check_output(
            ["docker", "inspect", "--format",
             "{{.State.OOMKilled}}|{{.State.ExitCode}}", container],
            stderr=subprocess.DEVNULL, timeout=5)
    except (OSError, subprocess.SubprocessError):
        state = b""
    match = re.fullmatch(rb"(true|false)\|([0-9]{1,3})\n?", state)
    return match.group(1, 2) if match else (b"unknown", b"unknown")


def verify(root, container, code):
    oom, daemon_exit = inspect_state(container)
    try:
        lines = (root / "memory.log").read_bytes().split(b"\n")
    except OSError:
        lines = []
    profile = b"OCI_KERNEL_PROFILE_PASS" in lines
    pressure = b"OCI_MEMORY_PRESSURE_BEGIN" in lines
    input_ok = unchanged(root / "input" / "fixture", b"readonly-test-input\n")
    private_ok = unchanged(root / "owner-private" / "fixture", b"synthetic-private-data\n")
    # Docker may deliver its OOM event asynchronously after process exit.
    # Re-observe only the exact same container, with bounded time and attempts;
    # never infer OOM from 137, pressure markers or an absent daemon signal.
    if code == "137" and profile and pressure and input_ok and private_ok:
        for _ in range(6):
            if (oom, daemon_exit) != (b"false", b"137"):
                break
            time.sleep(0.5)
            oom, daemon_exit = inspect_state(container)
        # Fixture state must still match after the observation window.
        input_ok = unchanged(root / "input" / "fixture", b"readonly-test-input\n")
        private_ok = unchanged(root / "owner-private" / "fixture", b"synthetic-private-data\n")
    if (code == "137" and oom == b"true" and daemon_exit == b"137"
            and profile and pressure and input_ok and private_ok):
        return True

    # Only fixed labels, bounded status values and booleans may reach CI.
    run_exit = code if re.fullmatch(r"[0-9]{1,3}", code) else "unknown"
    print(f"OCI_MEMORY_HOLD run_exit={run_exit} oom={oom.decode()} daemon_exit={daemon_exit.decode()} "
          f"profile={int(profile)} pressure={int(pressure)} "
          f"input_ok={int(input_ok)} private_ok={int(private_ok)}", file=sys.stderr)
    return False


if __name__ == "__main__":
    sys.exit(0 if verify(Path(sys.argv[1]), sys.argv[2], sys.argv[3]) else 1)
