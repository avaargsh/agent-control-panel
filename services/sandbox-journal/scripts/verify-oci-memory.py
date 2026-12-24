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


def diagnose_events(container, since):
    """Report only bounded exact-container Docker event metadata, never a PASS.

    Event history is finite and can be incomplete. A missing event is not proof
    of a missing kernel OOM, and a present OOM event cannot bypass inspect.
    """
    if not re.fullmatch(r"[0-9]{1,12}", since):
        return "OCI_MEMORY_EVENTS unavailable"
    start = int(since)
    end = int(time.time()) + 1
    if not 0 < start < end <= start + 90:
        return "OCI_MEMORY_EVENTS unavailable"
    try:
        cid = subprocess.check_output(
            ["docker", "inspect", "--format", "{{.Id}}", container],
            stderr=subprocess.DEVNULL, timeout=5).strip()
        if not re.fullmatch(rb"[0-9a-f]{64}", cid):
            return "OCI_MEMORY_EVENTS unavailable"
        raw = subprocess.check_output(
            ["docker", "events", "--since", str(start), "--until", str(end),
             "--filter", "type=container", "--filter", "container=" + cid.decode(),
             "--format", '{{.TimeNano}}|{{.Action}}|{{.Actor.ID}}|{{index .Actor.Attributes "exitCode"}}|{{index .Actor.Attributes "signal"}}'],
            stderr=subprocess.DEVNULL, timeout=5)
    except (OSError, subprocess.SubprocessError):
        return "OCI_MEMORY_EVENTS unavailable"
    if len(raw) > 65536:
        return "OCI_MEMORY_EVENTS unavailable"
    counts = {b"start": 0, b"oom": 0, b"kill": 0, b"die": 0}
    die137 = kill9 = 0
    first_oom = first_die = None
    for line in raw.splitlines():
        match = re.fullmatch(rb"([0-9]{1,20})\|([a-z]{1,32})\|([0-9a-f]{64})\|([0-9]{0,3})\|([0-9]{0,3})", line)
        if not match:
            return "OCI_MEMORY_EVENTS unavailable"
        stamp, action, actor, exit_code, sig = match.groups()
        stamp = int(stamp)
        if actor != cid or not start * 10**9 <= stamp <= end * 10**9:
            return "OCI_MEMORY_EVENTS unavailable"
        if action not in counts:
            continue
        counts[action] += 1
        if action == b"oom" and first_oom is None:
            first_oom = stamp
        if action == b"die":
            die137 += exit_code == b"137"
            if first_die is None:
                first_die = stamp
        if action == b"kill":
            kill9 += sig == b"9"
    order = ("unknown" if first_oom is None or first_die is None
             else "before_or_equal" if first_oom <= first_die else "after")
    return (f"OCI_MEMORY_EVENTS start={counts[b'start']} oom={counts[b'oom']} "
            f"kill={counts[b'kill']} die={counts[b'die']} die137={die137} "
            f"kill9={kill9} oom_order={order} history_may_be_incomplete=1")


def verify(root, container, code, since=None):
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
    if since is not None:
        print(diagnose_events(container, since), file=sys.stderr)
    return False


if __name__ == "__main__":
    sys.exit(0 if verify(Path(sys.argv[1]), sys.argv[2], sys.argv[3], sys.argv[4] if len(sys.argv) == 5 else None) else 1)
