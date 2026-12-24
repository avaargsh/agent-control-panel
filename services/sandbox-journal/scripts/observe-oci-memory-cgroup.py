"""Best-effort read-only host cgroup v2 evidence; never an OCI verdict."""
import os
from pathlib import Path
import re
import select
import subprocess
import sys
import time

CGROUP = Path("/sys/fs/cgroup")
PROC = Path("/proc")
KEYS = (b"max", b"oom", b"oom_kill")
LIMIT = 4096
UNAVAILABLE = "OCI_MEMORY_CGROUP unavailable history_may_be_incomplete=1"


def parse_events(raw):
    if len(raw) > LIMIT or not raw.endswith(b"\n"):
        return None
    values = {}
    for line in raw.splitlines():
        match = re.fullmatch(rb"([a-z_]+) ([0-9]{1,19})", line)
        if not match or match[1] in values:
            return None
        values[match[1]] = int(match[2])
    return tuple(values[k] for k in KEYS) if all(k in values for k in KEYS) else None


def read_bounded(path):
    with path.open("rb") as file:
        data = file.read(LIMIT + 1)
    return data if len(data) <= LIMIT else b""


def pid_cgroup(pid, cid, proc=PROC):
    """Accept only the unified, exact container-ID leaf; never a parent."""
    if not re.fullmatch(r"[1-9][0-9]{0,9}", pid) or not re.fullmatch(r"[0-9a-f]{64}", cid):
        return None
    try:
        raw = read_bounded(proc / pid / "cgroup")
    except OSError:
        return None
    match = re.fullmatch(rb"0::/([a-zA-Z0-9_./-]+)\n", raw)
    if not match:
        return None
    parts = match[1].decode("ascii").split("/")
    if any(p in ("", ".", "..") for p in parts):
        return None
    if parts[-1] not in (cid, f"docker-{cid}.scope"):
        return None
    return parts


def read_fd(fd):
    os.lseek(fd, 0, os.SEEK_SET)
    return os.read(fd, LIMIT + 1)


def open_exact_events(pid, cid, cgroup=CGROUP, proc=PROC):
    parts = pid_cgroup(pid, cid, proc)
    if not parts:
        return None
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    directory = events = None
    try:
        directory = os.open(cgroup, flags)
        for part in parts:
            child = os.open(part, flags, dir_fd=directory)
            os.close(directory)
            directory = child
        with os.fdopen(os.open("cgroup.procs", os.O_RDONLY | os.O_NOFOLLOW,
                              dir_fd=directory), "rb") as file:
            members = file.read(LIMIT + 1)
        if len(members) > LIMIT or pid.encode() not in members.split():
            return None
        events = os.open("memory.events.local", os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC,
                         dir_fd=directory)
        # Recheck membership path after opening; thereafter a single FD pins
        # the exact leaf even if the host PID is recycled or the path removed.
        if pid_cgroup(pid, cid, proc) != parts:
            return None
        result = events
        events = None
        return result
    except OSError:
        return None
    finally:
        if directory is not None:
            os.close(directory)
        if events is not None:
            os.close(events)


def find_events(container, deadline):
    while time.monotonic() < deadline:
        try:
            raw = subprocess.check_output(
                ["docker", "inspect", "--format", "{{.Id}}|{{.State.Pid}}", container],
                stderr=subprocess.DEVNULL, timeout=0.5)
            match = re.fullmatch(rb"([0-9a-f]{64})\|([1-9][0-9]{0,9})\n?", raw)
            if match:
                cid, pid = (v.decode("ascii") for v in match.groups())
                fd = open_exact_events(pid, cid)
                if fd is not None:
                    return fd, pid, cid
        except (OSError, subprocess.SubprocessError):
            pass
        time.sleep(0.05)
    return None


def observe(container):
    if not re.fullmatch(r"acp-sandbox-oci-memory-[a-z0-9]{1,40}", container):
        return UNAVAILABLE
    found = find_events(container, time.monotonic() + 8)
    if found is None:
        return UNAVAILABLE
    fd, pid, cid = found
    first = last = None
    samples = 0
    try:
        poller = select.poll()
        poller.register(fd, select.POLLPRI | select.POLLERR)
        deadline = time.monotonic() + 32
        while time.monotonic() < deadline and samples < 2000:
            try:
                value = parse_events(read_fd(fd))
            except OSError:
                break  # exact leaf may already have been removed
            if value is None or (last is not None and any(a < b for a, b in zip(value, last))):
                return UNAVAILABLE
            if first is None:
                first = value
            last = value
            samples += 1
            if pid_cgroup(pid, cid) is None:
                # A final read was attempted on the pinned FD, but the
                # kernel can remove the leaf immediately; never infer absence.
                break
            poller.poll(20)
    except OSError:
        pass
    finally:
        os.close(fd)
    if first is None:
        return UNAVAILABLE
    return (f"OCI_MEMORY_CGROUP samples={samples} first_max={first[0]} last_max={last[0]} "
            f"first_oom={first[1]} last_oom={last[1]} "
            f"first_oom_kill={first[2]} last_oom_kill={last[2]} "
            "history_may_be_incomplete=1")


if __name__ == "__main__":
    # No raw Docker response, PID, path, environment or fixture data is logged.
    print(observe(sys.argv[1]) if len(sys.argv) == 2 else UNAVAILABLE)
