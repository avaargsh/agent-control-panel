#!/usr/bin/env python3
"""Fixed disposable OCI loopback fixture; never contact external addresses."""
import select
import socket
import subprocess
import sys


class Hold(Exception):
    pass


def positive(listener, port):
    with socket.create_connection(("127.0.0.1", port), timeout=2):
        accepted, _ = listener.accept()
        accepted.close()


def verify(image, container, flags):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen(2)
        listener.settimeout(2)
        port = listener.getsockname()[1]
        positive(listener, port)
        result = subprocess.run(
            ["docker", "run", "--name", container, *flags, "--cpus=0.25",
             "-e", f"CANARY_LOOPBACK_PORT={port}", image, "network"], timeout=20)
        if result.returncode != 0 or select.select([listener], [], [], 0)[0]:
            raise Hold("container probe failed or host listener was reached")
        positive(listener, port)
    print("OCI_HOST_LOOPBACK_LISTENER_PASS", flush=True)


if __name__ == "__main__":
    try:
        if len(sys.argv) < 5 or sys.argv[3] != "--":
            raise Hold("fixed fixture arguments required")
        verify(sys.argv[1], sys.argv[2], sys.argv[4:])
    except (Hold, OSError, subprocess.SubprocessError):
        print("OCI_NETWORK_HOLD: loopback fixture unverified", file=sys.stderr)
        sys.exit(1)
