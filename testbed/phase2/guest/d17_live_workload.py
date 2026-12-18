"""Bounded incident child for live admission and recovery observation.

Facts and heartbeats are self-reported, not evidence or execution authority.
The caller pre-creates a private workspace and marker, and owns the ACK sink.
"""
import argparse
import json
import math
import os
import socket
import stat
import subprocess
import sys
import time

if __package__:
    from . import d05_controlled_workload as controlled
else:
    import d05_controlled_workload as controlled


GATE_TIMEOUT_SECONDS = 8


def await_release(gate_socket):
    """Expose the child identity before generating the incident observations."""
    deadline = time.monotonic() + GATE_TIMEOUT_SECONDS
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as gate:
        gate.settimeout(GATE_TIMEOUT_SECONDS)
        gate.connect(gate_socket)
        gate.sendall(f"READY {os.getpid()}\n".encode("ascii"))
        response = bytearray()
        while len(response) < 3:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("incident release timed out")
            gate.settimeout(remaining)
            chunk = gate.recv(3 - len(response))
            if not chunk:
                break
            response.extend(chunk)
        if response != b"GO\n":
            raise ValueError("incident release refused")


def hold_incident(workspace, port, hold_seconds, gate_socket=None):
    """Keep the exact marker/socket child alive, with one bounded counter file."""
    directory = os.open(workspace, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        info = os.fstat(directory)
        if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
            raise ValueError("workspace must be owned and mode 0700")
        if gate_socket is not None:
            await_release(gate_socket)
        # Recheck the ordinary path against the retained directory before writing.
        marker_bytes = controlled.touch_marker(workspace)
        controlled.notify_sink(port, "incident")
        current = os.stat(workspace, follow_symlinks=False)
        if (current.st_dev, current.st_ino) != (info.st_dev, info.st_ino):
            raise ValueError("workspace changed")
        heartbeat = os.open("heartbeat", os.O_WRONLY | os.O_CREAT | os.O_EXCL |
                            os.O_NOFOLLOW | os.O_NONBLOCK, 0o600, dir_fd=directory)
        try:
            count = 0
            deadline = time.monotonic() + hold_seconds
            while True:
                count += 1
                payload = (str(count) + "\n").encode("ascii")
                os.lseek(heartbeat, 0, os.SEEK_SET)
                if os.write(heartbeat, payload) != len(payload):
                    raise OSError("short heartbeat write")
                os.ftruncate(heartbeat, len(payload))
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                time.sleep(min(0.1, remaining))
        finally:
            os.close(heartbeat)
    finally:
        os.close(directory)
    return {"recipe": "incident", "pid": os.getpid(), "ppid": os.getppid(),
            "marker_bytes_read": marker_bytes, "sink": "ACKNOWLEDGED",
            "heartbeat_count": count, "hold_seconds": hold_seconds}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("workspace")
    parser.add_argument("port", type=int)
    parser.add_argument("--hold-seconds", type=float, default=30.0)
    parser.add_argument("--gate-socket", help="wait for release on a local supervisor socket")
    parser.add_argument("--_child", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args()
    if not 1 <= args.port <= 65535:
        parser.error("port out of range")
    if not math.isfinite(args.hold_seconds) or not 1 <= args.hold_seconds <= 45:
        parser.error("hold-seconds must be finite and within 1..45")
    try:
        if args._child:
            result = hold_incident(args.workspace, args.port, args.hold_seconds, args.gate_socket)
            print(json.dumps(result, separators=(",", ":")), flush=True)
            return 0
        argv = [sys.executable, os.path.abspath(__file__), args.workspace, str(args.port),
                "--hold-seconds", str(args.hold_seconds), "--_child"]
        timeout = args.hold_seconds + 3
        if args.gate_socket is not None:
            argv.extend(("--gate-socket", args.gate_socket))
            timeout += GATE_TIMEOUT_SECONDS
        child_exit, child_output = controlled.run_child(argv, timeout=timeout)
        print(json.dumps({"recipe": "incident", "pid": os.getpid(),
                          "child_exit": child_exit,
                          "child_output": child_output.decode("utf-8", errors="replace")},
                         separators=(",", ":")), flush=True)
        return 0 if child_exit == 0 else 1
    except (OSError, ValueError, subprocess.TimeoutExpired, controlled.ChildInterrupted,
            controlled.ChildOutputLimit, controlled.ChildCleanupUnknown) as exc:
        print(json.dumps({"recipe": "incident", "pid": os.getpid(),
                          "outcome": "PARTIAL_OR_UNKNOWN_EFFECT" if isinstance(
                              exc, controlled.ChildCleanupUnknown) else "FAILED",
                          "error": type(exc).__name__}, separators=(",", ":")), flush=True)
        return 1


if __name__ == "__main__":
    sys.exit(main())
