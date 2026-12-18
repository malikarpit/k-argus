"""Harmless one-shot workload facts, separate from observations and authority.

The caller owns the workspace and loopback sink. This program never creates or
removes workspace files. Its JSON is self-reported and is not a kernel oracle.
"""
import argparse
import json
import os
import socket
import selectors
import signal
import time
import stat
import subprocess
import sys
import mmap


def touch_marker(workspace):
    """Read at most one byte of the caller's pre-existing regular marker."""
    directory = os.open(workspace, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        marker = os.open("marker", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
        try:
            if not stat.S_ISREG(os.fstat(marker).st_mode):
                raise ValueError("marker must be regular")
            return len(os.read(marker, 1))
        finally:
            os.close(marker)
    finally:
        os.close(directory)


def notify_sink(port, recipe):
    message = json.dumps({"recipe": recipe, "pid": os.getpid(), "ppid": os.getppid()},
                         separators=(",", ":")).encode() + b"\n"
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(2)
        sock.connect(("127.0.0.1", port))
        sock.sendall(message)
        if sock.recv(1) != b"K":
            raise ValueError("sink did not acknowledge")



class ChildInterrupted(Exception):
    pass


class ChildOutputLimit(Exception):
    pass


class ChildCleanupUnknown(Exception):
    pass


def run_child(argv, timeout=5):
    """Run and reap only this direct child; not a descendant cleanup boundary."""
    interrupted = False
    def request_stop(_signum, _frame):
        nonlocal interrupted
        interrupted = True
    previous = {}
    child = None
    try:
        for sig in (signal.SIGINT, signal.SIGTERM):
            previous[sig] = signal.signal(sig, request_stop)
        if interrupted:
            raise ChildInterrupted()
        child = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                 stderr=subprocess.DEVNULL)
        output = bytearray()
        deadline = time.monotonic() + timeout
        with selectors.DefaultSelector() as selector:
            os.set_blocking(child.stdout.fileno(), False)
            selector.register(child.stdout, selectors.EVENT_READ)
            while True:
                if interrupted:
                    raise ChildInterrupted()
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise subprocess.TimeoutExpired(argv, timeout)
                if not selector.select(min(remaining, 0.1)):
                    continue
                try:
                    chunk = os.read(child.stdout.fileno(), 16001 - len(output))
                except BlockingIOError:
                    continue
                if not chunk:
                    break
                output.extend(chunk)
                if len(output) > 16000:
                    raise ChildOutputLimit()
        while child.poll() is None:
            if interrupted:
                raise ChildInterrupted()
            if time.monotonic() >= deadline:
                raise subprocess.TimeoutExpired(argv, timeout)
            time.sleep(0.01)
        return child.returncode, bytes(output)
    finally:
        cleanup_unknown = False
        if child is not None:
            try:
                try:
                    alive = child.poll() is None
                except OSError:
                    cleanup_unknown = True
                    alive = False
                if alive:
                    try:
                        child.kill()
                    except OSError:
                        cleanup_unknown = True
                try:
                    child.wait(timeout=1)
                except (OSError, subprocess.TimeoutExpired):
                    cleanup_unknown = True
            finally:
                try:
                    child.stdout.close()
                except OSError:
                    cleanup_unknown = True
        for sig, handler in previous.items():
            try:
                signal.signal(sig, handler)
            except (OSError, ValueError):
                cleanup_unknown = True
        if cleanup_unknown:
            raise ChildCleanupUnknown()
        if interrupted:
            raise ChildInterrupted()

def exercise_mmaps():
    """Map known bytes without executing them; facts are not detector output."""
    facts = []
    fd = os.open("/usr/bin/true", os.O_RDONLY | os.O_NOFOLLOW)
    try:
        cases = (("file_rx", fd, os.fstat(fd).st_size, mmap.PROT_READ | mmap.PROT_EXEC, mmap.MAP_PRIVATE),
                 ("anon_rx", -1, 4096, mmap.PROT_READ | mmap.PROT_EXEC, mmap.MAP_PRIVATE | mmap.MAP_ANONYMOUS),
                 ("anon_rwx", -1, 4096, mmap.PROT_READ | mmap.PROT_WRITE | mmap.PROT_EXEC, mmap.MAP_PRIVATE | mmap.MAP_ANONYMOUS),
                 ("anon_rw_filtered", -1, 4096, mmap.PROT_READ | mmap.PROT_WRITE, mmap.MAP_PRIVATE | mmap.MAP_ANONYMOUS))
        for name, file_no, length, prot, flags in cases:
            with mmap.mmap(file_no, length, prot=prot, flags=flags):
                facts.append({"case": name, "prot": prot, "flags": flags,
                              "bytes": length, "mapped": True})
    finally:
        os.close(fd)
    return facts


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("recipe", choices=("benign", "incident", "coverage", "_child"))
    parser.add_argument("workspace")
    parser.add_argument("port", type=int)
    args = parser.parse_args()
    if not 1 <= args.port <= 65535:
        parser.error("port out of range")
    try:
        if args.recipe == "incident":
            child_argv = [sys.executable, os.path.abspath(__file__), "_child", args.workspace, str(args.port)]
            child_exit, child_output = run_child(child_argv)
            result = {"recipe": "incident", "pid": os.getpid(), "child_argv": child_argv,
                      "child_exit": child_exit,
                      "child_output": child_output.decode("utf-8", errors="replace")}
            print(json.dumps(result, separators=(",", ":")), flush=True)
            return 0 if child_exit == 0 else 1
        mmap_facts = exercise_mmaps() if args.recipe == "coverage" else None
        marker_bytes_read = touch_marker(args.workspace)
        notify_sink(args.port, args.recipe)
        print(json.dumps({"recipe": args.recipe, "pid": os.getpid(), "ppid": os.getppid(),
                          "marker_bytes_read": marker_bytes_read, "sink": "ACKNOWLEDGED",
                          "mmap_facts": mmap_facts},
                         separators=(",", ":")), flush=True)
        return 0
    except (OSError, ValueError, subprocess.TimeoutExpired, ChildInterrupted, ChildOutputLimit, ChildCleanupUnknown) as exc:
        print(json.dumps({"recipe": args.recipe, "pid": os.getpid(), "outcome": "PARTIAL_OR_UNKNOWN_EFFECT" if isinstance(exc, ChildCleanupUnknown) else "FAILED",
                          "error": type(exc).__name__}, separators=(",", ":")), flush=True)
        return 1


if __name__ == "__main__":
    sys.exit(main())
