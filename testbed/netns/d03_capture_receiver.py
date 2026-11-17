# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
"""Bounded D03 Linux receive fixture. Preserve each original frame before ACK."""

import argparse
import os
from pathlib import Path
import socket
import stat
import struct
import sys
import time


MAX_FRAME = 65536
MAX_FRAMES = 64
ACK = b"\x00" * 4


def receive_exact(peer, size, deadline):
    data = bytearray()
    while len(data) < size:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("Fixture deadline expired")
        peer.settimeout(min(0.7, remaining))
        piece = peer.recv(size - len(data))
        if not piece:
            if not data:
                return None
            raise ValueError("Truncated frame")
        data.extend(piece)
    return bytes(data)


def capture_frame(peer, output, deadline):
    prefix = receive_exact(peer, 4, deadline)
    if prefix is None:
        return False
    size = int.from_bytes(prefix, "big")
    if not 1 <= size <= MAX_FRAME:
        raise ValueError("Frame length outside fixture bound")
    body = receive_exact(peer, size, deadline)
    if body is None:
        raise ValueError("Missing frame payload")
    output.write(prefix + body)
    output.flush()
    os.fsync(output.fileno())
    return True


def serve(directory, observer_uid):
    if sys.platform != "linux" or os.geteuid() == 0 or observer_uid <= 0:
        raise ValueError("A dedicated unprivileged Linux receiver is required")
    info = directory.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o022:
        raise ValueError("Receiver directory ownership does not match the process")
    os.umask(0o027)
    endpoint = directory / "obs.sock"
    fd = os.open(directory / "capture.bin", os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as output, socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
        listener.bind(str(endpoint))
        endpoint.chmod(0o666)  # Receive still requires a kernel-authenticated caller UID.
        listener.listen(4)
        listener.settimeout(0.4)
        deadline = time.monotonic() + 140
        counter = 0
        while counter < MAX_FRAMES and time.monotonic() < deadline:
            try:
                peer, _ = listener.accept()
            except TimeoutError:
                continue
            with peer:
                _, uid, _ = struct.unpack("3i", peer.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
                if uid != observer_uid:
                    continue
                try:
                    while counter < MAX_FRAMES and capture_frame(peer, output, deadline):
                        counter += 1
                        peer.sendall(ACK)
                except (ValueError, OSError):
                    # A refusal ends only this connection. No ACK for incomplete data.
                    continue
    return counter


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("observer_uid", type=int)
    args = parser.parse_args()
    serve(args.directory, args.observer_uid)


if __name__ == "__main__":
    main()
