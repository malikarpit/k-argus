"""Three bounded local AUTH refusal probes following one approved D17 exchange."""
import hashlib
import os
import re
import socket
import struct
import time

MAX_FRAME = 1_048_576


def probe_refusals(original_proposal, proposal_type, socket_path, deadline):
    """Require EOF without response bytes for two mutations and the exact replay.

    deadline is one absolute time.monotonic deadline for the entire sequence.
    The controller independently joins these observations to AUTH and PEP logs.
    """
    if not isinstance(original_proposal, bytes) or not 0 < len(original_proposal) <= MAX_FRAME:
        raise ValueError("expected one bounded original O4 protobuf frame")
    path = os.fspath(socket_path)
    if not os.path.isabs(path):
        raise ValueError("AUTH refusal probes require an absolute local socket path")
    original = proposal_type.FromString(original_proposal)
    if not original.HasField("target_process") or original.target_process.host_pid == 0:
        raise ValueError("original proposal lacks its exact target PID")
    if not re.fullmatch(r"blake3:[0-9a-f]{64}", original.consequence_certificate_hash):
        raise ValueError("original proposal lacks its canonical consequence hash")

    wrong_target = proposal_type.FromString(original_proposal)
    wrong_target.target_process.host_pid = original.target_process.host_pid % 0xFFFFFFFF + 1
    wrong_hash = proposal_type.FromString(original_proposal)
    digest = original.consequence_certificate_hash
    wrong_hash.consequence_certificate_hash = digest[:-1] + ("0" if digest[-1] != "0" else "1")
    cases = (("wrong_target_pid", wrong_target.SerializeToString()),
             ("wrong_certificate_hash", wrong_hash.SerializeToString()),
             ("original_replay", original_proposal))
    records = []
    for name, payload in cases:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("D17 refusal deadline expired")
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as stream:
            stream.settimeout(remaining)
            stream.connect(path)
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("D17 refusal deadline expired")
            stream.settimeout(remaining)
            stream.sendall(struct.pack(">I", len(payload)) + payload)
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("D17 refusal deadline expired")
            stream.settimeout(remaining)
            if stream.recv(1):
                raise RuntimeError(f"D17 {name} received unexpected response bytes")
        records.append({"case": name, "proposal_sha256": hashlib.sha256(payload).hexdigest(),
                        "outcome": "REJECTED_EOF"})
    return records
