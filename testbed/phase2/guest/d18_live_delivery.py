"""Bounded guest-local delivery checkpoint for genuine normal AUTH requests.

Run as the enrolled AUTH UID in the isolated test guest. Challenges and normal
requests are forwarded byte-for-byte. Negative fixtures alter only presenter
proof, delay delivery, or replay exact bytes. No signing keys are read and no
capability/request bytes are written to disk. Outcomes are actual PEP replies,
not acceptance decisions; independent physical and target witnesses are required.
"""
import argparse
from contextlib import contextmanager, nullcontext
import hashlib
import json
import os
from pathlib import Path
import socket
import stat
import struct
import subprocess
import tempfile
import time

MODES = ("normal", "missing-proof", "bad-proof", "replay", "expired")
MAX_FRAME = 1_048_576


def remaining(deadline):
    value = deadline - time.monotonic()
    if value <= 0:
        raise TimeoutError("D18 delivery deadline expired")
    return value


def receive_frame(stream, deadline):
    def exact(size):
        data = bytearray()
        while len(data) < size:
            stream.settimeout(remaining(deadline))
            chunk = stream.recv(size - len(data))
            if not chunk:
                raise EOFError("truncated D18 frame")
            data.extend(chunk)
        return bytes(data)
    size = int.from_bytes(exact(4), "big")
    if not 0 < size <= MAX_FRAME:
        raise ValueError("invalid D18 frame size")
    return exact(size)


def send_frame(stream, data, deadline):
    if not 0 < len(data) <= MAX_FRAME:
        raise ValueError("invalid D18 frame size")
    stream.settimeout(remaining(deadline))
    stream.sendall(struct.pack(">I", len(data)) + data)


def peer_uid(stream):
    return struct.unpack("3i", stream.getsockopt(
        socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i")))[1]


def exchange(path, payload, deadline):
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as stream:
        stream.settimeout(remaining(deadline))
        stream.connect(str(path))
        send_frame(stream, payload, deadline)
        return receive_frame(stream, deadline)


def load_types(repo):
    from google.protobuf import descriptor_pb2, descriptor_pool, message_factory
    with tempfile.TemporaryDirectory(prefix="kargus-d18-schema-") as temporary:
        path = Path(temporary) / "capability.pb"
        subprocess.run(["protoc", "--proto_path=.", "--include_imports",
                        f"--descriptor_set_out={path}", "proto/kargus/v1/capability.proto"],
                       cwd=repo, check=True, capture_output=True, timeout=5)
        pool = descriptor_pool.DescriptorPool()
        for item in descriptor_pb2.FileDescriptorSet.FromString(path.read_bytes()).file:
            pool.AddSerializedFile(item.SerializeToString())
    return tuple(message_factory.GetMessageClass(pool.FindMessageTypeByName("kargus.v1." + name))
                 for name in ("ContainmentExecutionRequest", "CapabilityToken"))


def execution_bytes(payload, schema, mode):
    if mode not in MODES:
        raise ValueError("unsupported D18 delivery mode")
    request = schema.FromString(payload)
    if (not request.HasField("envelope") or not request.envelope.payload or
            len(request.presenter_public_key) != 32 or len(request.proof_of_possession_sig) != 64 or
            request.execution_time_ns <= 0):
        raise ValueError("checkpoint requires the genuine complete presenter request")
    if mode == "missing-proof":
        request.ClearField("proof_of_possession_sig")
    elif mode == "bad-proof":
        proof = request.proof_of_possession_sig
        request.proof_of_possession_sig = bytes([proof[0] ^ 1]) + proof[1:]
    else:
        return payload
    return request.SerializeToString()


@contextmanager
def gate_session(path, public_target, deadline):
    """Pause at an authenticated root-owned gate; target changes are external."""
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as stream:
        stream.settimeout(remaining(deadline))
        stream.connect(str(path))
        if peer_uid(stream) != 0:
            raise PermissionError("D18 mutation gate must be the root supervisor")
        send_frame(stream, json.dumps(public_target, sort_keys=True).encode(), deadline)
        if receive_frame(stream, deadline) != b"DELIVER":
            raise ValueError("root supervisor did not release delivery")
        yield stream


def root_gate(path, public_target, deadline):
    with gate_session(path, public_target, deadline):
        pass


def serve_pair(listener, pep_path, schema, token_schema, mode, deadline, auth_uid, gate=None):
    if mode not in MODES:
        raise ValueError("unsupported D18 delivery mode")
    result = {"mode": mode, "deliveries": []}
    challenge = None
    for phase in ("challenge", "execution"):
        listener.settimeout(remaining(deadline))
        connection, _ = listener.accept()
        with connection:
            if peer_uid(connection) != auth_uid:
                raise PermissionError("delivery client differs from enrolled AUTH UID")
            payload = receive_frame(connection, deadline)
            if phase == "challenge":
                if payload != b"\x01":
                    raise ValueError("expected the normal AUTH challenge request first")
                challenge = exchange(pep_path, payload, deadline)
                if len(challenge) != 16:
                    raise ValueError("target challenge response is not 16 bytes")
                result["challenge_sha256"] = hashlib.sha256(challenge).hexdigest()
                send_frame(connection, challenge, deadline)
                continue
            transmitted = execution_bytes(payload, schema, mode)
            original = schema.FromString(payload)
            token = token_schema.FromString(original.envelope.payload)
            if token.target_challenge_nonce != challenge or token.target_process.host_pid <= 1:
                raise ValueError("normal request does not bind the forwarded target challenge")
            result.update(request_sha256=hashlib.sha256(payload).hexdigest(),
                          transmitted_sha256=hashlib.sha256(transmitted).hexdigest(),
                          target_pid=token.target_process.host_pid,
                          target_cgroup=token.target_process.cgroup_uuid,
                          target_birth_ns=token.target_process.pidfd_birth_nsec)
            monitor = gate_session(gate, {key: value for key, value in result.items()
                                          if key != "deliveries"}, deadline) if gate is not None else nullcontext()
            with monitor as supervisor:
                if mode == "expired":
                    # The genuine 100 ms lease/DPoP may expire before the two-second
                    # challenge. Record the actual first refusal; isolate no predicate.
                    if remaining(deadline) <= 2.1:
                        raise TimeoutError("insufficient budget for stale delivery fixture")
                    time.sleep(2.1)
                for attempt in range(2 if mode == "replay" else 1):
                    reply = exchange(pep_path, transmitted, deadline)
                    if not 16 <= len(reply) <= 65_536:
                        raise ValueError("PEP execution reply lacks its bounded outcome header")
                    outcome, confirmation, latency = struct.unpack(">iiQ", reply[:16])
                    observed = {"attempt": attempt + 1, "outcome_code": outcome,
                        "confirmation_code": confirmation, "reported_latency_ns": latency,
                        "response_sha256": hashlib.sha256(reply).hexdigest()}
                    result["deliveries"].append(observed)
                    if supervisor is not None:
                        send_frame(supervisor, json.dumps(observed, sort_keys=True).encode(), deadline)
                        if receive_frame(supervisor, deadline) != b"OBSERVED":
                            raise ValueError("root supervisor did not retain post-delivery state")
                    if attempt == 0:
                        # The normal presenter receives the actual PEP reply only
                        # after the independent post-change readback is retained.
                        send_frame(connection, reply, deadline)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("socket_path", type=Path)
    parser.add_argument("pep_socket", type=Path)
    parser.add_argument("source_checkout", type=Path)
    parser.add_argument("mode", choices=MODES)
    parser.add_argument("--gate", type=Path)
    args = parser.parse_args()
    if os.geteuid() == 0 or any(not p.is_absolute() for p in
                              (args.socket_path, args.pep_socket, args.source_checkout)):
        parser.error("run as the enrolled non-root AUTH UID with absolute paths")
    parent = args.socket_path.parent
    info = parent.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
        parser.error("checkpoint socket parent must be an AUTH-owned private directory")
    if parent.resolve() != parent or args.pep_socket == args.socket_path:
        parser.error("checkpoint directory must be real and target socket distinct")
    schema, token = load_types(args.source_checkout)
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
        listener.bind(str(args.socket_path))
        os.chmod(args.socket_path, 0o600)
        identity = args.socket_path.lstat()
        try:
            listener.listen(2)
            result = serve_pair(listener, args.pep_socket, schema, token, args.mode,
                                time.monotonic() + 12, os.geteuid(), args.gate)
            print(json.dumps(result, sort_keys=True), flush=True)
        finally:
            current = args.socket_path.lstat()
            if (current.st_dev, current.st_ino) != (identity.st_dev, identity.st_ino):
                raise RuntimeError("checkpoint socket replaced; refusing cleanup")
            args.socket_path.unlink()


if __name__ == "__main__":
    main()
