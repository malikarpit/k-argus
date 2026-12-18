#!/usr/bin/env python3
"""Exercise signed local-v1 evidence through the real Linux assessor daemon.

Every payload is synthetic and signed in memory with an ephemeral test key.
This verifies the daemon's protobuf/DSSE/IPC/replay/custody boundary; it does
not claim that any event came from a kernel hook or a real workload process.
The T1 pair-result check verifies the running assessor's read-only output only.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import pwd
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time
import uuid
from typing import Optional

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT))
from testbed.phase2.guest import d06_reconcile  # noqa: E402


MAX_FRAME = 64 * 1024
PAYLOAD_TYPE = d06_reconcile.PAYLOAD_TYPE
ORIGIN_WRAPPER_TYPE = "application/vnd.kargus.observation.v2+proto"
RECEIPT_PREFIX = "[D06_RECEIPT] "
LOCAL_T1_SUPPORT_WINDOW_NS = 5_000_000_000


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _boot_id() -> str:
    value = Path("/proc/sys/kernel/random/boot_id").read_text().strip().lower()
    if len(value) != 36:
        raise RuntimeError("Linux boot UUID is unavailable")
    return value


def _process_birth_ns(pid: int) -> int:
    raw = Path(f"/proc/{pid}/stat").read_text()
    tail = raw[raw.rfind(")") + 2 :].split()
    start_ticks = int(tail[19])  # proc stat field 22
    return start_ticks * 1_000_000_000 // os.sysconf("SC_CLK_TCK")


def _cgroup_id() -> int:
    cgroup_path: Optional[str] = None
    for line in Path("/proc/self/cgroup").read_text().splitlines():
        hierarchy, controllers, path = line.split(":", 2)
        if hierarchy == "0" and controllers == "":
            cgroup_path = path.lstrip("/")
            break
    if cgroup_path is None:
        raise RuntimeError("unified cgroup path is unavailable")
    target = Path("/sys/fs/cgroup") / cgroup_path
    value = target.stat().st_ino
    if value <= 0:
        raise RuntimeError("current cgroup identity is invalid")
    return value


def _boottime_ns() -> int:
    return time.clock_gettime_ns(time.CLOCK_BOOTTIME)


def _key_id(public_key: bytes) -> str:
    return d06_reconcile.blake3(public_key)[:16].hex()


def _signed_frame(private_key: ed25519.Ed25519PrivateKey, key_id: str,
                  event, payload_type: str = PAYLOAD_TYPE,
                  payload_override: Optional[bytes] = None) -> bytes:
    payload = event.SerializeToString(deterministic=True) if payload_override is None else payload_override
    pae = d06_reconcile.dsse_pae(payload_type.encode("utf-8"), payload)
    signature = private_key.sign(pae)
    private_key.public_key().verify(signature, pae)
    return d06_reconcile.encode_evidence_envelope(payload_type, payload, key_id, signature)


def _normalized_local_observation(event) -> bytes:
    normalized = type(event)()
    normalized.CopyFrom(event)
    normalized.event_id = ""
    normalized.kernel_sequence = 0
    normalized.ClearField("temporal")
    return normalized.SerializeToString(deterministic=True)


def _origin_wrapped_local_v1_payload(event) -> bytes:
    observation = event.SerializeToString(deterministic=True)
    process_time = event.temporal.process_time_ns
    validity_time = event.temporal.validity_time_ns
    sample_utc = 1_700_000_000_000_000_000
    remaining = validity_time - process_time
    timing = (
        d06_reconcile._field(1, event.exec.anchor.host_boot_uuid.encode("ascii")) +
        d06_reconcile._varint(2 << 3) + d06_reconcile._varint(2) +
        d06_reconcile._varint(3 << 3) + d06_reconcile._varint(process_time) +
        d06_reconcile._varint(4 << 3) + d06_reconcile._varint(sample_utc) +
        d06_reconcile._varint(5 << 3) + d06_reconcile._varint(1) +
        d06_reconcile._varint(6 << 3) + d06_reconcile._varint(0) +
        d06_reconcile._varint(7 << 3) + d06_reconcile._varint(sample_utc + remaining) +
        d06_reconcile._varint(8 << 3) + d06_reconcile._varint(1))
    return (
        d06_reconcile._varint(1 << 3) + d06_reconcile._varint(2) +
        d06_reconcile._varint(2 << 3) + d06_reconcile._varint(1) +
        d06_reconcile._field(3, observation) + d06_reconcile._field(4, timing))


def _t1_pair_records(log_text: str) -> list[dict[str, str]]:
    prefix = "[T1_LOCAL_V1_PAIR_RESULT] "
    records = []
    for line in log_text.splitlines():
        if not line.startswith(prefix):
            continue
        fields = {}
        for item in line[len(prefix):].split():
            key, separator, value = item.partition("=")
            if not separator:
                raise AssertionError("malformed T1 local-v1 pair result field")
            if key in fields:
                raise AssertionError(f"duplicate T1 local-v1 pair result field: {key}")
            fields[key] = value
        records.append(fields)
    return records


def _recv_exact(sock: socket.socket, size: int) -> Optional[bytes]:
    result = bytearray()
    while len(result) < size:
        try:
            chunk = sock.recv(size - len(result))
        except (ConnectionResetError, BrokenPipeError):
            return None
        if not chunk:
            return None
        result.extend(chunk)
    return bytes(result)


class LocalV1DaemonRegression:
    MAX_ATTEMPTS = 100

    def __init__(self, binary: Path, evidence_dir: Optional[Path] = None):
        self.binary = binary.resolve()
        if not self.binary.is_file() or not os.access(self.binary, os.X_OK):
            raise RuntimeError("assessor binary must be an executable file")
        self.uid = os.getuid()
        self.daemon_uid, self.daemon_gid = self._daemon_identity()
        if evidence_dir is None:
            self.temp = Path(tempfile.mkdtemp(prefix="kargus-local-v1-"))
        else:
            self.temp = evidence_dir.expanduser().absolute()
            self.temp.mkdir(mode=0o700, parents=False, exist_ok=False)
        os.chmod(self.temp, 0o700)
        if os.geteuid() == 0:
            os.chown(self.temp, self.daemon_uid, self.daemon_gid)
        self.socket_path = self.temp / "observation.sock"
        self.replay_path = self.temp / "observation.sock.replay"
        self.archive_path = self.temp / "observation.sock.evidence.v1"
        self.event_ids_path = Path(str(self.archive_path) + ".event-ids")
        self.sequences_path = Path(str(self.archive_path) + ".sequences")
        self.log_path: Optional[Path] = None
        self.log_number = 0
        self.public_path = self.temp / "observation.pub"
        self.observation_key = ed25519.Ed25519PrivateKey.generate()
        self.observation_public = self.observation_key.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        self.observation_key_id = _key_id(self.observation_public)
        self.public_path.write_bytes(self.observation_public)
        self.public_path.chmod(0o600)
        self.authority_key = ed25519.Ed25519PrivateKey.generate()
        self.authority_public = self.authority_key.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        self.authority_key_id = _key_id(self.authority_public)
        (self.temp / "authority.pub").write_bytes(self.authority_public)
        (self.temp / "authority.pub").chmod(0o600)
        (self.temp / "observation.pub").write_bytes(self.observation_public)
        (self.temp / "observation.pub").chmod(0o600)
        self.attempt_count = 0
        self.attempts_path = self.temp / "attempts.jsonl"
        self.result_path = self.temp / "result.json"
        self.messages = d06_reconcile.load_messages(ROOT)
        self.accepted_frames: list[bytes] = []
        self.accepted_event_ids: list[str] = []
        self.next_sequence = 1
        self.process: Optional[subprocess.Popen] = None
        self.log_file = None
        self._clean_environment = dict(os.environ)
        for name in ("KARGUS_PROPOSAL_SOCKET", "KARGUS_PEP_SOCKET",
                     "KARGUS_PEER_SOCKET", "KARGUS_DESIRED_STATE_FILE"):
            self._clean_environment.pop(name, None)

    @staticmethod
    def _daemon_identity() -> tuple[int, int]:
        if os.geteuid() != 0:
            return os.geteuid(), os.getegid()
        for name in ("_kargus-assess", "nobody"):
            try:
                user = pwd.getpwnam(name)
                return user.pw_uid, user.pw_gid
            except KeyError:
                pass
        return 65534, 65534

    def _start(self, allowed_uid: int, *, extra_args: tuple[str, ...] = ()) -> None:
        self.log_number += 1
        self.log_path = self.temp / f"daemon-{self.log_number}.log"
        self.log_file = self.log_path.open("ab", buffering=0)
        args = [str(self.binary), "--daemon", "--ipc-socket", str(self.socket_path),
                "--allowed-peer-uid", str(allowed_uid), "--evidence-key-file",
                str(self.public_path), "--local-ipc-version", "1",
                "--local-v1-t1-pair-trace", "--local-v1-t1-pair-hypothesis", "MALICIOUS"]
        args.extend(extra_args)
        self.process = subprocess.Popen(args, stdin=subprocess.DEVNULL,
                                        stdout=self.log_file, stderr=subprocess.STDOUT,
                                        env=self._clean_environment, close_fds=True)
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            if self.process.poll() is not None:
                raise RuntimeError("assessor exited during startup: " + self._log_text())
            if (self.socket_path.exists() and self.replay_path.exists()
                    and self.archive_path.is_dir()):
                status_lines = Path(f"/proc/{self.process.pid}/status").read_text().splitlines()
                witness = {line.split(':', 1)[0]: line.split(':', 1)[1].strip()
                           for line in status_lines
                           if line.split(':', 1)[0] in ('Uid', 'Gid', 'CapEff', 'CapPrm')}
                witness.update(pid=self.process.pid, allowed_client_uid=allowed_uid,
                               binary_sha256=hashlib.sha256(self.binary.read_bytes()).hexdigest(),
                               boot_id=_boot_id(), boottime_ns=_boottime_ns())
                if int(witness['CapEff'], 16) != 0 or int(witness['Uid'].split()[1]) == 0:
                    raise AssertionError("assessment test process retained privilege")
                (self.temp / f"daemon-{self.log_number}-witness.json").write_text(
                    json.dumps(witness, indent=2) + "\n")
                return
            time.sleep(0.02)
        raise RuntimeError("assessor did not create its local-v1 socket and journals")

    def _stop(self) -> str:
        if self.process is None:
            return self._log_text()
        if self.process.poll() is None:
            self.process.send_signal(signal.SIGTERM)
            try:
                self.process.wait(timeout=8)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait(timeout=2)
                raise RuntimeError("assessor did not stop after SIGTERM")
        code = self.process.returncode
        self.process = None
        if self.log_file is not None:
            self.log_file.close()
            self.log_file = None
        if code != 0:
            raise RuntimeError(f"assessor exited with status {code}: {self._log_text()}")
        return self._log_text()

    def _log_text(self) -> str:
        if self.log_path is None:
            return ""
        try:
            return self.log_path.read_text(errors="replace")
        except OSError:
            return ""

    def _custody_snapshot(self) -> tuple[tuple[str, str], ...]:
        if not self.archive_path.is_dir():
            raise AssertionError("v1 custody archive directory is missing")
        return tuple(
            (path.relative_to(self.archive_path).as_posix(),
             hashlib.sha256(path.read_bytes()).hexdigest())
            for path in sorted(self.archive_path.rglob("*"))
            if path.is_file()
        )

    def _capture_historical_custody(self, label: str) -> dict[str, bytes]:
        snapshot: dict[str, bytes] = {}
        retained = self.temp / f"historical-custody-{label}"
        retained.mkdir(mode=0o700)
        for path in sorted(self.archive_path.rglob("*.archive")):
            if not path.is_file():
                continue
            relative = path.relative_to(self.archive_path).as_posix()
            contents = path.read_bytes()
            snapshot[relative] = contents
            target = retained / relative
            target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            target.write_bytes(contents)
        manifest = {
            relative: hashlib.sha256(contents).hexdigest()
            for relative, contents in snapshot.items()
        }
        (retained / "sha256.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n")
        return snapshot

    def _assert_historical_custody_preserved(self, snapshot: dict[str, bytes]) -> None:
        current = {
            path.relative_to(self.archive_path).as_posix(): path.read_bytes()
            for path in self.archive_path.rglob("*.archive") if path.is_file()
        }
        for relative, contents in snapshot.items():
            retained = current.get(relative)
            # The two 160-byte archive superblocks advance on append. Compare
            # the existing committed record region, whose bytes may not change.
            if (retained is None or len(contents) < 320 or len(retained) < len(contents)
                    or retained[320:len(contents)] != contents[320:]):
                raise AssertionError(f"historical custody bytes changed or disappeared: {relative}")

    def _snapshot(self) -> tuple[str, tuple[tuple[str, str], ...], tuple[tuple[str, str], ...]]:
        if not all(path.is_file() for path in (self.replay_path, self.event_ids_path, self.sequences_path)):
            raise AssertionError("one or more persistent replay maps disappeared")
        return (hashlib.sha256(self.replay_path.read_bytes()).hexdigest(),
                self._custody_snapshot(),
                tuple((path.name, hashlib.sha256(path.read_bytes()).hexdigest())
                      for path in (self.event_ids_path, self.sequences_path)
                      if path.is_file()))

    def _event(self, event_id: str, sequence: Optional[int] = None,
               *, binary_path: str = "/usr/bin/true", bad_order: bool = False,
               old_boot: bool = False, validity_lifetime_ns: int = 15_000_000_000):
        if sequence is None:
            sequence = self.next_sequence
            self.next_sequence += 1
        now = _boottime_ns()
        event = self.messages["kargus.v1.ObservationEvent"]()
        event.event_id = event_id
        event.syscall_type = 1
        event.kernel_sequence = sequence
        temporal = event.temporal
        temporal.event_time_ns = max(1, now - 2_000_000)
        temporal.observe_time_ns = max(1, now - 1_500_000)
        temporal.receive_time_ns = max(1, now - 1_000_000)
        temporal.process_time_ns = max(1, now - 500_000)
        temporal.validity_time_ns = now + validity_lifetime_ns
        temporal.clock_dispersion_ns = 1
        if bad_order:
            temporal.receive_time_ns = temporal.observe_time_ns - 1
        anchor = event.exec.anchor
        anchor.host_boot_uuid = str(uuid.uuid4()) if old_boot else _boot_id()
        anchor.cgroup_uuid = str(_cgroup_id())
        anchor.pidfd_birth_nsec = _process_birth_ns(os.getpid())
        anchor.host_pid = os.getpid()
        anchor.mnt_ns_id = os.stat("/proc/self/ns/mnt").st_ino
        event.exec.binary_path = binary_path
        event.exec.argv.append(binary_path)
        event.exec.uid = os.getuid()
        event.exec.gid = os.getgid()
        return event

    def _exchange(self, frame: bytes, *, ack: Optional[bytes] = b"\x00\x00\x00\x00",
                  declared_length: Optional[int] = None,
                  truncate_to: Optional[int] = None) -> Optional[bytes]:
        client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        client.settimeout(3)
        if self.attempt_count >= self.MAX_ATTEMPTS:
            raise AssertionError(f"attempt evidence bound {self.MAX_ATTEMPTS} exceeded")
        self.attempt_count += 1
        attempt_number = self.attempt_count
        length = len(frame) if declared_length is None else declared_length
        wire = struct.pack(">I", length) + frame[:truncate_to]
        wire_path = self.temp / f"attempt-{attempt_number:03d}.wire"
        wire_path.write_bytes(wire)
        expected_ack = None if ack is None else ack.hex()
        observed_ack = None
        state_before = self._snapshot()
        try:
            client.connect(str(self.socket_path))
            client.sendall(wire)
            if truncate_to is not None:
                client.shutdown(socket.SHUT_WR)
            response = _recv_exact(client, 4)
        except (BrokenPipeError, ConnectionResetError, ConnectionRefusedError, socket.timeout):
            response = None
        finally:
            client.close()
        observed_ack = None if response is None else response.hex()
        attempt = {
            "attempt": attempt_number,
            "boottime_ns": _boottime_ns(),
            "expected_ack_hex": expected_ack,
            "observed_ack_hex": observed_ack,
            "envelope_sha256": hashlib.sha256(frame).hexdigest(),
            "wire_sha256": hashlib.sha256(wire).hexdigest(),
            "wire_file": wire_path.name,
            "daemon_log": self.log_path.name,
            "state_before": state_before,
            "state_after": self._snapshot(),
        }
        with self.attempts_path.open("a", encoding="utf-8") as stream:
            stream.write(json.dumps(attempt, sort_keys=True) + "\n")
            stream.flush()
        if ack is not None and response != ack:
            raise AssertionError(f"v1 receipt {response!r} did not match {ack!r}")
        if ack is None and response is not None:
            raise AssertionError(f"expected connection close without receipt, got {response!r}")
        return response

    def _accept(self, event_id: str, *, event=None, key=None, key_id=None,
                frame: Optional[bytes] = None) -> bytes:
        event = event if event is not None else self._event(event_id)
        signer = self.observation_key if key is None else key
        signer_id = self.observation_key_id if key_id is None else key_id
        frame = frame if frame is not None else _signed_frame(signer, signer_id, event)
        self._exchange(frame)
        self.accepted_frames.append(frame)
        self.accepted_event_ids.append(event_id)
        return frame

    def _reject_unchanged(self, frame: bytes, *, no_receipt: bool = False,
                          declared_length: Optional[int] = None,
                          truncate_to: Optional[int] = None) -> None:
        before = self._snapshot()
        self._exchange(frame, ack=None if no_receipt else b"\x00\x00\x00\x01",
                       declared_length=declared_length, truncate_to=truncate_to)
        if self._snapshot() != before:
            raise AssertionError("rejected v1 frame changed replay or evidence custody state")

    def _positive_after_negative(self, label: str) -> None:
        event_id = f"synthetic-{label}-{os.urandom(5).hex()}"
        self._accept(event_id)

    def write_result(self, status: str, error: Optional[str] = None) -> None:
        result = {
            "schema": "kargus.local-v1-daemon-regression.v1",
            "status": status,
            "binary": str(self.binary),
            "binary_sha256": _sha256_file(self.binary),
            "assessor_source_sha256": _sha256_file(
                ROOT / "services/kargus-assess/src/main.cpp"),
            "test_source_sha256": _sha256_file(Path(__file__).resolve()),
            "local_protocol_helper_sha256": _sha256_file(
                ROOT / "testbed/phase2/guest/d06_reconcile.py"),
            "d2_031_pair_payload_type": PAYLOAD_TYPE,
            "d2_031_declared_support_window_ns": LOCAL_T1_SUPPORT_WINDOW_NS,
            "host_platform": sys.platform,
            "attempt_count": self.attempt_count,
            "accepted_synthetic_event_ids": self.accepted_event_ids,
            "error": error,
            "evidence_dir": str(self.temp),
        }
        self.result_path.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")

    def run(self) -> None:
        if not sys.platform.startswith("linux"):
            raise RuntimeError("local-v1 daemon qualification requires Linux")
        self._start((self.uid + 1) & 0xFFFFFFFF)
        before_wrong_uid = self._snapshot()
        self._exchange(b"synthetic-unauthorized-client", ack=None)
        if self._snapshot() != before_wrong_uid:
            raise AssertionError("wrong-UID client changed replay or custody state")
        self._stop()

        self._start(self.uid)
        self._assert_signature_helpers()

        # Valid synthetic control: the event is signed and admitted by the real
        # daemon, but it is deliberately not claimed as a kernel observation.
        first_id = f"synthetic-valid-{os.urandom(6).hex()}"
        first_event = self._event(first_id)
        first_frame = self._accept(first_id, event=first_event)

        # Demonstrate fixed-ID replay even after the original signed evidence
        # has expired, including a later re-signing with a fresh validity lease.
        expiring_id = f"synthetic-expiring-{os.urandom(6).hex()}"
        expiring_event = self._event(expiring_id, validity_lifetime_ns=100_000_000)
        expiring_frame = self._accept(expiring_id, event=expiring_event)
        time.sleep(0.15)
        self._reject_unchanged(expiring_frame)
        self._positive_after_negative("expired-replay")
        resigned_expired = self._event(expiring_id, validity_lifetime_ns=15_000_000_000)
        resigned_expired.kernel_sequence = self.next_sequence
        self.next_sequence += 1
        self._reject_unchanged(_signed_frame(self.observation_key,
                                             self.observation_key_id, resigned_expired))
        self._positive_after_negative("expired-event-id")

        self._reject_unchanged(b"", no_receipt=True)
        self._positive_after_negative("empty")

        self._reject_unchanged(b"\xff")
        self._positive_after_negative("malformed")

        self._reject_unchanged(b"\x00" * (MAX_FRAME + 1), no_receipt=True,
                               declared_length=MAX_FRAME + 1)
        self._positive_after_negative("oversized")

        self._reject_unchanged(b"\x08\x01", no_receipt=True,
                               declared_length=32, truncate_to=2)
        self._positive_after_negative("truncated")

        good = self._event(f"synthetic-tamper-{os.urandom(5).hex()}")
        payload = good.SerializeToString(deterministic=True)
        valid = _signed_frame(self.observation_key, self.observation_key_id, good)
        self._reject_unchanged(valid[:-1] + bytes([valid[-1] ^ 1]))
        self._positive_after_negative("signature")
        altered = bytearray(payload)
        altered[-1] ^= 1
        invalid_payload_frame = d06_reconcile.encode_evidence_envelope(
            PAYLOAD_TYPE, bytes(altered), self.observation_key_id,
            self.observation_key.sign(d06_reconcile.dsse_pae(PAYLOAD_TYPE.encode(), payload)))
        self._reject_unchanged(invalid_payload_frame)
        self._positive_after_negative("payload")

        unsupported = self._event(f"synthetic-version-{os.urandom(5).hex()}")
        self._reject_unchanged(_signed_frame(self.observation_key, self.observation_key_id,
                                             unsupported, "application/vnd.kargus.unsupported.v99"))
        self._positive_after_negative("version")

        authority_event = self._event(f"synthetic-untrusted-{os.urandom(5).hex()}")
        self._reject_unchanged(_signed_frame(self.authority_key, self.authority_key_id, authority_event))
        self._positive_after_negative("untrusted-key")

        invalid_time = self._event(f"synthetic-time-{os.urandom(5).hex()}", bad_order=True)
        self._reject_unchanged(_signed_frame(self.observation_key, self.observation_key_id, invalid_time))
        self._positive_after_negative("time")

        old_boot = self._event(f"synthetic-old-boot-{os.urandom(5).hex()}", old_boot=True)
        self._reject_unchanged(_signed_frame(self.observation_key, self.observation_key_id, old_boot))
        self._positive_after_negative("old-boot")

        self._reject_unchanged(first_frame)
        self._positive_after_negative("replay")

        # A reused event ID under a fresh signed sequence and a reused sequence
        # under a changed ID must not become fresh evidence or mutate custody.
        reused_id = self._event(first_id)
        reused_id.kernel_sequence = self.next_sequence
        self.next_sequence += 1
        reused_id.temporal.process_time_ns = _boottime_ns()
        reused_id.temporal.validity_time_ns = reused_id.temporal.process_time_ns + 15_000_000_000
        self._reject_unchanged(_signed_frame(self.observation_key, self.observation_key_id, reused_id))
        self._positive_after_negative("event-id-equivocation")

        accepted_for_sequence = self._event(f"synthetic-sequence-{os.urandom(5).hex()}")
        self._accept(accepted_for_sequence.event_id, event=accepted_for_sequence)
        reused_sequence = self._event(f"synthetic-sequence-conflict-{os.urandom(5).hex()}",
                                      sequence=accepted_for_sequence.kernel_sequence,
                                      binary_path="/usr/bin/false")
        self._reject_unchanged(_signed_frame(self.observation_key, self.observation_key_id, reused_sequence))
        self._positive_after_negative("sequence-equivocation")

        # Producer sequence and event IDs span processes. Use an independently
        # observed owned child anchor so changing PID/birth cannot evade them.
        child = subprocess.Popen(["/usr/bin/sleep", "20"], stdin=subprocess.DEVNULL)
        try:
            for label, event_id, sequence in (
                    ("cross-process-sequence", f"synthetic-other-process-{os.urandom(5).hex()}",
                     first_event.kernel_sequence),
                    ("cross-process-event-id", first_id, self.next_sequence + 1000)):
                conflicting = self._event(event_id, sequence=sequence, binary_path="/usr/bin/sleep")
                conflicting.exec.anchor.host_pid = child.pid
                conflicting.exec.anchor.pidfd_birth_nsec = _process_birth_ns(child.pid)
                timestamp = _boottime_ns()
                for field in ("event_time_ns", "observe_time_ns", "receive_time_ns", "process_time_ns"):
                    setattr(conflicting.temporal, field, timestamp)
                conflicting.temporal.validity_time_ns = timestamp + 15_000_000_000
                self._reject_unchanged(_signed_frame(self.observation_key, self.observation_key_id, conflicting))
                self._positive_after_negative(label)
        finally:
            child.terminate()
            child.wait(timeout=2)

        # A process restart must preserve both exact accepted bytes and replay
        # refusals, while allowing an unrelated fresh synthetic control.
        epoch_one_sequence = self.next_sequence
        epoch_one_id = (f"ev1-{self.observation_key_id}-1-ev-"
                        f"{epoch_one_sequence}-{os.getpid()}")
        epoch_one_event = self._event(epoch_one_id, sequence=epoch_one_sequence)
        self._accept(epoch_one_id, event=epoch_one_event)
        log_before_restart = self._stop()
        if not any(first_frame in path.read_bytes()
                   for path in self.archive_path.rglob("*.archive") if path.is_file()):
            raise AssertionError("accepted original envelope bytes are absent from v1 custody archive")
        replay_after_restart = hashlib.sha256(self.replay_path.read_bytes()).hexdigest()
        self._start(self.uid)
        if hashlib.sha256(self.replay_path.read_bytes()).hexdigest() != replay_after_restart:
            raise AssertionError("reopening the receiver changed its replay journal")
        before = self._snapshot()
        self._exchange(first_frame, ack=b"\x00\x00\x00\x01")
        if self._snapshot() != before:
            raise AssertionError("post-restart replay changed replay or custody state")
        epoch_two_id = f"ev1-{self.observation_key_id}-2-ev-1-{os.getpid()}"
        epoch_two_event = self._event(epoch_two_id, sequence=1)
        self._accept(epoch_two_id, event=epoch_two_event)
        old_epoch_resigned = self._event(epoch_one_id, sequence=self.next_sequence + 1000)
        self._reject_unchanged(_signed_frame(self.observation_key,
                                             self.observation_key_id, old_epoch_resigned))
        self._positive_after_negative("old-epoch-id")
        self._accept(f"synthetic-after-restart-{os.urandom(5).hex()}")
        log_after_restart = self._stop()

        # Replace the explicit enrolled observation trust root. The old public
        # key and historical custody bytes remain in the evidence packet, while
        # a real daemon restart must reject old-key evidence and accept fresh
        # evidence signed by the newly enrolled key.
        historical_public_path = self.temp / "historical-observation-1.pub"
        historical_public_path.write_bytes(self.observation_public)
        historical_public_path.chmod(0o600)
        historical_verifier = ed25519.Ed25519PublicKey.from_public_bytes(
            historical_public_path.read_bytes())
        historical_payload = first_event.SerializeToString(deterministic=True)
        historical_pae = d06_reconcile.dsse_pae(PAYLOAD_TYPE.encode("utf-8"),
                                                  historical_payload)
        historical_verifier.verify(self.observation_key.sign(historical_pae), historical_pae)
        old_custody = self._capture_historical_custody("before-key-rotation")
        new_key = ed25519.Ed25519PrivateKey.generate()
        new_public = new_key.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        new_key_id = _key_id(new_public)
        new_public_path = self.temp / "observation-rotation-2.pub"
        new_public_path.write_bytes(new_public)
        new_public_path.chmod(0o600)
        self.public_path.write_bytes(new_public)
        self.public_path.chmod(0o600)
        self.observation_key = new_key
        self.observation_public = new_public
        self.observation_key_id = new_key_id
        self._start(self.uid)
        self._reject_unchanged(first_frame)
        new_key_event_id = f"synthetic-reenrolled-{os.urandom(6).hex()}"
        new_key_event = self._event(new_key_event_id, sequence=1)
        new_key_frame = _signed_frame(new_key, new_key_id, new_key_event)
        self._accept(new_key_event_id, event=new_key_event, key=new_key,
                     key_id=new_key_id, frame=new_key_frame)
        self._assert_historical_custody_preserved(old_custody)

        # A same-target observation with a changed process anchor must not be
        # reported as the same local support pair.
        changed_anchor_first = self._event(f"synthetic-t1-anchor-a-{os.urandom(5).hex()}")
        changed_anchor_second = self._event(f"synthetic-t1-anchor-b-{os.urandom(5).hex()}")
        changed_anchor_first.exec.anchor.mnt_ns_id += 1
        changed_anchor_second.exec.anchor.mnt_ns_id += 2
        changed_anchor_first_frame = _signed_frame(self.observation_key,
                                                    self.observation_key_id, changed_anchor_first)
        changed_anchor_second_frame = _signed_frame(self.observation_key,
                                                     self.observation_key_id, changed_anchor_second)
        self._accept(changed_anchor_first.event_id, event=changed_anchor_first,
                     frame=changed_anchor_first_frame)
        self._accept(changed_anchor_second.event_id, event=changed_anchor_second,
                     frame=changed_anchor_second_frame)

        # Same process identity and signer with different observation semantics
        # must not be treated as the plan's normalized-equality support pair.
        changed_semantics_first = self._event(
            f"synthetic-t1-semantics-a-{os.urandom(5).hex()}")
        changed_semantics_second = self._event(
            f"synthetic-t1-semantics-b-{os.urandom(5).hex()}")
        semantic_namespace = changed_semantics_first.exec.anchor.mnt_ns_id + 3
        changed_semantics_first.exec.anchor.mnt_ns_id = semantic_namespace
        changed_semantics_second.exec.anchor.mnt_ns_id = semantic_namespace
        changed_semantics_second.exec.binary_path = "/usr/bin/false"
        changed_semantics_second.exec.argv[0] = "/usr/bin/false"
        if _normalized_local_observation(changed_semantics_first) == \
                _normalized_local_observation(changed_semantics_second):
            raise AssertionError("semantic mismatch fixture unexpectedly normalized equal")
        changed_semantics_first_frame = _signed_frame(
            self.observation_key, self.observation_key_id, changed_semantics_first)
        changed_semantics_second_frame = _signed_frame(
            self.observation_key, self.observation_key_id, changed_semantics_second)
        self._accept(changed_semantics_first.event_id, event=changed_semantics_first,
                     frame=changed_semantics_first_frame)
        self._accept(changed_semantics_second.event_id, event=changed_semantics_second,
                     frame=changed_semantics_second_frame)

        # Unknown signed payload fields are semantic bytes too. Local-v1's
        # current decoder skips them, so the pair trace must retain and compare
        # these raw bytes instead of relying on its parsed-field projection.
        unknown_field_first = self._event(
            f"synthetic-t1-unknown-a-{os.urandom(5).hex()}")
        unknown_field_second = self._event(
            f"synthetic-t1-unknown-b-{os.urandom(5).hex()}")
        unknown_namespace = unknown_field_first.exec.anchor.mnt_ns_id + 4
        unknown_field_first.exec.anchor.mnt_ns_id = unknown_namespace
        unknown_field_second.exec.anchor.mnt_ns_id = unknown_namespace
        unknown_payload_first = unknown_field_first.SerializeToString(deterministic=True) + b"\x78\x01"
        unknown_payload_second = unknown_field_second.SerializeToString(deterministic=True) + b"\x78\x02"
        unknown_field_first_frame = _signed_frame(
            self.observation_key, self.observation_key_id, unknown_field_first,
            payload_override=unknown_payload_first)
        unknown_field_second_frame = _signed_frame(
            self.observation_key, self.observation_key_id, unknown_field_second,
            payload_override=unknown_payload_second)
        self._accept(unknown_field_first.event_id, event=unknown_field_first,
                     frame=unknown_field_first_frame)
        self._accept(unknown_field_second.event_id, event=unknown_field_second,
                     frame=unknown_field_second_frame)

        # TEST-D2-031 uses two direct local-v1 payloads with fresh event IDs
        # and sequences. Keep the wrapper path in a separate component pair so
        # the acceptance pair cannot mix payload types.
        pair_first = self._event(f"synthetic-t1-pair-a-{os.urandom(5).hex()}")
        pair_second = self._event(f"synthetic-t1-pair-b-{os.urandom(5).hex()}")
        payload_first = pair_first.SerializeToString(deterministic=True)
        payload_second = pair_second.SerializeToString(deterministic=True)
        if pair_first.event_id == pair_second.event_id or \
                pair_first.kernel_sequence == pair_second.kernel_sequence or \
                payload_first == payload_second or \
                _normalized_local_observation(pair_first) != _normalized_local_observation(pair_second):
            raise AssertionError("local-v1 pair did not preserve semantic fields under fresh identity")
        pair_first_frame = _signed_frame(self.observation_key, self.observation_key_id, pair_first)
        pair_second_frame = _signed_frame(self.observation_key, self.observation_key_id, pair_second)
        self._accept(pair_first.event_id, event=pair_first, frame=pair_first_frame)
        self._accept(pair_second.event_id, event=pair_second, frame=pair_second_frame)

        # Exercise validated local-v1 origin-wrapper parsing independently.
        # A distinct namespace prevents this adapter-coverage pair from being
        # mistaken for the direct local-v1 acceptance pair above.
        wrapped_first = self._event(f"synthetic-t1-wrapped-a-{os.urandom(5).hex()}")
        wrapped_second = self._event(f"synthetic-t1-wrapped-b-{os.urandom(5).hex()}")
        wrapped_namespace = pair_first.exec.anchor.mnt_ns_id + 5
        wrapped_first.exec.anchor.mnt_ns_id = wrapped_namespace
        wrapped_second.exec.anchor.mnt_ns_id = wrapped_namespace
        if _normalized_local_observation(wrapped_first) != \
                _normalized_local_observation(wrapped_second):
            raise AssertionError("wrapped local-v1 control did not preserve semantic fields")
        wrapped_first_frame = _signed_frame(
            self.observation_key, self.observation_key_id, wrapped_first,
            payload_type=ORIGIN_WRAPPER_TYPE,
            payload_override=_origin_wrapped_local_v1_payload(wrapped_first))
        wrapped_second_frame = _signed_frame(
            self.observation_key, self.observation_key_id, wrapped_second,
            payload_type=ORIGIN_WRAPPER_TYPE,
            payload_override=_origin_wrapped_local_v1_payload(wrapped_second))
        self._accept(wrapped_first.event_id, event=wrapped_first, frame=wrapped_first_frame)
        self._accept(wrapped_second.event_id, event=wrapped_second, frame=wrapped_second_frame)
        log_after_reenrollment = self._stop()

        pair_records = _t1_pair_records(log_after_reenrollment)
        encoded_pair_ids = f"{pair_first.event_id},{pair_second.event_id}"
        matching_pairs = [record for record in pair_records
                          if record.get("evidence_ids") == encoded_pair_ids]
        if len(matching_pairs) != 1:
            raise AssertionError("running assessor did not emit exactly one result for the signed pair")
        pair_result = matching_pairs[0]
        wrapped_pair_ids = f"{wrapped_first.event_id},{wrapped_second.event_id}"
        wrapped_matching_pairs = [record for record in pair_records
                                  if record.get("evidence_ids") == wrapped_pair_ids]
        if len(wrapped_matching_pairs) != 1:
            raise AssertionError("running assessor did not trace the isolated wrapper control pair")
        wrapped_result = wrapped_matching_pairs[0]
        if wrapped_result.get("semantic_match") != "normalized_raw_payload_digest" or \
                wrapped_result.get("semantic_digest_basis") != "signed_observation_event_bytes" or \
                wrapped_result.get("cluster_count") != "1" or \
                float(wrapped_result.get("n_eff_info", "inf")) >= 2.0 or \
                float(wrapped_result.get("n_eff_low", "inf")) >= 2.0:
            raise AssertionError("wrapped local-v1 control did not retain pair semantics and support")
        if pair_result.get("schema") != "kargus.assess.local-v1-t1-pair.v1":
            raise AssertionError("running assessor emitted an unsupported pair-result schema")
        if pair_result.get("component") != "kargus-assess" or \
                pair_result.get("event_id") != pair_second.event_id or \
                pair_result.get("evidence_id") != encoded_pair_ids or \
                pair_result.get("peer_id") != "none" or \
                pair_result.get("error_code") != "NONE" or \
                pair_result.get("outcome") != "ASSESSED" or \
                not pair_result.get("timestamp_utc", "").endswith("Z") or \
                pair_result.get("trace_id") != pair_result.get("support_certificate_digest"):
            raise AssertionError("pair result is missing the required structured assessment log fields")
        if pair_result.get("target_entity_id") != f"cgroup:{pair_first.exec.anchor.cgroup_uuid}" or \
                pair_result.get("hypothesis") != "MALICIOUS" or \
                pair_result.get("hypothesis_source") != "diagnostic_operator_input" or \
                pair_result.get("model_hypothesis") != "MALICIOUS":
            raise AssertionError("pair result is not bound to the declared hypothesis and event target")
        if pair_result.get("window_start_ns") != str(pair_first.temporal.observe_time_ns) or \
                pair_result.get("window_end_ns") != str(pair_second.temporal.observe_time_ns):
            raise AssertionError("pair result time window does not bind the signed observations")
        pair_window_ns = (pair_second.temporal.observe_time_ns -
                          pair_first.temporal.observe_time_ns)
        if pair_window_ns < 0 or pair_window_ns > LOCAL_T1_SUPPORT_WINDOW_NS:
            raise AssertionError("direct local-v1 pair fell outside the declared support window")
        if pair_result.get("issuer_key_id") != self.observation_key_id or \
                pair_result.get("signing_key_id") != self.observation_key_id or \
                pair_result.get("host_identity") != pair_first.exec.anchor.host_boot_uuid or \
                pair_result.get("failure_domain_id") != \
                f"host-boot:{pair_first.exec.anchor.host_boot_uuid}" or \
                pair_result.get("failure_domain_basis") != "host_boot_uuid" or \
                pair_result.get("issuer_key_basis") != "verified_dsse_signer_key_id" or \
                pair_result.get("source_sensor_id") != pair_first.exec.anchor.host_boot_uuid or \
                pair_result.get("source_sensor_id_basis") != "signed_host_boot_uuid_projection" or \
                pair_result.get("upstream_input_id") != "local-ipc-v1" or \
                pair_result.get("upstream_input_basis") != "assessor_local_v1_ingress" or \
                pair_result.get("administrative_domain_basis") != "assessor_default_profile":
            raise AssertionError("pair result provenance does not match the signed source records")
        process_anchor = pair_result.get("process_anchor", "")
        expected_process_anchor = (
            f"proc:v1:{pair_first.exec.anchor.host_boot_uuid}:"
            f"{pair_first.exec.anchor.cgroup_uuid}:{pair_first.exec.anchor.pidfd_birth_nsec}:"
            f"{pair_first.exec.anchor.host_pid}:{pair_first.exec.anchor.mnt_ns_id}")
        if process_anchor != expected_process_anchor:
            raise AssertionError("pair result does not expose the signed five-tuple process anchor")
        if pair_result.get("causal_root_id") != "unavailable" or \
                pair_result.get("causal_root_basis") != "not_carried_by_local_v1" or \
                pair_result.get("process_anchor_basis") != "signed_local_v1_observation_fields" or \
                pair_result.get("semantic_match") != "normalized_raw_payload_digest" or \
                pair_result.get("semantic_digest_basis") != "signed_observation_event_bytes" or \
                pair_result.get("semantic_omitted_fields") != "event_id,temporal,kernel_sequence":
            raise AssertionError("pair result conflates process identity, causal root or semantic match")
        if pair_result.get("correlation_clusters") != \
                f"0:{pair_first.event_id},{pair_second.event_id}" or \
                pair_result.get("cluster_count") != "1":
            raise AssertionError("T1 did not place both exact evidence IDs in one correlation cluster")
        if float(pair_result.get("n_eff_info", "inf")) >= 2.0 or \
                float(pair_result.get("n_eff_low", "inf")) >= 2.0:
            raise AssertionError("same-origin signed pair reached two independent witnesses")
        if pair_result.get("model_version") != "T1-v2.1.0" or \
                pair_result.get("scope_violation") != "false" or \
                pair_result.get("authority") != "NONE" or \
                len(pair_result.get("support_certificate_digest", "")) != 64:
            raise AssertionError("pair result is incomplete or has authority-bearing state")
        for record in pair_records:
            if record.get("evidence_ids") == \
                    f"{changed_anchor_first.event_id},{changed_anchor_second.event_id}":
                raise AssertionError("different process anchors were grouped as one support pair")
            if record.get("evidence_ids") == \
                    f"{changed_semantics_first.event_id},{changed_semantics_second.event_id}":
                raise AssertionError("different semantic observations were grouped as one support pair")
            if record.get("evidence_ids") == \
                    f"{unknown_field_first.event_id},{unknown_field_second.event_id}":
                raise AssertionError("different unknown protobuf fields were omitted from pair equality")

        all_daemon_logs = log_before_restart + log_after_restart + log_after_reenrollment
        receipts = [line for line in all_daemon_logs.splitlines()
                    if line.startswith(RECEIPT_PREFIX)]
        receipt_ids = [line.split("event_id=", 1)[1].split(" ", 1)[0] for line in receipts]
        if len(receipt_ids) != len(self.accepted_event_ids):
            raise AssertionError("D06_RECEIPT count differs from synthetic accepted admissions")
        if sorted(receipt_ids) != sorted(self.accepted_event_ids):
            raise AssertionError("D06_RECEIPT event IDs differ from accepted synthetic frames")
        archive_contents = [path.read_bytes() for path in self.archive_path.rglob("*.archive")
                            if path.is_file()]
        for frame in self.accepted_frames:
            if not any(frame in contents for contents in archive_contents):
                raise AssertionError("exact accepted signed protobuf bytes are missing from custody")
        if "[ASSESS] Streamed ActionProposalObject" in all_daemon_logs:
            raise AssertionError("test daemon emitted an authority proposal without a configured proposal socket")

    def _assert_signature_helpers(self) -> None:
        public = ed25519.Ed25519PublicKey.from_public_bytes(self.observation_public)
        event = self._event(f"synthetic-signature-check-{os.urandom(4).hex()}")
        payload = event.SerializeToString(deterministic=True)
        pae = d06_reconcile.dsse_pae(PAYLOAD_TYPE.encode("utf-8"), payload)
        signature = self.observation_key.sign(pae)
        public.verify(signature, pae)
        try:
            public.verify(signature, pae + b"x")
        except InvalidSignature:
            return
        raise AssertionError("independent signature check accepted a changed PAE")

    def close(self) -> None:
        try:
            self._stop()
        except Exception as exc:
            if not self.result_path.exists():
                self.write_result("FAIL", str(exc))
            raise


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("assessor_binary", type=Path,
                        help="built Linux services/kargus-assess executable")
    parser.add_argument("--evidence-dir", type=Path,
                        help="fresh non-existing private directory for retained test evidence")
    args = parser.parse_args()
    if not sys.platform.startswith("linux"):
        print("SKIP: local-v1 daemon regression requires Linux")
        return 77
    regression = LocalV1DaemonRegression(args.assessor_binary, args.evidence_dir)
    try:
        regression.run()
        regression.write_result("PASS")
        print(f"Evidence packet: {regression.temp}")
        print("PASS local-v1 daemon: signed admission/rejection/replay/custody/restart and pair-bound T1 result")
        return 0
    except Exception as exc:
        regression.write_result("FAIL", str(exc))
        print(f"FAIL local-v1 daemon; evidence packet retained at {regression.temp}", file=sys.stderr)
        raise
    finally:
        regression.close()


if __name__ == "__main__":
    raise SystemExit(main())
