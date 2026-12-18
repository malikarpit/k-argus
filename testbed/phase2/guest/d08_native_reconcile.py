# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""Read-only reconciliation of a retained D08/M1 native-daemon packet.

The verdict covers synthetic signed evidence over live C++ local-v1 daemon
IPC, replay, and custody boundaries only. It does not claim kernel-origin
observations, reboot behavior, wall-clock correctness, suspend testing, or
full-system enforcement acceptance.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
from functools import lru_cache
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT))
from testbed.phase2.guest import d06_reconcile  # noqa: E402

MAX_ATTEMPTS = 100
MAX_FRAME = 65_536
MAX_WIRE = MAX_FRAME + 5
MAX_WIRE_TOTAL = MAX_ATTEMPTS * 65_541
MAX_ARCHIVE_TOTAL = 16 * 1024 * 1024
MAX_PACKET_ENTRIES = 512
MAX_PACKET_TOTAL = 64 * 1024 * 1024
MAX_PUBLIC_KEYS = 16
MAX_LOG_TOTAL = 2 * 1024 * 1024
MAX_WITNESS_TOTAL = 512 * 1024
ARCHIVE_DATA_START = 320
ARCHIVE_HEADER_SIZE = 104
PAYLOAD_TYPE = d06_reconcile.PAYLOAD_TYPE
ACK_OK = "00000000"
ACK_NACK = "00000001"

ATTEMPT_RE = re.compile(r"attempt-([0-9]{3})\.wire\Z")
LOG_RE = re.compile(r"daemon-([1-9][0-9]*)\.log\Z")
WITNESS_RE = re.compile(r"daemon-([1-9][0-9]*)-witness\.json\Z")
RECEIPT_RE = re.compile(
    r"^\[D06_RECEIPT\] event_id=([^\s]+) verified_signer_key_id=([0-9a-f]{32}) "
    r"body_blake3=([0-9a-f]{64}) frame_bytes=([0-9]+) outcome=admitted$"
)
CUSTODY_RE = re.compile(
    r"^\[D08_CUSTODY\] event_id=([^\s]+) custody_generation=([0-9]+) "
    r"custody_offset=([0-9]+) frame_bytes=([0-9]+)$"
)
EPOCH_RE = re.compile(r"ev1-([0-9a-f]{32})-([1-9][0-9]*)-ev-([1-9][0-9]*)-([1-9][0-9]*)\Z")


class D08NativeError(ValueError):
    """Retained packet is incomplete or inconsistent with its claims."""


def _fail(message: str) -> None:
    raise D08NativeError(message)


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _read(path: Path, limit: int = 16 * 1024 * 1024) -> bytes:
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        _fail(f"cannot safely open {path.name}: {exc}")
    try:
        before = os.fstat(fd)
        if (not stat.S_ISREG(before.st_mode) or before.st_nlink != 1 or
                before.st_size < 0 or before.st_size > limit):
            _fail(f"{path.name} is not a bounded singly-linked regular file")
        chunks, total = [], 0
        while True:
            chunk = os.read(fd, min(64 * 1024, limit + 1 - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
            if total > limit:
                _fail(f"{path.name} grew beyond its bounded read limit")
        after = os.fstat(fd)
        stable_before = (before.st_dev, before.st_ino, before.st_size,
                         before.st_mtime_ns, before.st_ctime_ns)
        stable_after = (after.st_dev, after.st_ino, after.st_size,
                        after.st_mtime_ns, after.st_ctime_ns)
        if stable_before != stable_after or total != before.st_size:
            _fail(f"{path.name} changed during its bounded read")
        return b"".join(chunks)
    finally:
        os.close(fd)


def _packet_inventory(packet: Path) -> tuple[int, int]:
    try:
        root_info = packet.lstat()
    except OSError as exc:
        _fail(f"cannot stat evidence packet: {exc}")
    if not stat.S_ISDIR(root_info.st_mode) or packet.is_symlink():
        _fail("evidence packet must be a real directory")
    stack, entries, total_bytes = [packet], 0, 0
    while stack:
        directory = stack.pop()
        try:
            children = os.scandir(directory)
        except OSError as exc:
            _fail(f"cannot enumerate {directory.name}: {exc}")
        with children:
            for child in children:
                entries += 1
                if entries > MAX_PACKET_ENTRIES:
                    _fail("evidence packet exceeds its total entry-count bound")
                try:
                    info = child.stat(follow_symlinks=False)
                except OSError as exc:
                    _fail(f"cannot stat packet entry {child.name}: {exc}")
                if stat.S_ISLNK(info.st_mode):
                    _fail(f"packet entry {child.name} is a symlink")
                if stat.S_ISDIR(info.st_mode):
                    stack.append(Path(child.path))
                elif stat.S_ISREG(info.st_mode) and info.st_nlink == 1:
                    total_bytes += info.st_size
                    if total_bytes > MAX_PACKET_TOTAL:
                        _fail("evidence packet exceeds its aggregate byte bound")
                else:
                    _fail(f"packet entry {child.name} is not a singly-linked file/directory")
    return entries, total_bytes


def _json(data: bytes, label: str) -> dict[str, Any]:
    try:
        value = json.loads(data)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        _fail(f"{label} is invalid JSON: {exc}")
    if type(value) is not dict:
        _fail(f"{label} must be a JSON object")
    return value


@lru_cache(maxsize=4)
def _evidence_object_type(root: str):
    """Load the canonical EvidenceObject descriptor; D06 loads ObservationEvent."""
    from google.protobuf import descriptor_pb2, descriptor_pool, message_factory

    protoc = shutil.which("protoc") or (
        "/opt/homebrew/bin/protoc" if Path("/opt/homebrew/bin/protoc").is_file() else None
    )
    if not protoc:
        _fail("protoc required by canonical D06 protobuf decoding is unavailable")
    with tempfile.TemporaryDirectory(prefix="kargus-d08-protobuf-") as tmp:
        descriptor_path = Path(tmp) / "evidence.pb"
        command = [protoc, "--proto_path=.", "--include_imports",
                   f"--descriptor_set_out={descriptor_path}",
                   "contracts/protobuf/kargus/v1/evidence.proto"]
        try:
            subprocess.run(command, cwd=root, check=True, stdout=subprocess.PIPE,
                           stderr=subprocess.PIPE, timeout=30)
            descriptors = descriptor_pb2.FileDescriptorSet.FromString(descriptor_path.read_bytes())
            pool = descriptor_pool.DescriptorPool()
            for descriptor in descriptors.file:
                pool.AddSerializedFile(descriptor.SerializeToString())
            return message_factory.GetMessageClass(
                pool.FindMessageTypeByName("kargus.v1.EvidenceObject"))
        except Exception as exc:
            _fail(f"cannot load canonical EvidenceObject protobuf: {exc}")


def _load_messages() -> dict[str, Any]:
    messages = d06_reconcile.load_messages(ROOT)
    messages["kargus.v1.EvidenceObject"] = _evidence_object_type(str(ROOT.resolve()))
    return messages


def _keys(packet: Path) -> dict[str, list[tuple[str, bytes]]]:
    found: dict[str, list[tuple[str, bytes]]] = {}
    for path in sorted(packet.glob("*.pub")):
        public = _read(path, 32)
        if len(public) != 32:
            _fail(f"{path.name} is not a raw Ed25519 public key")
        key_id = d06_reconcile.blake3(public)[:16].hex()
        found.setdefault(key_id, []).append((path.name, public))
        if sum(map(len, found.values())) > MAX_PUBLIC_KEYS:
            _fail("packet exceeds the public-key count bound")
    if not found:
        _fail("packet has no public verification keys")
    return found


def _decode(envelope_bytes: bytes, keys: dict[str, list[tuple[str, bytes]]], messages: dict):
    if not envelope_bytes or len(envelope_bytes) > MAX_FRAME:
        _fail("accepted EvidenceObject has an invalid bounded size")
    envelope = messages["kargus.v1.EvidenceObject"]()
    try:
        consumed = envelope.ParseFromString(envelope_bytes)
    except Exception as exc:
        _fail(f"EvidenceObject protobuf decode failed: {exc}")
    if consumed != len(envelope_bytes) or envelope.SerializeToString(deterministic=True) != envelope_bytes:
        _fail("EvidenceObject protobuf is trailing or noncanonical")
    if envelope.payload_type != PAYLOAD_TYPE or len(envelope.signatures) != 1:
        _fail("EvidenceObject payload type or signature count is invalid")
    signature_entry = envelope.signatures[0]
    key_id, signature = signature_entry.key_id, bytes(signature_entry.sig)
    if not re.fullmatch(r"[0-9a-f]{32}", key_id) or len(signature) != 64:
        _fail("EvidenceObject signer ID or Ed25519 signature length is invalid")
    candidates = keys.get(key_id, [])
    if not candidates:
        _fail(f"no retained public key matches signer {key_id}")
    payload = bytes(envelope.payload)
    pae = d06_reconcile.dsse_pae(PAYLOAD_TYPE.encode("utf-8"), payload)
    verifier_file = None
    for name, public in candidates:
        try:
            Ed25519PublicKey.from_public_bytes(public).verify(signature, pae)
            verifier_file = name
            break
        except (InvalidSignature, ValueError):
            continue
    if verifier_file is None:
        _fail(f"DSSE signature verification failed for {key_id}")
    observation = messages["kargus.v1.ObservationEvent"]()
    try:
        consumed = observation.ParseFromString(payload)
    except Exception as exc:
        _fail(f"ObservationEvent protobuf decode failed: {exc}")
    if consumed != len(payload) or observation.SerializeToString(deterministic=True) != payload:
        _fail("ObservationEvent protobuf is trailing or noncanonical")
    if (not observation.event_id or observation.kernel_sequence == 0 or
            observation.syscall_type != 1 or observation.WhichOneof("payload") != "exec"):
        _fail("event identity, exec modality, or syscall type is invalid")
    temporal = observation.temporal
    coords = [temporal.event_time_ns, temporal.observe_time_ns, temporal.receive_time_ns,
              temporal.process_time_ns, temporal.validity_time_ns]
    if (any(value <= 0 or value >= d06_reconcile.MAX_SANE_NS for value in coords) or
            not (coords[0] <= coords[1] <= coords[2] <= coords[3] < coords[4])):
        _fail(f"event {observation.event_id} has invalid signed temporal coordinates")
    return {"event_id": observation.event_id, "sequence": int(observation.kernel_sequence),
            "key_id": key_id, "payload": payload, "envelope": envelope_bytes,
            "temporal": coords, "body_blake3": d06_reconcile.blake3(envelope_bytes).hex(),
            "verified_key_file": verifier_file, "message": observation}


def _state(value: Any, label: str) -> list[Any]:
    if type(value) is not list or len(value) != 3:
        _fail(f"{label} lacks replay, archive, or permanent replay-map hashes")
    if type(value[0]) is not str or not re.fullmatch(r"[0-9a-f]{64}", value[0]):
        _fail(f"{label} replay hash is malformed")
    for position, entries in enumerate(value[1:], 1):
        if type(entries) is not list:
            _fail(f"{label} component is not a file/hash list")
        seen = set()
        for entry in entries:
            if (type(entry) is not list or len(entry) != 2 or type(entry[0]) is not str or
                    type(entry[1]) is not str or not re.fullmatch(r"[0-9a-f]{64}", entry[1]) or
                    entry[0] in seen):
                _fail(f"{label} contains malformed or duplicate snapshot entries")
            if position == 2 and Path(entry[0]).name != entry[0]:
                _fail(f"{label} replay-map entry is not a basename")
            seen.add(entry[0])
    maps = {entry[0] for entry in value[2]}
    if maps != {"observation.sock.evidence.v1.event-ids",
                "observation.sock.evidence.v1.sequences"}:
        _fail(f"{label} does not bind both permanent replay maps")
    return value


def _disk_state(packet: Path, archive_dir: Path) -> list[Any]:
    replay = packet / "observation.sock.replay"
    maps = [packet / "observation.sock.evidence.v1.event-ids",
            packet / "observation.sock.evidence.v1.sequences"]
    if not replay.is_file() or not all(path.is_file() for path in maps):
        _fail("final replay journal or supplemental map is missing")
    archives = [[path.relative_to(archive_dir).as_posix(), _sha(_read(path, MAX_ARCHIVE_TOTAL))]
                for path in sorted(p for p in archive_dir.rglob("*") if p.is_file())]
    map_hashes = [[path.name, _sha(_read(path))] for path in maps]
    return [_sha(_read(replay)), archives, map_hashes]


def _logs(packet: Path, names: set[str]):
    if len(names) > MAX_ATTEMPTS:
        _fail("packet exceeds the daemon-log count bound")
    receipts, custody, content = [], [], {}
    aggregate_bytes = 0
    for name in sorted(names, key=lambda value: int(LOG_RE.fullmatch(value).group(1))):
        raw = _read(packet / name, MAX_LOG_TOTAL)
        aggregate_bytes += len(raw)
        if aggregate_bytes > MAX_LOG_TOTAL:
            _fail("daemon logs exceed the aggregate byte bound")
        try:
            text = raw.decode("utf-8", "strict")
        except UnicodeDecodeError as exc:
            _fail(f"{name} is not UTF-8: {exc}")
        content[name] = text
        for line_no, line in enumerate(text.splitlines(), 1):
            if "[ASSESS] Streamed ActionProposalObject" in line:
                _fail("daemon emitted an authority proposal stream")
            if "[D06_RECEIPT]" in line:
                match = RECEIPT_RE.fullmatch(line)
                if not match:
                    _fail(f"{name}:{line_no} has a malformed D06_RECEIPT")
                event_id, key_id, digest, length = match.groups()
                receipts.append({"event_id": event_id, "key_id": key_id,
                                 "digest": digest, "length": int(length), "log": name})
            if "[D08_CUSTODY]" in line:
                match = CUSTODY_RE.fullmatch(line)
                if not match:
                    _fail(f"{name}:{line_no} has a malformed D08_CUSTODY")
                event_id, generation, offset, length = match.groups()
                custody.append({"event_id": event_id, "generation": int(generation),
                                "offset": int(offset), "length": int(length), "log": name})
    return receipts, custody, content


def _decode_superblock(data: bytes, slot: int) -> dict[str, int] | None:
    raw = data[slot:slot + 160]
    if len(raw) != 160 or raw[:8] != b"KARGEV01":
        return None
    if raw[120:152] != d06_reconcile.blake3(raw[:120]):
        return None
    sequence = struct.unpack_from("<Q", raw, 8)[0]
    capacity = struct.unpack_from("<Q", raw, 16)[0]
    ring_bytes = struct.unpack_from("<Q", raw, 24)[0]
    record_capacity, count = struct.unpack_from("<II", raw, 32)
    head, tail, used, next_generation, last_now, last_floor = struct.unpack_from("<QQQQQQ", raw, 40)
    pending_generation, pending_frame = struct.unpack_from("<QQ", raw, 88)
    has_pending = struct.unpack_from("<Q", raw, 104)[0]
    reclaimed_generation = struct.unpack_from("<Q", raw, 112)[0]
    if (sequence == 0 or capacity < ARCHIVE_DATA_START + 2 * ARCHIVE_HEADER_SIZE or
            capacity > MAX_ARCHIVE_TOTAL or capacity & 7 or
            ring_bytes != capacity - ARCHIVE_DATA_START or record_capacity != 65_536 or
            count > record_capacity or head >= ring_bytes or tail >= ring_bytes or
            used > ring_bytes or next_generation == 0 or
            reclaimed_generation >= next_generation or
            (head + used) % ring_bytes != tail or has_pending > 1):
        return None
    if has_pending:
        if (count == 0 or pending_generation == 0 or
                pending_generation <= reclaimed_generation or
                pending_generation >= next_generation or pending_frame >= ring_bytes):
            return None
    elif pending_generation != 0 or pending_frame != 0:
        return None
    return {
        "sequence": sequence, "capacity": capacity, "ring_bytes": ring_bytes,
        "record_capacity": record_capacity, "count": count, "head": head,
        "tail": tail, "used": used, "next_generation": next_generation,
        "last_now": last_now, "last_floor": last_floor,
        "pending_generation": pending_generation, "pending_frame": pending_frame,
        "has_pending": has_pending, "reclaimed_generation": reclaimed_generation,
    }


def _parse_archive(path: Path) -> dict[tuple[int, int], bytes]:
    data = _read(path, MAX_ARCHIVE_TOTAL)
    if len(data) < ARCHIVE_DATA_START:
        _fail(f"{path.name} is shorter than both EvidenceArchive superblocks")
    first = _decode_superblock(data, 0)
    second = _decode_superblock(data, 160)
    if first is None or second is None:
        _fail(f"{path.name} has a corrupt EvidenceArchive superblock")
    if (first["sequence"] + 1 == second["sequence"]):
        selected = second
    elif second["sequence"] + 1 == first["sequence"]:
        selected = first
    else:
        _fail(f"{path.name} superblock sequences are not distinct consecutive versions")
    if (first["capacity"], first["ring_bytes"], first["record_capacity"]) != (
            second["capacity"], second["ring_bytes"], second["record_capacity"]):
        _fail(f"{path.name} superblocks disagree on archive configuration")
    if selected["has_pending"]:
        _fail(f"{path.name} selected superblock has pending custody state")
    if len(data) > selected["capacity"]:
        _fail(f"{path.name} file exceeds its configured archive capacity")

    # LocalV1Custody does not reclaim/evict. Its committed ring starts at zero,
    # so current M1 packets must have a contiguous committed prefix with no
    # unaccounted bytes after tail. This rejects orphaned valid-looking records.
    if selected["head"] != 0 or len(data) != ARCHIVE_DATA_START + selected["used"]:
        _fail(f"{path.name} has a tail outside its committed no-eviction window")
    offset, remaining = selected["head"], selected["used"]
    count, previous_generation = 0, selected["reclaimed_generation"]
    records: dict[tuple[int, int], bytes] = {}
    while remaining:
        to_end = selected["ring_bytes"] - offset
        if to_end < ARCHIVE_HEADER_SIZE:
            if remaining < to_end:
                _fail(f"{path.name} committed wrap gap exceeds used bytes")
            remaining -= to_end
            offset = 0
            continue
        absolute_frame = ARCHIVE_DATA_START + offset
        header = data[absolute_frame:absolute_frame + ARCHIVE_HEADER_SIZE]
        if (len(header) != ARCHIVE_HEADER_SIZE or header[:4] != b"KAEV" or
                struct.unpack_from("<H", header, 4)[0] != 1 or
                header[72:104] != d06_reconcile.blake3(header[:72])):
            _fail(f"{path.name} contains a corrupt committed record header")
        state = struct.unpack_from("<H", header, 6)[0]
        total, generation = struct.unpack_from("<QQ", header, 8)
        length, pins = struct.unpack_from("<II", header, 24)
        if (state != 2 or total < ARCHIVE_HEADER_SIZE + length or total & 7 or
                total > to_end or total > remaining or length == 0 or pins > 2**32 - 1):
            _fail(f"{path.name} committed window includes pending/cancelled/invalid records")
        if (generation <= previous_generation or generation >= selected["next_generation"] or
                length > MAX_FRAME):
            _fail(f"{path.name} record generations or lengths are outside the committed range")
        absolute_payload = absolute_frame + ARCHIVE_HEADER_SIZE
        payload = data[absolute_payload:absolute_payload + length]
        if len(payload) != length or header[40:72] != d06_reconcile.blake3(payload):
            _fail(f"{path.name} committed evidence bytes fail their recorded digest")
        records[(generation, absolute_payload)] = payload
        count += 1
        previous_generation = generation
        remaining -= total
        offset += total
        if offset == selected["ring_bytes"]:
            offset = 0
    if (count != selected["count"] or offset != selected["tail"] or
            previous_generation >= selected["next_generation"]):
        _fail(f"{path.name} committed record inventory disagrees with selected superblock")
    return records


def _verify_archive_record(records: dict[tuple[int, int], bytes], ref: dict[str, Any], raw: bytes) -> None:
    offset = ref["offset"]
    if offset < ARCHIVE_DATA_START + ARCHIVE_HEADER_SIZE:
        _fail(f"custody offset is outside archive data for {ref['event_id']}")
    key = (ref["generation"], offset)
    if ref["length"] != len(raw) or records.get(key) != raw:
        _fail(f"custody reference is outside committed archive window for {ref['event_id']}")


def reconcile(packet_dir: Path, *, original_packet_path: Path | None = None,
              assessor_artifact: Path | None = None) -> dict[str, Any]:
    packet = packet_dir.expanduser().absolute()
    if not packet.is_dir() or packet.is_symlink():
        _fail("evidence packet directory is missing or a symlink")
    packet_entries, packet_bytes = _packet_inventory(packet)
    result = _json(_read(packet / "result.json"), "result.json")
    if (result.get("schema") != "kargus.local-v1-daemon-regression.v1" or
            result.get("status") != "PASS" or result.get("host_platform") != "linux"):
        _fail("result.json does not describe a successful Linux local-v1 daemon run")
    recorded_value = result.get("evidence_dir")
    if type(recorded_value) is not str or not Path(recorded_value).is_absolute():
        _fail("result.json does not retain an absolute original evidence path")
    recorded_packet = Path(os.path.abspath(recorded_value))
    original_argument = (Path(os.path.abspath(original_packet_path.expanduser()))
                         if original_packet_path is not None else None)
    if original_argument is not None and original_argument != recorded_packet:
        _fail("--original-packet-path does not equal the original path recorded in result.json")
    relocated = Path(packet.resolve()) != Path(recorded_packet.resolve())
    if relocated and original_argument is None:
        _fail("relocated packet requires explicit --original-packet-path")
    if relocated and assessor_artifact is None:
        _fail("relocated packet requires explicit --assessor-artifact")
    recorded_binary = Path(result.get("binary", ""))
    if assessor_artifact is None:
        binary_path = recorded_binary
    else:
        binary_path = Path(os.path.abspath(assessor_artifact.expanduser()))
    if not binary_path.is_file():
        _fail("assessor executable is unavailable for current artifact hash comparison")
    binary_sha = _sha(_read(binary_path, 128 * 1024 * 1024))

    try:
        attempt_lines = _read(packet / "attempts.jsonl", 1024 * 1024).decode("utf-8", "strict").splitlines()
    except UnicodeDecodeError as exc:
        _fail(f"attempts.jsonl is not UTF-8: {exc}")
    if (not attempt_lines or len(attempt_lines) > MAX_ATTEMPTS or
            len(attempt_lines) != result.get("attempt_count")):
        _fail("attempts.jsonl is empty, over bound, or disagrees with result.json")

    attempts, wire_names, log_names = [], set(), set()
    total_wire = 0
    last_boottime = 0
    for number, line in enumerate(attempt_lines, 1):
        attempt = _json(line.encode("utf-8"), f"attempt {number}")
        if attempt.get("attempt") != number:
            _fail("attempt numbering is not contiguous")
        wire_name = attempt.get("wire_file")
        match = ATTEMPT_RE.fullmatch(wire_name) if isinstance(wire_name, str) else None
        if not match or wire_name in wire_names:
            _fail(f"attempt {number} has a bad or repeated wire filename")
        wire_names.add(wire_name)
        wire = _read(packet / wire_name, MAX_WIRE)
        total_wire += len(wire)
        if total_wire > MAX_WIRE_TOTAL or len(wire) < 4 or _sha(wire) != attempt.get("wire_sha256"):
            _fail(f"attempt {number} wire is missing, oversized, or hash-mismatched")
        declared = struct.unpack_from(">I", wire)[0]
        envelope = wire[4:]
        if len(envelope) > MAX_FRAME + 1 or _sha(envelope) != attempt.get("envelope_sha256"):
            _fail(f"attempt {number} envelope bytes exceed bounds or hash mismatch")
        expected, observed = attempt.get("expected_ack_hex"), attempt.get("observed_ack_hex")
        if expected not in (None, ACK_OK, ACK_NACK) or observed != expected:
            _fail(f"attempt {number} observed ACK differs from expected receipt")
        boottime = attempt.get("boottime_ns")
        if type(boottime) is not int or boottime <= 0 or boottime < last_boottime:
            _fail("attempt boottime sequence is missing or regresses")
        last_boottime = boottime
        log_name = attempt.get("daemon_log")
        if not isinstance(log_name, str) or not LOG_RE.fullmatch(log_name):
            _fail(f"attempt {number} does not reference a daemon log")
        log_names.add(log_name)
        before = _state(attempt.get("state_before"), f"attempt {number} state_before")
        after = _state(attempt.get("state_after"), f"attempt {number} state_after")
        positive = expected == ACK_OK
        if attempts and before != attempts[-1]["state_after"]:
            _fail(f"attempt {number} state_before does not chain from previous attempt")
        if number == 1 and (expected is not None or before != after):
            _fail("first attempt does not preserve the captured no-receipt baseline")
        if not positive and before != after:
            _fail(f"negative attempt {number} changed persistent replay/custody state")
        if declared != len(envelope) and expected not in (None, ACK_NACK):
            _fail(f"partial attempt {number} claims positive admission")
        attempt.update(envelope=envelope, positive=positive, state_before=before,
                       state_after=after, boottime_ns=boottime, daemon_log=log_name)
        attempts.append(attempt)

    archive_dir = packet / "observation.sock.evidence.v1"
    if not archive_dir.is_dir() or archive_dir.is_symlink():
        _fail("primary v1 custody directory is missing")
    archives = sorted(path for path in archive_dir.iterdir() if path.is_file())
    if not archives or sum(path.stat().st_size for path in archives) > MAX_ARCHIVE_TOTAL:
        _fail("current-boot archive set is empty or exceeds 16 MiB")
    if any(not re.fullmatch(r"[0-9a-f-]{36}\.archive", path.name) for path in archives):
        _fail("custody directory contains an unexpected file")
    if len(archives) > 128:
        _fail("custody archive count exceeds LocalV1Custody's bound")
    archive_records = {path.name: _parse_archive(path) for path in archives}
    if attempts[-1]["state_after"] != _disk_state(packet, archive_dir):
        _fail("last attempt snapshot differs from final retained journal/maps/archive")

    witnesses = {}
    witness_paths = sorted(packet.glob("daemon-*-witness.json"))
    if len(witness_paths) > MAX_ATTEMPTS:
        _fail("packet exceeds the daemon-witness count bound")
    witness_total = 0
    for path in witness_paths:
        witness_raw = _read(path, MAX_WITNESS_TOTAL)
        witness_total += len(witness_raw)
        if witness_total > MAX_WITNESS_TOTAL:
            _fail("daemon witnesses exceed the aggregate byte bound")
        match = WITNESS_RE.fullmatch(path.name)
        if not match:
            _fail("malformed daemon witness filename")
        daemon_no = int(match.group(1))
        witness = _json(witness_raw, path.name)
        uid_fields = witness.get("Uid")
        if (type(witness.get("pid")) is not int or type(uid_fields) is not str or
                len(uid_fields.split()) != 4 or type(witness.get("CapEff")) is not str):
            _fail(f"{path.name} lacks proc UID/capability witness fields")
        try:
            effective_uid = int(uid_fields.split()[1])
            cap_eff = int(witness["CapEff"], 16)
        except ValueError:
            _fail(f"{path.name} contains invalid UID or CapEff")
        if effective_uid == 0 or cap_eff != 0:
            _fail(f"{path.name} shows a privileged assessor")
        if witness.get("binary_sha256") != binary_sha:
            _fail(f"{path.name} binary hash differs from current executable")
        if (not isinstance(witness.get("boot_id"), str) or
                not re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", witness["boot_id"]) or
                type(witness.get("boottime_ns")) is not int or witness["boottime_ns"] <= 0):
            _fail(f"{path.name} lacks boot ID/boottime values")
        witnesses[daemon_no] = witness
    if (len(witnesses) < 3 or len({w["pid"] for w in witnesses.values()}) != len(witnesses) or
            sorted(witnesses) != list(range(1, max(witnesses) + 1))):
        _fail("packet lacks three distinct numbered daemon process witnesses")
    if len({w["boot_id"] for w in witnesses.values()}) != 1:
        _fail("daemon restart witnesses do not share the recorded host boot ID")
    if log_names != {f"daemon-{n}.log" for n in witnesses}:
        _fail("attempts do not reference every daemon restart log")

    keys = _keys(packet)
    receipts, custody, logs = _logs(packet, log_names)
    accepted_attempts = [attempt for attempt in attempts if attempt["positive"]]
    if len(receipts) != len(accepted_attempts) or len(custody) != len(accepted_attempts):
        _fail("receipt/custody counts differ from positive ACK count")
    receipts_by_id, custody_by_id = {}, {}
    for row, index, target in [(row, "receipt", receipts_by_id) for row in receipts] + [
            (row, "custody", custody_by_id) for row in custody]:
        if row["event_id"] in target:
            _fail(f"duplicate {index} for event {row['event_id']}")
        target[row["event_id"]] = row

    messages = _load_messages()
    accepted, decoded_by_attempt = [], {}
    for index, attempt in enumerate(attempts):
        if not attempt["positive"]:
            continue
        event = _decode(attempt["envelope"], keys, messages)
        if any(old["event_id"] == event["event_id"] for old in accepted):
            _fail(f"duplicate positive admission for {event['event_id']}")
        receipt, custody_ref = receipts_by_id.get(event["event_id"]), custody_by_id.get(event["event_id"])
        if not receipt or not custody_ref:
            _fail(f"accepted event {event['event_id']} lacks D06/D08 records")
        if (receipt["key_id"] != event["key_id"] or receipt["digest"] != event["body_blake3"] or
                receipt["length"] != len(event["envelope"]) or custody_ref["length"] != len(event["envelope"]) or
                receipt["log"] != attempt["daemon_log"] or custody_ref["log"] != attempt["daemon_log"]):
            _fail(f"receipt fields do not bind to accepted event {event['event_id']}")
        daemon_no = int(LOG_RE.fullmatch(attempt["daemon_log"]).group(1))
        boot_id = witnesses[daemon_no]["boot_id"]
        event_boot_id = event["message"].exec.anchor.host_boot_uuid
        if event_boot_id != boot_id:
            _fail(f"signed event {event['event_id']} boot anchor differs from daemon witness")
        archive_name = f"{boot_id}.archive"
        records = archive_records.get(archive_name)
        if records is None:
            _fail(f"current-boot archive {archive_name} is missing")
        _verify_archive_record(records, custody_ref, event["envelope"])
        event.update(attempt_index=index, daemon_log=attempt["daemon_log"])
        accepted.append(event)
        decoded_by_attempt[index] = event

    accepted_ids = [event["event_id"] for event in accepted]
    if accepted_ids != result.get("accepted_synthetic_event_ids"):
        _fail("result accepted IDs differ from independently decoded admissions")
    if set(receipts_by_id) != set(accepted_ids) or set(custody_by_id) != set(accepted_ids):
        _fail("daemon logs contain missing, duplicate, or rejected-event receipts")

    negative_count = no_receipt_count = nack_count = 0
    for index, attempt in enumerate(attempts):
        if attempt["positive"]:
            continue
        negative_count += 1
        if attempt["expected_ack_hex"] is None:
            no_receipt_count += 1
        else:
            nack_count += 1
        if index + 1 >= len(attempts) or not attempts[index + 1]["positive"]:
            _fail(f"negative attempt {index + 1} lacks an immediate accepted control")
        raw = attempt["envelope"]
        if raw:
            try:
                rejected = _decode(raw, keys, messages)
            except D08NativeError:
                rejected = None
            following = decoded_by_attempt.get(index + 1)
            if rejected and following and rejected["event_id"] == following["event_id"]:
                _fail(f"negative attempt {index + 1} reuses its event ID in the control")

    accepted_by_hash = {_sha(event["envelope"]): event for event in accepted}
    exact_expired, resigned_expired = [], []
    for attempt in attempts:
        if attempt["positive"] or not attempt["envelope"]:
            continue
        rejected = None
        try:
            rejected = _decode(attempt["envelope"], keys, messages)
        except D08NativeError:
            pass
        if rejected is None:
            continue
        prior = accepted_by_hash.get(_sha(attempt["envelope"]))
        if prior and attempt["boottime_ns"] > prior["temporal"][4]:
            exact_expired.append((prior, attempt))
        if prior is None:
            same_id = next((event for event in accepted
                            if event["event_id"] == rejected["event_id"] and
                            event["key_id"] == rejected["key_id"] and
                            event["envelope"] != rejected["envelope"]), None)
            if (same_id and attempt["boottime_ns"] > same_id["temporal"][4] and
                    rejected["temporal"][4] > same_id["temporal"][4]):
                resigned_expired.append((same_id, rejected, attempt))
    if not exact_expired or not resigned_expired:
        _fail("packet lacks expired exact replay and later-expiry same-ID refusal evidence")

    # Signed producer IDs bind signer + epoch. Confirm same-process epoch 1 ->
    # epoch 2 sequence reset, plus refusal of an old-epoch ID with altered seq.
    epoch_events: dict[tuple[str, int, int], dict[str, Any]] = {}
    for event in accepted:
        match = EPOCH_RE.fullmatch(event["event_id"])
        if not match:
            continue
        signer, epoch, sequence_in_id, pid = match.groups()
        if signer != event["key_id"] or int(sequence_in_id) != event["sequence"]:
            _fail("accepted producer epoch identity disagrees with signed fields")
        epoch_events[(signer, int(epoch), int(pid))] = event
    epoch_pair = None
    for (signer, epoch, pid), epoch_one in epoch_events.items():
        if epoch == 1 and (signer, 2, pid) in epoch_events:
            epoch_pair = (epoch_one, epoch_events[(signer, 2, pid)])
            break
    if not epoch_pair or epoch_pair[1]["sequence"] != 1:
        _fail("packet lacks same-process producer epoch 1 -> epoch 2 sequence-1 admission")
    epoch_one = epoch_pair[0]
    changed_epoch_replay = False
    for attempt in attempts:
        if attempt["positive"] or not attempt["envelope"]:
            continue
        try:
            rejected = _decode(attempt["envelope"], keys, messages)
        except D08NativeError:
            continue
        if (rejected["event_id"] == epoch_one["event_id"] and
                rejected["sequence"] != epoch_one["sequence"]):
            changed_epoch_replay = True
            break
    if not changed_epoch_replay:
        _fail("packet lacks changed-sequence refusal for an old-epoch event ID")

    old_pub_path = packet / "historical-observation-1.pub"
    new_pub_path = packet / "observation.pub"
    rotation_pub_path = packet / "observation-rotation-2.pub"
    if not all(path.is_file() for path in (old_pub_path, new_pub_path, rotation_pub_path)):
        _fail("packet lacks explicit old/new enrollment public-key snapshots")
    old_public = _read(old_pub_path, 32)
    current_public = _read(new_pub_path, 32)
    rotation_public = _read(rotation_pub_path, 32)
    old_key_id = d06_reconcile.blake3(old_public)[:16].hex()
    current_key_id = d06_reconcile.blake3(current_public)[:16].hex()
    if len(old_public) != 32 or len(current_public) != 32 or old_public == current_public:
        _fail("key rotation did not replace the enrolled public key")
    if current_public != rotation_public:
        _fail("new trust root differs from the retained rotation public key")
    if not any(event["key_id"] == old_key_id for event in accepted) or not any(
            event["key_id"] == current_key_id for event in accepted):
        _fail("packet lacks accepted historical and current key evidence")
    last_daemon = max(witnesses)
    old_key_refusal = None
    new_key_acceptance = False
    for attempt in attempts:
        if attempt["daemon_log"] != f"daemon-{last_daemon}.log":
            continue
        if attempt["positive"]:
            event = decoded_by_attempt.get(attempt["attempt"] - 1)
            if event and event["key_id"] == current_key_id:
                new_key_acceptance = True
        elif attempt["envelope"]:
            try:
                event = _decode(attempt["envelope"], keys, messages)
            except D08NativeError:
                continue
            if event["key_id"] == old_key_id:
                old_key_refusal = event
    if old_key_refusal is None or not new_key_acceptance:
        _fail("last daemon restart does not show old-key refusal and new-key admission")

    # The retained pre-rotation archive has mutable dual superblocks, but its
    # committed record region must remain byte-for-byte stable.
    history_dir = packet / "historical-custody-before-key-rotation"
    manifest_path = history_dir / "sha256.json"
    manifest = _json(_read(manifest_path), "historical custody manifest")
    history_names = [name for name in manifest if name.endswith(".archive")]
    if not history_names:
        _fail("historical custody archive snapshot is empty")
    for name in history_names:
        if Path(name).name != name or not re.fullmatch(r"[0-9a-f-]{36}\.archive", name):
            _fail("historical custody manifest contains an unsafe archive path")
        old_bytes = _read(history_dir / name, MAX_ARCHIVE_TOTAL)
        if _sha(old_bytes) != manifest[name]:
            _fail(f"historical archive snapshot digest mismatch: {name}")
        current_bytes = _read(archive_dir / name, MAX_ARCHIVE_TOTAL)
        if (len(old_bytes) < ARCHIVE_DATA_START or len(current_bytes) < len(old_bytes) or
                old_bytes[ARCHIVE_DATA_START:] != current_bytes[ARCHIVE_DATA_START:len(old_bytes)]):
            _fail(f"historical custody record region changed: {name}")

    return {
        "schema": "kargus.d08.native-reconcile.v1",
        "status": "PASS_PACKET_RECONCILIATION",
        "scope": "read-only mechanical consistency of retained packet bytes, signatures, receipts, witnesses, and archive references",
        "not_claimed": ["kernel-origin observations", "real workload execution", "reboot behavior",
                        "wall-clock correctness", "suspend behavior", "full-system enforcement acceptance",
                        "live C++ daemon origin", "export origin/authenticity without coordinator transfer-manifest and native-command binding"],
        "packet_origin_authenticated": False,
        "coordinator_binding_required": "Bind the original packet SHA-256, transfer manifest, native command, source/build/artifact identities before separate E3 adjudication.",
        "evidence_dir": str(packet),
        "recorded_evidence_dir": str(recorded_packet),
        "verified_packet_dir": str(packet.resolve()),
        "relocated_copy": relocated,
        "assessor_artifact_sha256": binary_sha,
        "binary_sha256": binary_sha,
        "host_boot_id": next(iter(witnesses.values()))["boot_id"],
        "counts": {
            "attempts": len(attempts), "accepted": len(accepted), "negative": negative_count,
            "nack": nack_count, "no_receipt_close": no_receipt_count,
            "expired_exact_replay_refusals": len(exact_expired),
            "later_expiry_same_id_refusals": len(resigned_expired),
            "distinct_daemon_processes": len({w["pid"] for w in witnesses.values()}),
            "custody_records": len(custody),
            "packet_entries": packet_entries, "packet_bytes": packet_bytes,
        },
        "accepted_event_ids": accepted_ids,
        "verified_signer_key_ids": sorted({event["key_id"] for event in accepted}),
        "archive_sha256": {path.name: _sha(_read(path, MAX_ARCHIVE_TOTAL)) for path in archives},
        "wire_bytes_total": total_wire,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("evidence_dir", type=Path, help="retained local-v1 daemon evidence packet")
    parser.add_argument("--original-packet-path", type=Path,
                        help="explicit original packet path recorded before export or relocation")
    parser.add_argument("--assessor-artifact", type=Path,
                        help="actual retained assessor executable to hash against native witnesses")
    args = parser.parse_args()
    try:
        result = reconcile(args.evidence_dir, original_packet_path=args.original_packet_path,
                           assessor_artifact=args.assessor_artifact)
    except D08NativeError as exc:
        print(json.dumps({"schema": "kargus.d08.native-reconcile.v1",
                          "status": "FAIL", "error": str(exc)}, sort_keys=True))
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
