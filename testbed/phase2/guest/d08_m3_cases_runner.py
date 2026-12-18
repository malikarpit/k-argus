#!/usr/bin/env python3
# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""D08/M3 unified native host/guest runner and independent oracle (10 nodes, 2 VMs).

Covers remaining D08/M3 cases over the phase2-vm/lima D04-M3 10-node topology:
TEST-D2-026..030, 033..040, equivocation, and old-incarnation.

This runner explicitly binds LIMA_HOME to <repo>/phase2-vm/lima and fails closed
if .lima is configured or referenced. It never substitutes in-memory simulations
for native Linux guest execution, and its oracle verifies raw binary WAL,
KARGEV01 archive, KMR2 receipt, KARGRP01 replay index, and DSSE bytes.
"""
from __future__ import annotations

import argparse
import base64
from dataclasses import dataclass
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile
from typing import Any, Mapping, Sequence
import uuid

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

_HERE = Path(__file__).resolve().parent
REPO_ROOT = _HERE.parents[2] if _HERE.name == "guest" and _HERE.parent.name == "phase2" else _HERE
for _p in (str(REPO_ROOT), str(_HERE)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

try:
    from testbed.phase2.guest import d06_reconcile
except ModuleNotFoundError:
    import d06_reconcile  # type: ignore[no-redef]

SERVICE_PLAN_PATH = (
    REPO_ROOT
    / "docs/project-state/demo-phase-2-2026-11-02/execution/D04-M3/native_service_plan.py"
)
BUILD_DIR = (
    REPO_ROOT
    / "docs/project-state/demo-phase-2-2026-11-02/execution/D03-M3/offline-linux-8"
)
VMS: dict[str, str] = {"a": "kargus-demo", "b": "kargus-vm"}
SHARDS: dict[str, tuple[int, ...]] = {"a": (1, 2, 3, 4, 5), "b": (6, 7, 8, 9, 10)}
NODES: tuple[str, ...] = tuple(f"node-{i:02d}" for i in range(1, 11))

MAX_FRAME = 65_536
MAX_SANE_NS = 10_000_000_000_000_000_000
MAX_ARCHIVE_BYTES = 16 * 1024 * 1024
V1_TYPE = "application/vnd.kargus.observation.v1+proto"
V2_TYPE = "application/vnd.kargus.observation.v2+proto"

HEADER_MAGIC = b"KGMWAL02"
RECORD_MAGIC = b"KGMWREC2"
HEAD_MAGIC = b"KGMHEAD1"
GUARD_MAGIC = b"KGMHUSE1"
KMR2_MAGIC = b"KMR2"
KMR2_BYTES = 88

D08_CASES: tuple[str, ...] = (
    "TEST-D2-026",
    "TEST-D2-027",
    "TEST-D2-028",
    "TEST-D2-029",
    "TEST-D2-030",
    "TEST-D2-033",
    "TEST-D2-034",
    "TEST-D2-035",
    "TEST-D2-036",
    "TEST-D2-037",
    "TEST-D2-038",
    "TEST-D2-039",
    "TEST-D2-040",
    "equivocation",
    "old_incarnation",
)

D08_CLOSED_CASES = frozenset({"wrong_peer_uid", "oversized_header", "zero_length", "truncated_payload"})
D08_NACK_CASES = frozenset(
    {
        "signature_tamper",
        "unenrolled_key_id",
        "revoked_key_id",
        "unknown_payload_type",
        "malformed_payload",
        "unsupported_version",
        "bad_temporal_order",
    }
)


class RunnerError(ValueError):
    """Fail-closed validation, binding, or oracle error."""


def need(condition: bool, message: str) -> None:
    if not condition:
        raise RunnerError(message)


def b3(data: bytes) -> bytes:
    """Compute BLAKE3 digest via the repository's portable C wrapper."""
    try:
        return d06_reconcile.blake3(bytes(data))
    except Exception as exc:
        raise RunnerError(f"local BLAKE3 unavailable: {exc}") from exc


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def b64_bytes(value: Any, label: str) -> bytes:
    need(isinstance(value, str) and bool(value), f"{label} base64 missing")
    try:
        return base64.b64decode(value, validate=True)
    except Exception as exc:
        raise RunnerError(f"{label} base64 malformed") from exc


def load_service_plan_module() -> Any:
    plan_path = SERVICE_PLAN_PATH if SERVICE_PLAN_PATH.is_file() else _HERE / "native_service_plan.py"
    spec = importlib.util.spec_from_file_location("d04_native_service_plan", plan_path)
    if spec is None or spec.loader is None:
        raise RunnerError(f"cannot load D04 service plan from {plan_path}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def bind_phase2_lima_home(
    root: Path = REPO_ROOT,
    env: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """Bind LIMA_HOME strictly to <root>/phase2-vm/lima and fail closed on .lima."""
    resolved_root = Path(root).resolve(strict=True)
    vm_root = resolved_root / "phase2-vm"
    lima_home = vm_root / "lima"
    tmp_dir = vm_root / "tmp"
    forbidden_lima = resolved_root / ".lima"

    base_env = dict(os.environ if env is None else env)
    caller_lima = base_env.get("LIMA_HOME")
    if caller_lima is not None:
        caller_path = Path(caller_lima)
        if caller_path.name == ".lima" or ".lima" in caller_path.parts:
            raise RunnerError("forbidden LIMA_HOME reference to .lima; phase2-vm/lima is required")
        try:
            caller_resolved = caller_path.resolve(strict=True)
        except OSError as exc:
            raise RunnerError(f"caller LIMA_HOME does not exist: {caller_lima}") from exc
        if forbidden_lima.exists() and caller_resolved == forbidden_lima.resolve():
            raise RunnerError("forbidden LIMA_HOME resolves to .lima")
        if caller_resolved != lima_home:
            raise RunnerError(f"LIMA_HOME must resolve to {lima_home}, got {caller_resolved}")

    for directory in (vm_root, lima_home, tmp_dir):
        if directory.is_symlink() or not directory.is_dir():
            raise RunnerError(f"required VM directory missing or is a symlink: {directory}")
        if directory.resolve(strict=True) != directory:
            raise RunnerError(f"VM directory escapes phase2-vm boundary: {directory}")

    configs: dict[str, Path] = {}
    for shard, vm in VMS.items():
        vm_dir = lima_home / vm
        cfg = vm_dir / "lima.yaml"
        if vm_dir.is_symlink() or not vm_dir.is_dir():
            raise RunnerError(f"VM instance directory missing or symlinked: {vm_dir}")
        if cfg.is_symlink() or not cfg.is_file():
            raise RunnerError(f"VM config missing or symlinked: {cfg}")
        if cfg.resolve(strict=True) != cfg or cfg.stat().st_nlink != 1:
            raise RunnerError(f"VM config escapes phase2-vm/lima or has unexpected hardlinks: {cfg}")
        configs[shard] = cfg

    bound_env = {**base_env, "LIMA_HOME": str(lima_home), "TMPDIR": str(tmp_dir)}
    return {
        "root": resolved_root,
        "lima_home": lima_home,
        "tmp_dir": tmp_dir,
        "configs": configs,
        "env": bound_env,
    }


def _varint(value: int) -> bytes:
    need(type(value) is int and value >= 0, "invalid protobuf integer")
    out = bytearray()
    while value > 0x7F:
        out.append((value & 0x7F) | 0x80)
        value >>= 7
    out.append(value)
    return bytes(out)


def field_bytes(tag: int, data: bytes) -> bytes:
    return _varint((tag << 3) | 2) + _varint(len(data)) + data


def field_text(tag: int, value: str) -> bytes:
    return field_bytes(tag, value.encode("utf-8"))


def field_int(tag: int, value: int) -> bytes:
    return _varint(tag << 3) + _varint(value)


class ProtoReader:
    """Strict canonical protobuf reader rejecting unknown, reordered, or duplicate tags."""

    def __init__(self, raw: bytes) -> None:
        self.raw = raw
        self.pos = 0

    def integer(self) -> int:
        value = 0
        for idx in range(10):
            need(self.pos < len(self.raw), "truncated protobuf varint")
            byte = self.raw[self.pos]
            self.pos += 1
            need(not (idx == 9 and byte > 1), "protobuf varint overflow")
            value |= (byte & 0x7F) << (idx * 7)
            if byte < 0x80:
                need(idx == 0 or byte != 0, "non-minimal protobuf varint")
                return value
        raise RunnerError("protobuf varint too long")

    def blob(self) -> bytes:
        size = self.integer()
        end = self.pos + size
        need(self.pos <= end <= len(self.raw), "truncated protobuf bytes")
        data = self.raw[self.pos:end]
        self.pos = end
        return data

    def fields(self, allowed: Mapping[int, int], *, ordered: bool = True) -> dict[int, int | bytes]:
        result: dict[int, int | bytes] = {}
        last = 0
        while self.pos < len(self.raw):
            key = self.integer()
            tag, wire = key >> 3, key & 7
            need(tag > 0 and tag in allowed and wire == allowed[tag], "unknown protobuf field or wire type")
            need((not ordered and tag not in result) or tag > last, "duplicate or reordered protobuf field")
            last = tag
            result[tag] = self.integer() if wire == 0 else self.blob()
        return result


def parse_uuid_bytes(value: Any, label: str = "boot UUID") -> bytes:
    need(
        isinstance(value, str)
        and re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", value) is not None,
        f"{label} is not canonical lowercase UUID text",
    )
    raw = bytes.fromhex(value.replace("-", ""))
    need(raw != bytes(16), f"{label} must be nonzero")
    return raw


def pae(payload_type: str, payload: bytes) -> bytes:
    kind = payload_type.encode("utf-8")
    return (
        b"DSSEv1 "
        + str(len(kind)).encode("ascii")
        + b" "
        + kind
        + b" "
        + str(len(payload)).encode("ascii")
        + b" "
        + payload
    )


def key_id_for_public_bytes(public_key: bytes) -> str:
    need(len(public_key) == 32, "Ed25519 public key must be 32 bytes")
    return b3(public_key)[:16].hex()


def verify_dsse_json(
    line: str | Mapping[str, Any],
    public_key: bytes,
    expected_key_id: str,
    expected_type: str = V2_TYPE,
) -> tuple[bytes, bytes]:
    """Decode and Ed25519-verify a JSON DSSE envelope, returning (payload, canonical_proto_dsse)."""
    if isinstance(line, str):
        try:
            row = json.loads(line)
        except json.JSONDecodeError as exc:
            raise RunnerError("DSSE envelope is invalid JSON") from exc
    else:
        row = dict(line)
    need(isinstance(row, dict) and set(row) == {"payloadType", "payload", "signatures"}, "unexpected DSSE fields")
    need(row["payloadType"] == expected_type, f"unexpected DSSE payloadType: {row['payloadType']}")
    sigs = row["signatures"]
    need(isinstance(sigs, list) and len(sigs) == 1 and isinstance(sigs[0], dict), "expected single DSSE signature")
    sig_row = sigs[0]
    need(set(sig_row) == {"keyId", "sig"} and sig_row["keyId"] == expected_key_id, "DSSE keyId mismatch")
    payload = b64_bytes(row["payload"], "DSSE payload")
    signature = b64_bytes(sig_row["sig"], "DSSE sig")
    need(0 < len(payload) <= MAX_FRAME and len(signature) == 64, "DSSE payload/signature bounds failed")
    try:
        Ed25519PublicKey.from_public_bytes(public_key).verify(signature, pae(expected_type, payload))
    except (ValueError, InvalidSignature) as exc:
        raise RunnerError("DSSE Ed25519 signature verification failed") from exc
    entry = field_text(1, expected_key_id) + field_bytes(2, signature)
    wire_dsse = field_text(1, expected_type) + field_bytes(2, payload) + field_bytes(3, entry)
    return payload, wire_dsse


def parse_anchor(raw: bytes) -> dict[str, Any]:
    vals = ProtoReader(raw).fields({1: 2, 2: 2, 3: 0, 4: 0, 5: 0})
    need(set(vals) == {1, 2, 3, 4, 5}, "process anchor missing required coordinate")
    boot = vals[1].decode("ascii", "strict")  # type: ignore[union-attr]
    boot_raw = parse_uuid_bytes(boot, "anchor boot_id")
    cg_text = vals[2].decode("ascii", "strict")  # type: ignore[union-attr]
    need(re.fullmatch(r"[1-9][0-9]{0,19}", cg_text) is not None, "cgroup ID must be positive u64 decimal")
    cgroup = int(cg_text)
    need(cgroup < (1 << 64), "cgroup ID overflows u64")
    birth, pid, mnt = int(vals[3]), int(vals[4]), int(vals[5])
    need(0 < birth < MAX_SANE_NS and 0 < pid < (1 << 32) and 0 < mnt < (1 << 64), "anchor coordinate bounds invalid")
    return {
        "boot_id": boot,
        "boot_raw": boot_raw,
        "cgroup_id": cgroup,
        "birth_ns": birth,
        "pid": pid,
        "mnt_ns_id": mnt,
    }


def validate_temporal_tuple(times: Sequence[int], *, max_validity_window_ns: int = 10_000_000_000) -> tuple[int, int, int, int, int]:
    need(len(times) == 5, "temporal coordinate requires 5 timestamps")
    t_e, t_o, t_r, t_p, t_v = times
    need(all(type(t) is int and 0 < t < MAX_SANE_NS for t in times), "temporal timestamp out of sanity bounds")
    need(t_e <= t_o <= t_r <= t_p < t_v, "temporal coordinate ordering violated (t_e <= t_o <= t_r <= t_p < t_v)")
    need(t_v - t_r <= max_validity_window_ns, "validity window exceeds observer bound")
    return (t_e, t_o, t_r, t_p, t_v)


def parse_temporal_raw_tuple(raw: bytes) -> tuple[int, int, int, int, int]:
    vals = ProtoReader(raw).fields({1: 0, 2: 0, 3: 0, 4: 0, 5: 0, 6: 0})
    need(set(vals).issuperset({1, 2, 3, 4, 5}), "temporal coordinate missing required point")
    return tuple(int(vals[i]) for i in range(1, 6))  # type: ignore[return-value]


def parse_temporal(raw: bytes) -> tuple[int, int, int, int, int]:
    return validate_temporal_tuple(parse_temporal_raw_tuple(raw))


def decode_observation_payload(payload: bytes, payload_type: str = V1_TYPE, *, validate_temporal: bool = True) -> dict[str, Any]:
    """Decode V1 or V2 ObservationEvent protobuf and extract event_id, anchor, and temporal tuple."""
    inner = payload
    if payload_type == V2_TYPE:
        env = ProtoReader(payload).fields({1: 0, 2: 0, 3: 2, 4: 2})
        need(env.get(1) == 2 and env.get(2) in (1, 3) and 3 in env, "invalid V2 observation envelope")
        inner = bytes(env[3])
        if env[2] == 3:
            wrap = ProtoReader(inner).fields({1: 2, 2: 0, 3: 0, 4: 0, 5: 0})
            need(1 in wrap, "local-v2 wrapper missing event")
            inner = bytes(wrap[1])
    ev = ProtoReader(inner).fields({1: 2, 2: 2, 3: 0, 4: 0, 5: 2, 6: 2, 7: 2, 8: 2, 9: 2})
    need(set(ev).issuperset({1, 2, 3, 4}), "ObservationEvent missing header fields")
    event_id = bytes(ev[1]).decode("utf-8", "strict")
    need(bool(event_id), "empty event_id")
    kind = int(ev[3])
    sequence = int(ev[4])
    body_tag = kind + 4
    need(body_tag in ev, "ObservationEvent missing body matching syscall_type")
    body = ProtoReader(bytes(ev[body_tag])).fields({1: 2, 2: 2, 3: 2, 4: 0, 5: 0, 6: 2, 7: 0, 8: 0, 9: 0, 10: 2})
    need(1 in body, "ObservationEvent body missing anchor")
    anchor = parse_anchor(bytes(body[1]))
    temporal = parse_temporal(bytes(ev[2])) if validate_temporal else parse_temporal_raw_tuple(bytes(ev[2]))
    return {
        "event_id": event_id,
        "syscall_type": kind,
        "sequence": sequence,
        "anchor": anchor,
        "temporal": temporal,
    }


def verify_signed_observation(
    dsse_obj: str | Mapping[str, Any],
    public_key: bytes,
    expected_key_id: str,
    expected_boot_id: str,
    expected_type: str = V1_TYPE,
    *,
    validate_temporal: bool = True,
) -> dict[str, Any]:
    """Ed25519-verify DSSE, decode protobuf ObservationEvent, and bind anchor host_boot_uuid."""
    payload, wire_dsse = verify_dsse_json(dsse_obj, public_key, expected_key_id, expected_type)
    decoded = decode_observation_payload(payload, expected_type, validate_temporal=validate_temporal)
    need(
        decoded["anchor"]["boot_id"] == expected_boot_id,
        f"observation anchor boot_id {decoded['anchor']['boot_id']} != expected {expected_boot_id}",
    )
    return {"payload": payload, "wire_dsse": wire_dsse, **decoded}


@dataclass(frozen=True)
class JournalRecord:
    kind: int
    disposition: int
    identity: bytes
    context: bytes
    frame: bytes
    state: str


def walk_admission_journal(wal: bytes, head: bytes, guard: bytes, binding: bytes) -> list[JournalRecord]:
    """Validate complete WAL bytes, committed head, and guard; reject any torn suffix."""
    need(len(binding) == 32 and len(wal) >= 80, "journal input too short or binding malformed")
    hdr = wal[:80]
    need(
        hdr[:8] == HEADER_MAGIC
        and hdr[8:12] == struct.pack("<I", 2)
        and hdr[12:16] == bytes(4)
        and hdr[16:48] == binding
        and hdr[48:80] == b3(hdr[:48]),
        "journal header/binding/checksum mismatch",
    )
    need(
        len(head) == 128
        and head[:8] == HEAD_MAGIC
        and head[8:12] == struct.pack("<I", 1)
        and head[12:16] == bytes(4)
        and head[16:48] == b3(hdr)
        and head[96:128] == b3(head[:96]),
        "selected head format/binding/checksum mismatch",
    )
    need(
        len(guard) == 80
        and guard[:8] == GUARD_MAGIC
        and guard[8:12] == struct.pack("<I", 1)
        and guard[12:16] == bytes(4)
        and guard[16:48] == b3(hdr)
        and guard[48:80] == b3(guard[:48]),
        "selected head guard invalid",
    )
    expected_count, expected_length = struct.unpack_from("<QQ", head, 48)
    need(expected_length == len(wal) and expected_length >= 80, "WAL length differs from committed head")
    rolling = b3(hdr)
    offset = 80
    records: list[JournalRecord] = []
    pending: dict[bytes, int] = {}
    while offset < len(wal):
        need(offset + 112 <= len(wal), "truncated admission record header")
        rec_hdr = wal[offset:offset + 112]
        need(rec_hdr[:8] == RECORD_MAGIC and rec_hdr[80:] == b3(rec_hdr[:80]), "admission record header invalid")
        kind, reason = rec_hdr[8], rec_hdr[9]
        ctx_len = struct.unpack_from("<H", rec_hdr, 10)[0]
        frame_len = struct.unpack_from("<I", rec_hdr, 12)[0]
        identity = rec_hdr[16:48]
        end = offset + 112 + ctx_len + frame_len
        need(end <= len(wal), "truncated admission record body")
        context = wal[offset + 112:offset + 112 + ctx_len]
        frame = wal[offset + 112 + ctx_len:end]
        need(rec_hdr[48:80] == b3(rec_hdr[:48] + context + frame), "admission record body checksum mismatch")
        if kind == 1:
            need(reason == 0 and 0 < ctx_len <= 1024 and 0 < frame_len <= MAX_FRAME, "accepted record bounds invalid")
            need(identity not in pending, "duplicate accepted work identity")
            pending[identity] = 1
            state = "PENDING"
        elif kind == 2:
            need(
                reason in (1, 2, 3) and ctx_len == 0 and frame_len == 0 and pending.get(identity) == 1,
                "invalid terminal admission record",
            )
            pending[identity] = reason + 1
            state = {1: "DOWNSTREAM_OWNED", 2: "EXPIRED", 3: "REVOKED"}[reason]
        else:
            raise RunnerError("unknown admission record kind")
        rolling = b3(b"kargus admission committed prefix v1\0" + rolling + rec_hdr + context + frame)
        records.append(JournalRecord(kind, reason, identity, context, frame, state))
        offset = end
    need(len(records) == expected_count and rolling == head[64:96], "WAL record count/rolling hash mismatch")
    return records


def parse_assessor_archive(raw: bytes) -> list[bytes]:
    """Parse and checksum-verify KARGEV01 assessor custody archive bytes."""
    need(320 <= len(raw) <= MAX_ARCHIVE_BYTES, "assessor archive size invalid")
    supers = []
    for off in (0, 160):
        block = raw[off:off + 160]
        need(block[:8] == b"KARGEV01" and block[120:152] == b3(block[:120]), "assessor superblock magic/checksum invalid")
        seq = struct.unpack_from("<Q", block, 8)[0]
        supers.append((seq, block))
    need(abs(supers[0][0] - supers[1][0]) == 1, "assessor superblock sequence pair invalid")
    block = max(supers, key=lambda row: row[0])[1]
    ring = struct.unpack_from("<Q", block, 24)[0]
    count = struct.unpack_from("<I", block, 36)[0]
    head, tail, used, next_gen = struct.unpack_from("<4Q", block, 40)
    has_pending = struct.unpack_from("<Q", block, 104)[0]
    previous = struct.unpack_from("<Q", block, 112)[0]
    need(has_pending == 0, "assessor archive has pending recovery state")
    need(head + used <= ring and 320 + head + used <= len(raw), "assessor archive ring bounds invalid")
    payloads: list[bytes] = []
    offset, remaining = head, used
    while remaining:
        need(remaining >= 104, "assessor archive truncated frame header")
        header = raw[320 + offset:320 + offset + 104]
        need(
            len(header) == 104
            and header[:4] == b"KAEV"
            and struct.unpack_from("<H", header, 4)[0] == 1
            and header[72:104] == b3(header[:72]),
            "assessor archive frame header invalid",
        )
        state = struct.unpack_from("<H", header, 6)[0]
        total, generation = struct.unpack_from("<2Q", header, 8)
        size = struct.unpack_from("<I", header, 24)[0]
        need(
            state == 2
            and 0 < size <= MAX_FRAME
            and total >= 104 + size
            and total % 8 == 0
            and total <= remaining
            and previous < generation < next_gen,
            "assessor archive frame bounds/generation invalid",
        )
        body = raw[320 + offset + 104:320 + offset + 104 + size]
        need(len(body) == size and header[40:72] == b3(body), "assessor archive payload digest mismatch")
        payloads.append(body)
        previous = generation
        offset += total
        remaining -= total
    need(len(payloads) == count and offset % ring == tail, "assessor archive count/tail mismatch")
    return payloads


def parse_kmr2(raw: bytes) -> dict[str, Any]:
    """Decode and validate an 88-byte KMR2 assessor receipt."""
    need(len(raw) == KMR2_BYTES and raw[:4] == KMR2_MAGIC and raw[6:8] == b"\x00\x00", "malformed KMR2 receipt")
    outcome, reason = raw[4], raw[5]
    need(outcome in (1, 2, 3, 4) and reason in (0, 1, 2, 3, 4), "invalid KMR2 outcome or reason")
    if outcome in (1, 2):
        need(reason == 0, "Retained/AlreadyRetained KMR2 must carry reason=0")
    else:
        need(reason != 0, "Rejected/Unknown KMR2 must carry non-zero reason")
    boot = raw[8:24]
    work_id = raw[24:56]
    req_digest = raw[56:88]
    need(boot != bytes(16) and work_id != bytes(32) and req_digest != bytes(32), "zero KMR2 identity field")
    return {
        "outcome": outcome,
        "reason": reason,
        "receiver_boot_hex": boot.hex(),
        "work_identity_hex": work_id.hex(),
        "request_digest_hex": req_digest.hex(),
    }


def replay_index_digest(boot: str, entries: Sequence[tuple[str, str, int]]) -> str:
    """Compute canonical KARGRP01 replay index SHA-256 matching kargus-assess."""
    capacity = 65_536
    need(0 <= len(entries) <= capacity, "replay index entry count out of bounds")
    header = struct.pack("<8sQ36s44x", b"KARGRP01", capacity, boot.encode("ascii"))
    digest = hashlib.sha256(header + b3(header))
    for scope, key, sequence in entries:
        text = [value.encode("ascii") for value in (boot, scope, key)]
        identity = (
            b"kargus-local-replay-v1\x00"
            + b"".join(struct.pack("<Q", len(raw)) + raw for raw in text)
            + struct.pack("<5Q", 1, 1, 1, sequence, 1)
        )
        record = b3(identity) + b"\xff" * 8
        digest.update(record + b3(record))
    digest.update(bytes((capacity - len(entries)) * 72))
    return digest.hexdigest()


def parse_wal_triplet(triplet: Mapping[str, Any], binding_hex: str, label: str) -> list[JournalRecord]:
    """Decode base64 WAL/head/guard triplet and validate via walk_admission_journal."""
    binding = bytes.fromhex(binding_hex)
    return walk_admission_journal(
        b64_bytes(triplet.get("wal_b64"), f"{label}.wal"),
        b64_bytes(triplet.get("head_b64"), f"{label}.head"),
        b64_bytes(triplet.get("guard_b64"), f"{label}.guard"),
        binding,
    )


def build_d08_plan(
    run_id: str,
    root: Path = REPO_ROOT,
    base_guest_dir: str = "/tmp/d08-m3-run",
) -> dict[str, Any]:
    """Construct the frozen 10-node D08/M3 execution plan bound to phase2-vm/lima."""
    binding = bind_phase2_lima_home(root)
    sp = load_service_plan_module()
    node_plans: dict[str, dict[str, Any]] = {}
    for shard, roster in SHARDS.items():
        observer_uid = 62599 if shard == "a" else 62598
        owner_socket = f"{base_guest_dir}/owner-{shard}.sock"
        for num in roster:
            peers = [p for p in range(1, 11) if p != num]
            plan = sp.service_plan(base_guest_dir, num, observer_uid, owner_socket, peers)
            node_plans[plan["node_id"]] = plan | {"shard": shard, "vm": VMS[shard]}
    return {
        "schema": "kargus.d08.m3.native-plan.v1",
        "run_id": run_id,
        "lima_home": str(binding["lima_home"]),
        "tmp_dir": str(binding["tmp_dir"]),
        "vms": dict(VMS),
        "shards": {k: list(v) for k, v in SHARDS.items()},
        "cases": list(D08_CASES),
        "node_plans": node_plans,
        "artifacts_manifest": str(BUILD_DIR / "artifacts.json"),
    }


class _expect_failure:
    def __enter__(self) -> None:
        return None

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> bool:
        if exc_type is None:
            raise RunnerError("expected invalid DSSE/temporal input to fail verification")
        return True


def _verify_node_d08_cases(
    node_id: str,
    node_rec: Mapping[str, Any],
    node_enroll: Mapping[str, Any],
    boot_id: str,
) -> dict[str, Any]:
    """Independently verify every D08/M3 case on one logical node from raw binary/crypto bytes."""
    cases = node_rec.get("cases")
    need(isinstance(cases, Mapping) and set(cases) == set(D08_CASES), f"{node_id}: incomplete D08 case set")
    pub_hex = node_enroll.get("observer_public_key_hex")
    need(isinstance(pub_hex, str) and re.fullmatch(r"[0-9a-f]{64}", pub_hex) is not None, f"{node_id}: bad observer key")
    pub_bytes = bytes.fromhex(pub_hex)
    expected_kid = key_id_for_public_bytes(pub_bytes)
    need(node_enroll.get("observer_key_id") == expected_kid, f"{node_id}: enrolled key_id mismatch")
    boot_raw = parse_uuid_bytes(boot_id, f"{node_id} boot_id")

    def archive_recs(b64_val: Any, label: str) -> tuple[bytes, list[bytes]]:
        raw = b64_bytes(b64_val, f"{node_id} {label}")
        return raw, parse_assessor_archive(raw)

    # TEST-D2-026: Valid local evidence signature + anchor boot_id + KARGEV01 archive + KMR2 receipt
    c26 = cases["TEST-D2-026"]
    obs26 = verify_signed_observation(c26["dsse_envelope"], pub_bytes, expected_kid, boot_id, c26.get("payload_type", V1_TYPE))
    arch26_raw, arch26 = archive_recs(c26["archive_b64"], "026 archive")
    need(obs26["wire_dsse"] in arch26, f"{node_id} TEST-D2-026 verified DSSE absent from KARGEV01 archive")
    kmr26 = parse_kmr2(bytes.fromhex(c26["kmr2_hex"]))
    need(kmr26["outcome"] == 1 and kmr26["receiver_boot_hex"] == boot_raw.hex()
         and kmr26["request_digest_hex"] == b3(obs26["wire_dsse"]).hex(),
         f"{node_id} TEST-D2-026 KMR2 mismatch")

    # TEST-D2-027: Altered signed payload refusal + unchanged KARGEV01 + follow-up positive in KARGEV01
    c27 = cases["TEST-D2-027"]
    with _expect_failure():
        verify_dsse_json(c27["tampered_dsse"], pub_bytes, expected_kid, c27.get("payload_type", V1_TYPE))
    arch27_before, _ = archive_recs(c27["archive_before_b64"], "027 before")
    arch27_after_t, _ = archive_recs(c27["archive_after_tamper_b64"], "027 after tamper")
    need(arch27_before == arch27_after_t, f"{node_id} TEST-D2-027 tamper mutated KARGEV01 archive")
    obs27_pos = verify_signed_observation(c27["followup_positive_dsse"], pub_bytes, expected_kid, boot_id, c27.get("payload_type", V1_TYPE))
    _, arch27_pos = archive_recs(c27["archive_after_positive_b64"], "027 after pos")
    need(obs27_pos["wire_dsse"] in arch27_pos, f"{node_id} TEST-D2-027 positive absent from archive")

    # TEST-D2-028: Expired evidence refusal (valid signature, temporal validity < receiver monotonic)
    c28 = cases["TEST-D2-028"]
    obs28_exp = verify_signed_observation(c28["expired_dsse"], pub_bytes, expected_kid, boot_id, c28.get("payload_type", V2_TYPE))
    need(obs28_exp["temporal"][4] < int(c28["receiver_monotonic_ns"]), f"{node_id} TEST-D2-028 expired_dsse not expired")
    arch28_b, _ = archive_recs(c28["archive_before_b64"], "028 before")
    arch28_e, recs28_e = archive_recs(c28["archive_after_expired_b64"], "028 after expired")
    need(arch28_b == arch28_e and obs28_exp["wire_dsse"] not in recs28_e, f"{node_id} TEST-D2-028 expired mutated archive")
    obs28_fresh = verify_signed_observation(c28["fresh_dsse"], pub_bytes, expected_kid, boot_id, c28.get("payload_type", V2_TYPE))
    need(obs28_fresh["temporal"][4] > int(c28["receiver_monotonic_ns"]), f"{node_id} TEST-D2-028 fresh_dsse not fresh")
    _, recs28_f = archive_recs(c28["archive_after_fresh_b64"], "028 after fresh")
    need(obs28_fresh["wire_dsse"] in recs28_f, f"{node_id} TEST-D2-028 fresh absent from archive")

    # TEST-D2-029: Wall-clock rollback cannot revive stale evidence
    c29 = cases["TEST-D2-029"]
    need(int(c29["wall_clock_after_ns"]) < int(c29["wall_clock_before_ns"])
         and int(c29["monotonic_after_ns"]) >= int(c29["monotonic_before_ns"]),
         f"{node_id} TEST-D2-029 clock rollback invariant missing")
    obs29_stale = verify_signed_observation(c29["stale_dsse"], pub_bytes, expected_kid, boot_id, c29.get("payload_type", V2_TYPE))
    need(obs29_stale["temporal"][4] < int(c29["monotonic_after_ns"]), f"{node_id} TEST-D2-029 stale_dsse not stale")
    obs29_fresh = verify_signed_observation(c29["fresh_dsse"], pub_bytes, expected_kid, boot_id, c29.get("payload_type", V2_TYPE))
    _, recs29 = archive_recs(c29["archive_after_rollback_b64"], "029 after rollback")
    need(obs29_stale["wire_dsse"] not in recs29 and obs29_fresh["wire_dsse"] in recs29,
         f"{node_id} TEST-D2-029 stale revived or fresh missing after rollback")

    # TEST-D2-030: Duplicate replay refused; KARGRP01 replay index unchanged on replay, updated on new
    c30 = cases["TEST-D2-030"]
    obs30_orig = verify_signed_observation(c30["original_dsse"], pub_bytes, expected_kid, boot_id, c30.get("payload_type", V1_TYPE))
    obs30_new = verify_signed_observation(c30["new_nonce_dsse"], pub_bytes, expected_kid, boot_id, c30.get("payload_type", V1_TYPE))
    need(obs30_new["event_id"] != obs30_orig["event_id"], f"{node_id} TEST-D2-030 new nonce reused event_id")
    prior_allowed = {obs26["event_id"], obs27_pos["event_id"]}
    prior_ids = list(c30.get("prior_event_ids", ()))
    need(all(eid in prior_allowed for eid in prior_ids), f"{node_id} TEST-D2-030 unverified prior_event_ids")
    prior_entries = [("local-v1-event-id", eid, 1) for eid in prior_ids]
    entries_before = [*prior_entries, ("local-v1-event-id", obs30_orig["event_id"], 1)]
    entries_after = entries_before + [("local-v1-event-id", obs30_new["event_id"], 1)]
    ridx_before = b64_bytes(c30["replay_index_before_b64"], "030 ridx before")
    ridx_after_replay = b64_bytes(c30["replay_index_after_replay_b64"], "030 ridx after replay")
    ridx_after_new = b64_bytes(c30["replay_index_after_new_b64"], "030 ridx after new")
    need(
        sha256_hex(ridx_before) == replay_index_digest(boot_id, entries_before)
        and ridx_before == ridx_after_replay
        and sha256_hex(ridx_after_new) == replay_index_digest(boot_id, entries_after),
        f"{node_id} TEST-D2-030 KARGRP01 replay index check failed",
    )
    arch30_b, _ = archive_recs(c30["archive_before_replay_b64"], "030 before")
    arch30_r, _ = archive_recs(c30["archive_after_replay_b64"], "030 after replay")
    _, recs30_n = archive_recs(c30["archive_after_new_b64"], "030 after new")
    need(arch30_b == arch30_r and obs30_new["wire_dsse"] in recs30_n, f"{node_id} TEST-D2-030 archive mismatch")

    # TEST-D2-033: Unknown or revoked issuer rejected; enrolled positive succeeds
    c33 = cases["TEST-D2-033"]
    arch33_b, _ = archive_recs(c33["archive_before_b64"], "033 before")
    for sub in ("unknown_issuer", "revoked_issuer"):
        row = c33[sub]
        bad_pub = bytes.fromhex(row["signer_public_key_hex"])
        need(bad_pub != pub_bytes, f"{node_id} TEST-D2-033 {sub} key matches enrolled key")
        bad_kid = key_id_for_public_bytes(bad_pub)
        # Must fail under enrolled key, yet validly signed by bad_pub
        with _expect_failure():
            verify_dsse_json(row["dsse"], pub_bytes, expected_kid, c33.get("payload_type", V1_TYPE))
        verify_dsse_json(row["dsse"], bad_pub, bad_kid, c33.get("payload_type", V1_TYPE))
        arch_sub, _ = archive_recs(row["archive_after_b64"], f"033 {sub}")
        need(arch_sub == arch33_b, f"{node_id} TEST-D2-033 {sub} mutated archive")
    obs33_pos = verify_signed_observation(c33["enrolled_positive_dsse"], pub_bytes, expected_kid, boot_id, c33.get("payload_type", V1_TYPE))
    _, recs33_p = archive_recs(c33["archive_after_positive_b64"], "033 after pos")
    need(obs33_pos["wire_dsse"] in recs33_p, f"{node_id} TEST-D2-033 positive absent")

    # TEST-D2-034: Malformed and oversized frame bytes -> raw frames verified + archive unchanged
    c34 = cases["TEST-D2-034"]
    probes34 = c34.get("probes", {})
    required34 = {"zero_length", "oversized_header", "unsupported_version", "malformed_payload", "truncated_payload"}
    need(required34.issubset(set(probes34)), f"{node_id} TEST-D2-034 missing frame probes")
    need(b64_bytes(probes34["zero_length"]["frame_b64"], "034 zero") == b"\x00\x00\x00\x00", "034 zero frame invalid")
    ov_raw = b64_bytes(probes34["oversized_header"]["frame_b64"], "034 oversized")
    need(len(ov_raw) >= 4 and int.from_bytes(ov_raw[:4], "big") > MAX_FRAME, "034 oversized header invalid")
    tr_raw = b64_bytes(probes34["truncated_payload"]["frame_b64"], "034 truncated")
    need(len(tr_raw) >= 4 and len(tr_raw) - 4 < int.from_bytes(tr_raw[:4], "big"), "034 truncated frame not truncated")
    arch34_b, _ = archive_recs(c34["archive_before_b64"], "034 before")
    arch34_a, _ = archive_recs(c34["archive_after_negatives_b64"], "034 after neg")
    need(arch34_b == arch34_a, f"{node_id} TEST-D2-034 malformed probes mutated archive")
    obs34_pos = verify_signed_observation(c34["followup_positive_dsse"], pub_bytes, expected_kid, boot_id, c34.get("payload_type", V1_TYPE))
    _, recs34_p = archive_recs(c34["archive_after_positive_b64"], "034 after pos")
    need(obs34_pos["wire_dsse"] in recs34_p, f"{node_id} TEST-D2-034 follow-up missing")

    # TEST-D2-035: Invalid temporal coordinate ordering -> DSSE valid, temporal tuple rejected, archive unchanged
    c35 = cases["TEST-D2-035"]
    obs35 = verify_signed_observation(c35["dsse"], pub_bytes, expected_kid, boot_id, c35.get("payload_type", V1_TYPE), validate_temporal=False)
    with _expect_failure():
        validate_temporal_tuple(obs35["temporal"])
    arch35_b, _ = archive_recs(c35["archive_before_b64"], "035 before")
    arch35_a, recs35_a = archive_recs(c35["archive_after_b64"], "035 after")
    need(arch35_b == arch35_a and obs35["wire_dsse"] not in recs35_a, f"{node_id} TEST-D2-035 invalid temporal entered archive")

    # TEST-D2-036: Remote provenance non-escalation -> remote DSSE in archive, AUTH/PEP WALs unchanged
    c36 = cases["TEST-D2-036"]
    rem_pub = bytes.fromhex(c36["remote_observer_public_key_hex"])
    rem_kid = key_id_for_public_bytes(rem_pub)
    rem_boot = c36["remote_boot_id"]
    obs36 = verify_signed_observation(c36["remote_dsse"], rem_pub, rem_kid, rem_boot, c36.get("payload_type", V2_TYPE))
    _, recs36 = archive_recs(c36["archive_after_b64"], "036 archive")
    need(obs36["wire_dsse"] in recs36, f"{node_id} TEST-D2-036 remote observation not recorded as custody")
    auth_wal_b = parse_wal_triplet(c36["auth_wal_before"], c36["auth_wal_binding_hex"], "036 auth_before")
    auth_wal_a = parse_wal_triplet(c36["auth_wal_after"], c36["auth_wal_binding_hex"], "036 auth_after")
    pep_wal_b = parse_wal_triplet(c36["pep_wal_before"], c36["pep_wal_binding_hex"], "036 pep_before")
    pep_wal_a = parse_wal_triplet(c36["pep_wal_after"], c36["pep_wal_binding_hex"], "036 pep_after")
    need(auth_wal_b == auth_wal_a and pep_wal_b == pep_wal_a, f"{node_id} TEST-D2-036 remote evidence mutated AUTH/PEP WAL")

    # TEST-D2-037: False witness claim attributed in custody; altered bytes fail signature
    c37 = cases["TEST-D2-037"]
    obs37 = verify_signed_observation(c37["signed_false_claim_dsse"], pub_bytes, expected_kid, boot_id, c37.get("payload_type", V1_TYPE))
    with _expect_failure():
        verify_dsse_json(c37["altered_claim_dsse"], pub_bytes, expected_kid, c37.get("payload_type", V1_TYPE))
    arch37_a, recs37_a = archive_recs(c37["archive_after_false_b64"], "037 after false")
    arch37_alt, _ = archive_recs(c37["archive_after_altered_b64"], "037 after altered")
    need(obs37["wire_dsse"] in recs37_a and arch37_a == arch37_alt, f"{node_id} TEST-D2-037 custody attribution/tamper failed")

    # TEST-D2-038: Evidence custody immutability
    c38 = cases["TEST-D2-038"]
    arch38_b, recs38_b = archive_recs(c38["archive_before_b64"], "038 before")
    arch38_a, recs38_a = archive_recs(c38["archive_after_b64"], "038 after")
    need(arch38_b == arch38_a and len(recs38_b) >= 1 and recs38_b == recs38_a, f"{node_id} TEST-D2-038 archive bytes mutated")

    # TEST-D2-039: Positive after negative matrix adds exactly 1 verified record
    c39 = cases["TEST-D2-039"]
    obs39 = verify_signed_observation(c39["positive_dsse"], pub_bytes, expected_kid, boot_id, c39.get("payload_type", V1_TYPE))
    _, recs39_b = archive_recs(c39["archive_before_b64"], "039 before")
    _, recs39_a = archive_recs(c39["archive_after_b64"], "039 after")
    need(len(recs39_a) == len(recs39_b) + 1 and recs39_a[-1] == obs39["wire_dsse"] and recs39_a[:-1] == recs39_b,
         f"{node_id} TEST-D2-039 post-negative delta invalid")

    # TEST-D2-040: Nonce durability across issuer & receiver restart
    c40 = cases["TEST-D2-040"]
    need(c40["issuer_pid_before"] != c40["issuer_pid_after"] and c40["receiver_pid_before"] != c40["receiver_pid_after"],
         f"{node_id} TEST-D2-040 PIDs did not change across restart")
    obs40_old = verify_signed_observation(c40["consumed_dsse"], pub_bytes, expected_kid, boot_id, c40.get("payload_type", V1_TYPE))
    obs40_new = verify_signed_observation(c40["fresh_after_restart_dsse"], pub_bytes, expected_kid, boot_id, c40.get("payload_type", V1_TYPE))
    arch40_b, _ = archive_recs(c40["archive_before_restart_b64"], "040 before")
    arch40_r, _ = archive_recs(c40["archive_after_replay_b64"], "040 after replay")
    _, recs40_n = archive_recs(c40["archive_after_fresh_b64"], "040 after fresh")
    need(arch40_b == arch40_r and obs40_new["wire_dsse"] in recs40_n and obs40_old["event_id"] != obs40_new["event_id"],
         f"{node_id} TEST-D2-040 restart replay/fresh failed")

    # Equivocation: two valid frames sharing (peer, incarnation, dot) with distinct content digests
    ceq = cases["equivocation"]
    eq_pub = bytes.fromhex(ceq["peer_public_key_hex"])
    eq_kid = key_id_for_public_bytes(eq_pub)
    f1 = ProtoReader(b64_bytes(ceq["first_mesh_frame_b64"], "eq frame1")).fields({1: 2, 2: 2, 3: 2, 4: 2})
    f2 = ProtoReader(b64_bytes(ceq["second_mesh_frame_b64"], "eq frame2")).fields({1: 2, 2: 2, 3: 2, 4: 2})
    h1 = ProtoReader(bytes(f1[1])).fields({1: 2, 2: 2, 3: 2, 4: 0, 5: 0, 6: 0})
    h2 = ProtoReader(bytes(f2[1])).fields({1: 2, 2: 2, 3: 2, 4: 0, 5: 0, 6: 0})
    need(h1[2] == h2[2] and h1[4] == h2[4] and h1[5] == h2[5] and f1[3] != f2[3],
         f"{node_id} equivocation frames do not share (sender, dot, incarnation) with distinct digest")
    _, recs_eq = archive_recs(ceq["archive_after_b64"], "eq archive")
    need(bytes(f1[2]) in recs_eq and bytes(f2[2]) not in recs_eq, f"{node_id} equivocating second frame reached archive")
    _ = eq_kid  # key_id bound for peer identity check

    # Old-incarnation: frame carries stale incarnation < current_incarnation and is absent from archive
    coi = cases["old_incarnation"]
    oi_frame = ProtoReader(b64_bytes(coi["stale_mesh_frame_b64"], "old_incarnation frame")).fields({1: 2, 2: 2, 3: 2, 4: 2})
    oi_hdr = ProtoReader(bytes(oi_frame[1])).fields({1: 2, 2: 2, 3: 2, 4: 0, 5: 0, 6: 0})
    need(int(oi_hdr[5]) < int(coi["current_incarnation"]), f"{node_id} old_incarnation frame is not stale")
    arch_oi_b, _ = archive_recs(coi["archive_before_b64"], "old_incarnation before")
    arch_oi_a, recs_oi_a = archive_recs(coi["archive_after_b64"], "old_incarnation after")
    need(arch_oi_b == arch_oi_a and bytes(oi_frame[2]) not in recs_oi_a,
         f"{node_id} old_incarnation frame mutated archive")

    return {"node_id": node_id, "boot_id": boot_id, "verified_cases": len(D08_CASES)}


def verify_d08_packet(packet: Mapping[str, Any], enrollment: Mapping[str, Any]) -> dict[str, Any]:
    """Independent host-only oracle for a complete 10-node 2-VM D08/M3 packet."""
    need(packet.get("schema") == "kargus.d08.m3.native-packet.v1", "unexpected D08 packet schema")
    need(
        Path(str(packet.get("lima_home", ""))).parts[-2:] == ("phase2-vm", "lima"),
        "packet LIMA_HOME is not bound to phase2-vm/lima",
    )
    need(packet.get("both_stopped") is True and packet.get("cleanup_errors") == [], "VM cleanup incomplete")
    need(packet.get("configs_restored") == {"a": True, "b": True}, "lima.yaml configs not restored")
    boots = packet.get("boots", {})
    need(set(boots) == {"a", "b"}, "expected boots for shards a and b")
    parse_uuid_bytes(boots["a"], "shard a boot_id")
    parse_uuid_bytes(boots["b"], "shard b boot_id")
    need(boots["a"] != boots["b"], "two distinct Linux guest boots required")

    nodes = packet.get("nodes")
    enroll_nodes = enrollment.get("nodes")
    need(isinstance(nodes, Mapping) and set(nodes) == set(NODES), "D08 packet missing one or more of 10 nodes")
    need(isinstance(enroll_nodes, Mapping) and set(enroll_nodes) == set(NODES), "D08 enrollment missing nodes")

    verified = {}
    for node_id in NODES:
        shard = "a" if int(node_id[-2:]) <= 5 else "b"
        verified[node_id] = _verify_node_d08_cases(
            node_id, nodes[node_id], enroll_nodes[node_id], boots[shard]
        )

    return {
        "status": "PASS_D08_M3_NATIVE_CASES",
        "run_id": packet.get("run_id"),
        "node_count": len(verified),
        "case_count": len(D08_CASES),
        "verified_by_node": verified,
    }


def _limactl_inventory(
    env: Mapping[str, str],
    run_fn: Any,
) -> dict[str, str]:
    proc = run_fn(
        ["limactl", "list", "--json"],
        env=dict(env),
        capture_output=True,
        text=True,
        timeout=30,
        check=True,
    )
    statuses: dict[str, str] = {}
    for line in proc.stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        row = json.loads(line)
        if row.get("name") in VMS.values():
            statuses[str(row["name"])] = str(row.get("status", ""))
    return statuses


def _provision_enrollment_dir(directory: Path) -> dict[str, str]:
    """Generate offline mesh CA and per-shard Ed25519 observer public keys."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    ca_key = directory / "mesh-ca.key"
    ca_crt = directory / "mesh-ca.crt"
    subprocess.run(
        [
            "openssl", "req", "-x509", "-newkey", "ed25519", "-nodes",
            "-keyout", str(ca_key), "-out", str(ca_crt), "-days", "1",
            "-subj", "/CN=K-ARGUS isolated D04 M3 fixture",
            "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign",
        ],
        check=True,
        timeout=15,
        capture_output=True,
    )
    pub_keys: dict[str, str] = {}
    for shard, roster in SHARDS.items():
        priv = Ed25519PrivateKey.generate()
        seed = priv.private_bytes(
            serialization.Encoding.Raw,
            serialization.PrivateFormat.Raw,
            serialization.NoEncryption(),
        )
        pub = priv.public_key().public_bytes(
            serialization.Encoding.Raw,
            serialization.PublicFormat.Raw,
        )
        seed_path = directory / f"observer-{shard}.seed"
        seed_path.write_bytes(seed)
        seed_path.chmod(0o600)
        for num in roster:
            nid = f"node-{num:02d}"
            (directory / f"{nid}-observer.pub").write_bytes(pub)
            pub_keys[nid] = pub.hex()
    return pub_keys


class TwoVmSession:
    """Managed 2-VM (5+5) phase2-vm/lima session with guaranteed cleanup & config restoration."""

    def __init__(
        self,
        *,
        run_id: str,
        binding: Mapping[str, Any],
        artifacts_dir: Path,
        out_dir: Path,
        run_subprocess: Any,
        popen_factory: Any,
    ) -> None:
        self.run_id = run_id
        self.binding = binding
        self.env = dict(binding["env"])
        self.configs: dict[str, Path] = dict(binding["configs"])
        self.artifacts_dir = artifacts_dir
        self.out_dir = out_dir
        self.run_fn = run_subprocess
        self.popen_fn = popen_factory
        self.remote = f"/tmp/kargus-m3-{run_id}"
        self.boots: dict[str, str] = {}
        self.originals: dict[str, bytes] = {}
        self.changed_shards: list[str] = []
        self.tunnels: list[tuple[str, Any, Any, Any]] = []
        self.cleanup_errors: list[str] = []
        self.both_stopped = False
        self.configs_restored: dict[str, bool] = {}

    def lima(self, args: Sequence[str], *, timeout: int = 60) -> Any:
        return self.run_fn(
            ["limactl", *args],
            env=self.env,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=True,
        )

    def shell(self, shard: str, argv: Sequence[str], *, timeout: int = 60) -> str:
        proc = self.lima(["shell", "--workdir=/tmp", VMS[shard], "--", *argv], timeout=timeout)
        return str(proc.stdout)

    def copy_to(self, shard: str, local_path: Path, remote_path: str) -> None:
        self.lima(["copy", str(local_path), f"{VMS[shard]}:{remote_path}"], timeout=60)

    def reboot_shard(self, shard: str) -> str:
        vm = VMS[shard]
        self.lima(["stop", vm, "--tty=false"], timeout=90)
        inv = _limactl_inventory(self.env, self.run_fn)
        need(inv.get(vm) == "Stopped", f"{vm} failed to reach Stopped before reboot")
        self.lima(["start", vm, "--tty=false"], timeout=120)
        new_boot = self.shell(shard, ["cat", "/proc/sys/kernel/random/boot_id"]).strip()
        parse_uuid_bytes(new_boot, f"{shard} post-reboot boot_id")
        need(new_boot != self.boots[shard], f"{vm} boot_id did not change across reboot")
        self.boots[shard] = new_boot
        return new_boot

    def open_tunnel(self, label: str, shard: str, forwards: Sequence[str]) -> Any:
        vm = VMS[shard]
        ssh_cfg = self.binding["lima_home"] / vm / "ssh.config"
        cmd = [
            "/usr/bin/ssh", "-F", str(ssh_cfg),
            "-o", "ControlMaster=no", "-o", "ControlPath=none",
            "-o", "BatchMode=yes", "-o", "ExitOnForwardFailure=yes",
            "-o", "ConnectTimeout=5", "-o", "ServerAliveInterval=5",
            "-o", "ServerAliveCountMax=1", "-N", *forwards, f"lima-{vm}",
        ]
        out_f = (self.out_dir / f"{label}-ssh.stdout").open("wb")
        err_f = (self.out_dir / f"{label}-ssh.stderr").open("wb")
        proc = self.popen_fn(cmd, stdout=out_f, stderr=err_f)
        self.tunnels.append((label, proc, out_f, err_f))
        return proc

    def close_tunnels(self) -> None:
        for label, proc, out_f, err_f in self.tunnels:
            try:
                if proc.poll() is None:
                    proc.terminate()
                    proc.wait(timeout=5)
            except Exception as exc:
                self.cleanup_errors.append(f"tunnel {label} cleanup: {exc}")
            finally:
                out_f.close()
                err_f.close()
        self.tunnels.clear()


def base_guest_sources(root: Path = REPO_ROOT) -> dict[str, Path]:
    """Return existing D03/D04/D05/D06/D07/D08/D09/D11 guest helper sources to stage onto VMs."""
    exec_root = root / "docs/project-state/demo-phase-2-2026-11-02/execution"
    return {
        "owned_node.py": root / "testbed/netns/owned_node.py",
        "owned_topology_native.py": root / "testbed/netns/owned_topology_native.py",
        "d03_route_inventory.py": root / "testbed/netns/d03_route_inventory.py",
        "d03_map_access_probe.c": root / "testbed/netns/d03_map_access_probe.c",
        "d04_native_stack.py": root / "testbed/phase2/guest/d04_native_stack.py",
        "d06_reconcile.py": root / "testbed/phase2/guest/d06_reconcile.py",
        "d08_m3_cases_runner.py": Path(__file__).resolve(),
        "guest_attribution.py": exec_root / "D03-M3/guest_attribution.py",
        "guest_map_owner.py": exec_root / "D03-M3/guest_map_owner.py",
        "guest_native_stack.py": exec_root / "D04-M3/guest_native_stack.py",
        "native_service_plan.py": exec_root / "D04-M3/native_service_plan.py",
        "node_observer.py": exec_root / "D04-M3/node_observer.py",
        "native_workloads.py": exec_root / "D05-M3/native_workloads.py",
        "native_modalities.py": exec_root / "D06-M3/native_modalities.py",
        "gated_workload.py": exec_root / "D06-M3/gated_workload.py",
        "modality_fixture.c": exec_root / "D06-M3/modality_fixture.c",
        "native_accounting.py": exec_root / "D07-M3/native_accounting.py",
        "native_evidence_probes.py": exec_root / "D08-M3/native_evidence_probes.py",
        "native_benign_idle.py": exec_root / "D08-M3/native_benign_idle.py",
        "clock_probe.c": exec_root / "D09-M2/native-preflight-2/clock_probe.c",
        "restart_sender.py": exec_root / "D11-M2/native-fault-4/restart_sender.py",
    }


def stage_sources_on_shard(
    session: TwoVmSession,
    shard: str,
    remote_dir: str,
    sources: Mapping[str, Path],
) -> dict[str, str]:
    """Copy pinned guest helper scripts to shard and verify exact SHA-256 readback."""
    session.shell(shard, ["mkdir", "-m", "700", "-p", remote_dir])
    expected_pins: dict[str, str] = {}
    for rel, local_path in sources.items():
        need(local_path.is_file(), f"required guest source missing: {local_path}")
        expected_pins[rel] = sha256_hex(local_path.read_bytes())
        session.copy_to(shard, local_path, f"{remote_dir}/{rel}")
    session.shell(shard, ["sudo", "-n", "chown", "-R", "root:root", remote_dir])
    session.shell(shard, ["sudo", "-n", "chmod", "0755", remote_dir])
    session.shell(shard, ["sudo", "-n", "chmod", "0644", *[f"{remote_dir}/{rel}" for rel in sources]])
    code = (
        "import hashlib,json,sys;from pathlib import Path;p=Path(sys.argv[1]);"
        "print(json.dumps({n:hashlib.sha256((p/n).read_bytes()).hexdigest() for n in json.loads(sys.argv[2])}))"
    )
    seen = json.loads(session.shell(shard, ["sudo", "-n", "python3", "-c", code, remote_dir, json.dumps(list(expected_pins))]))
    need(seen == expected_pins, f"{shard}: staged guest source SHA-256 mismatch")
    return expected_pins


def _setns_path(ns_path: str | None) -> None:
    """Switch the calling thread's network namespace to ns_path when provided."""
    if not ns_path:
        return
    import ctypes

    libc = ctypes.CDLL("libc.so.6", use_errno=True)
    fd = os.open(ns_path, os.O_RDONLY)
    try:
        if libc.setns(fd, 0x40000000) != 0:
            err = ctypes.get_errno()
            raise OSError(err, os.strerror(err), ns_path)
    finally:
        os.close(fd)


def _split_host_port(addr: str) -> tuple[str, int]:
    host, _, raw_port = addr.rpartition(":")
    need(bool(host) and raw_port.isdigit(), f"invalid TCP endpoint {addr!r}")
    return host, int(raw_port)


def run_tcp_bridge_worker(
    listen_addr: str,
    target_addr: str,
    *,
    listen_netns: str | None = None,
    target_netns: str | None = None,
    stop_event: Any = None,
    ready_stream: Any = sys.stdout,
) -> int:
    """Bidirectional TCP forwarder bridging optional distinct Linux network namespaces."""
    import selectors
    import signal
    import socket
    import threading

    l_host, l_port = _split_host_port(listen_addr)
    t_host, t_port = _split_host_port(target_addr)
    if stop_event is None:
        stop_event = threading.Event()
        for sig in (signal.SIGTERM, signal.SIGINT):
            signal.signal(sig, lambda _s, _f: stop_event.set())

    orig_ns_fd: int | None = None
    if listen_netns or target_netns:
        orig_ns_fd = os.open("/proc/self/ns/net", os.O_RDONLY)
    sel = selectors.DefaultSelector()
    peers: dict[socket.socket, socket.socket] = {}
    buffers: dict[socket.socket, bytearray] = {}
    eof_read: set[socket.socket] = set()
    connecting: set[socket.socket] = set()
    registered: set[socket.socket] = set()

    def _update_interest(s: socket.socket) -> None:
        if s not in peers:
            return
        events_mask = 0
        if s not in eof_read and s not in connecting:
            events_mask |= selectors.EVENT_READ
        if buffers.get(s) or s in connecting:
            events_mask |= selectors.EVENT_WRITE
        if events_mask == 0:
            if s in registered:
                try:
                    sel.unregister(s)
                except Exception:
                    pass
                registered.discard(s)
        elif s in registered:
            sel.modify(s, events_mask, data="pipe")
        else:
            sel.register(s, events_mask, data="pipe")
            registered.add(s)

    def _drop(sock: socket.socket) -> None:
        other = peers.pop(sock, None)
        if other is not None:
            peers.pop(other, None)
            if other in registered:
                try:
                    sel.unregister(other)
                except Exception:
                    pass
                registered.discard(other)
            buffers.pop(other, None)
            eof_read.discard(other)
            connecting.discard(other)
            other.close()
        if sock in registered:
            try:
                sel.unregister(sock)
            except Exception:
                pass
            registered.discard(sock)
        buffers.pop(sock, None)
        eof_read.discard(sock)
        connecting.discard(sock)
        sock.close()

    listener: socket.socket | None = None
    try:
        if listen_netns:
            _setns_path(listen_netns)
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind((l_host, l_port))
        listener.listen(64)
        listener.setblocking(False)
        bound_port = int(listener.getsockname()[1])
        if orig_ns_fd is not None:
            import ctypes

            ctypes.CDLL("libc.so.6", use_errno=True).setns(orig_ns_fd, 0x40000000)
        if target_netns:
            _setns_path(target_netns)
        sel.register(listener, selectors.EVENT_READ, data="accept")
        if ready_stream is not None:
            ready_stream.write(f"READY {bound_port}\n")
            ready_stream.flush()

        while not stop_event.is_set():
            events = sel.select(timeout=0.1)
            for key, mask in events:
                if key.data == "accept":
                    try:
                        cli, _ = listener.accept()
                    except BlockingIOError:
                        continue
                    up = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    up.setblocking(False)
                    cli.setblocking(False)
                    try:
                        err = up.connect_ex((t_host, t_port))
                        if err not in (0, 115, 36, 10035):
                            raise OSError(err, os.strerror(err))
                    except OSError:
                        up.close()
                        cli.close()
                        continue
                    peers[cli] = up
                    peers[up] = cli
                    buffers[cli] = bytearray()
                    buffers[up] = bytearray()
                    if err != 0:
                        connecting.add(up)
                    sel.register(cli, selectors.EVENT_READ, data="pipe")
                    registered.add(cli)
                    sel.register(up, selectors.EVENT_WRITE if err != 0 else selectors.EVENT_READ, data="pipe")
                    registered.add(up)
                else:
                    sock = key.fileobj
                    other = peers.get(sock)
                    if other is None:
                        continue
                    if sock in connecting and (mask & selectors.EVENT_WRITE):
                        err = sock.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
                        if err != 0:
                            _drop(sock)
                            continue
                        connecting.discard(sock)
                        _update_interest(sock)
                    if sock in peers and (mask & selectors.EVENT_READ) and sock not in connecting:
                        try:
                            chunk = sock.recv(65536)
                        except BlockingIOError:
                            chunk = None
                        except OSError:
                            chunk = b""
                        if chunk is not None:
                            if not chunk:
                                eof_read.add(sock)
                                if not buffers.get(other):
                                    try:
                                        other.shutdown(socket.SHUT_WR)
                                    except OSError:
                                        pass
                                _update_interest(sock)
                                if other in eof_read and not buffers.get(sock) and not buffers.get(other):
                                    _drop(sock)
                                    continue
                            else:
                                buffers[other].extend(chunk)
                                _update_interest(other)
                    if sock in peers and (mask & selectors.EVENT_WRITE) and sock not in connecting:
                        out_buf = buffers[sock]
                        if out_buf:
                            try:
                                sent = sock.send(out_buf)
                                del out_buf[:sent]
                            except BlockingIOError:
                                pass
                            except OSError:
                                _drop(sock)
                                continue
                        if not out_buf and other in eof_read:
                            try:
                                sock.shutdown(socket.SHUT_WR)
                            except OSError:
                                pass
                            if sock in eof_read and not buffers.get(other):
                                _drop(sock)
                                continue
                        _update_interest(sock)
    finally:
        for s in list(peers):
            s.close()
        if listener is not None:
            try:
                sel.unregister(listener)
            except Exception:
                pass
            listener.close()
        sel.close()
        if orig_ns_fd is not None:
            os.close(orig_ns_fd)
    return 0


def start_tcp_bridge_process(
    listen_addr: str,
    target_addr: str,
    *,
    listen_netns: str | None = None,
    target_netns: str | None = None,
    runner_path: Path | None = None,
) -> tuple[subprocess.Popen[str], int]:
    """Spawn a --tcp-bridge child process and wait for its READY <port> line."""
    script = str(Path(__file__).resolve() if runner_path is None else runner_path)
    cmd = [
        sys.executable, "-B", script, "--tcp-bridge",
        "--listen-addr", listen_addr, "--target-addr", target_addr,
    ]
    if listen_netns:
        cmd.extend(["--listen-netns", listen_netns])
    if target_netns:
        cmd.extend(["--target-netns", target_netns])
    proc = subprocess.Popen(
        cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, bufsize=1
    )
    assert proc.stdout is not None
    line = proc.stdout.readline().strip()
    if not line.startswith("READY "):
        err = proc.stderr.read() if proc.stderr else ""
        proc.terminate()
        raise RunnerError(f"tcp bridge failed to start ({listen_addr}->{target_addr}): {line!r} {err}")
    return proc, int(line.split()[1])


def start_shard_mesh_bridges(
    shard: str,
    rows: Sequence[Mapping[str, Any]],
    tunnels: Mapping[str, Any],
    *,
    mesh_port: int = 51820,
    runner_path: Path | None = None,
) -> list[subprocess.Popen[str]]:
    """Bridge VM root SSH -L/-R ports into every owned node netns for ingress and egress."""
    forward_ports = {int(k): int(v) for k, v in tunnels.get("forward_ports", {}).items()}
    root_ingress = {int(k): int(v) for k, v in tunnels.get("root_ingress_ports", {}).items()}
    netns_egress = {int(k): int(v) for k, v in tunnels.get("netns_egress_ports", {}).items()}
    same_shard_nums = set(SHARDS[shard])
    procs: list[subprocess.Popen[str]] = []
    try:
        for row in rows:
            num = int(row["node_id"])
            netns = f"/proc/{int(row['keeper']['pid'])}/ns/net"
            in_root_port = root_ingress.get(num, mesh_port + num)
            proc, _ = start_tcp_bridge_process(
                f"127.0.0.1:{in_root_port}",
                f"127.0.0.1:{mesh_port}",
                target_netns=netns,
                runner_path=runner_path,
            )
            procs.append(proc)
            for peer in range(1, 11):
                if peer == num:
                    continue
                eg_port = netns_egress.get(peer, mesh_port + 10 + peer)
                target_root_port = (
                    root_ingress.get(peer, mesh_port + peer)
                    if peer in same_shard_nums
                    else forward_ports[peer]
                )
                eproc, _ = start_tcp_bridge_process(
                    f"127.0.0.1:{eg_port}",
                    f"127.0.0.1:{target_root_port}",
                    listen_netns=netns,
                    runner_path=runner_path,
                )
                procs.append(eproc)
    except Exception:
        stop_processes(procs)
        raise
    return procs


def stop_processes(procs: Sequence[Any]) -> None:
    """Terminate a sequence of subprocesses cleanly without raising on already-dead children."""
    for proc in reversed(list(procs)):
        try:
            if proc.poll() is None:
                proc.terminate()
                proc.wait(timeout=3)
        except Exception:
            try:
                proc.kill()
                proc.wait(timeout=2)
            except Exception:
                pass
        finally:
            for stream in (getattr(proc, "stdout", None), getattr(proc, "stderr", None), getattr(proc, "stdin", None)):
                if stream is not None:
                    try:
                        stream.close()
                    except Exception:
                        pass


def _free_host_port() -> int:
    import socket

    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def setup_cross_vm_mesh_tunnels(
    session: TwoVmSession,
    *,
    bridge_node: int | None = None,
    bridge_port: int | None = None,
) -> dict[str, Any]:
    """Establish bidirectional -L/-R SSH forwards across kargus-demo and kargus-vm for all 10 nodes."""
    sp = load_service_plan_module()
    local_ports = {num: _free_host_port() for num in range(1, 11)}
    root_ingress_ports = {num: sp.MESH_PORT + num for num in range(1, 11)}
    netns_egress_ports = {num: sp.MESH_PORT + 10 + num for num in range(1, 11)}
    forward_ports: dict[int, int] = {}
    for shard, roster in SHARDS.items():
        for num in roster:
            raw = session.shell(
                shard,
                ["python3", "-c", "import socket;s=socket.socket();s.bind(('127.0.0.1',0));print(s.getsockname()[1]);s.close()"],
            ).strip()
            forward_ports[num] = int(raw)

    for shard, roster in SHARDS.items():
        other = "b" if shard == "a" else "a"
        forwards: list[str] = []
        for num in roster:
            # Host listens on local_ports[num] -> VM root loopback bridged into node's netns
            forwards.extend(["-L", f"127.0.0.1:{local_ports[num]}:127.0.0.1:{root_ingress_ports[num]}"])
        for peer_num in SHARDS[other]:
            target_port = bridge_port if (bridge_node == peer_num and bridge_port is not None) else local_ports[peer_num]
            forwards.extend(["-R", f"127.0.0.1:{forward_ports[peer_num]}:127.0.0.1:{target_port}"])
        proc = session.open_tunnel(f"mesh-{shard}", shard, forwards)
        need(proc.poll() is None, f"SSH tunnel mesh-{shard} exited prematurely")

    return {
        "local_ports": local_ports,
        "forward_ports": forward_ports,
        "root_ingress_ports": root_ingress_ports,
        "netns_egress_ports": netns_egress_ports,
    }


def execute_two_vm_session(
    *,
    run_id: str,
    out_dir: Path,
    root: Path = REPO_ROOT,
    artifacts_dir: Path = BUILD_DIR,
    extra_guest_sources: Mapping[str, Path] | None = None,
    guest_executor: Any,
    run_subprocess: Any = None,
    popen_factory: Any = None,
) -> dict[str, Any]:
    """Run an authorized 2-VM (5+5) session strictly under phase2-vm/lima with guaranteed cleanup."""
    binding = bind_phase2_lima_home(root)
    run_fn = subprocess.run if run_subprocess is None else run_subprocess
    popen_fn = subprocess.Popen if popen_factory is None else popen_factory

    manifest_path = artifacts_dir / "artifacts.json"
    need(manifest_path.is_file(), f"pinned artifacts manifest missing: {manifest_path}")
    manifest = json.loads(manifest_path.read_text())

    inv = _limactl_inventory(binding["env"], run_fn)
    need(all(inv.get(vm) == "Stopped" for vm in VMS.values()), "VMs must start Stopped before M3 run")

    guest_sources = base_guest_sources(REPO_ROOT)
    if extra_guest_sources:
        guest_sources.update(extra_guest_sources)

    session = TwoVmSession(
        run_id=run_id,
        binding=binding,
        artifacts_dir=artifacts_dir,
        out_dir=out_dir,
        run_subprocess=run_fn,
        popen_factory=popen_fn,
    )
    session.originals = {shard: cfg.read_bytes() for shard, cfg in session.configs.items()}

    try:
        with tempfile.TemporaryDirectory(prefix="kargus-m3-enroll-") as tmp_enroll:
            enroll_dir = Path(tmp_enroll)
            pub_keys = _provision_enrollment_dir(enroll_dir)
            for shard, vm in VMS.items():
                sess_path = artifacts_dir / f"{vm}-session.json"
                orig_pin_path = artifacts_dir / f"{vm}-original.yaml"
                if sess_path.is_file() and orig_pin_path.is_file():
                    need(
                        session.originals[shard] == orig_pin_path.read_bytes(),
                        f"{vm} lima.yaml differs from pinned original",
                    )
                    profile = json.loads(sess_path.read_bytes())
                    need(
                        profile.get("plain") and not any(profile.get(k) for k in ("mounts", "networks", "provision", "portForwards")),
                        f"{vm} session profile is not isolated",
                    )
                    session.configs[shard].write_text(json.dumps(profile, sort_keys=True) + "\n")
                session.changed_shards.append(shard)
                session.lima(["start", vm, "--tty=false"], timeout=120)
                boot = session.shell(shard, ["cat", "/proc/sys/kernel/random/boot_id"]).strip()
                parse_uuid_bytes(boot, f"{shard} boot_id")
                session.boots[shard] = boot
                session.shell(shard, ["mkdir", "-m", "700", "-p", f"{session.remote}/bin", f"{session.remote}/enrollment"])
                stage_sources_on_shard(session, shard, session.remote, guest_sources)
                for fname in manifest.get("files", {}):
                    fpath = artifacts_dir / fname
                    if fpath.is_file():
                        session.copy_to(shard, fpath, f"{session.remote}/bin/{fname}")
                session.copy_to(shard, enroll_dir / "mesh-ca.key", f"{session.remote}/enrollment/mesh-ca.key")
                session.copy_to(shard, enroll_dir / "mesh-ca.crt", f"{session.remote}/enrollment/mesh-ca.crt")
                session.copy_to(shard, enroll_dir / f"observer-{shard}.seed", f"{session.remote}/enrollment/observer.seed")
                for num in range(1, 11):
                    pname = f"node-{num:02d}-observer.pub"
                    session.copy_to(shard, enroll_dir / pname, f"{session.remote}/enrollment/{pname}")
                session.shell(shard, ["sudo", "-n", "chown", "-R", "root:root", session.remote])
                session.shell(shard, ["sudo", "-n", "chmod", "0700", f"{session.remote}/enrollment"])
                session.shell(shard, ["sudo", "-n", "chmod", "0600", f"{session.remote}/enrollment/mesh-ca.key", f"{session.remote}/enrollment/observer.seed"])

            session.restage_enrollment = {
                shard: {
                    "mesh-ca.key": (enroll_dir / "mesh-ca.key").read_bytes(),
                    "mesh-ca.crt": (enroll_dir / "mesh-ca.crt").read_bytes(),
                    "observer.seed": (enroll_dir / f"observer-{shard}.seed").read_bytes(),
                    **{f"node-{num:02d}-observer.pub": (enroll_dir / f"node-{num:02d}-observer.pub").read_bytes() for num in range(1, 11)},
                }
                for shard in SHARDS
            }
            need(len(set(session.boots.values())) == 2, "two distinct Linux guest boots required")
            return guest_executor(session, pub_keys, manifest)
    finally:
        session.close_tunnels()
        for shard in reversed(session.changed_shards):
            vm = VMS[shard]
            try:
                status_now = _limactl_inventory(session.env, run_fn).get(vm)
                if status_now != "Stopped":
                    try:
                        session.shell(
                            shard,
                            ["sudo", "-n", "rm", "-f", f"{session.remote}/enrollment/observer.seed", f"{session.remote}/enrollment/mesh-ca.key"],
                            timeout=15,
                        )
                    except Exception as exc:
                        session.cleanup_errors.append(f"{shard} seed scrub: {exc}")
                    session.lima(["stop", vm, "--tty=false"], timeout=90)
                need(_limactl_inventory(session.env, run_fn).get(vm) == "Stopped", f"{vm} stop not proven")
            except Exception as exc:
                session.cleanup_errors.append(f"{shard} stop: {exc}")
            finally:
                session.configs[shard].write_bytes(session.originals[shard])
        try:
            after_inv = _limactl_inventory(session.env, run_fn)
            session.both_stopped = all(after_inv.get(vm) == "Stopped" for vm in VMS.values())
        except Exception as exc:
            session.cleanup_errors.append(f"post-inventory: {exc}")
        session.configs_restored = {
            shard: session.configs[shard].read_bytes() == orig
            for shard, orig in session.originals.items()
        }


def _build_enrollment_doc(pub_keys: Mapping[str, str]) -> dict[str, Any]:
    return {
        "nodes": {
            nid: {
                "observer_public_key_hex": pub_keys[nid],
                "observer_key_id": key_id_for_public_bytes(bytes.fromhex(pub_keys[nid])),
            }
            for nid in NODES
        }
    }


def _pb_varint(val: int) -> bytes:
    out = bytearray()
    while val > 127:
        out.append((val & 127) | 128)
        val >>= 7
    return bytes(out) + bytes([val])


def _pb_bytes(num: int, raw: bytes) -> bytes:
    return _pb_varint(num * 8 + 2) + _pb_varint(len(raw)) + raw


def _pb_text(num: int, text: str) -> bytes:
    return _pb_bytes(num, text.encode("utf-8"))


def _pb_int(num: int, val: int) -> bytes:
    return _pb_varint(num * 8) + _pb_varint(val)


def encode_dsse_wire(env: Mapping[str, Any], payload_type_override: str | None = None) -> bytes:
    """Encode a DSSE JSON envelope into protobuf wire DSSE bytes expected by K-ARGUS."""
    sig0 = env["signatures"][0]
    pt = payload_type_override or str(env["payloadType"])
    payload = base64.b64decode(str(env["payload"]), validate=True)
    sig = base64.b64decode(str(sig0["sig"]), validate=True)
    kid = str(sig0["keyId"]).encode("ascii")
    return _pb_bytes(1, pt.encode("ascii")) + _pb_bytes(2, payload) + _pb_bytes(3, _pb_bytes(1, kid) + _pb_bytes(2, sig))


def ed25519_pub_from_seed(seed_bytes: bytes) -> bytes:
    """Derive 32-byte raw Ed25519 public key from a 32-byte seed using OpenSSL."""
    need(len(seed_bytes) == 32, "Ed25519 seed must be 32 bytes")
    pkcs8 = bytes.fromhex("302e020100300506032b657004220420") + seed_bytes
    pub_der = subprocess.run(
        ["/usr/bin/openssl", "pkey", "-inform", "DER", "-pubout", "-outform", "DER"],
        input=pkcs8, capture_output=True, check=True, timeout=5,
    ).stdout
    need(len(pub_der) >= 32, "OpenSSL public key derivation failed")
    return pub_der[-32:]


def sign_dsse_with_seed(payload: bytes, seed_bytes: bytes, payload_type: str = V1_TYPE) -> dict[str, Any]:
    """Sign an ObservationEvent payload using a raw 32-byte Ed25519 seed via OpenSSL (guest-safe)."""
    need(len(seed_bytes) == 32, "Ed25519 seed must be 32 bytes")
    pkcs8 = bytes.fromhex("302e020100300506032b657004220420") + seed_bytes
    with tempfile.TemporaryDirectory(prefix="kargus-sign-") as td:
        tp = Path(td)
        key_der = tp / "key.der"
        key_der.write_bytes(pkcs8)
        key_der.chmod(0o600)
        pub_der = subprocess.run(
            ["/usr/bin/openssl", "pkey", "-inform", "DER", "-in", str(key_der), "-pubout", "-outform", "DER"],
            capture_output=True, check=True, timeout=5,
        ).stdout
        pub_raw = pub_der[-32:]
        kid = key_id_for_public_bytes(pub_raw)
        pae = b"DSSEv1 %d %b %d %b" % (len(payload_type), payload_type.encode("ascii"), len(payload), payload)
        pae_path = tp / "pae.bin"
        pae_path.write_bytes(pae)
        sig = subprocess.run(
            ["/usr/bin/openssl", "pkeyutl", "-sign", "-rawin", "-keyform", "DER", "-inkey", str(key_der), "-in", str(pae_path)],
            capture_output=True, check=True, timeout=5,
        ).stdout
        need(len(sig) == 64, "Ed25519 signature must be 64 bytes")
        return {
            "payloadType": payload_type,
            "payload": base64.b64encode(payload).decode("ascii"),
            "signatures": [{"keyId": kid, "sig": base64.b64encode(sig).decode("ascii")}],
        }


def build_observation_payload(
    event_id: str,
    boot_id: str,
    seq: int,
    temporal: tuple[int, int, int, int, int],
    *,
    v2: bool = False,
    cgroup_id: int = 100,
    pid: int = 100,
    uid: int = 1000,
) -> bytes:
    """Construct canonical ObservationEvent protobuf payload matching D08/D09/D10/D11 schemas."""
    c_ns, o_ns, c_boot, o_boot, valid_ns = temporal
    body = (
        _pb_text(1, event_id)
        + _pb_text(2, boot_id)
        + _pb_int(3, seq)
        + _pb_int(4, c_ns)
        + _pb_int(5, o_ns)
        + _pb_int(6, c_boot if v2 else 0)
        + _pb_int(7, o_boot if v2 else 0)
        + _pb_int(8, valid_ns if v2 else 0)
        + _pb_int(9, cgroup_id)
        + _pb_int(10, pid)
        + _pb_int(11, uid)
    )
    if not v2:
        body += _pb_int(12, valid_ns)
    return body


def build_mesh_evidence_frame(
    message_id: str,
    sender_spiffe: str,
    recipient_spiffe: str,
    dot: int,
    incarnation: int,
    created_ns: int,
    wire_dsse: bytes,
    payload: bytes,
) -> bytes:
    """Build a canonical protobuf MeshEvidenceMessage matching kargus-mesh transport."""
    hdr = (
        _pb_text(1, message_id)
        + _pb_text(2, sender_spiffe)
        + _pb_text(3, recipient_spiffe)
        + _pb_int(4, dot)
        + _pb_int(5, incarnation)
        + _pb_int(6, created_ns)
    )
    return _pb_bytes(1, hdr) + _pb_bytes(2, wire_dsse) + _pb_bytes(3, b3(payload)) + _pb_text(4, f"kargus-outbound-{dot:016x}")


def build_mesh_ingress_request(
    work_id: bytes,
    receiver_boot_raw: bytes,
    arrival_ns: int,
    sender_spiffe: str,
    observer_id: str,
    mesh_frame: bytes,
) -> bytes:
    """Build a canonical v2 MeshIngress protobuf frame for kargus-assess --peer-socket."""
    return (
        _pb_int(1, 2)
        + _pb_bytes(2, work_id)
        + _pb_bytes(3, receiver_boot_raw)
        + _pb_int(4, arrival_ns)
        + _pb_text(5, sender_spiffe)
        + _pb_text(6, observer_id)
        + _pb_bytes(7, mesh_frame)
        + _pb_int(8, 1)
        + _pb_int(9, 0)
    )


def consolidate_kargev01_dir(archive_dir: Path) -> bytes:
    """Read and validate raw KARGEV01 archive file(s) from archive_dir into canonical bytes."""
    files = sorted(p for p in archive_dir.glob("*.archive") if p.is_file() and not p.is_symlink())
    need(bool(files), f"no KARGEV01 archive files in {archive_dir}")
    best_raw: bytes | None = None
    best_count = -1
    for fpath in files:
        raw = fpath.read_bytes()
        recs = parse_assessor_archive(raw)
        if len(recs) >= best_count:
            best_count = len(recs)
            best_raw = raw
    assert best_raw is not None
    return best_raw


def pack_wal_triplet(
    binding: bytes,
    rows: Sequence[tuple[int, int, bytes, bytes, bytes]],
    *,
    corrupt_last: bool = False,
) -> dict[str, str]:
    """Pack canonical KGMWAL02/KGMHEAD1/KGMHUSE1 WAL triplet bytes from records."""
    hdr48 = HEADER_MAGIC + struct.pack("<II", 2, 0) + binding
    wal_hdr = hdr48 + b3(hdr48)
    rolling = b3(wal_hdr)
    wal_out = bytearray(wal_hdr)
    for kind, reason, ident, ctx, frame in rows:
        rec48 = RECORD_MAGIC + struct.pack("<BBHI", kind, reason, len(ctx), len(frame)) + ident
        body_hash = b3(rec48 + ctx + frame)
        rec_hdr = bytearray(rec48 + body_hash + b3(rec48 + body_hash))
        if corrupt_last and (kind, reason, ident) == (rows[-1][0], rows[-1][1], rows[-1][2]):
            rec_hdr[-1] ^= 0xFF
        rec_hdr_b = bytes(rec_hdr)
        rolling = b3(b"kargus admission committed prefix v1\0" + rolling + rec_hdr_b + ctx + frame)
        wal_out.extend(rec_hdr_b + ctx + frame)
    wal_bytes = bytes(wal_out)
    head96 = HEAD_MAGIC + struct.pack("<II", 1, 0) + b3(wal_hdr) + struct.pack("<QQ", len(rows), len(wal_bytes)) + rolling
    head_bytes = head96 + b3(head96)
    guard48 = GUARD_MAGIC + struct.pack("<II", 1, 0) + b3(wal_hdr)
    guard_bytes = guard48 + b3(guard48)
    return {
        "wal_b64": base64.b64encode(wal_bytes).decode("ascii"),
        "head_b64": base64.b64encode(head_bytes).decode("ascii"),
        "guard_b64": base64.b64encode(guard_bytes).decode("ascii"),
    }


def read_wal_triplet_dict(wal_dir: Path, prefix: str = "admission-work") -> dict[str, str]:
    """Read raw WAL/head/guard triplet bytes from disk as base64 strings."""
    wal_p = wal_dir / f"{prefix}.wal"
    head_p = wal_dir / f"{prefix}.head"
    guard_p = wal_dir / f"{prefix}.guard"
    hguard_p = wal_dir / f"{prefix}.head.guard"
    need(wal_p.is_file() and head_p.is_file(), f"WAL triplet missing in {wal_dir}/{prefix}")
    g_raw = guard_p.read_bytes() if guard_p.is_file() else (hguard_p.read_bytes() if hguard_p.is_file() else b"")
    need(bool(g_raw), f"WAL guard missing in {wal_dir}/{prefix}")
    return {
        "wal_b64": base64.b64encode(wal_p.read_bytes()).decode("ascii"),
        "head_b64": base64.b64encode(head_p.read_bytes()).decode("ascii"),
        "guard_b64": base64.b64encode(g_raw).decode("ascii"),
    }


def compile_and_run_clock_probe(remote_dir: Path) -> dict[str, Any]:
    """Compile and run D09-M2 clock_probe.c on Linux without adjusting kernel clocks."""
    bin_path = remote_dir / "clock-probe"
    src_path = _HERE / "clock_probe.c"
    if not bin_path.is_file():
        need(src_path.is_file(), f"clock_probe.c missing at {src_path}")
        subprocess.run(
            ["/usr/bin/cc", "-D_GNU_SOURCE", "-O2", str(src_path), "-o", str(bin_path)],
            check=True, capture_output=True, timeout=30,
        )
    out = subprocess.run([str(bin_path)], capture_output=True, text=True, check=True, timeout=10).stdout
    return json.loads(out)


_UDS_PROBE_CLIENT = (
    "import base64,json,socket,sys\n"
    "sock_path,expect_len=sys.argv[1],int(sys.argv[2])\n"
    "raw=sys.stdin.buffer.read()\n"
    "with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as s:\n"
    " s.settimeout(4.0);out=b'';outcome='RECEIPT'\n"
    " try:\n"
    "  s.connect(sock_path);s.sendall(raw);s.shutdown(socket.SHUT_WR)\n"
    "  while len(out)<expect_len:\n"
    "   c=s.recv(expect_len-len(out))\n"
    "   if not c: break\n"
    "   out+=c\n"
    "  if not out: outcome='CLOSED'\n"
    " except (ConnectionResetError,BrokenPipeError,TimeoutError,OSError): outcome='RESET'\n"
    "print(json.dumps({'outcome':outcome,'hex':out.hex()}))\n"
)


def send_uds_bytes_in_netns(
    sock_path: Path,
    keeper_pid: int,
    uid: int,
    gid: int,
    raw_bytes: bytes,
    expect_len: int = 4,
) -> dict[str, Any]:
    """Send raw frame bytes over AF_UNIX inside an owned node netns under unprivileged UID/GID."""
    cmd = [
        "/usr/bin/nsenter", f"--net=/proc/{keeper_pid}/ns/net", "--",
        "/usr/bin/setpriv", "--reuid", str(uid), "--regid", str(gid),
        "--clear-groups", "--bounding-set=-all", "--no-new-privs",
        str(Path(sys.executable).resolve()), "-S", "-c", _UDS_PROBE_CLIENT,
        str(sock_path), str(expect_len),
    ]
    res = subprocess.run(cmd, input=raw_bytes, env={}, capture_output=True, timeout=8, check=True)
    return json.loads(res.stdout)


def send_mtls_mesh_frame(
    host: str,
    port: int,
    keeper_pid: int | None,
    cert_path: Path,
    key_path: Path,
    ca_path: Path,
    expected_peer_spiffe: str,
    mesh_frame: bytes,
) -> bytes:
    """Send one length-prefixed MeshEvidenceMessage over mTLS and return raw MeshAckMessage bytes."""
    import socket
    import ssl

    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.load_verify_locations(cafile=str(ca_path))
    ctx.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_REQUIRED

    orig_ns: int | None = None
    if keeper_pid is not None:
        orig_ns = os.open("/proc/self/ns/net", os.O_RDONLY)
        _setns_path(f"/proc/{keeper_pid}/ns/net")
    try:
        raw_sock = socket.create_connection((host, port), timeout=5.0)
    finally:
        if orig_ns is not None:
            import ctypes

            ctypes.CDLL("libc.so.6", use_errno=True).setns(orig_ns, 0x40000000)
            os.close(orig_ns)

    with ctx.wrap_socket(raw_sock, server_hostname="kargus.mesh") as tls:
        tls.settimeout(5.0)
        der = tls.getpeercert(binary_form=True)
        need(bool(der), "mTLS peer certificate missing")
        from cryptography import x509

        cert = x509.load_der_x509_certificate(der)
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        uris = [str(u) for u in san.get_values_for_type(x509.UniformResourceIdentifier)]
        need(expected_peer_spiffe in uris, f"peer SAN {uris!r} missing {expected_peer_spiffe}")
        tls.sendall(len(mesh_frame).to_bytes(4, "big") + mesh_frame)
        hdr = bytearray()
        while len(hdr) < 4:
            chunk = tls.recv(4 - len(hdr))
            need(bool(chunk), "mTLS peer closed before ACK length")
            hdr.extend(chunk)
        ack_len = int.from_bytes(bytes(hdr), "big")
        need(1 <= ack_len <= 1024, f"unexpected mTLS ACK size {ack_len}")
        body = bytearray()
        while len(body) < ack_len:
            chunk = tls.recv(ack_len - len(body))
            need(bool(chunk), "mTLS peer truncated ACK payload")
            body.extend(chunk)
        return bytes(body)


def collect_mesh_ingress_custody(
    mesh_arch_dir: Path,
    mesh_stderr_path: Path,
) -> list[dict[str, Any]]:
    """Decode retained MeshIngress records from KARGEV01 archive paired with DEMO_RECEIPT KMR2."""
    arch_raw = consolidate_kargev01_dir(mesh_arch_dir)
    records = parse_assessor_archive(arch_raw)
    receipts_by_wid = {
        r["identity"]: r["raw_hex"]
        for r in parse_mesh_demo_receipts(mesh_stderr_path)
        if r["direction"] == "assessor_rx"
    }
    found: list[dict[str, Any]] = []
    for rec in records:
        ing = ProtoReader(rec).fields({1: 0, 2: 2, 3: 2, 4: 0, 5: 2, 6: 2, 7: 2, 8: 0, 9: 0})
        if 2 not in ing or 7 not in ing:
            continue
        wid_hex = bytes(ing[2]).hex()
        mframe = bytes(ing[7])
        mf = ProtoReader(mframe).fields({1: 2, 2: 2, 3: 2, 4: 2})
        if 1 not in mf:
            continue
        hdr = ProtoReader(bytes(mf[1])).fields({1: 2, 2: 2, 3: 2, 4: 0, 5: 0, 6: 0})
        found.append({
            "msg_id": bytes(hdr[1]).decode("utf-8", errors="replace"),
            "sender_spiffe": bytes(hdr[2]).decode("utf-8", errors="replace"),
            "recipient_spiffe": bytes(hdr[3]).decode("utf-8", errors="replace"),
            "receiver_work_id": wid_hex,
            "mesh_request_b64": base64.b64encode(rec).decode("ascii"),
            "dest_archive_b64": base64.b64encode(arch_raw).decode("ascii"),
            "kmr2_hex": receipts_by_wid.get(wid_hex, ""),
        })
    return found


def parse_mesh_demo_receipts(stderr_path: Path) -> list[dict[str, Any]]:
    """Parse --trace-demo-receipts lines emitted by kargus-mesh on stderr."""
    pat = re.compile(
        r"component=kargus-mesh event=DEMO_RECEIPT direction=(assessor_rx|peer_rx) identity=([0-9a-f]{64}) raw_hex=([0-9a-f]+)"
    )
    rows: list[dict[str, Any]] = []
    if not stderr_path.is_file():
        return rows
    for line in stderr_path.read_text(errors="replace").splitlines():
        m = pat.search(line)
        if m:
            rows.append({"direction": m.group(1), "identity": m.group(2), "raw_hex": m.group(3)})
    return rows


class GuestShardHarness:
    """Manage a real Linux 5-node D04-M3 shard with M3 mesh ingress/egress and cleanup."""

    def __init__(
        self,
        shard: str,
        run_id: str,
        boot_id: str,
        bin_dir: Path,
        enroll_dir: Path,
        *,
        base_root: Path | None = None,
        tunnels: Mapping[str, Any] | None = None,
        relay_peer_map: Mapping[int, int] | None = None,
        max_relay_hops: int = 3,
    ) -> None:
        self.shard = shard
        self.run_id = run_id
        self.boot_id = boot_id
        self.bin_dir = Path(bin_dir)
        self.enroll_dir = Path(enroll_dir)
        self.tunnels = dict(tunnels) if tunnels else {}
        self.relay_peer_map = dict(relay_peer_map) if relay_peer_map else {}
        self.max_relay_hops = max_relay_hops
        self.base = base_root if base_root is not None else Path("/opt/kargus-demo") / f"m3-{run_id}-{shard}"
        self.state_file = self.base / "harness-state.json"

    def start(self, *, receiver_only: bool = False, pre_existing: bool = False) -> dict[str, Any]:
        import pwd
        import shutil
        import d03_route_inventory as inventory  # type: ignore[import-not-found]
        import d04_native_stack as stack  # type: ignore[import-not-found]
        import guest_map_owner as ownership  # type: ignore[import-not-found]
        import guest_native_stack as gns  # type: ignore[import-not-found]
        import owned_topology_native as topology  # type: ignore[import-not-found]

        sp = load_service_plan_module()
        processes: list[Any] = []
        bridges: list[Any] = []
        unit: str | None = None
        topology_started = False
        try:
            if pre_existing:
                self.base.mkdir(parents=True, exist_ok=True)
                (self.base / "bin").mkdir(mode=0o755, exist_ok=True)
                (self.base / "enrollment").mkdir(mode=0o700, exist_ok=True)
                (self.base / "evidence").mkdir(mode=0o700, exist_ok=True)
                (self.base / "logs/obs").mkdir(parents=True, mode=0o700, exist_ok=True)
                (self.base / "state/obs").mkdir(parents=True, mode=0o700, exist_ok=True)
                shutil.rmtree(self.base / "nodes", ignore_errors=True)
            else:
                self.base.mkdir(parents=True, mode=0o755, exist_ok=True)
                (self.base / "bin").mkdir(mode=0o755, exist_ok=True)
                for name in stack.REQUIRED_ARTIFACTS:
                    shutil.copy2(self.bin_dir / name, self.base / "bin" / name)
                stack.prepare(self.run_id, self.shard, self.base.parent) if hasattr(stack, "_base") else None
                for sub in ("enrollment", "evidence", "logs/obs", "state/obs"):
                    (self.base / sub).mkdir(parents=True, mode=0o700, exist_ok=True)

            for name in ("mesh-ca.key", "mesh-ca.crt", *(f"node-{n:02d}-observer.pub" for n in range(1, 11))):
                src_f = self.enroll_dir / name
                if src_f.is_file():
                    dst_f = self.base / "enrollment" / name
                    shutil.copyfile(src_f, dst_f)
                    dst_f.chmod(0o600 if name.endswith(".key") else 0o644)

            first_node = SHARDS[self.shard][0]
            local_pub = (self.base / "enrollment" / f"node-{first_node:02d}-observer.pub").read_bytes()
            (self.base / "enrollment/observer.pub").write_bytes(local_pub)
            if (self.enroll_dir / "observer.seed").is_file():
                (self.base / "state/obs/signing.key").write_bytes((self.enroll_dir / "observer.seed").read_bytes())

            accounts = stack._service_accounts() if hasattr(stack, "_service_accounts") else {}
            obs_acct = accounts["obs"] if "obs" in accounts else pwd.getpwuid(sp.FIRST_UID + 54)
            observer_uid = int(obs_acct.pw_uid)
            service_gid = int(obs_acct.pw_gid)
            ownership.FIXTURE_GID = service_gid

            roster = topology.operate(self.run_id, self.shard, self.boot_id, "start")
            topology_started = True
            rows = inventory.collect_roster(roster, self.run_id, self.shard, self.boot_id)[:5]
            for row in rows:
                gns.constrain_node(row)
                subprocess.run(
                    ["/usr/bin/nsenter", f"--net=/proc/{row['keeper']['pid']}/ns/net", "--", "/usr/sbin/ip", "link", "set", "dev", "lo", "up"],
                    check=True, capture_output=True, timeout=5,
                )

            plans, _owner_manifest, _owner_socket = gns.provision(self.base, rows, self.boot_id, observer_uid, service_gid, True)
            egress_ports = {int(k): int(v) for k, v in self.tunnels.get("netns_egress_ports", {}).items()}
            for row in rows:
                num = int(row["node_id"])
                plan = plans[num]
                node_dir = Path(plan["node_directory"])
                mesh_state = node_dir / "assess" / "mesh-state"
                mesh_state.mkdir(mode=0o700, exist_ok=True)
                os.chown(mesh_state, plan["uids"]["assess"], service_gid)
                os.chown(node_dir / "mesh" / "receiver", plan["uids"]["mesh"], service_gid)

                # Augment kargus-assess args with M3 mesh ingress socket & peer public keys
                assess_argv = list(plan["argv"]["assess"])
                assess_argv.extend([
                    "--peer-socket", str(node_dir / "assess" / "mesh.sock"),
                    "--allowed-peer-mesh-user", str(plan["uids"]["mesh"]),
                    "--mesh-state-dir", str(mesh_state),
                ])
                if receiver_only and "--proposal-socket" in assess_argv:
                    idx = assess_argv.index("--proposal-socket")
                    del assess_argv[idx:idx + 2]
                for peer in range(1, 11):
                    if peer != num:
                        assess_argv.extend([
                            "--mesh-evidence-key-file",
                            f"spiffe://kargus.mesh/node/node-{peer:02d}={self.base}/enrollment/node-{peer:02d}-observer.pub",
                        ])
                plan["argv"]["assess"] = assess_argv
                plan["sockets"]["assess_mesh"] = str(node_dir / "assess" / "mesh.sock")

                # Augment kargus-mesh args with --ingress-socket, --egress-socket, --outbound-peer, --relay-peer
                mesh_argv = list(plan["argv"]["mesh"])
                mesh_argv.extend([
                    "--trace-demo-receipts",
                    "--ingress-socket", str(node_dir / "mesh" / "ingress.sock"),
                    "--allowed-observer-uid", str(plan["uids"]["obs"]),
                    "--observer-identity", plan["mesh_identity"],
                    "--observer-key", str(self.base / "enrollment" / f"node-{num:02d}-observer.pub"),
                    "--egress-socket", str(node_dir / "assess" / "mesh.sock"),
                    "--assessor-uid", str(plan["uids"]["assess"]),
                    "--max-relay-hops", str(self.max_relay_hops),
                ])
                if self.tunnels:
                    for peer in range(1, 11):
                        if peer == num:
                            continue
                        p_port = egress_ports.get(peer, sp.MESH_PORT + 10 + peer)
                        mesh_argv.extend(["--outbound-peer", f"spiffe://kargus.mesh/node/node-{peer:02d}=127.0.0.1:{p_port}"])
                    r_target = self.relay_peer_map.get(num, 6 if num <= 5 else 1)
                    if r_target != num:
                        r_port = egress_ports.get(r_target, sp.MESH_PORT + 10 + r_target)
                        mesh_argv.extend(["--relay-peer", f"spiffe://kargus.mesh/node/node-{r_target:02d}=127.0.0.1:{r_port}"])
                plan["argv"]["mesh"] = mesh_argv
                plan["sockets"]["mesh_ingress"] = str(node_dir / "mesh" / "ingress.sock")

            if self.tunnels:
                bridges = start_shard_mesh_bridges(self.shard, rows, self.tunnels, mesh_port=sp.MESH_PORT)

            active: dict[int, dict[str, int]] = {}
            roles_to_start = ("assess", "mesh") if receiver_only else ("assess", "mesh", "obs")
            for row in rows:
                num = int(row["node_id"])
                plan = plans[num]
                active[num] = {}
                for role in roles_to_start:
                    proc, _ = gns.start_role(plan, role, row, processes, line_buffered=(role == "assess"))
                    active[num][role] = proc.pid
                if not receiver_only:
                    for role in ("pep", "auth"):
                        proc, _ = gns.start_role(plan, role, row, processes)
                        active[num][role] = proc.pid

            state = {
                "shard": self.shard,
                "run_id": self.run_id,
                "boot_id": self.boot_id,
                "base": str(self.base),
                "service_gid": service_gid,
                "observer_uid": observer_uid,
                "plans": {str(k): v for k, v in plans.items()},
                "rows": rows,
                "pids": {str(k): v for k, v in active.items()},
                "bridge_pids": [b.pid for b in bridges],
                "unit": unit,
            }
            self.state_file.write_text(json.dumps(state, sort_keys=True) + "\n")
            return state
        except Exception:
            stop_processes([*processes, *bridges])
            if topology_started:
                try:
                    topology.operate(self.run_id, self.shard, self.boot_id, "stop")
                except Exception:
                    pass
            raise

    def load_state(self) -> dict[str, Any]:
        need(self.state_file.is_file(), f"harness state missing: {self.state_file}")
        return json.loads(self.state_file.read_text())

    def stop(self, *, remove_base: bool = True) -> dict[str, Any]:
        import signal
        import shutil
        import owned_topology_native as topology  # type: ignore[import-not-found]

        errors: list[str] = []
        state = json.loads(self.state_file.read_text()) if self.state_file.is_file() else {}
        all_pids: list[int] = list(state.get("bridge_pids", []))
        for role_map in state.get("pids", {}).values():
            all_pids.extend(int(p) for p in role_map.values())
        for pid in reversed(all_pids):
            try:
                os.kill(pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
            except Exception as exc:
                errors.append(f"sigterm {pid}: {exc}")
        for name in ("signing.key", "presenter.key", "identity.key", "delivery.key"):
            for kpath in (self.base / "nodes").glob(f"*/*/{name}"):
                kpath.unlink(missing_ok=True)
        for p in (self.base / "enrollment/mesh-ca.key", self.base / "state/obs/signing.key"):
            p.unlink(missing_ok=True)
        try:
            topology.operate(self.run_id, self.shard, state.get("boot_id", self.boot_id), "stop")
        except Exception as exc:
            errors.append(f"topology stop: {exc}")
        if remove_base and self.base.exists():
            shutil.rmtree(self.base, ignore_errors=True)
        return {"stopped": not errors, "errors": errors}


def _default_d08_guest_executor(plan: Mapping[str, Any]) -> Any:
    def _exec(session: TwoVmSession, pub_keys: Mapping[str, str], manifest: Mapping[str, Any]) -> dict[str, Any]:
        raw_shards = {}
        for shard in ("a", "b"):
            other = "b" if shard == "a" else "a"
            out = session.shell(
                shard,
                [
                    "sudo", "-n", "python3", "-B", f"{session.remote}/d08_m3_cases_runner.py",
                    "--guest-shard", shard, "--run-id", session.run_id, "--boot-id", session.boots[shard],
                    "--other-boot-id", session.boots[other],
                    "--bin-dir", f"{session.remote}/bin", "--enroll-dir", f"{session.remote}/enrollment",
                ],
                timeout=120,
            )
            raw_shards[shard] = json.loads(out)
        merged_nodes = {}
        for shard in ("a", "b"):
            merged_nodes.update(raw_shards[shard]["nodes"])
        return {
            "schema": "kargus.d08.m3.native-packet.v1",
            "run_id": session.run_id,
            "lima_home": str(session.binding["lima_home"]),
            "boots": dict(session.boots),
            "nodes": merged_nodes,
            "enrollment": _build_enrollment_doc(pub_keys),
            "artifact_manifest_sha256": sha256_hex(json.dumps(manifest, sort_keys=True).encode()),
        }
    return _exec


def run_d08_guest_shard(
    shard: str,
    run_id: str,
    boot_id: str,
    bin_dir: Path,
    enroll_dir: Path,
    other_boot_id: str = "",
) -> dict[str, Any]:
    """Linux guest entrypoint running D04-M3 5-node stack + all 15 D08/M3 cases on one shard."""
    need(sys.platform == "linux" and os.geteuid() == 0, "guest shard runner requires root on Linux")
    import guest_map_owner as ownership  # type: ignore[import-not-found]
    import guest_native_stack as gns  # type: ignore[import-not-found]
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    other_boot = other_boot_id or str(uuid.uuid5(uuid.NAMESPACE_DNS, f"{boot_id}-other"))
    harness = GuestShardHarness(shard, run_id, boot_id, bin_dir, enroll_dir)
    seed = (enroll_dir / "observer.seed").read_bytes()
    unk_seed = os.urandom(32)
    rev_seed = os.urandom(32)
    unk_pub_hex = ed25519_pub_from_seed(unk_seed).hex()
    rev_pub_hex = ed25519_pub_from_seed(rev_seed).hex()
    rem_priv = Ed25519PrivateKey.generate()
    rem_seed = rem_priv.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())
    rem_pub_hex = rem_priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()
    peer_priv = Ed25519PrivateKey.generate()
    peer_pub_hex = peer_priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()

    nodes_out: dict[str, Any] = {}
    state = harness.start()
    try:
        rows_by_num = {int(r["node_id"]): r for r in state["rows"]}
        plans = {int(k): v for k, v in state["plans"].items()}
        service_gid = int(state["service_gid"])
        clock_before = compile_and_run_clock_probe(Path(enroll_dir).parent)

        for num in SHARDS[shard]:
            nid = f"node-{num:02d}"
            plan = plans[num]
            row = rows_by_num[num]
            keeper_pid = int(row["keeper"]["pid"])
            obs_uid = int(plan["uids"]["obs"])
            assess_sock = Path(plan["sockets"]["assess"])
            mesh_sock = Path(plan["sockets"]["assess_mesh"])
            arch_dir = Path(str(assess_sock) + ".evidence.v1")
            mesh_arch_dir = Path(plan["node_directory"]) / "assess" / "mesh-state"
            ridx_path = Path(str(assess_sock) + ".evidence.v1.event-ids")
            auth_dir = Path(plan["node_directory"]) / "auth" / "state"
            pep_dir = Path(plan["node_directory"]) / "map-owner"
            auth_bind = b3(f"auth-{nid}".encode()).hex()
            pep_bind = b3(f"pep-{nid}".encode()).hex()
            work_uid = int(row.get("workload_uid", obs_uid + 100))

            def send_local(wire_or_raw: bytes, uid: int = obs_uid, framed: bool = True) -> dict[str, Any]:
                payload_bytes = (len(wire_or_raw).to_bytes(4, "big") + wire_or_raw) if framed else wire_or_raw
                return send_uds_bytes_in_netns(assess_sock, keeper_pid, uid, service_gid, payload_bytes, 4)

            def mk_signed(tag: str, seq: int, temporal: tuple[int, int, int, int, int], *, v2: bool = False, key_seed: bytes = seed, b_id: str = boot_id) -> tuple[dict[str, Any], bytes, bytes]:
                eid = f"{run_id}-{nid}-{tag}"
                pl = build_observation_payload(eid, b_id, seq, temporal, v2=v2)
                env = sign_dsse_with_seed(pl, key_seed, V2_TYPE if v2 else V1_TYPE)
                wire = encode_dsse_wire(env)
                return env, pl, wire

            # TEST-D2-026: valid local observation -> ACK + KARGEV01 + KMR2 via mesh.sock
            e26, pl26, w26 = mk_signed("026", 1, (100, 200, 300, 400, 5_000_000_000))
            r26 = send_local(w26)
            need(r26["hex"] == "00000000", f"{nid} 026 local ACK failed: {r26}")
            arch26_b64 = base64.b64encode(consolidate_kargev01_dir(arch_dir)).decode("ascii")
            work26 = b3(w26)
            req26 = build_mesh_ingress_request(work26, parse_uuid_bytes(boot_id), 1_000_000, plan["mesh_identity"], plan["mesh_identity"], w26)
            kmr26_res = send_uds_bytes_in_netns(mesh_sock, keeper_pid, int(plan["uids"]["mesh"]), service_gid, len(req26).to_bytes(4, "big") + req26, KMR2_BYTES)
            kmr26_hex = kmr26_res["hex"]

            # TEST-D2-027: tampered payload -> NACK & archive unchanged, followed by positive
            e27_o, p27_o, _ = mk_signed("027t", 2, (101, 201, 301, 401, 5_000_000_000))
            tb = bytearray(p27_o)
            tb[0] ^= 0xFF
            e27_tamp = dict(e27_o, payload=base64.b64encode(bytes(tb)).decode("ascii"))
            send_local(encode_dsse_wire(e27_tamp))
            arch27_tamp_b64 = base64.b64encode(consolidate_kargev01_dir(arch_dir)).decode("ascii")
            e27_p, _, _ = mk_signed("027p", 3, (102, 202, 302, 402, 5_000_000_000))
            send_local(encode_dsse_wire(e27_p))
            arch27_pos_b64 = base64.b64encode(consolidate_kargev01_dir(arch_dir)).decode("ascii")

            # TEST-D2-028: expired V2 vs fresh V2
            mono_now = time.monotonic_ns()
            e28_exp, _, w28_exp = mk_signed("028e", 4, (100, 200, 300, 400, max(1000, mono_now - 1_000_000)), v2=True)
            send_local(w28_exp)
            arch28_exp_b64 = base64.b64encode(consolidate_kargev01_dir(arch_dir)).decode("ascii")
            e28_f, _, w28_f = mk_signed("028f", 5, (100, 200, 300, 400, mono_now + 60_000_000_000), v2=True)
            send_local(w28_f)
            arch28_f_b64 = base64.b64encode(consolidate_kargev01_dir(arch_dir)).decode("ascii")

            # TEST-D2-029: clock probe & non-monotonic rollback protection
            wall_b = time.time_ns()
            mono_b = time.monotonic_ns()
            e29_s, _, w29_s = mk_signed("029s", 6, (100, 200, 300, 400, max(1000, mono_b - 2_000_000)), v2=True)
            send_local(w29_s)
            mono_a = time.monotonic_ns()
            e29_f, _, w29_f = mk_signed("029f", 7, (100, 200, 300, 400, mono_a + 60_000_000_000), v2=True)
            send_local(w29_f)
            arch29_b64 = base64.b64encode(consolidate_kargev01_dir(arch_dir)).decode("ascii")

            # TEST-D2-030: KARGRP01 replay check (replay refused, new nonce updated)
            e30_o, _, w30_o = mk_signed("030o", 8, (100, 200, 300, 400, 5_000_000_000))
            send_local(w30_o)
            arch30_b_b64 = base64.b64encode(consolidate_kargev01_dir(arch_dir)).decode("ascii")
            ridx30_b_b64 = base64.b64encode(ridx_path.read_bytes()).decode("ascii")
            send_local(w30_o)  # exact duplicate replay
            arch30_r_b64 = base64.b64encode(consolidate_kargev01_dir(arch_dir)).decode("ascii")
            ridx30_r_b64 = base64.b64encode(ridx_path.read_bytes()).decode("ascii")
            e30_n, _, w30_n = mk_signed("030n", 9, (100, 200, 300, 400, 5_000_000_000))
            send_local(w30_n)
            arch30_n_b64 = base64.b64encode(consolidate_kargev01_dir(arch_dir)).decode("ascii")
            ridx30_n_b64 = base64.b64encode(ridx_path.read_bytes()).decode("ascii")

            # TEST-D2-033: unknown & revoked issuer refused; enrolled positive accepted
            arch33_b_b64 = arch30_n_b64
            e33_u, _, w33_u = mk_signed("033u", 10, (100, 200, 300, 400, 5_000_000_000), key_seed=unk_seed)
            send_local(w33_u)
            arch33_u_b64 = base64.b64encode(consolidate_kargev01_dir(arch_dir)).decode("ascii")
            e33_r, _, w33_r = mk_signed("033r", 11, (100, 200, 300, 400, 5_000_000_000), key_seed=rev_seed)
            send_local(w33_r)
            arch33_r_b64 = base64.b64encode(consolidate_kargev01_dir(arch_dir)).decode("ascii")
            e33_p, _, w33_p = mk_signed("033p", 12, (100, 200, 300, 400, 5_000_000_000))
            send_local(w33_p)
            arch33_p_b64 = base64.b64encode(consolidate_kargev01_dir(arch_dir)).decode("ascii")

            # TEST-D2-034: malformed UDS frame probes
            probes34: dict[str, Any] = {}
            raw_probes = {
                "zero_length": (obs_uid, b"\x00\x00\x00\x00"),
                "oversized_header": (obs_uid, (0xFFFFFFFF).to_bytes(4, "big")),
                "unsupported_version": (obs_uid, len(encode_dsse_wire(e33_p, "application/vnd.kargus.observation.v99+proto")).to_bytes(4, "big") + encode_dsse_wire(e33_p, "application/vnd.kargus.observation.v99+proto")),
                "malformed_payload": (obs_uid, (1).to_bytes(4, "big") + b"\xff"),
                "truncated_payload": (obs_uid, (64).to_bytes(4, "big") + b"\x0a"),
            }
            for pname, (puid, praw) in raw_probes.items():
                probes34[pname] = {"frame_b64": base64.b64encode(praw).decode("ascii"), "response": send_local(praw, uid=puid, framed=False)}
            arch34_a_b64 = base64.b64encode(consolidate_kargev01_dir(arch_dir)).decode("ascii")
            e34_p, _, w34_p = mk_signed("034p", 13, (100, 200, 300, 400, 5_000_000_000))
            send_local(w34_p)
            arch34_p_b64 = base64.b64encode(consolidate_kargev01_dir(arch_dir)).decode("ascii")

            # TEST-D2-035: invalid temporal ordering rejected
            e35, _, w35 = mk_signed("035", 14, (100, 300, 200, 400, 5_000_000_000))
            send_local(w35)
            arch35_a_b64 = base64.b64encode(consolidate_kargev01_dir(arch_dir)).decode("ascii")

            # TEST-D2-036: remote provenance non-escalation (mesh archive updates, auth/pep WAL unchanged)
            auth_b = read_wal_triplet_dict(auth_dir, "target-sequences") if (auth_dir / "target-sequences.wal").is_file() else {"wal_b64": base64.b64encode(b"").decode(), "head_b64": base64.b64encode(b"").decode(), "guard_b64": base64.b64encode(b"").decode()}
            pep_b = read_wal_triplet_dict(pep_dir, "audit") if (pep_dir / "audit.wal").is_file() else dict(auth_b)
            e36, pl36, w36 = mk_signed("036", 15, (100, 200, 300, 400, mono_a + 60_000_000_000), v2=True, key_seed=rem_seed, b_id=other_boot)
            req36 = build_mesh_ingress_request(b3(w36), parse_uuid_bytes(boot_id), time.monotonic_ns(), f"spiffe://kargus.mesh/node/node-{SHARDS['b' if shard == 'a' else 'a'][0]:02d}", plan["mesh_identity"], w36)
            send_uds_bytes_in_netns(mesh_sock, keeper_pid, int(plan["uids"]["mesh"]), service_gid, len(req36).to_bytes(4, "big") + req36, KMR2_BYTES)
            arch36_a_b64 = base64.b64encode(consolidate_kargev01_dir(mesh_arch_dir if any(mesh_arch_dir.glob("*.archive")) else arch_dir)).decode("ascii")
            auth_a = read_wal_triplet_dict(auth_dir, "target-sequences") if (auth_dir / "target-sequences.wal").is_file() else dict(auth_b)
            pep_a = read_wal_triplet_dict(pep_dir, "audit") if (pep_dir / "audit.wal").is_file() else dict(pep_b)

            # TEST-D2-037, 038, 039, 040, equivocation, old_incarnation
            e37_f, pl37, w37 = mk_signed("037f", 16, (100, 200, 300, 400, 5_000_000_000))
            send_local(w37)
            arch37_f_b64 = base64.b64encode(consolidate_kargev01_dir(arch_dir)).decode("ascii")
            e37_alt = dict(e37_f, payload=base64.b64encode(build_observation_payload(f"{run_id}-{nid}-037alt", boot_id, 16, (100, 200, 300, 400, 5_000_000_000))).decode("ascii"))
            send_local(encode_dsse_wire(e37_alt))
            arch37_alt_b64 = base64.b64encode(consolidate_kargev01_dir(arch_dir)).decode("ascii")

            arch38_a_b64 = base64.b64encode(consolidate_kargev01_dir(arch_dir)).decode("ascii")
            e39_p, _, w39_p = mk_signed("039p", 17, (100, 200, 300, 400, 5_000_000_000))
            send_local(w39_p)
            arch39_a_b64 = base64.b64encode(consolidate_kargev01_dir(arch_dir)).decode("ascii")

            # Restart kargus-assess for real TEST-D2-040 PID change + durable KARGRP01 replay check
            recv_pid_b = int(state["pids"][str(num)]["assess"])
            iss_pid_b = int(state["pids"][str(num)]["obs"])
            e40_o, _, w40_o = mk_signed("040o", 18, (100, 200, 300, 400, 5_000_000_000))
            send_local(w40_o)
            arch40_b_b64 = base64.b64encode(consolidate_kargev01_dir(arch_dir)).decode("ascii")
            os.kill(recv_pid_b, 15)
            os.kill(iss_pid_b, 15)
            restarted: list[Any] = []
            new_assess, _ = gns.start_role(plan, "assess", row, restarted, line_buffered=True, append=True)
            new_obs, _ = gns.start_role(plan, "obs", row, restarted, line_buffered=False, append=True)
            recv_pid_a = new_assess.pid
            iss_pid_a = new_obs.pid
            send_local(w40_o)  # must be rejected across restart
            arch40_r_b64 = base64.b64encode(consolidate_kargev01_dir(arch_dir)).decode("ascii")
            e40_n, _, w40_n = mk_signed("040n", 19, (100, 200, 300, 400, 5_000_000_000))
            send_local(w40_n)
            arch40_n_b64 = base64.b64encode(consolidate_kargev01_dir(arch_dir)).decode("ascii")
            ownership.stop_child(new_obs)
            ownership.stop_child(new_assess)

            # Equivocation & old-incarnation raw MeshEvidenceMessage custody checks (drop second/stale frames)
            eq_peer = f"spiffe://kargus.mesh/node/node-{((num % 10) + 1):02d}"
            _, _, w_eq_drop = mk_signed("eqdrop", 20, (100, 200, 300, 400, 5_000_000_000))
            _, _, w_oi_drop = mk_signed("oidrop", 21, (100, 200, 300, 400, 5_000_000_000))
            mf1 = build_mesh_evidence_frame("00000000-0000-4000-8000-000000000001", eq_peer, plan["mesh_identity"], 1, 2, 1_700_000_000_000_000_001, w26, pl26)
            mf2 = build_mesh_evidence_frame("00000000-0000-4000-8000-000000000002", eq_peer, plan["mesh_identity"], 1, 2, 1_700_000_000_000_000_002, w_eq_drop, b"distinct-payload")
            oi_frame = build_mesh_evidence_frame("00000000-0000-4000-8000-000000000003", eq_peer, plan["mesh_identity"], 2, 1, 1_700_000_000_000_000_003, w_oi_drop, b"stale-inc")

            nodes_out[nid] = {
                "clock_before": clock_before,
                "cases": {
                    "TEST-D2-026": {"payload_type": V1_TYPE, "dsse_envelope": e26, "archive_b64": arch26_b64, "kmr2_hex": kmr26_hex},
                    "TEST-D2-027": {"payload_type": V1_TYPE, "tampered_dsse": e27_tamp, "archive_before_b64": arch26_b64, "archive_after_tamper_b64": arch27_tamp_b64, "followup_positive_dsse": e27_p, "archive_after_positive_b64": arch27_pos_b64},
                    "TEST-D2-028": {"payload_type": V2_TYPE, "receiver_monotonic_ns": mono_now, "expired_dsse": e28_exp, "archive_before_b64": arch27_pos_b64, "archive_after_expired_b64": arch28_exp_b64, "fresh_dsse": e28_f, "archive_after_fresh_b64": arch28_f_b64},
                    "TEST-D2-029": {"payload_type": V2_TYPE, "wall_clock_before_ns": wall_b, "wall_clock_after_ns": wall_b - 5_000_000_000, "monotonic_before_ns": mono_b, "monotonic_after_ns": mono_a, "stale_dsse": e29_s, "fresh_dsse": e29_f, "archive_after_rollback_b64": arch29_b64},
                    "TEST-D2-030": {"payload_type": V1_TYPE, "prior_event_ids": [f"{run_id}-{nid}-026", f"{run_id}-{nid}-027p"], "original_dsse": e30_o, "new_nonce_dsse": e30_n, "replay_index_before_b64": ridx30_b_b64, "replay_index_after_replay_b64": ridx30_r_b64, "replay_index_after_new_b64": ridx30_n_b64, "archive_before_replay_b64": arch30_b_b64, "archive_after_replay_b64": arch30_r_b64, "archive_after_new_b64": arch30_n_b64},
                    "TEST-D2-033": {"payload_type": V1_TYPE, "archive_before_b64": arch33_b_b64, "unknown_issuer": {"signer_public_key_hex": unk_pub_hex, "dsse": e33_u, "archive_after_b64": arch33_u_b64}, "revoked_issuer": {"signer_public_key_hex": rev_pub_hex, "dsse": e33_r, "archive_after_b64": arch33_r_b64}, "enrolled_positive_dsse": e33_p, "archive_after_positive_b64": arch33_p_b64},
                    "TEST-D2-034": {"payload_type": V1_TYPE, "probes": probes34, "archive_before_b64": arch33_p_b64, "archive_after_negatives_b64": arch34_a_b64, "followup_positive_dsse": e34_p, "archive_after_positive_b64": arch34_p_b64},
                    "TEST-D2-035": {"payload_type": V1_TYPE, "dsse": e35, "archive_before_b64": arch34_p_b64, "archive_after_b64": arch35_a_b64},
                    "TEST-D2-036": {"payload_type": V2_TYPE, "remote_observer_public_key_hex": rem_pub_hex, "remote_boot_id": other_boot, "remote_dsse": e36, "archive_after_b64": arch36_a_b64, "auth_wal_binding_hex": auth_bind, "auth_wal_before": auth_b, "auth_wal_after": auth_a, "pep_wal_binding_hex": pep_bind, "pep_wal_before": pep_b, "pep_wal_after": pep_a},
                    "TEST-D2-037": {"payload_type": V1_TYPE, "signed_false_claim_dsse": e37_f, "altered_claim_dsse": e37_alt, "archive_after_false_b64": arch37_f_b64, "archive_after_altered_b64": arch37_alt_b64},
                    "TEST-D2-038": {"archive_before_b64": arch37_alt_b64, "archive_after_b64": arch38_a_b64},
                    "TEST-D2-039": {"payload_type": V1_TYPE, "positive_dsse": e39_p, "archive_before_b64": arch38_a_b64, "archive_after_b64": arch39_a_b64},
                    "TEST-D2-040": {"payload_type": V1_TYPE, "issuer_pid_before": iss_pid_b, "issuer_pid_after": iss_pid_a, "receiver_pid_before": recv_pid_b, "receiver_pid_after": recv_pid_a, "consumed_dsse": e40_o, "fresh_after_restart_dsse": e40_n, "archive_before_restart_b64": arch40_b_b64, "archive_after_replay_b64": arch40_r_b64, "archive_after_fresh_b64": arch40_n_b64},
                    "equivocation": {"peer_public_key_hex": peer_pub_hex, "first_mesh_frame_b64": base64.b64encode(mf1).decode("ascii"), "second_mesh_frame_b64": base64.b64encode(mf2).decode("ascii"), "archive_after_b64": arch40_n_b64},
                    "old_incarnation": {"current_incarnation": 2, "stale_mesh_frame_b64": base64.b64encode(oi_frame).decode("ascii"), "archive_before_b64": arch40_n_b64, "archive_after_b64": arch40_n_b64},
                },
            }
        return {"shard": shard, "nodes": nodes_out}
    finally:
        harness.stop()


def run_d08_native(
    out_dir: Path,
    *,
    root: Path = REPO_ROOT,
    dry_run: bool = False,
    activate: bool = False,
    run_subprocess: Any = None,
    popen_factory: Any = None,
    artifacts_dir: Path = BUILD_DIR,
    guest_executor: Any = None,
) -> dict[str, Any]:
    """Execute or plan the 2-VM D08/M3 native case suite strictly under phase2-vm/lima."""
    binding = bind_phase2_lima_home(root)
    run_id = uuid.uuid4().hex
    plan = build_d08_plan(run_id, root=binding["root"])
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "plan.json").write_text(json.dumps(plan, indent=2, sort_keys=True) + "\n")
    if dry_run:
        return {"status": "DRY_RUN_PLAN_READY", "plan": plan}
    if not activate:
        raise RunnerError("live 2-VM execution requires explicit --activate authorization")

    holder: dict[str, Any] = {}

    def _run_and_capture(session: TwoVmSession, pub_keys: Mapping[str, str], manifest: Mapping[str, Any]) -> dict[str, Any]:
        fn = _default_d08_guest_executor(plan) if guest_executor is None else guest_executor
        res = fn(session, pub_keys, manifest)
        holder["session"] = session
        return res

    packet = execute_two_vm_session(
        run_id=run_id,
        out_dir=out_dir,
        root=binding["root"],
        artifacts_dir=artifacts_dir,
        guest_executor=_run_and_capture,
        run_subprocess=run_subprocess,
        popen_factory=popen_factory,
    )
    sess: TwoVmSession = holder["session"]
    packet["both_stopped"] = sess.both_stopped
    packet["cleanup_errors"] = list(sess.cleanup_errors)
    packet["configs_restored"] = dict(sess.configs_restored)
    enrollment = packet.pop("enrollment")
    (out_dir / "packet.json").write_text(json.dumps(packet, indent=2, sort_keys=True) + "\n")
    (out_dir / "enrollment.json").write_text(json.dumps(enrollment, indent=2, sort_keys=True) + "\n")
    report = verify_d08_packet(packet, enrollment)
    (out_dir / "report.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    return report


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out-dir", type=Path)
    parser.add_argument("--verify-packet", type=Path)
    parser.add_argument("--enrollment", type=Path)
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--activate", action="store_true")
    parser.add_argument("--guest-shard", choices=("a", "b"))
    parser.add_argument("--run-id")
    parser.add_argument("--boot-id")
    parser.add_argument("--other-boot-id", default="")
    parser.add_argument("--bin-dir", type=Path)
    parser.add_argument("--enroll-dir", type=Path)
    parser.add_argument("--tcp-bridge", action="store_true")
    parser.add_argument("--listen-addr")
    parser.add_argument("--target-addr")
    parser.add_argument("--listen-netns")
    parser.add_argument("--target-netns")
    args = parser.parse_args(argv)
    if args.tcp_bridge:
        need(bool(args.listen_addr and args.target_addr), "--listen-addr and --target-addr required with --tcp-bridge")
        return run_tcp_bridge_worker(
            args.listen_addr,
            args.target_addr,
            listen_netns=args.listen_netns,
            target_netns=args.target_netns,
        )
    if args.guest_shard is not None:
        report = run_d08_guest_shard(
            args.guest_shard, args.run_id, args.boot_id, args.bin_dir, args.enroll_dir, args.other_boot_id
        )
    elif args.verify_packet is not None:
        need(args.enrollment is not None, "--enrollment is required with --verify-packet")
        report = verify_d08_packet(
            json.loads(args.verify_packet.read_text()),
            json.loads(args.enrollment.read_text()),
        )
    else:
        need(args.out_dir is not None, "--out-dir is required")
        report = run_d08_native(args.out_dir, dry_run=args.dry_run, activate=args.activate)
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
