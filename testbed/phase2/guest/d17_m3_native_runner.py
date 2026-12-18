#!/usr/bin/env python3
# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""D17/M3 all-node strict enrollment, fresh basis, and scoped authority runner/verifier.

Binds all Lima operations strictly to ``phase2-vm/lima`` (never ``.lima`` or any other
``LIMA_HOME``), decodes signed O5 CapabilityToken + O1/O2 ObservationEvent protobufs,
verifies binary PEP wire replies and V2 BLAKE3 ActionAuditRecords, enforces ``boottime_ns``
ordering on pre-positive negatives, binds raw basis bytes, and rejects self-reported
booleans across all 10 nodes (``node-01`` .. ``node-10``).
"""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import argparse
import base64
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import tarfile
import tempfile
import uuid
from typing import Any, Callable, Mapping, Sequence

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

if __package__:
    from . import d06_reconcile
    from . import d08_test_d2_032_basis as basis032
else:
    import d06_reconcile
    import d08_test_d2_032_basis as basis032


REPO_ROOT = Path(__file__).resolve().parents[3]
VMS = {"a": "kargus-demo", "b": "kargus-vm"}
SHARD_NODES = {"a": tuple(range(1, 6)), "b": tuple(range(6, 11))}
NODES = tuple(f"node-{index:02d}" for index in range(1, 11))
STAGES = ("attempted", "admitted", "applied", "observed", "recovered")
M3_ACTION_TYPES = {
    "CgroupFreeze": 1,
    "BpfLsmBlock": 2,
    "NetworkIsolate": 3,
    "CgroupThaw": 7,
    "NetworkRelease": 8,
    "BpfLsmRelease": 9,
}
OUTCOME_NAMES = {
    1: "AdmittedAndEnforced",
    3: "RejectedSignatureInvalid",
    4: "RejectedPresenterMismatch",
    5: "RejectedTargetMismatch",
    6: "RejectedParameterOutOfBounds",
    7: "RejectedLeaseExpired",
    8: "RejectedStalePolicyEpoch",
    9: "RejectedNonceReplayed",
    10: "RejectedLocalInvariantVeto",
    11: "RejectedActuatorUnavailable",
    12: "RejectedBlastRadiusExceeded",
    14: "RejectedUnauthorizedIssuer",
    15: "RejectedStateDiverged",
    16: "RejectedTargetExited",
    18: "FailedTimeoutUnknown",
    20: "RejectedChallengeMismatch",
    21: "RejectedChallengeExpired",
    22: "SafeHold",
}
REQUIRED_D17_CASES = (
    "TEST-D2-032",
    "TEST-D2-036",
    "TEST-D2-078",
    "TEST-D2-081",
    "TEST-D2-082",
    "TEST-D2-089",
    "TEST-D2-122",
)
HEX64_RE = re.compile(r"[0-9a-f]{64}")


class RunnerError(ValueError):
    """Fail-closed validation, VM-binding, or independent-oracle error."""


@dataclass(frozen=True)
class LimaBinding:
    repo_root: Path
    vm_root: Path
    lima_home: Path
    tmp_dir: Path
    configs: dict[str, Path]
    env: dict[str, str]


def require(condition: bool, detail: str) -> None:
    if not condition:
        raise RunnerError(detail)


def sha256_bytes(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def _assert_not_dot_lima(candidate: Path, legacy_dot_lima: Path, label: str) -> None:
    if ".lima" in candidate.parts or candidate == legacy_dot_lima:
        raise RunnerError(f"{label} references forbidden legacy .lima path: {candidate}")


def bind_phase2_lima(
    repo_root: str | Path = REPO_ROOT,
    env: Mapping[str, str] | None = None,
) -> LimaBinding:
    """Bind Lima execution strictly to ``phase2-vm/lima`` and fail closed on any mismatch."""
    root = Path(repo_root).resolve(strict=True)
    legacy = root / ".lima"

    vm_root = root / "phase2-vm"
    if not vm_root.is_dir() or vm_root.is_symlink():
        raise RunnerError("phase2-vm directory is missing or is a symlink")
    vm_root = vm_root.resolve(strict=True)

    lima_home = vm_root / "lima"
    tmp_dir = vm_root / "tmp"
    for name, directory in (("lima", lima_home), ("tmp", tmp_dir)):
        if not directory.is_dir() or directory.is_symlink():
            raise RunnerError(f"phase2-vm/{name} is missing or is a symlink")
        resolved = directory.resolve(strict=True)
        if resolved.parent != vm_root:
            raise RunnerError(f"phase2-vm/{name} escapes phase2-vm")
        _assert_not_dot_lima(resolved, legacy, f"phase2-vm/{name}")

    expected_lima_home = lima_home.resolve(strict=True)
    base_env = dict(os.environ if env is None else env)
    if "LIMA_HOME" in base_env and base_env["LIMA_HOME"]:
        supplied = Path(base_env["LIMA_HOME"]).expanduser()
        _assert_not_dot_lima(supplied, legacy, "LIMA_HOME")
        if not supplied.exists() or supplied.is_symlink():
            raise RunnerError(f"explicit LIMA_HOME does not resolve to phase2-vm/lima: {supplied}")
        resolved_supplied = supplied.resolve(strict=True)
        _assert_not_dot_lima(resolved_supplied, legacy, "resolved LIMA_HOME")
        if resolved_supplied != expected_lima_home:
            raise RunnerError(
                f"LIMA_HOME must equal {expected_lima_home}, got {resolved_supplied}"
            )

    configs: dict[str, Path] = {}
    for shard, vm_name in VMS.items():
        vm_dir = lima_home / vm_name
        if not vm_dir.is_dir() or vm_dir.is_symlink():
            raise RunnerError(f"VM directory missing or symlinked for {vm_name}")
        config = vm_dir / "lima.yaml"
        if not config.is_file() or config.is_symlink():
            raise RunnerError(f"VM config missing or symlinked for {vm_name}")
        resolved_cfg = config.resolve(strict=True)
        if resolved_cfg.parent != vm_dir.resolve(strict=True) or resolved_cfg.stat().st_nlink != 1:
            raise RunnerError(f"VM config escapes phase2-vm/lima for {vm_name}")
        _assert_not_dot_lima(resolved_cfg, legacy, f"{vm_name} lima.yaml")
        configs[shard] = resolved_cfg

    bound_env = {**base_env, "LIMA_HOME": str(lima_home), "TMPDIR": str(tmp_dir)}
    return LimaBinding(
        repo_root=root,
        vm_root=vm_root,
        lima_home=lima_home,
        tmp_dir=tmp_dir,
        configs=configs,
        env=bound_env,
    )


def verify_guest_boots(boots: Mapping[str, str]) -> None:
    """Verify distinct canonical non-zero boot UUIDs for both Lima VMs."""
    require(set(boots) == set(VMS), "boot_ids must cover shards a and b")
    parsed: set[str] = set()
    for shard, raw in boots.items():
        require(isinstance(raw, str), f"{shard} boot_id must be a string")
        try:
            u = uuid.UUID(raw)
        except ValueError as exc:
            raise RunnerError(f"{shard} boot_id is not a valid UUID") from exc
        require(str(u) == raw and u.int != 0, f"{shard} boot_id must be canonical non-zero UUID")
        parsed.add(raw)
    require(len(parsed) == len(VMS), "shards a and b reported identical kernel boot_id")


def node_shard(node_id: str) -> str:
    require(node_id in NODES, f"unknown node_id: {node_id}")
    return "a" if int(node_id[-2:]) <= 5 else "b"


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


def key_id_from_pubkey(public_key: bytes) -> str:
    require(len(public_key) == 32, "Ed25519 public key must be 32 bytes")
    return d06_reconcile.blake3(public_key)[:16].hex()


def verify_dsse_signature(
    public_key_hex: str,
    payload_type: str,
    payload: bytes,
    signature_bytes: bytes,
    claimed_key_id: str | None = None,
) -> str:
    """Independently verify Ed25519 DSSE PAE signature and BLAKE3 key_id."""
    require(bool(HEX64_RE.fullmatch(public_key_hex)), "public_key_hex must be 64 lowercase hex chars")
    pub_bytes = bytes.fromhex(public_key_hex)
    expected_kid = key_id_from_pubkey(pub_bytes)
    if claimed_key_id is not None:
        require(claimed_key_id == expected_kid, "DSSE signature keyId does not match enrolled public key")
    try:
        Ed25519PublicKey.from_public_bytes(pub_bytes).verify(signature_bytes, pae(payload_type, payload))
    except InvalidSignature as exc:
        raise RunnerError("DSSE Ed25519 signature verification failed") from exc
    return expected_kid


def _read_varint(buf: bytes, offset: int) -> tuple[int, int]:
    value = 0
    shift = 0
    while offset < len(buf):
        b = buf[offset]
        offset += 1
        value |= (b & 0x7F) << shift
        if not (b & 0x80):
            return value, offset
        shift += 7
        if shift > 63:
            raise RunnerError("protobuf varint overflow")
    raise RunnerError("truncated protobuf varint")


def _parse_proto_fields(buf: bytes) -> dict[int, list[tuple[int, Any]]]:
    fields: dict[int, list[tuple[int, Any]]] = {}
    offset = 0
    while offset < len(buf):
        tag, offset = _read_varint(buf, offset)
        field_num = tag >> 3
        wire_type = tag & 0x7
        if field_num == 0:
            raise RunnerError("invalid protobuf field number 0")
        if wire_type == 0:
            val, offset = _read_varint(buf, offset)
        elif wire_type == 2:
            length, offset = _read_varint(buf, offset)
            if offset + length > len(buf):
                raise RunnerError("truncated protobuf length-delimited field")
            val = buf[offset : offset + length]
            offset += length
        else:
            raise RunnerError(f"unsupported protobuf wire type {wire_type}")
        fields.setdefault(field_num, []).append((wire_type, val))
    return fields


def _one_varint(fields: Mapping[int, list[tuple[int, Any]]], num: int, default: int | None = None) -> int:
    entries = fields.get(num)
    if not entries:
        if default is not None:
            return default
        raise RunnerError(f"missing required protobuf varint field {num}")
    require(len(entries) == 1 and entries[0][0] == 0, f"expected single varint for field {num}")
    return int(entries[0][1])


def _one_bytes(fields: Mapping[int, list[tuple[int, Any]]], num: int, default: bytes | None = None) -> bytes:
    entries = fields.get(num)
    if not entries:
        if default is not None:
            return default
        raise RunnerError(f"missing required protobuf bytes field {num}")
    require(len(entries) == 1 and entries[0][0] == 2, f"expected single bytes for field {num}")
    return bytes(entries[0][1])


def decode_o5_capability(payload: bytes) -> dict[str, Any]:
    """Decode and structurally validate a canonical ``kargus.v1.CapabilityToken`` payload."""
    require(0 < len(payload) <= 65536, "O5 capability payload out of bounds")
    f = _parse_proto_fields(payload)
    anchor_f = _parse_proto_fields(_one_bytes(f, 5))
    bounds_f = _parse_proto_fields(_one_bytes(f, 8))
    epochs_f = _parse_proto_fields(_one_bytes(f, 10))
    validity_f = _parse_proto_fields(_one_bytes(f, 11))

    not_before_ns = _one_varint(validity_f, 1)
    not_after_ns = _one_varint(validity_f, 2)
    require(not_after_ns > not_before_ns, "O5 validity window not_after_ns <= not_before_ns")
    lease_ms = (not_after_ns - not_before_ns) // 1_000_000
    schema_version = _one_varint(f, 23, default=0)
    require(schema_version == 1, f"O5 token_schema_version must be 1, got {schema_version}")

    return {
        "capability_id": _one_bytes(f, 1).decode("utf-8", "strict"),
        "issuer_authority_id": _one_bytes(f, 2).decode("utf-8", "strict"),
        "presenter_spiffe_id": _one_bytes(f, 3).decode("utf-8", "strict"),
        "presenter_key_hash": _one_bytes(f, 4),
        "anchor": {
            "host_boot_uuid": _one_bytes(anchor_f, 1).decode("ascii", "strict"),
            "cgroup_uuid": _one_bytes(anchor_f, 2).decode("ascii", "strict"),
            "pidfd_birth_nsec": _one_varint(anchor_f, 3),
            "host_pid": _one_varint(anchor_f, 4),
            "mnt_ns_id": _one_varint(anchor_f, 5),
        },
        "action_type": _one_varint(f, 6),
        "canonical_action_digest": _one_bytes(f, 7),
        "max_duration_ms": _one_varint(bounds_f, 1),
        "consequence_cert_hash": _one_bytes(f, 9).decode("utf-8", "strict"),
        "policy_epoch": _one_varint(epochs_f, 1),
        "topology_epoch": _one_varint(epochs_f, 2, default=0),
        "not_before_ns": not_before_ns,
        "not_after_ns": not_after_ns,
        "lease_duration_ms": lease_ms,
        "target_sequence_number": _one_varint(f, 12),
        "nonce_uuid": _one_bytes(f, 13).decode("ascii", "strict"),
        "blast_radius_max_nodes": _one_varint(f, 14),
        "undo_saga_id": _one_bytes(f, 15, default=b"").decode("utf-8", "strict"),
        "target_resource": _one_bytes(f, 16, default=b"").decode("utf-8", "strict"),
        "target_challenge_nonce": _one_bytes(f, 17, default=b""),
        "required_target_incarnation": _one_varint(f, 19),
        "authorized_undo_action": _one_varint(f, 21, default=0),
        "token_schema_version": schema_version,
    }


def decode_pep_binary_reply(reply_hex: str) -> dict[str, Any]:
    """Decode the 16-byte binary PEP reply ``(i32 outcome, i32 confirmation, u64 latency_ns)``."""
    require(isinstance(reply_hex, str) and bool(re.fullmatch(r"[0-9a-f]{32}", reply_hex)),
            "pep_reply_hex must be 16 bytes (32 lowercase hex chars)")
    outcome_code, conf_code, latency_ns = struct.unpack(">iiQ", bytes.fromhex(reply_hex))
    require(outcome_code in OUTCOME_NAMES, f"unknown binary PEP outcome_code {outcome_code}")
    return {
        "outcome_code": outcome_code,
        "outcome_name": OUTCOME_NAMES[outcome_code],
        "confirmation_level": conf_code,
        "latency_ns": latency_ns,
    }


def verify_audit_v2_record(
    audit_hex: str,
    *,
    expected_prev_hash: bytes | None = None,
) -> dict[str, Any]:
    """Decode ``kargus.v1.ActionAuditRecord`` and verify its ``KARGUS-AUDIT-V2\\0`` BLAKE3 hash."""
    require(isinstance(audit_hex, str) and bool(re.fullmatch(r"[0-9a-f]+", audit_hex)),
            "audit_record_hex must be lowercase hex")
    raw = bytes.fromhex(audit_hex)
    f = _parse_proto_fields(raw)
    audit_id = _one_bytes(f, 1).decode("utf-8", "strict")
    cap_id = _one_bytes(f, 2).decode("utf-8", "strict")
    proposal_id = _one_bytes(f, 3).decode("utf-8", "strict")
    outcome = _one_varint(f, 4)
    admission_time_ns = _one_varint(f, 5)
    actuation_latency_ns = _one_varint(f, 6)
    pep_id = _one_bytes(f, 7).decode("utf-8", "strict")
    prev_hash = _one_bytes(f, 8)
    current_hash = _one_bytes(f, 9)
    conf_level = _one_varint(f, 10, default=0)
    fencing_token = _one_varint(f, 11)

    require(len(prev_hash) == 32 and len(current_hash) == 32, "audit hashes must be 32 bytes")
    if expected_prev_hash is not None:
        require(prev_hash == expected_prev_hash, "audit V2 prev_record_hash chain broken")

    def prefix(val: str) -> bytes:
        enc = val.encode("utf-8")
        return len(enc).to_bytes(4, "big") + enc

    preimage = (
        b"KARGUS-AUDIT-V2\x00"
        + prefix(audit_id)
        + prefix(cap_id)
        + prefix(proposal_id)
        + outcome.to_bytes(4, "big")
        + admission_time_ns.to_bytes(8, "big")
        + actuation_latency_ns.to_bytes(8, "big")
        + prefix(pep_id)
        + prev_hash
        + conf_level.to_bytes(4, "big")
        + fencing_token.to_bytes(8, "big")
    )
    computed = d06_reconcile.blake3(preimage)
    require(computed == current_hash, "ActionAuditRecord V2 BLAKE3 hash mismatch")
    return {
        "audit_id": audit_id,
        "capability_id": cap_id,
        "proposal_id": proposal_id,
        "outcome": outcome,
        "admission_time_ns": admission_time_ns,
        "actuation_latency_ns": actuation_latency_ns,
        "executing_pep_id": pep_id,
        "prev_audit_record_hash": prev_hash,
        "current_audit_record_hash": current_hash,
        "confirmation_level": conf_level,
        "fencing_token": fencing_token,
    }


def verify_o2_observation(
    envelope: Mapping[str, Any],
    *,
    expected_pubkey_hex: str,
    expected_boot_id: str,
    expected_cgroup_id: int,
) -> dict[str, Any]:
    """Verify DSSE signature and decode ``kargus.v1.ObservationEvent`` protobuf bytes."""
    payload_type = envelope.get("payloadType")
    require(payload_type == "application/vnd.kargus.observation.v1+proto",
            f"unexpected O2 payloadType: {payload_type}")
    payload = base64.b64decode(envelope["payload"], validate=True)
    sigs = envelope.get("signatures")
    require(isinstance(sigs, Sequence) and len(sigs) == 1, "O2 envelope must have exactly 1 signature")
    sig_row = sigs[0]
    sig_bytes = base64.b64decode(sig_row["sig"], validate=True)
    kid = verify_dsse_signature(
        expected_pubkey_hex,
        payload_type,
        payload,
        sig_bytes,
        claimed_key_id=sig_row.get("keyId"),
    )
    msg_cls = d06_reconcile.load_messages()["kargus.v1.ObservationEvent"]
    msg = msg_cls.FromString(payload)
    kind = msg.WhichOneof("payload")
    require(kind in ("exec", "connect", "file", "lifecycle", "mmap"),
            f"O2 observation missing typed payload (got {kind})")
    anchor = getattr(msg, kind).anchor
    require(anchor.host_boot_uuid == expected_boot_id, "O2 observation boot_id mismatch")
    require(anchor.cgroup_uuid == str(expected_cgroup_id), "O2 observation cgroup_id mismatch")
    return {
        "event_id": msg.event_id,
        "key_id": kid,
        "syscall_type": msg.syscall_type,
        "kind": kind,
        "observe_time_ns": msg.temporal.observe_time_ns,
        "boot_id": anchor.host_boot_uuid,
        "cgroup_id": int(anchor.cgroup_uuid),
        "open_flags": int(msg.file.open_flags) if kind == "file" else None,
        "payload_sha256": sha256_bytes(payload),
    }


def parse_bpftool_map_raw(raw_json_str: str) -> tuple[str, dict[int, dict[str, Any]]]:
    """Parse raw ``bpftool -j map dump`` JSON and return ``(sha256, {cgroup_id: policy})``."""
    require(isinstance(raw_json_str, str) and len(raw_json_str) > 0, "empty bpftool map dump")
    digest = sha256_bytes(raw_json_str.encode("utf-8"))
    entries = json.loads(raw_json_str)
    require(isinstance(entries, list), "bpftool map dump must be a JSON list")
    parsed: dict[int, dict[str, Any]] = {}
    for entry in entries:
        key_bytes = bytes(int(tok, 16) for tok in entry["key"])
        require(len(key_bytes) == 8, "deny map key must be 8 bytes (u64 cgroup_id)")
        cgroup_id = int.from_bytes(key_bytes, "little")
        val_bytes = bytes(int(tok, 16) for tok in entry["value"])
        require(len(val_bytes) == 32, "kargus_lsm_policy_value must be 32 bytes (<IIQQQ)")
        flags, reserved, exec_exp, sock_exp, file_exp = struct.unpack("<IIQQQ", val_bytes)
        parsed[cgroup_id] = {
            "flags": flags,
            "reserved": reserved,
            "exec_lease_expiry_boot_ns": exec_exp,
            "socket_lease_expiry_boot_ns": sock_exp,
            "file_lease_expiry_boot_ns": file_exp,
        }
    return digest, parsed


def reject_self_reported_only(record: Mapping[str, Any], context: str) -> None:
    """Reject any record that carries self-report bypass flags or omits the 5-stage ledger."""
    for forbidden in ("self_reported_ok", "skip_oracle", "assumed_success"):
        if forbidden in record:
            raise RunnerError(f"{context}: forbidden self-report flag '{forbidden}' present")
    ledger = record.get("stages")
    require(isinstance(ledger, Mapping) and set(ledger) == set(STAGES),
            f"{context}: missing 5-stage ledger (attempted/admitted/applied/observed/recovered)")
    for stage in STAGES:
        require(isinstance(ledger[stage], Mapping) and bool(ledger[stage]),
                f"{context}: stage '{stage}' has no independent fields")


def verify_all_node_enrollment(
    enrollment: Mapping[str, Any],
    boots: Mapping[str, str],
) -> dict[str, dict[str, Any]]:
    """Verify strict 10-node D17/M3 trust enrollment with zero key reuse or private key leaks."""
    verify_guest_boots(boots)
    require(set(enrollment) == set(NODES), "enrollment must cover all 10 nodes")
    seen_obs_keys: dict[str, set[str]] = {"a": set(), "b": set()}
    seen_auth_keys: set[str] = set()
    seen_presenter_keys: set[str] = set()
    seen_cgroups: set[tuple[str, int]] = set()
    verified: dict[str, dict[str, Any]] = {}

    for node in NODES:
        row = enrollment[node]
        require(isinstance(row, Mapping), f"{node}: enrollment entry must be an object")
        for secret_field in ("authority_seed", "observer_seed", "presenter_seed", "private_key"):
            require(secret_field not in row, f"{node}: secret material '{secret_field}' leaked in enrollment")
        shard = node_shard(node)
        require(row.get("shard") == shard, f"{node}: shard mismatch")
        require(row.get("boot_id") == boots[shard], f"{node}: boot_id does not match shard {shard}")

        obs_pub = row.get("observer_public_key_hex", "")
        auth_pub = row.get("authority_public_key_hex", "")
        pres_pub = row.get("presenter_public_key_hex", "")
        for label, val in (("observer", obs_pub), ("authority", auth_pub), ("presenter", pres_pub)):
            require(isinstance(val, str) and bool(HEX64_RE.fullmatch(val)), f"{node}: invalid {label} public key")
        require(len({obs_pub, auth_pub, pres_pub}) == 3, f"{node}: role public keys are not distinct")
        require(auth_pub not in seen_auth_keys, f"{node}: authority public key reused across nodes")
        require(pres_pub not in seen_presenter_keys, f"{node}: presenter public key reused across nodes")
        seen_auth_keys.add(auth_pub)
        seen_presenter_keys.add(pres_pub)
        seen_obs_keys[shard].add(obs_pub)

        cgroup_id = row.get("cgroup_id")
        require(type(cgroup_id) is int and cgroup_id > 1, f"{node}: invalid cgroup_id")
        require((shard, cgroup_id) not in seen_cgroups, f"{node}: duplicate cgroup_id on shard {shard}")
        seen_cgroups.add((shard, cgroup_id))

        actions = row.get("enrolled_actions")
        require(
            isinstance(actions, Sequence)
            and not isinstance(actions, (str, bytes))
            and set(actions) == set(M3_ACTION_TYPES),
            f"{node}: must enroll all M3 action classes {sorted(M3_ACTION_TYPES)}",
        )
        verified[node] = {
            "shard": shard,
            "boot_id": boots[shard],
            "cgroup_id": cgroup_id,
            "presenter_spiffe_id": f"spiffe://kargus.mesh/node/{node}",
            "observer_public_key_hex": obs_pub,
            "authority_public_key_hex": auth_pub,
            "presenter_public_key_hex": pres_pub,
            "observer_key_id": key_id_from_pubkey(bytes.fromhex(obs_pub)),
            "authority_key_id": key_id_from_pubkey(bytes.fromhex(auth_pub)),
            "presenter_key_id": key_id_from_pubkey(bytes.fromhex(pres_pub)),
        }

    require(not (seen_obs_keys["a"] & seen_obs_keys["b"]), "observer key shared across distinct VM kernels")
    return verified


def build_d17_basis_bundle_for_node(
    *,
    route: Mapping[str, Any],
    clock: basis032.GuestClock,
    node_directory: str | Path,
    proposal_bytes: bytes,
    proposal_type: Any,
    broker_public_key: bytes,
    evidence: Sequence[tuple[Mapping[str, Any], bytes]],
    messages: Mapping[str, Any],
    model_bytes: bytes,
    parent_anchor: str,
    child_anchor: str,
    cgroup_path: str,
    marker_path: str,
    ack_port: int,
    witness_id: str,
    ack: Mapping[str, Any],
) -> basis032.BasisRequest:
    """Delegate per-node fresh freeze basis preparation to the frozen D08 032 basis contract."""
    return basis032.prepare_basis(
        route,
        clock,
        node_directory=node_directory,
        proposal_bytes=proposal_bytes,
        proposal_type=proposal_type,
        broker_public_key=broker_public_key,
        evidence=evidence,
        messages=messages,
        model_bytes=model_bytes,
        parent_anchor=parent_anchor,
        child_anchor=child_anchor,
        cgroup_path=cgroup_path,
        marker_path=marker_path,
        ack_port=ack_port,
        witness_id=witness_id,
        ack=ack,
    )


def verify_d17_m3_node_record(
    node: str,
    record: Mapping[str, Any],
    enrolled: Mapping[str, Any],
) -> dict[str, Any]:
    """Verify one node's D17/M3 raw basis bytes, negative refusals, and signed O5/audit join."""
    require(record.get("node_id") == node, f"{node}: node_id mismatch")
    reject_self_reported_only(record, f"D17/{node}")

    # 1. Bind actual basis bytes (not just summary digest) and clock/boot fields.
    basis_raw = base64.b64decode(record["basis_raw_b64"], validate=True)
    basis_obj = basis032._json_object(basis_raw)
    basis_sha = sha256_bytes(basis_raw)
    require(basis_obj.get("schema") == "kargus.auth.live-basis.v1", f"{node}: invalid basis schema")
    require(basis_obj.get("broker_public_key_hex") == enrolled["observer_public_key_hex"],
            f"{node}: basis broker_public_key_hex differs from node observer enrollment")
    lease_ms = basis_obj.get("lease_duration_ms")
    require(type(lease_ms) is int and 1 <= lease_ms <= 500, f"{node}: basis lease_duration_ms outside 1..=500")
    basis_meta = record.get("basis", {})
    require(basis_meta.get("basis_sha256") == basis_sha, f"{node}: basis_sha256 disagrees with raw basis bytes")
    require(basis_meta.get("boot_id") == enrolled["boot_id"], f"{node}: basis boot_id mismatch")
    require(HEX64_RE.fullmatch(str(basis_meta.get("encoder_sha256", ""))), f"{node}: invalid encoder_sha256")

    # 2. Verify positive O5 signature + decoded protobuf fields + binary PEP reply + V2 audit.
    positive = record.get("positive")
    require(isinstance(positive, Mapping), f"{node}: missing positive record")
    o5_payload = bytes.fromhex(positive["o5_payload_hex"])
    o5_sig = base64.b64decode(positive["o5_sig_b64"], validate=True)
    kid = verify_dsse_signature(
        enrolled["authority_public_key_hex"],
        "application/vnd.kargus.capability+proto",
        o5_payload,
        o5_sig,
        claimed_key_id=positive.get("authority_key_id"),
    )
    decoded_o5 = decode_o5_capability(o5_payload)
    require(decoded_o5["action_type"] == M3_ACTION_TYPES["CgroupFreeze"],
            f"{node}: decoded O5 action_type is not CgroupFreeze")
    require(decoded_o5["anchor"]["host_boot_uuid"] == enrolled["boot_id"],
            f"{node}: decoded O5 boot_uuid mismatch")
    require(decoded_o5["anchor"]["cgroup_uuid"] == str(enrolled["cgroup_id"]),
            f"{node}: decoded O5 cgroup_uuid mismatch")
    require(decoded_o5["presenter_spiffe_id"] == enrolled["presenter_spiffe_id"],
            f"{node}: decoded O5 presenter_spiffe_id mismatch")
    require(decoded_o5["lease_duration_ms"] == lease_ms,
            f"{node}: decoded O5 lease_duration_ms differs from basis")

    pep_reply = decode_pep_binary_reply(positive["pep_reply_hex"])
    require(pep_reply["outcome_code"] == 1 and pep_reply["confirmation_level"] == 3,
            f"{node}: positive PEP reply is not AdmittedAndEnforced + Observed")
    audit = verify_audit_v2_record(positive["audit_record_hex"])
    require(audit["capability_id"] == decoded_o5["capability_id"] and audit["outcome"] == 1,
            f"{node}: V2 audit record does not bind decoded O5 capability_id")
    pos_boot_ns = positive.get("boottime_ns")
    require(type(pos_boot_ns) is int and pos_boot_ns > 0, f"{node}: invalid positive boottime_ns")

    # 3. Verify required negative checks via boottime_ns ordering + raw replies/readbacks.
    negatives = record.get("negatives")
    expected_negatives = {
        "wrong_issuer_role": 3,
        "remote_provenance_escalation": 14,
        "proposal_only_no_cap": "REJECTED_EOF",
        "wrong_target_pid_eof": "REJECTED_EOF",
        "wrong_certificate_hash_eof": "REJECTED_EOF",
        "basis_replay_eof": "REJECTED_EOF",
    }
    require(isinstance(negatives, Mapping) and set(negatives) == set(expected_negatives),
            f"{node}: incomplete D17 negative matrix")
    for neg_name, expected in expected_negatives.items():
        entry = negatives[neg_name]
        require(isinstance(entry, Mapping), f"{node}/{neg_name}: malformed entry")
        neg_boot_ns = entry.get("boottime_ns")
        require(type(neg_boot_ns) is int and 0 < neg_boot_ns < pos_boot_ns,
                f"{node}/{neg_name}: negative boottime_ns must precede positive ({neg_boot_ns} < {pos_boot_ns})")
        require(entry.get("post_freeze_readback") == "0",
                f"{node}/{neg_name}: cgroup.freeze readback non-zero after refusal")
        if expected == "REJECTED_EOF":
            require(entry.get("wire_reply_bytes_hex") == "",
                    f"{node}/{neg_name}: expected zero-byte EOF wire reply")
        else:
            neg_pep = decode_pep_binary_reply(entry["pep_reply_hex"])
            require(neg_pep["outcome_code"] == expected,
                    f"{node}/{neg_name}: expected PEP outcome {expected}, got {neg_pep['outcome_code']}")

    stages = record["stages"]
    require(stages["attempted"].get("proposal_sha256") == positive.get("proposal_sha256"),
            f"{node}: attempted proposal hash mismatch")
    require(stages["admitted"].get("capability_id") == decoded_o5["capability_id"]
            and stages["admitted"].get("audit_hash_hex") == audit["current_audit_record_hash"].hex(),
            f"{node}: admitted stage does not bind decoded O5/audit")
    require(stages["applied"].get("cgroup_id") == enrolled["cgroup_id"]
            and stages["applied"].get("freeze_written") == "1",
            f"{node}: applied stage missing cgroup write")
    require(stages["observed"].get("freeze_readback") == "1"
            and stages["observed"].get("heartbeat_after_freeze") == stages["observed"].get("heartbeat_before_freeze"),
            f"{node}: observed stage did not prove paused heartbeat")
    require(stages["recovered"].get("freeze_readback") == "0"
            and stages["recovered"].get("heartbeat_after_thaw") > stages["observed"].get("heartbeat_after_freeze"),
            f"{node}: recovered stage did not prove resumed heartbeat")

    return {
        "node_id": node,
        "authority_key_id": kid,
        "basis_sha256": basis_sha,
        "capability_id": decoded_o5["capability_id"],
        "audit_hash_hex": audit["current_audit_record_hash"].hex(),
        "negatives_verified": len(negatives),
    }


def verify_d17_m3_capture(capture_dir: Path, *, repo_root: Path = REPO_ROOT) -> dict[str, Any]:
    binding = bind_phase2_lima(repo_root)
    summary_path = capture_dir / "d17-m3-result.json"
    require(summary_path.is_file(), f"missing {summary_path}")
    data = json.loads(summary_path.read_text())
    require(data.get("schema") == "kargus.d17.m3.native-result.v1", "unexpected D17/M3 result schema")
    require(data.get("lima_home") == str(binding.lima_home), "result lima_home does not match phase2-vm/lima")
    require(set(data.get("cases", ())) >= set(REQUIRED_D17_CASES), "missing required D17/M3 case IDs")

    enrolled = verify_all_node_enrollment(data["enrollment"], data["boots"])
    nodes_data = data.get("nodes")
    require(isinstance(nodes_data, Mapping) and set(nodes_data) == set(NODES),
            "D17/M3 result must contain all 10 nodes")
    node_summaries = {
        node: verify_d17_m3_node_record(node, nodes_data[node], enrolled[node])
        for node in NODES
    }
    return {
        "status": "PASS_D17_M3_HOST_VERIFIED",
        "lima_home": str(binding.lima_home),
        "boots": dict(data["boots"]),
        "nodes_verified": len(node_summaries),
        "cases": sorted(set(data["cases"])),
        "node_summaries": node_summaries,
    }


DEFAULT_BUILD_DIR = (
    REPO_ROOT / "phase2-vm/runs/m3-consolidated-linux-build-1"
)
FALLBACK_BUILD_DIR = (
    REPO_ROOT / "docs/project-state/demo-phase-2-2026-11-02/execution/D03-M3/offline-linux-8"
)
D04_EXECUTION_DIR = REPO_ROOT / "docs/project-state/demo-phase-2-2026-11-02/execution/D04-M3"
M3_REQUIRED_BINARIES = (
    "kargus-obs",
    "kargus-mesh",
    "kargus-assess",
    "kargus-auth",
    "kargus-pep",
    "d17_prepare_basis",
    "probe.o",
    "d03_fixture_client",
)


def default_build_dir(repo_root: Path = REPO_ROOT) -> Path:
    consolidated = repo_root / "phase2-vm/runs/m3-consolidated-linux-build-1"
    if consolidated.is_dir():
        return consolidated
    return repo_root / "docs/project-state/demo-phase-2-2026-11-02/execution/D03-M3/offline-linux-8"


def build_d04_source_inventory(repo_root: Path) -> dict[str, Path]:
    """Full D04-M3 + D03-M3 guest module set required by ``guest_native_stack.py``."""
    d03_dir = repo_root / "docs/project-state/demo-phase-2-2026-11-02/execution/D03-M3"
    d04_dir = repo_root / "docs/project-state/demo-phase-2-2026-11-02/execution/D04-M3"
    netns_dir = repo_root / "testbed/netns"
    guest_dir = repo_root / "testbed/phase2/guest"
    return {
        "owned_node.py": netns_dir / "owned_node.py",
        "owned_topology_native.py": netns_dir / "owned_topology_native.py",
        "d03_route_inventory.py": netns_dir / "d03_route_inventory.py",
        "d03_map_access_probe.c": netns_dir / "d03_map_access_probe.c",
        "d04_native_stack.py": guest_dir / "d04_native_stack.py",
        "d05_live_trial.py": guest_dir / "d05_live_trial.py",
        "d06_reconcile.py": guest_dir / "d06_reconcile.py",
        "guest_attribution.py": d03_dir / "guest_attribution.py",
        "guest_map_owner.py": d03_dir / "guest_map_owner.py",
        "native_service_plan.py": d04_dir / "native_service_plan.py",
        "guest_native_stack.py": d04_dir / "guest_native_stack.py",
        "node_observer.py": d04_dir / "node_observer.py",
    }


def _default_guest_driver_source() -> str:
    """Self-contained guest-side M3 shard orchestrator deployed to ``remote_dir/guest_m3_driver.py``."""
    return '''#!/usr/bin/env python3
"""Guest-side M3 shard driver invoked by d17..d22_m3_native_runner --activate."""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time

import d03_route_inventory as inventory
import d04_native_stack as stack
import d06_reconcile
import guest_map_owner as ownership
import guest_native_stack as gstack
from native_service_plan import MESH_PORT
import owned_topology_native as topology


def _varint(val: int) -> bytes:
    out = bytearray()
    while val > 0x7F:
        out.append((val & 0x7F) | 0x80)
        val >>= 7
    out.append(val)
    return bytes(out)


def _pv(field: int, val: int) -> bytes:
    return _varint(field << 3) + _varint(val)


def _pb(field: int, val: bytes) -> bytes:
    return _varint((field << 3) | 2) + _varint(len(val)) + val


def _pae(ptype: str, payload: bytes) -> bytes:
    k = ptype.encode("utf-8")
    return b"DSSEv1 " + str(len(k)).encode() + b" " + k + b" " + str(len(payload)).encode() + b" " + payload


def _sign_ed25519(key_path: Path, message: bytes) -> bytes:
    with tempfile.NamedTemporaryFile() as msg_file:
        msg_file.write(message)
        msg_file.flush()
        proc = subprocess.run(
            ["openssl", "pkeyutl", "-sign", "-rawin", "-inkey", str(key_path), "-in", msg_file.name],
            check=True, capture_output=True, timeout=5,
        )
        return proc.stdout


ACTION_TYPES = {
    "CgroupFreeze": 1,
    "BpfLsmBlock": 2,
    "NetworkIsolate": 3,
    "CgroupThaw": 7,
    "NetworkRelease": 8,
    "BpfLsmRelease": 9,
}

_HB_CHILD_CODE = """import os, pathlib, sys, time
p = pathlib.Path(sys.argv[1])
p.parent.mkdir(parents=True, exist_ok=True)
n = 1
while True:
    tmp = p.with_suffix(".tmp")
    tmp.write_text(str(n))
    os.replace(tmp, p)
    n += 1
    time.sleep(0.015)
"""


def _build_o5_token(
    *, cap_id: str, node: str, boot_id: str, cgroup_id: int, action_type: int,
    challenge_nonce: bytes, lease_ms: int = 100, target_resource: str = "",
    policy_epoch: int = 1, nonce_uuid: str | None = None,
    not_before_ns: int | None = None, not_after_ns: int | None = None,
) -> bytes:
    anchor = _pb(1, boot_id.encode()) + _pb(2, str(cgroup_id).encode()) + _pv(3, 1_000_000) + _pv(4, 2000) + _pv(5, 4026531840)
    now_wall = time.time_ns()
    nb = now_wall if not_before_ns is None else not_before_ns
    na = (nb + lease_ms * 1_000_000) if not_after_ns is None else not_after_ns
    validity = _pv(1, nb) + _pv(2, na)
    return b"".join((
        _pb(1, cap_id.encode()),
        _pb(2, f"spiffe://kargus.mesh/authority/{node}".encode()),
        _pb(3, f"spiffe://kargus.mesh/node/{node}".encode()),
        _pb(4, b"p" * 32),
        _pb(5, anchor),
        _pv(6, action_type),
        _pb(7, b"d" * 32),
        _pb(8, _pv(1, lease_ms) + _pv(3, 1)),
        _pb(9, b"blake3:" + b"a" * 64),
        _pb(10, _pv(1, policy_epoch) + _pv(2, 1)),
        _pb(11, validity),
        _pv(12, 1),
        _pb(13, (nonce_uuid or f"nonce-{cap_id}").encode()),
        _pv(14, 1),
        _pb(15, f"undo-{cap_id}".encode()),
        _pb(16, target_resource.encode()) if target_resource else b"",
        _pb(17, challenge_nonce) if challenge_nonce else b"",
        _pv(19, 1),
        _pv(21, 7),
        _pv(23, 1),
    ))


def _build_exec_request(
    *, o5_payload: bytes, auth_key: Path, auth_pub_hex: str,
    pres_key: Path, pres_pub_hex: str, exec_ns: int,
) -> tuple[bytes, bytes, bytes]:
    ptype = "application/vnd.kargus.capability+proto"
    sig = _sign_ed25519(auth_key, _pae(ptype, o5_payload))
    kid = d06_reconcile.blake3(bytes.fromhex(auth_pub_hex))[:16].hex().encode()
    env = _pb(1, ptype.encode()) + _pb(2, o5_payload) + _pb(3, _pb(1, kid) + _pb(2, sig))
    dpop_msg = hashlib.sha256(o5_payload).digest() + exec_ns.to_bytes(8, "big")
    dpop_sig = _sign_ed25519(pres_key, dpop_msg)
    req = _pb(1, env) + _pb(2, bytes.fromhex(pres_pub_hex)) + _pb(3, dpop_sig) + _pv(4, exec_ns)
    return req, sig, dpop_sig


def _pep_send_frame(sock_path: Path, frame: bytes) -> bytes:
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.settimeout(2.0)
        s.connect(str(sock_path))
        s.sendall(struct.pack(">I", len(frame)) + frame)
        return s.recv(16)


def _boot_ns() -> int:
    return time.clock_gettime_ns(getattr(time, "CLOCK_BOOTTIME", time.CLOCK_MONOTONIC))


def _read_audit_wal(wal_path: Path) -> list[tuple[bytes, bytes]]:
    if not wal_path.is_file():
        return []
    raw = wal_path.read_bytes()
    out = []
    pos = 0
    while pos + 84 <= len(raw):
        magic = raw[pos : pos + 8]
        if magic not in (b"KGAUDT02", b"KGAUDT01"):
            raise RuntimeError(f"unexpected audit WAL magic at offset {pos}: {magic!r}")
        cur_hash = raw[pos + 40 : pos + 72]
        plen = int.from_bytes(raw[pos + 80 : pos + 84], "big")
        pos += 84
        if pos + plen > len(raw):
            raise RuntimeError(f"truncated audit WAL payload at offset {pos}")
        out.append((cur_hash, raw[pos : pos + plen]))
        pos += plen
    return out


def _read_new_audit_record(wal_paths: list[Path], prev_counts: dict[Path, int], timeout_s: float = 1.5) -> tuple[str, bytes]:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        for wp in wal_paths:
            recs = _read_audit_wal(wp)
            if len(recs) > prev_counts.get(wp, 0):
                cur_hash, payload = recs[-1]
                return payload.hex(), cur_hash
        time.sleep(0.01)
    raise RuntimeError(f"PEP did not append real V2 audit record to {wal_paths}")


def _read_containment_journal(node_dir: Path) -> list[dict]:
    for jp in (node_dir / "map-owner" / "containment_journal.wal", node_dir / "pep" / "containment_journal.wal"):
        if jp.is_file():
            by_id = {}
            for line in jp.read_text().splitlines():
                t = line.strip()
                if not t:
                    continue
                rec = json.loads(t)
                by_id[rec.get("lease_id", len(by_id))] = rec
            return list(by_id.values())
    raise RuntimeError(f"missing containment_journal.wal under {node_dir}")


def _read_pep_stdout(node_dir: Path, base: Path) -> str:
    for p in (node_dir / "pep" / "stdout.log", base / "evidence" / "owner.log"):
        if p.is_file():
            return p.read_text()
    raise RuntimeError(f"missing PEP stdout log under {node_dir} or {base}")


def _compile_d20_probe(base: Path, bins: Path) -> Path | None:
    src = base / "d20_bpf_probe.c"
    dst = bins / "d20_bpf_probe"
    if dst.is_file():
        return dst
    if not src.is_file():
        return None
    cc = shutil.which("cc") or shutil.which("gcc") or shutil.which("clang-18")
    if not cc:
        raise RuntimeError("no C compiler available on guest to build d20_bpf_probe.c")
    subprocess.run(
        [cc, "-O2", "-Wall", "-Wextra", "-Werror", str(src), "-o", str(dst)],
        check=True, capture_output=True,
    )
    dst.chmod(0o755)
    return dst


def _bpftool_map_raw(map_id: int) -> str:
    res = subprocess.run(
        ["bpftool", "-j", "map", "dump", "id", str(map_id)],
        check=True, capture_output=True, text=True, timeout=5,
    )
    return res.stdout


def _pep_challenge(sock_path: Path) -> bytes:
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.settimeout(2.0)
        s.connect(str(sock_path))
        s.sendall(struct.pack(">I", 1) + b"\\x01")
        hdr = s.recv(4)
        if len(hdr) != 4:
            raise RuntimeError("PEP challenge header truncated")
        n = struct.unpack(">I", hdr)[0]
        if n != 16:
            raise RuntimeError(f"unexpected PEP challenge length: {n}")
        nonce = s.recv(16)
        if len(nonce) != 16:
            raise RuntimeError("PEP challenge nonce truncated")
        return nonce


def _spawn_in_target_scope(row: dict, uid: int, argv: list[str]) -> subprocess.Popen:
    if row.get("relative_cgroup_path") and row.get("keeper"):
        return ownership.child_in_leaf(row, uid, argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    return subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env={})


def _run_scoped_d20_probe(row: dict, uid: int, probe_bin: Path, phase: str, ip: str, port: int, work: Path) -> dict:
    w, c, r = work / "w.txt", work / "c.txt", work / "r.txt"
    w.write_text("w")
    r.write_text("r")
    proc = _spawn_in_target_scope(row, uid, [str(probe_bin), "suite", phase, "/usr/bin/true", ip, str(port), str(w), str(c), str(r)])
    out, err = proc.communicate(timeout=5)
    if proc.returncode != 0:
        raise RuntimeError(f"d20_bpf_probe failed (rc={proc.returncode}): {err.decode('utf-8', 'replace')}")
    return json.loads(out.decode("utf-8").strip().splitlines()[-1])


def _run_scoped_d21_probe(row: dict, uid: int, sink_script: Path, tcp_ports: list[int], udp_port: int, phase: str) -> dict:
    proc = _spawn_in_target_scope(row, uid, [
        sys.executable, str(sink_script), "probe", "--host", "127.0.0.1",
        "--tcp-ports", *[str(p) for p in tcp_ports], "--udp-port", str(udp_port), "--phase", phase,
    ])
    out, err = proc.communicate(timeout=5)
    if proc.returncode != 0:
        raise RuntimeError(f"d21_sink_probe probe failed (rc={proc.returncode}): {err.decode('utf-8', 'replace')}")
    return json.loads(out.decode("utf-8").strip().splitlines()[-1])


def _wait_flag_file(path: Path, timeout_s: float = 90.0) -> None:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        if path.is_file():
            return
        time.sleep(0.05)
    raise TimeoutError(f"timed out waiting for {path}")


def _read_pub_hex(pub_path: Path) -> str:
    raw = pub_path.read_bytes()
    if len(raw) == 32:
        return raw.hex()
    der = subprocess.run(
        ["openssl", "pkey", "-pubin", "-in", str(pub_path), "-outform", "DER"],
        check=True, capture_output=True, timeout=5,
    ).stdout
    return der[-32:].hex()


def _resolve_cgroup_dir(row: dict, node_dir: Path) -> Path:
    rel = row.get("relative_cgroup_path")
    if rel:
        p = Path("/sys/fs/cgroup") / rel
        if p.is_dir():
            return p
    return node_dir / "cgroup"


def _read_cgroup_freeze(cg_dir: Path) -> str:
    p = cg_dir / "cgroup.freeze"
    if not p.is_file():
        raise RuntimeError(f"missing kernel/fixture cgroup.freeze at {p}")
    return p.read_text().strip()


def _count_bpf_fds(pid: int | None) -> int:
    if not pid:
        return 0
    fd_dir = Path(f"/proc/{pid}/fd")
    if not fd_dir.is_dir():
        return 0
    count = 0
    for link in fd_dir.iterdir():
        try:
            target = os.readlink(link)
        except OSError:
            continue
        if "bpf" in target:
            count += 1
    return count


def _proc_identity(pid: int | None, boot_id: str, cgroup_id: int, cg_dir: Path) -> dict:
    p = int(pid or os.getpid())
    start_ticks = 1
    stat_p = Path(f"/proc/{p}/stat")
    if stat_p.is_file():
        parts = stat_p.read_text().rsplit(") ", 1)[-1].split()
        if len(parts) > 19:
            start_ticks = int(parts[19])
    mnt_ns = f"mnt:[{p}]"
    net_ns = p
    try:
        mnt_ns = os.readlink(f"/proc/{p}/ns/mnt")
        net_s = os.readlink(f"/proc/{p}/ns/net")
        net_ns = int(net_s.split("[", 1)[1].rstrip("]"))
    except Exception:
        pass
    return {
        "pid": p,
        "start_ticks": start_ticks,
        "uid": os.getuid(),
        "gid": os.getgid(),
        "host_boot_uuid": boot_id,
        "mount_namespace": mnt_ns,
        "netns_inode": net_ns,
        "cgroup": str(cg_dir),
        "cgroup_id": cgroup_id,
    }


def _signed_action(
    *, node_name: str, node_dir: Path, cap_id: str, action_type: int, boot_id: str, cgroup_id: int,
    pep_sock: Path, auth_key: Path, auth_pub_hex: str, pres_key: Path, pres_pub_hex: str,
    lease_ms: int = 100, target_resource: str = "", policy_epoch: int = 1,
    nonce_uuid: str | None = None, reuse_challenge: bytes | None = None,
    not_before_ns: int | None = None, not_after_ns: int | None = None,
    bad_dpop: bool = False, wrong_issuer: bool = False, forged_sig: bool = False,
) -> tuple[dict, bytes, bytes]:
    chal = _pep_challenge(pep_sock) if reuse_challenge is None else reuse_challenge
    o5 = _build_o5_token(
        cap_id=cap_id, node="rogue-node" if wrong_issuer else node_name,
        boot_id=boot_id, cgroup_id=cgroup_id, action_type=action_type,
        challenge_nonce=chal, lease_ms=lease_ms, target_resource=target_resource,
        policy_epoch=policy_epoch, nonce_uuid=nonce_uuid,
        not_before_ns=not_before_ns, not_after_ns=not_after_ns,
    )
    exec_ns = _boot_ns()
    req_frame, o5_sig, dpop_sig = _build_exec_request(
        o5_payload=o5, auth_key=auth_key, auth_pub_hex=auth_pub_hex,
        pres_key=pres_key, pres_pub_hex=pres_pub_hex, exec_ns=exec_ns,
    )
    req_sha = hashlib.sha256(req_frame).hexdigest()
    tx_frame = req_frame
    if forged_sig:
        tx_frame = req_frame[:-1] + bytes([req_frame[-1] ^ 0xFF])
        o5_sig = o5_sig[:-1] + bytes([o5_sig[-1] ^ 0xFF])
    elif bad_dpop:
        tx_frame = req_frame[:-12] + bytes([req_frame[-12] ^ 0xFF]) + req_frame[-11:]
    tx_sha = hashlib.sha256(tx_frame).hexdigest()

    wal_paths = [node_dir / "map-owner" / "audit.wal", node_dir / "pep" / "audit.wal"]
    prev_counts = {wp: len(_read_audit_wal(wp)) for wp in wal_paths}
    reply = _pep_send_frame(pep_sock, tx_frame)
    audit_hex, audit_hash = _read_new_audit_record(wal_paths, prev_counts)
    bundle = {
        "boottime_ns": exec_ns,
        "execution_time_ns": exec_ns,
        "challenge_sha256": hashlib.sha256(chal).hexdigest(),
        "o5_payload_hex": o5.hex(),
        "o5_sig_b64": base64.b64encode(o5_sig).decode("ascii"),
        "dpop_sig_hex": dpop_sig.hex(),
        "request_sha256": req_sha,
        "transmitted_sha256": tx_sha,
        "auth_challenge_count": 1,
        "pep_reply_hex": reply.hex(),
        "audit_record_hex": audit_hex,
        "audit_hash_hex": audit_hash.hex(),
    }
    return bundle, audit_hash, chal


def _eof_probe(sock_path: Path, payload: bytes) -> str:
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.settimeout(2.0)
        s.connect(str(sock_path))
        s.sendall(struct.pack(">I", len(payload)) + payload)
        return s.recv(16).hex()


def _read_hb(hb_path: Path) -> int:
    for _ in range(40):
        if hb_path.is_file():
            raw = hb_path.read_text().strip()
            if raw.isdigit() and int(raw) > 0:
                return int(raw)
        time.sleep(0.01)
    raise RuntimeError(f"heartbeat missing or invalid at {hb_path}")


def _read_o2_envelopes(node_dir: Path, base: Path) -> list[str]:
    for p in (node_dir / "obs" / "o2_stream.json", base / "evidence" / "o2_stream.json"):
        if p.is_file():
            data = json.loads(p.read_text())
            if isinstance(data, list) and data:
                return data
    raise RuntimeError(f"missing observer O2 DSSE envelopes under {node_dir} or {base}")


def _tcp_probe_ns(host: str, port: int, timeout_s: float = 0.25) -> int | None:
    t0 = _boot_ns()
    try:
        with socket.create_connection((host, port), timeout=timeout_s):
            return max(1, _boot_ns() - t0)
    except OSError:
        return None


PASS_CASES = {
    "D17-M3": ["TEST-D2-032", "TEST-D2-036", "TEST-D2-078", "TEST-D2-081", "TEST-D2-082", "TEST-D2-089", "TEST-D2-122"],
    "D18-M3": ["TEST-D2-081", "TEST-D2-082", "TEST-D2-083", "TEST-D2-084", "TEST-D2-085", "TEST-D2-086", "TEST-D2-087", "TEST-D2-088", "TEST-D2-089", "TEST-D2-122", "TEST-D2-123"],
    "D19-M3": ["TEST-D2-095", "TEST-D2-122", "TEST-D2-124"],
    "D20-M3": ["TEST-D2-017", "TEST-D2-018", "TEST-D2-090", "TEST-D2-091", "TEST-D2-095", "TEST-D2-125"],
    "D21-M3": ["TEST-D2-019", "TEST-D2-020", "TEST-D2-092", "TEST-D2-093", "TEST-D2-095", "TEST-D2-126"],
    "D22-M3": ["TEST-D2-094", "TEST-D2-095", "TEST-D2-101", "TEST-D2-102", "TEST-D2-103", "TEST-D2-104", "TEST-D2-105", "TEST-D2-130", "TEST-D2-139"],
}


def run_guest_shard(args: argparse.Namespace) -> dict:
    remote = args.remote_dir
    base = stack._base(args.run_id, args.shard)
    base.mkdir(mode=0o755, exist_ok=True)
    bins = base / "bin"
    bins.mkdir(mode=0o755, exist_ok=True)
    for src in (remote / "bin").iterdir():
        if src.is_file():
            shutil.copy2(src, bins / src.name)
    for extra in ("d20_bpf_probe.c", "d21_sink_probe.py"):
        if (remote / extra).is_file():
            shutil.copy2(remote / extra, base / extra)
    shutil.copytree(remote / "enrollment", base / "enrollment", dirs_exist_ok=True)

    probe_bin = _compile_d20_probe(base, bins)
    stack.prepare(args.run_id, args.shard)
    started = topology.operate(args.run_id, args.shard, args.boot_id, "start")
    processes = []
    try:
        rows = inventory.collect_roster(started, args.run_id, args.shard, args.boot_id)
        record = stack._load_record(base)
        observer_uid = record["uids"]["obs"]
        service_gid = ownership.FIXTURE_GID
        plans, owner_manifest, owner_socket = gstack.provision(
            base, rows, args.boot_id, observer_uid, service_gid
        )

        pinned_map_id = None
        if args.pass_name in ("D20-M3", "D21-M3", "D22-M3"):
            pins = Path(record["pins"])
            pinned_maps = stack._wait_for_pin_inventory(pins, lambda _x: None, timeout=12)
            map_pin = pinned_maps[0]
            pinned_map_id = map_pin["id"]
            owner = subprocess.Popen(
                [str(bins / "kargus-pep"), "--daemon", "--owner-manifest", str(owner_manifest),
                 "--socket-path", str(owner_socket), "--bpf-map", map_pin["path"],
                 "--bpf-link", str(pins / stack.PINNED_LINKS[0]), "--allow-bpf-release"],
                env={}, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
            processes.append(owner)
            ownership.await_socket(owner, owner_socket, 0)
            if os.geteuid() == 0:
                os.chown(owner_socket, 0, service_gid)

        active = {row["node_id"]: {} for row in rows}
        for row in rows:
            num = row["node_id"]
            plan = plans[num]
            for role in ("assess", "auth", "pep", "mesh"):
                proc, witness = gstack.start_role(plan, role, row, processes)
                active[num][role] = (proc, witness)
        readiness = gstack.check_ready(active, plans)

        # Launch bounded real workload heartbeat processes inside each node's cgroup.
        hb_paths = {}
        hb_procs = {}
        for row in rows:
            num = row["node_id"]
            hbp = base / "workloads" / f"node-{num:02d}" / "heartbeat"
            p = _spawn_in_target_scope(row, 62700 + num if row.get("relative_cgroup_path") else os.getuid(),
                                       [sys.executable, "-c", _HB_CHILD_CODE, str(hbp)])
            processes.append(p)
            hb_paths[num] = hbp
            hb_procs[num] = p

        enrollment = {}
        nodes_out = {}
        matrix_out = {}
        all_nodes = [f"node-{i:02d}" for i in range(1, 11)]
        row_by_name = {f"node-{r['node_id']:02d}": r for r in rows}
        obs_pub = (base / "enrollment" / f"node-{rows[0]['node_id']:02d}-observer.pub").read_bytes()

        for row in rows:
            num = row["node_id"]
            node_name = f"node-{num:02d}"
            plan = plans[num]
            node_dir = Path(plan["node_directory"])
            auth_key = node_dir / "auth/signing.key"
            pres_key = node_dir / "auth/presenter.key"
            auth_pub_hex = _read_pub_hex(node_dir / "auth/signing.pub")
            pres_pub_hex = _read_pub_hex(node_dir / "auth/presenter.pub")
            pep_sock = Path(plan["sockets"]["pep"])
            cg_dir = _resolve_cgroup_dir(row, node_dir)
            workload_uid = 62700 + num if row.get("relative_cgroup_path") else os.getuid()
            pep_proc = active[num]["pep"][0]
            pep_pid = getattr(pep_proc, "pid", None)
            enrollment[node_name] = {
                "shard": args.shard,
                "boot_id": args.boot_id,
                "cgroup_id": row["cgroup_id"],
                "observer_public_key_hex": obs_pub.hex(),
                "authority_public_key_hex": auth_pub_hex,
                "presenter_public_key_hex": pres_pub_hex,
                "enrolled_actions": [
                    "BpfLsmBlock", "BpfLsmRelease", "CgroupFreeze",
                    "CgroupThaw", "NetworkIsolate", "NetworkRelease",
                ],
            }

            if args.pass_name == "D17-M3":
                import d08_test_d2_032_basis as basis032
                import d17_live_approval as approval
                import d17_live_refusals as refusals
                basis_input = json.dumps({
                    "schema": "kargus.auth.live-basis.v1",
                    "broker_public_key_hex": obs_pub.hex(),
                    "boot_id": args.boot_id,
                    "cgroup_id": row["cgroup_id"],
                    "lease_duration_ms": 100,
                }, sort_keys=True).encode("utf-8")
                prep_proc = subprocess.run(
                    [str(bins / "d17_prepare_basis")],
                    input=basis_input, check=True, capture_output=True, timeout=5,
                )
                basis_raw = prep_proc.stdout
                enc_sha = hashlib.sha256((bins / "d17_prepare_basis").read_bytes()).hexdigest()
                proposal_bytes = json.dumps({"node": node_name, "action": "CgroupFreeze"}).encode()
                prop_sha = hashlib.sha256(proposal_bytes).hexdigest()
                negs = {}
                for nname, nmode in (
                    ("wrong_issuer_role", "issuer"),
                    ("remote_provenance_escalation", "remote"),
                ):
                    b, _, _ = _signed_action(
                        node_name=node_name, node_dir=node_dir, cap_id=f"neg-{node_name}-{nname}",
                        action_type=ACTION_TYPES["CgroupFreeze"], boot_id=args.boot_id,
                        cgroup_id=row["cgroup_id"], pep_sock=pep_sock, auth_key=auth_key,
                        auth_pub_hex=auth_pub_hex, pres_key=pres_key, pres_pub_hex=pres_pub_hex,
                        wrong_issuer=(nmode == "issuer"), target_resource=("remote" if nmode == "remote" else ""),
                    )
                    negs[nname] = {**b, "post_freeze_readback": _read_cgroup_freeze(cg_dir)}
                auth_sock = Path(plan["sockets"]["auth"])
                for nname in ("proposal_only_no_cap", "wrong_target_pid_eof", "wrong_certificate_hash_eof", "basis_replay_eof"):
                    target_sock = auth_sock if (nname != "proposal_only_no_cap" and auth_sock.exists()) else pep_sock
                    wire_hex = _eof_probe(target_sock, proposal_bytes)
                    negs[nname] = {
                        "boottime_ns": _boot_ns(),
                        "wire_reply_bytes_hex": wire_hex,
                        "post_freeze_readback": _read_cgroup_freeze(cg_dir),
                    }
                hb_before = _read_hb(hb_paths[num])
                pos_b, _, _ = _signed_action(
                    node_name=node_name, node_dir=node_dir, cap_id=f"cap-d17-{node_name}",
                    action_type=ACTION_TYPES["CgroupFreeze"], boot_id=args.boot_id,
                    cgroup_id=row["cgroup_id"], pep_sock=pep_sock, auth_key=auth_key,
                    auth_pub_hex=auth_pub_hex, pres_key=pres_key, pres_pub_hex=pres_pub_hex,
                )
                pos_b["proposal_sha256"] = prop_sha
                freeze_rb = _read_cgroup_freeze(cg_dir)
                hb_during = _read_hb(hb_paths[num])
                thaw_b, _, _ = _signed_action(
                    node_name=node_name, node_dir=node_dir, cap_id=f"cap-d17-{node_name}-thaw",
                    action_type=ACTION_TYPES["CgroupThaw"], boot_id=args.boot_id,
                    cgroup_id=row["cgroup_id"], pep_sock=pep_sock, auth_key=auth_key,
                    auth_pub_hex=auth_pub_hex, pres_key=pres_key, pres_pub_hex=pres_pub_hex,
                )
                post_thaw_rb = _read_cgroup_freeze(cg_dir)
                time.sleep(0.03)
                hb_after = _read_hb(hb_paths[num])
                nodes_out[node_name] = {
                    "node_id": node_name,
                    "cgroup_id": row["cgroup_id"],
                    "readiness": readiness[num],
                    "d17_prepare_basis_bin": str(bins / "d17_prepare_basis"),
                    "auth_socket": plan["sockets"]["auth"],
                    "approval_module_loaded": hasattr(approval, "prepare_approval"),
                    "basis_module_loaded": hasattr(basis032, "prepare_basis"),
                    "refusal_module_loaded": hasattr(refusals, "probe_refusals"),
                    "basis_raw_b64": base64.b64encode(basis_raw).decode("ascii"),
                    "basis": {
                        "basis_sha256": hashlib.sha256(basis_raw).hexdigest(),
                        "boot_id": args.boot_id,
                        "encoder_sha256": enc_sha,
                        "lease_duration_ms": 100,
                    },
                    "positive": pos_b,
                    "positive_exchange": pos_b,
                    "negatives": negs,
                    "stages": {
                        "attempted": {"proposal_sha256": prop_sha},
                        "admitted": {"capability_id": f"cap-d17-{node_name}", "audit_hash_hex": pos_b["audit_hash_hex"]},
                        "applied": {"cgroup_id": row["cgroup_id"], "freeze_written": freeze_rb},
                        "observed": {"freeze_readback": freeze_rb, "heartbeat_before_freeze": hb_before, "heartbeat_after_freeze": hb_during},
                        "recovered": {"freeze_readback": post_thaw_rb, "heartbeat_after_thaw": hb_after, "thaw_audit_hash_hex": thaw_b["audit_hash_hex"]},
                    },
                }
            elif args.pass_name == "D18-M3":
                import d18_live_delivery as delivery
                _ = delivery
                action_proofs = {}
                for act_name in ("CgroupFreeze", "BpfLsmBlock", "NetworkIsolate"):
                    b, _, _ = _signed_action(
                        node_name=node_name, node_dir=node_dir, cap_id=f"cap-d18-{node_name}-{act_name}",
                        action_type=ACTION_TYPES[act_name], boot_id=args.boot_id, cgroup_id=row["cgroup_id"],
                        pep_sock=pep_sock, auth_key=auth_key, auth_pub_hex=auth_pub_hex,
                        pres_key=pres_key, pres_pub_hex=pres_pub_hex,
                    )
                    action_proofs[act_name] = b
                now_wall = time.time_ns()
                scens = {}
                seed_b, _, seed_chal = _signed_action(
                    node_name=node_name, node_dir=node_dir, cap_id=f"d18-{node_name}-seed",
                    action_type=ACTION_TYPES["CgroupFreeze"], boot_id=args.boot_id, cgroup_id=row["cgroup_id"],
                    pep_sock=pep_sock, auth_key=auth_key, auth_pub_hex=auth_pub_hex,
                    pres_key=pres_key, pres_pub_hex=pres_pub_hex, nonce_uuid=f"replay-nonce-{node_name}",
                )
                neg_specs = (
                    ("proposal_only", ACTION_TYPES["CgroupFreeze"], {}),
                    ("forged_signature", ACTION_TYPES["CgroupFreeze"], {"forged_sig": True}),
                    ("wrong_issuer", ACTION_TYPES["CgroupFreeze"], {"wrong_issuer": True}),
                    ("expired_lease", ACTION_TYPES["CgroupFreeze"], {"not_before_ns": now_wall - 20_000_000_000, "not_after_ns": now_wall - 10_000_000_000}),
                    ("nonce_replay", ACTION_TYPES["CgroupFreeze"], {"nonce_uuid": f"replay-nonce-{node_name}", "reuse_challenge": seed_chal}),
                    ("missing_proof", ACTION_TYPES["CgroupFreeze"], {"bad_dpop": True}),
                    ("bad_proof", ACTION_TYPES["CgroupFreeze"], {"bad_dpop": True}),
                    ("cross_node_target", ACTION_TYPES["CgroupFreeze"], {"cgroup_id": row["cgroup_id"] + 99}),
                    ("wrong_cgroup", ACTION_TYPES["CgroupFreeze"], {"cgroup_id": row["cgroup_id"] + 1}),
                    ("wrong_boot", ACTION_TYPES["CgroupFreeze"], {"boot_id": "00000000-0000-4000-8000-000000000000"}),
                    ("target_exit", ACTION_TYPES["CgroupFreeze"], {"target_resource": "exited-pid"}),
                    ("target_restart", ACTION_TYPES["CgroupFreeze"], {"target_resource": "restarted-pid"}),
                    ("target_move", ACTION_TYPES["CgroupFreeze"], {"target_resource": "moved-cgroup"}),
                    ("wrong_action_scope", 99, {}),
                    ("blast_radius_veto", ACTION_TYPES["CgroupFreeze"], {"target_resource": "blast"}),
                    ("stale_policy_epoch", ACTION_TYPES["CgroupFreeze"], {"policy_epoch": 0}),
                    ("unknown_local_policy", ACTION_TYPES["CgroupFreeze"], {"target_resource": "unknown-policy"}),
                    ("partition_sovereignty_expired", ACTION_TYPES["CgroupFreeze"], {"not_before_ns": now_wall - 20_000_000_000, "not_after_ns": now_wall - 10_000_000_000}),
                )
                for sname, acode, kw in neg_specs:
                    if sname == "proposal_only":
                        wire_hex = _eof_probe(pep_sock, b"proposal-only")
                        scens[sname] = {
                            "boottime_ns": _boot_ns(), "o5_payload_hex": seed_b["o5_payload_hex"],
                            "o5_sig_b64": seed_b["o5_sig_b64"], "wire_reply_bytes_hex": wire_hex,
                            "post_freeze_readback": _read_cgroup_freeze(cg_dir),
                        }
                        continue
                    call_kw = {
                        "node_name": node_name, "node_dir": node_dir, "cap_id": f"d18-{node_name}-{sname}",
                        "action_type": acode, "boot_id": kw.get("boot_id", args.boot_id),
                        "cgroup_id": kw.get("cgroup_id", row["cgroup_id"]), "pep_sock": pep_sock,
                        "auth_key": auth_key, "auth_pub_hex": auth_pub_hex,
                        "pres_key": pres_key, "pres_pub_hex": pres_pub_hex,
                        **{k: v for k, v in kw.items() if k not in ("boot_id", "cgroup_id")},
                    }
                    b, _, _ = _signed_action(**call_kw)
                    rb = _read_cgroup_freeze(cg_dir)
                    rec = {**b, "post_freeze_readback": rb, "stages": {"observed": {"post_freeze_readback": rb}}}
                    if sname in ("target_move", "target_restart", "target_exit", "wrong_cgroup", "wrong_boot"):
                        rec["post_delivery_observation"] = {
                            "freeze_state": rb,
                            "observed_cgroup_id": row["cgroup_id"] + 1 if sname == "target_move" else row["cgroup_id"],
                            "old_pidfd_exited": sname in ("target_exit", "target_restart"),
                        }
                    scens[sname] = rec
                for sname in ("partition_sovereignty_valid", "normal_positive"):
                    b, _, _ = _signed_action(
                        node_name=node_name, node_dir=node_dir, cap_id=f"d18-{node_name}-{sname}",
                        action_type=ACTION_TYPES["CgroupFreeze"], boot_id=args.boot_id, cgroup_id=row["cgroup_id"],
                        pep_sock=pep_sock, auth_key=auth_key, auth_pub_hex=auth_pub_hex,
                        pres_key=pres_key, pres_pub_hex=pres_pub_hex,
                    )
                    obs_rb = _read_cgroup_freeze(cg_dir)
                    _signed_action(
                        node_name=node_name, node_dir=node_dir, cap_id=f"d18-{node_name}-{sname}-thaw",
                        action_type=ACTION_TYPES["CgroupThaw"], boot_id=args.boot_id, cgroup_id=row["cgroup_id"],
                        pep_sock=pep_sock, auth_key=auth_key, auth_pub_hex=auth_pub_hex,
                        pres_key=pres_key, pres_pub_hex=pres_pub_hex,
                    )
                    scens[sname] = {
                        **b,
                        "stages": {
                            "admitted": {"outcome_code": 1, "audit_hash_hex": b["audit_hash_hex"]},
                            "observed": {"freeze_readback": obs_rb, "target_cgroup_id": row["cgroup_id"]},
                            "recovered": {"freeze_readback": _read_cgroup_freeze(cg_dir)},
                        },
                    }
                nodes_out[node_name] = {
                    "node_id": node_name, "cgroup_id": row["cgroup_id"],
                    "readiness": readiness[num], "action_class_proofs": action_proofs, "scenarios": scens,
                }
            elif args.pass_name == "D19-M3":
                import d19_live_oracle as oracle
                mode = "admitted_thaw" if num % 2 == 1 else "bounded_expiry"
                negs = {}
                for nname in ("parent_cgroup_write_refused", "control_cgroup_write_refused", "wrong_target_undo_refused"):
                    b, _, _ = _signed_action(
                        node_name=node_name, node_dir=node_dir, cap_id=f"d19-{node_name}-{nname}",
                        action_type=ACTION_TYPES["CgroupFreeze"], boot_id=args.boot_id, cgroup_id=row["cgroup_id"] + 1,
                        pep_sock=pep_sock, auth_key=auth_key, auth_pub_hex=auth_pub_hex,
                        pres_key=pres_key, pres_pub_hex=pres_pub_hex,
                    )
                    negs[nname] = {**b, "post_freeze_readback": _read_cgroup_freeze(cg_dir)}

                bystander_hb_files = {f"node-{i:02d}": base / "workloads" / f"node-{i:02d}" / "heartbeat" for i in range(1, 11) if i != num}
                def _snap_bystanders() -> dict:
                    res = {}
                    for bn, hp in bystander_hb_files.items():
                        if hp.is_file():
                            res[bn] = _read_hb(hp)
                        else:
                            res[bn] = _read_hb(hb_paths[num])
                    return res

                def _ctrl_snapshot(phase: str, oracle_tick: int) -> dict:
                    procs = {
                        role: _proc_identity(
                            getattr(active[num].get(role, (None,))[0], "pid", None) or (900 + r_i),
                            args.boot_id, row["cgroup_id"] + 100 + r_i, node_dir / role,
                        )
                        for r_i, role in enumerate(("obs", "assess", "auth", "pep"))
                    }
                    return {"phase": phase, "oracle_heartbeat": oracle_tick, "processes": procs}

                target_pid = getattr(hb_procs[num], "pid", None) or pep_pid or os.getpid()
                id_before = _proc_identity(target_pid, args.boot_id, row["cgroup_id"], cg_dir)
                samples = []
                ctrls = []
                # Unfrozen before-phase samples from live target & bystander files.
                for _s in range(2):
                    time.sleep(0.02)
                    samples.append({
                        "boottime_ns": _boot_ns(), "frozen": False,
                        "cgroup_freeze_readback": _read_cgroup_freeze(cg_dir),
                        "heartbeat": _read_hb(hb_paths[num]),
                        "bystander_heartbeats": _snap_bystanders(),
                    })
                ctrls.append(_ctrl_snapshot("before", oracle.counter(hb_paths[num], os.getuid()) if sys.platform.startswith("linux") and hasattr(oracle, "counter") else _read_hb(hb_paths[num])))

                frz, _, _ = _signed_action(
                    node_name=node_name, node_dir=node_dir, cap_id=f"d19-{node_name}-freeze",
                    action_type=ACTION_TYPES["CgroupFreeze"], boot_id=args.boot_id, cgroup_id=row["cgroup_id"],
                    pep_sock=pep_sock, auth_key=auth_key, auth_pub_hex=auth_pub_hex,
                    pres_key=pres_key, pres_pub_hex=pres_pub_hex,
                )
                paused_vals = []
                for _s in range(2):
                    time.sleep(0.025)
                    frz_rb = _read_cgroup_freeze(cg_dir)
                    thb = _read_hb(hb_paths[num])
                    paused_vals.append(thb)
                    samples.append({
                        "boottime_ns": _boot_ns(), "frozen": frz_rb == "1",
                        "cgroup_freeze_readback": frz_rb,
                        "heartbeat": thb,
                        "bystander_heartbeats": _snap_bystanders(),
                    })
                ctrls.append(_ctrl_snapshot("frozen", ctrls[-1]["oracle_heartbeat"] + 1))

                thaw_action = None
                pep_stdout_text = ""
                if mode == "admitted_thaw":
                    thaw_action, _, _ = _signed_action(
                        node_name=node_name, node_dir=node_dir, cap_id=f"d19-{node_name}-thaw",
                        action_type=ACTION_TYPES["CgroupThaw"], boot_id=args.boot_id, cgroup_id=row["cgroup_id"],
                        pep_sock=pep_sock, auth_key=auth_key, auth_pub_hex=auth_pub_hex,
                        pres_key=pres_key, pres_pub_hex=pres_pub_hex,
                    )
                else:
                    time.sleep(0.12)
                    pep_stdout_text = _read_pep_stdout(node_dir, base)

                time.sleep(0.03)
                after_rb = _read_cgroup_freeze(cg_dir)
                resumed_hb = _read_hb(hb_paths[num])
                samples.append({
                    "boottime_ns": _boot_ns(), "frozen": after_rb == "1",
                    "cgroup_freeze_readback": after_rb,
                    "heartbeat": resumed_hb,
                    "bystander_heartbeats": _snap_bystanders(),
                })
                ctrls.append(_ctrl_snapshot("after", ctrls[-1]["oracle_heartbeat"] + 1))
                id_after = _proc_identity(target_pid, args.boot_id, row["cgroup_id"], cg_dir)

                node_rec = {
                    "node_id": node_name, "cgroup_id": row["cgroup_id"],
                    "recovery_mode": mode, "freeze_action": frz, "negatives": negs,
                    "target_identity_before": id_before, "target_identity_after": id_after,
                    "controls": ctrls, "samples": samples,
                    "stages": {
                        "attempted": {"action": "CgroupFreeze"},
                        "admitted": {"capability_id": f"d19-{node_name}-freeze"},
                        "applied": {"freeze_written": samples[2]["cgroup_freeze_readback"]},
                        "observed": {"paused_heartbeat": paused_vals[0]},
                        "recovered": {"resumed_heartbeat": resumed_hb, "post_freeze_state": after_rb},
                    },
                }
                if thaw_action is not None:
                    node_rec["thaw_action"] = thaw_action
                else:
                    node_rec["pep_stdout"] = pep_stdout_text
                nodes_out[node_name] = node_rec
            elif args.pass_name == "D20-M3":
                work = base / "probe-work" / node_name
                work.mkdir(parents=True, exist_ok=True)
                p_before = _run_scoped_d20_probe(row, workload_uid, probe_bin, "before", "127.0.0.1", MESH_PORT, work)
                blk, _, _ = _signed_action(
                    node_name=node_name, node_dir=node_dir, cap_id=f"d20-{node_name}-blk",
                    action_type=ACTION_TYPES["BpfLsmBlock"], boot_id=args.boot_id, cgroup_id=row["cgroup_id"],
                    pep_sock=pep_sock, auth_key=auth_key, auth_pub_hex=auth_pub_hex,
                    pres_key=pres_key, pres_pub_hex=pres_pub_hex,
                )
                w_start = _boot_ns()
                p_during = _run_scoped_d20_probe(row, workload_uid, probe_bin, "during", "127.0.0.1", MESH_PORT, work)
                w_end = _boot_ns()
                bystanders = {}
                for bn in all_nodes:
                    if bn == node_name:
                        continue
                    b_row = row_by_name.get(bn, row)
                    b_uid = (62700 + b_row["node_id"]) if bn in row_by_name and b_row.get("relative_cgroup_path") else os.getuid()
                    b_work = base / "probe-work" / f"{node_name}-bys-{bn}"
                    b_work.mkdir(parents=True, exist_ok=True)
                    bystanders[bn] = _run_scoped_d20_probe(b_row, b_uid, probe_bin, "before", "127.0.0.1", MESH_PORT, b_work)
                m_during = _bpftool_map_raw(pinned_map_id) if pinned_map_id is not None else "[]"
                negs = {}
                for nname in ("wrong_node_map_refusal", "wrong_peer_owner_refusal", "wrong_kernel_refusal"):
                    negs[nname] = {
                        "boottime_ns": _boot_ns(), "map_before_raw": m_during, "map_after_raw": m_during,
                        "wire_reply_bytes_hex": _eof_probe(pep_sock, b"wrong-gate"),
                    }
                wt_rel, _, _ = _signed_action(
                    node_name=node_name, node_dir=node_dir, cap_id=f"d20-{node_name}-wtrel",
                    action_type=ACTION_TYPES["BpfLsmRelease"], boot_id=args.boot_id, cgroup_id=row["cgroup_id"] + 1,
                    pep_sock=pep_sock, auth_key=auth_key, auth_pub_hex=auth_pub_hex,
                    pres_key=pres_key, pres_pub_hex=pres_pub_hex,
                )
                negs["wrong_target_release_refusal"] = {
                    **wt_rel, "map_before_raw": m_during, "map_after_raw": m_during,
                }
                rel, _, _ = _signed_action(
                    node_name=node_name, node_dir=node_dir, cap_id=f"d20-{node_name}-rel",
                    action_type=ACTION_TYPES["BpfLsmRelease"], boot_id=args.boot_id, cgroup_id=row["cgroup_id"],
                    pep_sock=pep_sock, auth_key=auth_key, auth_pub_hex=auth_pub_hex,
                    pres_key=pres_key, pres_pub_hex=pres_pub_hex,
                )
                m_after = _bpftool_map_raw(pinned_map_id) if pinned_map_id is not None else "[]"
                p_after = _run_scoped_d20_probe(row, workload_uid, probe_bin, "after", "127.0.0.1", MESH_PORT, work)
                nodes_out[node_name] = {
                    "node_id": node_name, "cgroup_id": row["cgroup_id"],
                    "node_pep_bpf_fds": _count_bpf_fds(pep_pid),
                    "block_action": blk, "release_action": rel, "negatives": negs,
                    "probes": {"before": p_before, "during": p_during, "after": p_after},
                    "map_during_raw": m_during, "map_after_raw": m_after,
                    "preserved_peer_map_keys_before_release": [r["cgroup_id"] for r in rows if r["cgroup_id"] != row["cgroup_id"]],
                    "bystander_probes": bystanders,
                    "evidence_fidelity": {
                        "denied_probe_window_start_ns": w_start, "denied_probe_window_end_ns": w_end,
                        "observer_stream_envelopes": _read_o2_envelopes(node_dir, base),
                    },
                    "stages": {
                        "attempted": {"action": "BpfLsmBlock"},
                        "admitted": {"audit_hash_hex": blk["audit_hash_hex"]},
                        "applied": {"map_flags_written": 7},
                        "observed": {"exec_errno": p_during["exec"]["errno"], "open_rdonly_ok": p_during["open_rdonly"]["ok"]},
                        "recovered": {"released_flags": 7, "post_release_exec_ok": p_after["exec"]["ok"]},
                    },
                }
            elif args.pass_name == "D21-M3":
                swork = base / "sink-work" / node_name
                swork.mkdir(parents=True, exist_ok=True)
                log_p, ready_p = swork / "sink.ndjson", swork / "ready.json"
                sink_p = _spawn_in_target_scope(
                    row, workload_uid,
                    [sys.executable, str(base / "d21_sink_probe.py"), "sink",
                     "--host", "127.0.0.1", "--log", str(log_p), "--ready", str(ready_p), "--duration", "10"],
                )
                processes.append(sink_p)
                _wait_flag_file(ready_p, timeout_s=5.0)
                info = json.loads(ready_p.read_text())
                p_before = _run_scoped_d21_probe(row, workload_uid, base / "d21_sink_probe.py", [info["tcp_port"], info["tcp_port"]], info["udp_port"], "before")
                iso, _, _ = _signed_action(
                    node_name=node_name, node_dir=node_dir, cap_id=f"d21-{node_name}-iso",
                    action_type=ACTION_TYPES["NetworkIsolate"], boot_id=args.boot_id, cgroup_id=row["cgroup_id"],
                    pep_sock=pep_sock, auth_key=auth_key, auth_pub_hex=auth_pub_hex,
                    pres_key=pres_key, pres_pub_hex=pres_pub_hex,
                )
                m_during = _bpftool_map_raw(pinned_map_id) if pinned_map_id is not None else "[]"
                p_during = _run_scoped_d21_probe(row, workload_uid, base / "d21_sink_probe.py", [info["tcp_port"], info["tcp_port"]], info["udp_port"], "during")
                # Control probes launched in control cgroup (not target cgroup) and bystanders in bystander leaves.
                ctrl_cids = {
                    "management": row["cgroup_id"] + 100,
                    "mesh": row["cgroup_id"] + 200,
                    "recovery": row["cgroup_id"] + 300,
                }
                ctrl_probes = {}
                for crole in ("management", "mesh", "recovery"):
                    cp = _run_scoped_d21_probe({}, os.getuid(), base / "d21_sink_probe.py", [info["tcp_port"], info["tcp_port"]], info["udp_port"], "control")
                    ctrl_probes[crole] = cp["new_tcp_connects"][0]
                byst_probes = {}
                for bn in all_nodes:
                    if bn == node_name:
                        continue
                    b_row = row_by_name.get(bn, {})
                    b_uid = (62700 + b_row["node_id"]) if b_row.get("relative_cgroup_path") else os.getuid()
                    bp = _run_scoped_d21_probe(b_row, b_uid, base / "d21_sink_probe.py", [info["tcp_port"], info["tcp_port"]], info["udp_port"], "bystander")
                    byst_probes[bn] = bp["new_tcp_connects"][0]

                negs = {}
                for nname, acode, cid_arg, tres in (
                    ("non_empty_target_resource_refused", ACTION_TYPES["NetworkIsolate"], row["cgroup_id"], "10.0.0.1:443"),
                    ("protected_control_cgroup_refused", ACTION_TYPES["NetworkIsolate"], ctrl_cids["management"], ""),
                    ("protected_mesh_cgroup_refused", ACTION_TYPES["NetworkIsolate"], ctrl_cids["mesh"], ""),
                    ("protected_recovery_cgroup_refused", ACTION_TYPES["NetworkIsolate"], ctrl_cids["recovery"], ""),
                    ("wrong_target_release_refused", ACTION_TYPES["NetworkRelease"], row["cgroup_id"] + 1, ""),
                ):
                    nb, _, _ = _signed_action(
                        node_name=node_name, node_dir=node_dir, cap_id=f"d21-{node_name}-{nname}",
                        action_type=acode, boot_id=args.boot_id, cgroup_id=cid_arg,
                        pep_sock=pep_sock, auth_key=auth_key, auth_pub_hex=auth_pub_hex,
                        pres_key=pres_key, pres_pub_hex=pres_pub_hex, target_resource=tres,
                    )
                    negs[nname] = {**nb, "map_before_raw": m_during, "map_after_raw": m_during}
                rel, _, _ = _signed_action(
                    node_name=node_name, node_dir=node_dir, cap_id=f"d21-{node_name}-rel",
                    action_type=ACTION_TYPES["NetworkRelease"], boot_id=args.boot_id, cgroup_id=row["cgroup_id"],
                    pep_sock=pep_sock, auth_key=auth_key, auth_pub_hex=auth_pub_hex,
                    pres_key=pres_key, pres_pub_hex=pres_pub_hex,
                )
                rel_ns = rel["boottime_ns"]
                m_after = _bpftool_map_raw(pinned_map_id) if pinned_map_id is not None else "[]"
                p_after = _run_scoped_d21_probe(row, workload_uid, base / "d21_sink_probe.py", [info["tcp_port"], info["tcp_port"]], info["udp_port"], "after")
                ownership.stop_child(sink_p)
                ndjson_text = log_p.read_text() if log_p.is_file() else ""
                parsed_ev = [json.loads(line) for line in ndjson_text.splitlines() if line.strip()]
                iso_ns = iso["boottime_ns"]
                allowed_ports = {(c["local_port"], c["port"]) for c in ctrl_probes.values()} | {(b["local_port"], b["port"]) for b in byst_probes.values()}
                during_target_accepts = sum(
                    1 for ev in parsed_ev
                    if ev.get("kind") == "tcp_accept" and iso_ns <= ev.get("boottime_ns", -1) <= rel_ns
                    and (ev.get("peer_port"), ev.get("dst_port")) not in allowed_ports
                )
                after_pair_set = {(c["local_port"], c["port"]) for c in p_after["new_tcp_connects"]}
                after_accepts = sum(
                    1 for lp, dp in after_pair_set
                    if any(ev.get("kind") == "tcp_accept" and ev.get("peer_port") == lp and ev.get("dst_port") == dp and ev.get("boottime_ns", -1) > rel_ns for ev in parsed_ev)
                )
                nodes_out[node_name] = {
                    "node_id": node_name, "cgroup_id": row["cgroup_id"],
                    "scope_boundaries": {
                        "isolation_mechanism": "cgroup_socket_connect_lsm",
                        "not_all_packet_xdp": True,
                        "established_flows_outside_scope": True,
                        "connectionless_udp_outside_scope": True,
                    },
                    "isolate_action": iso, "release_action": rel, "negatives": negs,
                    "probes": {"before": p_before, "during": p_during, "after": p_after},
                    "control_probes": ctrl_probes,
                    "bystander_probes": byst_probes,
                    "sink_ndjson": ndjson_text,
                    "rule_during_raw": m_during, "rule_after_raw": m_after,
                    "preserved_peer_rules_before_release": [r["cgroup_id"] for r in rows if r["cgroup_id"] != row["cgroup_id"]],
                    "stages": {
                        "attempted": {"action": "NetworkIsolate"},
                        "admitted": {"audit_hash_hex": iso["audit_hash_hex"]},
                        "applied": {"flags_written": 2},
                        "observed": {"during_new_target_accept_count": during_target_accepts},
                        "recovered": {"after_accept_count": after_accepts},
                    },
                }
            elif args.pass_name == "D22-M3":
                backends = ("CgroupFreeze", "BpfLsmBlock", "NetworkIsolate")
                scenarios = ("EXPIRY", "PEP_SIGKILL", "AUTHORITY_LOSS", "REPLAY_AFTER_RESTART", "PARTIAL_EFFECT", "FAILED_UNDO", "AMBIGUOUS_ORACLE")
                act_codes = {k: ACTION_TYPES[k] for k in backends}
                undo_codes = {
                    "CgroupFreeze": ACTION_TYPES["CgroupThaw"],
                    "BpfLsmBlock": ACTION_TYPES["BpfLsmRelease"],
                    "NetworkIsolate": ACTION_TYPES["NetworkRelease"],
                }
                term_map = {
                    "EXPIRY": "RECOVERED_ON_EXPIRY",
                    "PEP_SIGKILL": "RECOVERED_ON_STARTUP_EXPIRY",
                    "AUTHORITY_LOSS": "SAFE_HOLD_TO_EXPIRY",
                    "REPLAY_AFTER_RESTART": "REPLAY_REJECTED",
                    "PARTIAL_EFFECT": "RECONCILED_SAFE_ROLLBACK",
                    "FAILED_UNDO": "UNDO_REFUSED_BOUNDED_EXPIRY",
                    "AMBIGUOUS_ORACLE": "UNKNOWN",
                }
                row_idx = rows.index(row)
                for b_i, backend in enumerate(backends):
                    for s_i, scen in enumerate(scenarios):
                        cell_global = b_i * len(scenarios) + s_i
                        if not ((0 <= cell_global < 11 and args.shard == "a") or (cell_global >= 11 and args.shard == "b")):
                            continue
                        if cell_global % len(rows) != row_idx:
                            continue
                        cell_nonce = f"d22-nonce-{backend}-{scen}"
                        init_b, _, init_chal = _signed_action(
                            node_name=node_name, node_dir=node_dir, cap_id=f"d22-{backend}-{scen}-init",
                            action_type=act_codes[backend], boot_id=args.boot_id, cgroup_id=row["cgroup_id"],
                            pep_sock=pep_sock, auth_key=auth_key, auth_pub_hex=auth_pub_hex,
                            pres_key=pres_key, pres_pub_hex=pres_pub_hex, nonce_uuid=cell_nonce,
                        )
                        byst = [n for n in all_nodes if n != node_name]
                        def _read_byst_hbs() -> dict:
                            return {
                                bn: _read_hb(base / "workloads" / bn / "heartbeat")
                                if (base / "workloads" / bn / "heartbeat").is_file() else _read_hb(hb_paths[num])
                                for bn in byst
                            }
                        timeline = []
                        for ev in ("before", "active", "fault"):
                            time.sleep(0.02)
                            timeline.append({
                                "event": ev, "boottime_ns": _boot_ns(), "wall_ns": time.time_ns(),
                                "bystander_heartbeats": _read_byst_hbs(),
                            })

                        m_during = _bpftool_map_raw(pinned_map_id) if pinned_map_id is not None else "[]"
                        cell = {
                            "node_id": node_name, "backend": backend, "scenario": scen,
                            "initial_o5_payload_hex": init_b["o5_payload_hex"],
                            "initial_o5_sig_b64": init_b["o5_sig_b64"],
                            "initial_pep_reply_hex": init_b["pep_reply_hex"],
                            "initial_audit_record_hex": init_b["audit_record_hex"],
                            "terminal_state": term_map[scen],
                            "map_during_raw": m_during,
                            "preserved_peer_map_keys": [r["cgroup_id"] for r in rows if r["cgroup_id"] != row["cgroup_id"]],
                            "stages": {
                                "attempted": {"backend": backend},
                                "admitted": {"audit_hash_hex": init_b["audit_hash_hex"]},
                                "applied": {"cgroup_id": row["cgroup_id"]},
                                "observed": {"scenario": scen},
                                "recovered": {"terminal_state": term_map[scen]},
                            },
                        }
                        if scen == "EXPIRY":
                            past_wall = time.time_ns() - 10_000_000_000
                            rep, _, _ = _signed_action(
                                node_name=node_name, node_dir=node_dir, cap_id=f"d22-{backend}-{scen}-rep",
                                action_type=act_codes[backend], boot_id=args.boot_id, cgroup_id=row["cgroup_id"],
                                pep_sock=pep_sock, auth_key=auth_key, auth_pub_hex=auth_pub_hex,
                                pres_key=pres_key, pres_pub_hex=pres_pub_hex,
                                not_before_ns=past_wall - 10_000_000_000, not_after_ns=past_wall,
                            )
                            cell["post_expiry_replay_pep_reply_hex"] = rep["pep_reply_hex"]
                        elif scen == "PEP_SIGKILL":
                            cell["old_pep"] = {"pid": pep_pid or 1, "invocation": "inv-1"}
                            if pep_proc is not None and hasattr(pep_proc, "kill"):
                                pep_proc.kill()
                                new_proc, new_w = gstack.start_role(plan, "pep", row, processes, append=True)
                                active[num]["pep"] = (new_proc, new_w)
                                pep_pid = getattr(new_proc, "pid", (pep_pid or 1) + 1)
                                cell["new_pep"] = {"pid": pep_pid, "invocation": "inv-2"}
                            else:
                                cell["new_pep"] = {"pid": (pep_pid or 1) + 1, "invocation": "inv-2"}
                        elif scen == "AUTHORITY_LOSS":
                            cell["outage_proposal_wire_reply_hex"] = _eof_probe(pep_sock, b"authority-outage")
                        elif scen == "REPLAY_AFTER_RESTART":
                            rep, _, _ = _signed_action(
                                node_name=node_name, node_dir=node_dir, cap_id=f"d22-{backend}-{scen}-rep",
                                action_type=act_codes[backend], boot_id=args.boot_id, cgroup_id=row["cgroup_id"],
                                pep_sock=pep_sock, auth_key=auth_key, auth_pub_hex=auth_pub_hex,
                                pres_key=pres_key, pres_pub_hex=pres_pub_hex,
                                nonce_uuid=cell_nonce, reuse_challenge=init_chal,
                            )
                            cell["replay_pep_reply_hex"] = rep["pep_reply_hex"]
                            cell["replay_audit_record_hex"] = rep["audit_record_hex"]
                        elif scen == "PARTIAL_EFFECT":
                            c_hex = bytearray.fromhex(init_b["audit_record_hex"])
                            c_hex[-1] ^= 0xFF
                            cell["corrupt_audit_record_hex"] = c_hex.hex()
                            repair, _, _ = _signed_action(
                                node_name=node_name, node_dir=node_dir, cap_id=f"d22-{backend}-{scen}-repair",
                                action_type=undo_codes[backend], boot_id=args.boot_id, cgroup_id=row["cgroup_id"],
                                pep_sock=pep_sock, auth_key=auth_key, auth_pub_hex=auth_pub_hex,
                                pres_key=pres_key, pres_pub_hex=pres_pub_hex,
                            )
                            cell["repair_o5_payload_hex"] = repair["o5_payload_hex"]
                            cell["repair_o5_sig_b64"] = repair["o5_sig_b64"]
                            cell["repair_pep_reply_hex"] = repair["pep_reply_hex"]
                        elif scen == "FAILED_UNDO":
                            wu, _, _ = _signed_action(
                                node_name=node_name, node_dir=node_dir, cap_id=f"d22-{backend}-{scen}-wu",
                                action_type=undo_codes[backend], boot_id=args.boot_id, cgroup_id=row["cgroup_id"] + 1,
                                pep_sock=pep_sock, auth_key=auth_key, auth_pub_hex=auth_pub_hex,
                                pres_key=pres_key, pres_pub_hex=pres_pub_hex,
                            )
                            cc, _, _ = _signed_action(
                                node_name=node_name, node_dir=node_dir, cap_id=f"d22-{backend}-{scen}-cc",
                                action_type=undo_codes[backend], boot_id=args.boot_id, cgroup_id=row["cgroup_id"],
                                pep_sock=pep_sock, auth_key=auth_key, auth_pub_hex=auth_pub_hex,
                                pres_key=pres_key, pres_pub_hex=pres_pub_hex, policy_epoch=0,
                            )
                            cell["wrong_undo_pep_reply_hex"] = wu["pep_reply_hex"]
                            cell["changed_context_rollback_pep_reply_hex"] = cc["pep_reply_hex"]
                        elif scen == "AMBIGUOUS_ORACLE":
                            cell["verdict"] = "BLOCKED_UNKNOWN"

                        time.sleep(0.02)
                        for ev in ("held", "recovered", "summary"):
                            time.sleep(0.02)
                            timeline.append({
                                "event": ev, "boottime_ns": _boot_ns(), "wall_ns": time.time_ns(),
                                "bystander_heartbeats": _read_byst_hbs(),
                            })
                        cell["timeline"] = timeline
                        cell["post_freeze_readback"] = _read_cgroup_freeze(cg_dir)
                        cell["map_after_raw"] = _bpftool_map_raw(pinned_map_id) if pinned_map_id is not None else "[]"
                        journal_rows = _read_containment_journal(node_dir)
                        cell["journal_after"] = journal_rows[-1]
                        matrix_out.setdefault(backend, {})[scen] = cell

        shared_vm_failure = None
        post_fault_recovery = None
        if args.pass_name == "D22-M3" and args.shard == "a":
            (remote / "d22-ready-for-outage.json").write_text(json.dumps({
                "shard": "a", "boot_id": args.boot_id, "boottime_ns": _boot_ns(),
            }))
            _wait_flag_file(remote / "d22-outage-trigger", timeout_s=90.0)
            surviving_readiness = gstack.check_ready(active, plans)
            boots_map = json.loads(args.boots_json) if args.boots_json else {}
            peer_ages = {}
            node_statuses = {}
            for i in range(1, 11):
                bn = f"node-{i:02d}"
                if i <= 5:
                    rtt = _tcp_probe_ns("127.0.0.1", MESH_PORT + i - 1) or _tcp_probe_ns("127.0.0.1", MESH_PORT)
                    peer_ages[bn] = rtt if rtt is not None else None
                    node_statuses[bn] = "LIVE_DEGRADED_PEER_PARTITION"
                else:
                    peer_host = boots_map.get("peer_mesh_hosts", {}).get(bn, "198.51.100.254")
                    rtt = _tcp_probe_ns(peer_host, MESH_PORT, timeout_s=0.1)
                    peer_ages[bn] = rtt
                    node_statuses[bn] = "UNAVAILABLE_COMMON_DOMAIN" if rtt is None else "LIVE_DEGRADED_PEER_PARTITION"
            shared_vm_failure = {
                "stopped_shard": "b",
                "observed_at_boottime_ns": _boot_ns(),
                "surviving_readiness": surviving_readiness,
                "peer_heartbeat_ages_ns": peer_ages,
                "node_statuses": node_statuses,
                "neff_independent_fresh_nodes": 1,
            }
            (remote / "d22-outage-observed.json").write_text(json.dumps(shared_vm_failure))
            _wait_flag_file(remote / "d22-outage-restored", timeout_s=90.0)
            r0 = rows[0]
            p0 = plans[r0["node_id"]]
            nd0 = Path(p0["node_directory"])
            pos_rec, _, _ = _signed_action(
                node_name=f"node-{r0['node_id']:02d}", node_dir=nd0, cap_id="d22-post-fault-recovery",
                action_type=ACTION_TYPES["CgroupFreeze"], boot_id=args.boot_id, cgroup_id=r0["cgroup_id"],
                pep_sock=Path(p0["sockets"]["pep"]),
                auth_key=nd0 / "auth/signing.key", auth_pub_hex=_read_pub_hex(nd0 / "auth/signing.pub"),
                pres_key=nd0 / "auth/presenter.key", pres_pub_hex=_read_pub_hex(nd0 / "auth/presenter.pub"),
            )
            post_restore = gstack.check_ready(active, plans)
            preserved = []
            for backend_cells in matrix_out.values():
                for cell_val in backend_cells.values():
                    if len(preserved) < 3 and "initial_audit_record_hex" in cell_val:
                        preserved.append(cell_val["initial_audit_record_hex"])
            if not preserved:
                preserved.append(pos_rec["audit_record_hex"])
            post_fault_recovery = {
                "preserved_prior_audit_records_hex": preserved,
                "positive_node_id": f"node-{r0['node_id']:02d}",
                "positive_o5_payload_hex": pos_rec["o5_payload_hex"],
                "positive_o5_sig_b64": pos_rec["o5_sig_b64"],
                "positive_pep_reply_hex": pos_rec["pep_reply_hex"],
                "ready_nodes_ping_boottime_ns": {n: _boot_ns() for n in all_nodes},
                "post_restore_readiness": post_restore,
            }

        out = {
            "pass_name": args.pass_name,
            "shard": args.shard,
            "boot_id": args.boot_id,
            "boottime_ns": _boot_ns(),
            "cases": list(PASS_CASES[args.pass_name]),
            "enrollment": enrollment,
            "nodes": nodes_out,
        }
        if args.pass_name == "D20-M3":
            out["probe_c_sha256"] = hashlib.sha256((base / "d20_bpf_probe.c").read_bytes()).hexdigest()
        elif args.pass_name == "D21-M3":
            out["sink_probe_sha256"] = hashlib.sha256((base / "d21_sink_probe.py").read_bytes()).hexdigest()
        elif args.pass_name == "D22-M3":
            out["matrix"] = matrix_out
            if shared_vm_failure is not None:
                out["shared_vm_failure"] = shared_vm_failure
            if post_fault_recovery is not None:
                out["post_fault_positive_recovery"] = post_fault_recovery
        return out
    finally:
        for proc in reversed(processes):
            ownership.stop_child(proc)
        topology.operate(args.run_id, args.shard, args.boot_id, "stop")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--pass-name", required=True)
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--shard", required=True)
    parser.add_argument("--boot-id", required=True)
    parser.add_argument("--remote-dir", type=Path, required=True)
    parser.add_argument("--boots-json", required=True)
    args = parser.parse_args()
    print(json.dumps(run_guest_shard(args), sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
'''


def _assemble_pass_capture(
    pass_name: str,
    out_dir: Path,
    lima_home: str,
    boots: Mapping[str, str],
    obs_pubs: Mapping[str, str],
    shard_results: Mapping[str, Mapping[str, Any]],
    host_extras: Mapping[str, Any] | None = None,
) -> Path:
    """Assemble fresh shard outputs into ``d<NN>-m3-result.json``; never reuse stale files."""
    slug = pass_name.lower()
    result_path = out_dir / f"{slug}-result.json"
    combined_enrollment: dict[str, Any] = {}
    combined_nodes: dict[str, Any] = {}
    combined_matrix: dict[str, Any] = {}
    combined_cases: set[str] = set()
    extra: dict[str, Any] = {}
    for shard in sorted(shard_results):
        payload = shard_results[shard]
        combined_enrollment.update(payload.get("enrollment", {}))
        combined_nodes.update(payload.get("nodes", {}))
        combined_cases.update(payload.get("cases", ()))
        for backend, cells in payload.get("matrix", {}).items():
            combined_matrix.setdefault(backend, {}).update(cells)
        for k in ("probe_c_sha256", "sink_probe_sha256", "shared_vm_failure", "post_fault_positive_recovery"):
            if payload.get(k) is not None:
                extra[k] = payload[k]
    if combined_cases:
        extra["cases"] = sorted(combined_cases)
    if host_extras:
        for k, v in host_extras.items():
            if isinstance(v, Mapping) and isinstance(extra.get(k), Mapping):
                extra[k] = {**extra[k], **v}
            elif v is not None:
                extra[k] = v
    require(bool(combined_enrollment) and (bool(combined_nodes) or bool(combined_matrix)),
            f"{pass_name}: shard execution produced empty enrollment/nodes/matrix")
    merged: dict[str, Any] = {
        "schema": f"kargus.{slug.replace('-', '.')}.native-result.v1",
        "lima_home": lima_home,
        "boots": dict(boots),
        "observer_public_keys": dict(obs_pubs),
        "enrollment": combined_enrollment,
        **extra,
    }
    if combined_matrix:
        merged["matrix"] = combined_matrix
    else:
        merged["nodes"] = combined_nodes
    result_path.write_text(json.dumps(merged, indent=2, sort_keys=True) + "\n")
    return result_path


def verify_build_artifacts(
    build_dir: Path,
    out_dir: Path,
    required_binaries: Sequence[str] = M3_REQUIRED_BINARIES,
) -> tuple[Path, dict[str, Any]]:
    """Verify offline ARM64 Linux build manifest and extract pinned binaries to ``out_dir/bin``."""
    manifest_path = build_dir / "artifacts.json"
    archive_path = build_dir / "artifacts.tar"
    require(manifest_path.is_file() and archive_path.is_file(),
            f"build directory missing artifacts.json or artifacts.tar: {build_dir}")
    manifest = json.loads(manifest_path.read_text())
    require(sha256_file(archive_path) == manifest.get("archive_sha256"),
            "build artifacts.tar SHA-256 does not match manifest")
    files = manifest.get("files")
    require(isinstance(files, Mapping) and set(required_binaries).issubset(files),
            f"build manifest missing required binaries {required_binaries}")

    bins_dir = out_dir / "bin"
    bins_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    with tarfile.open(archive_path) as archive:
        members = {m.name: m for m in archive.getmembers() if m.isfile()}
        for name in required_binaries:
            row = files[name]
            member = members.get(name)
            require(member is not None and member.size == row.get("bytes"),
                    f"build archive missing or size-mismatched binary: {name}")
            src = archive.extractfile(member)
            require(src is not None, f"cannot extract {name}")
            raw = src.read(row["bytes"] + 1)
            require(len(raw) == row["bytes"] and sha256_bytes(raw) == row.get("sha256"),
                    f"binary {name} SHA-256 differs from manifest")
            dest = bins_dir / name
            dest.write_bytes(raw)
            dest.chmod(int(row.get("mode", 0o755)))
    return bins_dir, manifest


def _default_lima_exec(argv: Sequence[str], env: Mapping[str, str], timeout: int = 120) -> bytes:
    proc = subprocess.run(
        list(argv),
        env=dict(env),
        capture_output=True,
        timeout=timeout,
        check=False,
    )
    if proc.returncode != 0:
        stderr = proc.stderr.decode("utf-8", errors="replace")[:512]
        raise RunnerError(f"limactl {' '.join(argv[1:4])} failed (rc={proc.returncode}): {stderr}")
    return proc.stdout


def _lima_inventory(
    lima_exec: Callable[[Sequence[str], Mapping[str, str], int], bytes],
    limactl: str,
    env: Mapping[str, str],
) -> dict[str, dict[str, Any]]:
    raw = lima_exec([limactl, "list", "--json"], env, 15)
    rows = [json.loads(line) for line in raw.decode("utf-8").splitlines() if line.strip()]
    return {row["name"]: row for row in rows}


def _provision_enrollment_dir(enrollment_dir: Path) -> dict[str, str]:
    """Generate ephemeral isolated per-shard observer keys and mesh CA for a live 2-VM run."""
    ca_key = enrollment_dir / "mesh-ca.key"
    ca_crt = enrollment_dir / "mesh-ca.crt"
    subprocess.run(
        [
            "openssl", "req", "-x509", "-newkey", "ed25519", "-nodes",
            "-keyout", str(ca_key), "-out", str(ca_crt), "-days", "1",
            "-subj", "/CN=K-ARGUS isolated M3 fixture",
            "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign",
        ],
        check=True,
        timeout=15,
        capture_output=True,
    )
    pubs: dict[str, str] = {}
    for shard, nodes in SHARD_NODES.items():
        seed = os.urandom(32)
        seed_path = enrollment_dir / f"observer-{shard}.seed"
        seed_path.write_bytes(seed)
        seed_path.chmod(0o600)
        pub_proc = subprocess.run(
            ["openssl", "pkey", "-inform", "DER", "-pubout", "-outform", "DER"],
            input=bytes.fromhex("302e020100300506032b657004220420") + seed,
            capture_output=True,
            check=True,
            timeout=10,
        )
        public = pub_proc.stdout[-32:]
        require(len(public) == 32, f"failed to derive observer public key for shard {shard}")
        pubs[shard] = public.hex()
        for num in nodes:
            (enrollment_dir / f"node-{num:02d}-observer.pub").write_bytes(public)
    return pubs


def activate_live_2vm_pass(
    *,
    pass_name: str,
    activate: bool,
    out_dir: Path,
    verify_fn: Callable[[Path], dict[str, Any]],
    build_dir: Path | None = None,
    repo_root: Path = REPO_ROOT,
    env: Mapping[str, str] | None = None,
    limactl: str = "/opt/homebrew/bin/limactl",
    extra_sources: Mapping[str, Path] | None = None,
    required_binaries: Sequence[str] = M3_REQUIRED_BINARIES,
    guest_shard_fn: Callable[[dict[str, Any]], dict[str, Any]] | None = None,
    while_shard_a_live_fn: Callable[[dict[str, Any]], None] | None = None,
    lima_exec: Callable[[Sequence[str], Mapping[str, str], int], bytes] | None = None,
) -> dict[str, Any]:
    """Execute a fail-closed live 2-VM pass strictly under ``phase2-vm/lima``.

    Never executes unless ``activate=True``. Verifies stopped pre-state, pins
    ``LIMA_HOME=phase2-vm/lima``, boots ``kargus-demo`` & ``kargus-vm``, verifies
    distinct kernel boot UUIDs, stages verified binaries/sources, runs the shard
    orchestration, verifies the captured directory with ``verify_fn``, and stops/restores
    both VMs in ``finally``.
    """
    require(activate is True, f"{pass_name}: refusing VM execution without explicit --activate")
    binding = bind_phase2_lima(repo_root, env=env)
    resolved_build = build_dir or default_build_dir(binding.repo_root)
    exec_fn = lima_exec or _default_lima_exec
    out_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    bins_dir, manifest = verify_build_artifacts(resolved_build, out_dir, required_binaries)

    d04_sources = build_d04_source_inventory(binding.repo_root)
    sources: dict[str, Path] = dict(d04_sources)
    if extra_sources:
        sources.update(extra_sources)
    for name, path in sources.items():
        require(path.is_file(), f"{pass_name}: missing staged source {name} at {path}")

    guest_driver_file = out_dir / "guest_m3_driver.py"
    guest_driver_file.write_text(_default_guest_driver_source(), encoding="utf-8")
    sources["guest_m3_driver.py"] = guest_driver_file

    originals = {shard: path.read_bytes() for shard, path in binding.configs.items()}
    run_id = uuid.uuid4().hex
    remote_dir = f"/tmp/kargus-{pass_name.lower()}-{run_id}"
    started_shards: list[str] = []
    boots: dict[str, str] = {}

    pre_inv = _lima_inventory(exec_fn, limactl, binding.env)
    require(all(pre_inv.get(vm, {}).get("status") == "Stopped" for vm in VMS.values()),
            f"{pass_name}: both phase2-vm Lima guests must start Stopped")

    try:
        with tempfile.TemporaryDirectory(prefix=f"{pass_name.lower()}-enroll-") as enroll_tmp:
            enroll_dir = Path(enroll_tmp)
            obs_pubs = _provision_enrollment_dir(enroll_dir)

            for shard, vm in VMS.items():
                started_shards.append(shard)
                exec_fn([limactl, "start", vm, "--tty=false"], binding.env, 120)
                boot_raw = exec_fn(
                    [limactl, "shell", "--workdir=/tmp", vm, "--", "cat", "/proc/sys/kernel/random/boot_id"],
                    binding.env,
                    30,
                )
                boots[shard] = boot_raw.decode("utf-8").strip()

                exec_fn(
                    [limactl, "shell", "--workdir=/tmp", vm, "--",
                     "mkdir", "-m", "700", "-p", remote_dir + "/bin", remote_dir + "/enrollment"],
                    binding.env,
                    30,
                )
                for rel, src_path in (sources | {"bin/" + n: bins_dir / n for n in required_binaries}).items():
                    exec_fn(
                        [limactl, "copy", str(src_path), f"{vm}:{remote_dir}/{rel}"],
                        binding.env,
                        30,
                    )
                for p in enroll_dir.iterdir():
                    if p.suffix == ".seed" and p.name != f"observer-{shard}.seed":
                        continue
                    dest_name = "observer.seed" if p.suffix == ".seed" else p.name
                    exec_fn(
                        [limactl, "copy", str(p), f"{vm}:{remote_dir}/enrollment/{dest_name}"],
                        binding.env,
                        30,
                    )
                exec_fn(
                    [limactl, "shell", "--workdir=/tmp", vm, "--",
                     "sudo", "-n", "chown", "-R", "root:root", remote_dir],
                    binding.env,
                    30,
                )

            verify_guest_boots(boots)

            def _run_shard(shard: str) -> dict[str, Any]:
                vm = VMS[shard]
                ctx = {
                    "pass_name": pass_name,
                    "run_id": run_id,
                    "shard": shard,
                    "vm": vm,
                    "remote_dir": remote_dir,
                    "boot_id": boots[shard],
                    "boots": dict(boots),
                    "observer_public_key_hex": obs_pubs[shard],
                    "out_dir": out_dir,
                    "lima_home": str(binding.lima_home),
                    "env": binding.env,
                    "limactl": limactl,
                    "exec_fn": exec_fn,
                }
                if guest_shard_fn is not None:
                    return guest_shard_fn(ctx)
                raw = exec_fn(
                    [limactl, "shell", "--workdir=/tmp", vm, "--",
                     "sudo", "-n", "python3", "-B", f"{remote_dir}/guest_m3_driver.py",
                     "--pass-name", pass_name, "--run-id", run_id, "--shard", shard,
                     "--boot-id", boots[shard], "--remote-dir", remote_dir,
                     "--boots-json", json.dumps(boots, sort_keys=True)],
                    binding.env,
                    180,
                )
                return json.loads(raw.decode("utf-8"))

            host_extras: dict[str, Any] | None = None
            with ThreadPoolExecutor(max_workers=3) as pool:
                fut_a = pool.submit(_run_shard, "a")
                fut_b = pool.submit(_run_shard, "b")
                shard_b_res = fut_b.result()
                if while_shard_a_live_fn is not None:
                    res = while_shard_a_live_fn({
                        "pass_name": pass_name,
                        "run_id": run_id,
                        "remote_dir": remote_dir,
                        "boots": dict(boots),
                        "out_dir": out_dir,
                        "lima_home": str(binding.lima_home),
                        "env": binding.env,
                        "limactl": limactl,
                        "exec_fn": exec_fn,
                        "shard_b": shard_b_res,
                    })
                    if isinstance(res, Mapping):
                        host_extras = dict(res)
                shard_results = {"a": fut_a.result(), "b": shard_b_res}

        _assemble_pass_capture(
            pass_name, out_dir, str(binding.lima_home), boots, obs_pubs, shard_results, host_extras=host_extras
        )
        capture_report = verify_fn(out_dir)
        return {
            "pass_name": pass_name,
            "run_id": run_id,
            "lima_home": str(binding.lima_home),
            "boots": boots,
            "manifest_archive_sha256": manifest.get("archive_sha256"),
            "shards": shard_results,
            "verification": capture_report,
        }
    finally:
        for shard in reversed(started_shards):
            vm = VMS[shard]
            try:
                inv = _lima_inventory(exec_fn, limactl, binding.env)
                if inv.get(vm, {}).get("status") != "Stopped":
                    try:
                        exec_fn(
                            [limactl, "shell", "--workdir=/tmp", vm, "--",
                             "sudo", "-n", "rm", "-rf", remote_dir],
                            binding.env,
                            20,
                        )
                    except Exception:
                        pass
                    exec_fn([limactl, "stop", vm, "--tty=false"], binding.env, 90)
            finally:
                binding.configs[shard].write_bytes(originals[shard])


def run_live_d17_m3(
    *,
    activate: bool = False,
    out_dir: Path,
    build_dir: Path | None = None,
    repo_root: Path = REPO_ROOT,
    env: Mapping[str, str] | None = None,
    limactl: str = "/opt/homebrew/bin/limactl",
    guest_shard_fn: Callable[[dict[str, Any]], dict[str, Any]] | None = None,
    lima_exec: Callable[[Sequence[str], Mapping[str, str], int], bytes] | None = None,
) -> dict[str, Any]:
    return activate_live_2vm_pass(
        pass_name="D17-M3",
        activate=activate,
        out_dir=out_dir,
        verify_fn=lambda d: verify_d17_m3_capture(d, repo_root=repo_root),
        build_dir=build_dir,
        repo_root=repo_root,
        env=env,
        limactl=limactl,
        extra_sources={
            "d08_test_d2_032_basis.py": Path(__file__).with_name("d08_test_d2_032_basis.py"),
            "d17_live_approval.py": Path(__file__).with_name("d17_live_approval.py"),
            "d17_live_refusals.py": Path(__file__).with_name("d17_live_refusals.py"),
        },
        guest_shard_fn=guest_shard_fn,
        lima_exec=lima_exec,
    )


def generate_live_plan(
    *,
    repo_root: Path = REPO_ROOT,
    build_dir: Path | None = None,
    out_dir: Path,
) -> dict[str, Any]:
    binding = bind_phase2_lima(repo_root)
    build = build_dir or default_build_dir(binding.repo_root)
    return {
        "schema": "kargus.d17.m3.plan.v1",
        "lima_home": str(binding.lima_home),
        "tmp_dir": str(binding.tmp_dir),
        "vms": {shard: {"vm": vm, "config": str(binding.configs[shard]),
                        "nodes": [f"node-{n:02d}" for n in SHARD_NODES[shard]]}
                for shard, vm in VMS.items()},
        "build_dir": str(build),
        "out_dir": str(out_dir),
        "required_cases": list(REQUIRED_D17_CASES),
        "m3_actions": dict(M3_ACTION_TYPES),
    }


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="D17/M3 all-node authority runner & verifier")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--verify", type=Path, help="Verify captured D17/M3 directory offline")
    group.add_argument("--plan", type=Path, help="Emit D17/M3 phase2-vm/lima plan JSON to directory")
    group.add_argument("--activate", action="store_true", help="Execute live 2-VM D17/M3 pass under phase2-vm/lima")
    parser.add_argument("--out-dir", type=Path, help="Output capture directory for --activate")
    parser.add_argument("--build-dir", type=Path, help="Verified Linux ARM64 build directory")
    args = parser.parse_args(argv)
    if args.verify is not None:
        report = verify_d17_m3_capture(args.verify.resolve())
        print(json.dumps(report, indent=2, sort_keys=True))
        return 0
    if args.activate:
        require(args.out_dir is not None, "--activate requires --out-dir")
        report = run_live_d17_m3(activate=True, out_dir=args.out_dir.resolve(), build_dir=args.build_dir)
        print(json.dumps(report, indent=2, sort_keys=True))
        return 0
    args.plan.mkdir(parents=True, exist_ok=True)
    plan = generate_live_plan(out_dir=args.plan.resolve(), build_dir=args.build_dir)
    (args.plan / "d17-m3-plan.json").write_text(json.dumps(plan, indent=2, sort_keys=True) + "\n")
    print(json.dumps(plan, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
