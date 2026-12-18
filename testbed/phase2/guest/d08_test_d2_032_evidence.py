"""Read-only host verifier for a pinned D08/M3 TEST-D2-032 capture bundle.

This verifies artifact hashes, source receipts, DSSE role signatures and cross-artifact
joins. A successful result is HOST_BUNDLE_JOIN_VERIFIED only; native acquisition and
D08 acceptance require separately reviewed capture adapters and independent execution.
"""
from __future__ import annotations

import base64
import ctypes
import hashlib
import json
import os
import re
import stat
import struct
import uuid
from pathlib import Path
from typing import Any, Mapping, Sequence

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

try:
    from testbed.phase2.guest import d06_reconcile, d08_test_d2_032_controller as pep_contract
except ModuleNotFoundError:
    import d06_reconcile
    import d08_test_d2_032_controller as pep_contract

NODES = tuple(f"node-{i:02d}" for i in range(1, 11))
MAP_SCHEMA = "kargus.d08.test-d2-032.trust-map.v1"
BUNDLE_SCHEMA = "kargus.d08.test-d2-032.capture-bundle.v1"
RECEIPT_SCHEMA = "kargus.d08.test-d2-032.capture-receipt.v1"
RECEIPT_TYPE = "application/vnd.kargus.d08.capture-receipt.v1+json"
OBSERVATION_TYPE = "application/vnd.kargus.observation.v1+proto"
O5_TYPE = "application/vnd.kargus.capability+proto"
STAGES = (
    "observation", "custody", "o4", "auth_issuance",
    "wrong_o5", "wrong_replay_before", "wrong_effect_before", "wrong_pep_reply",
    "wrong_audit", "wrong_replay_after", "wrong_effect_after",
    "positive_o5", "positive_replay_before", "positive_effect_before", "positive_pep_reply",
    "positive_audit", "positive_replay_after", "positive_effect_after",
)
STAGE_SOURCE = {
    "observation": "observer_capture", "custody": "custody", "o4": "assessor",
    "auth_issuance": "auth", "wrong_o5": "observer_client",
    "wrong_replay_before": "replay", "wrong_effect_before": "effect",
    "wrong_pep_reply": "pep", "wrong_audit": "audit",
    "wrong_replay_after": "replay", "wrong_effect_after": "effect",
    "positive_o5": "auth", "positive_replay_before": "replay",
    "positive_effect_before": "effect", "positive_pep_reply": "pep",
    "positive_audit": "audit", "positive_replay_after": "replay",
    "positive_effect_after": "effect",
}
OUTCOMES = {"wrong_pep_reply": 3, "positive_pep_reply": 20}
MAX_ARTIFACT = 4 * 1024 * 1024


class EvidenceError(ValueError):
    """The capture bundle is incomplete, inconsistent or unauthenticated."""


def _canonical(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _json(raw: bytes, label: str) -> Any:
    def pairs(items):
        value = {}
        for key, item in items:
            if key in value:
                raise EvidenceError(f"{label} contains duplicate JSON keys")
            value[key] = item
        return value
    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=pairs)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise EvidenceError(f"{label} is not valid UTF-8 JSON") from exc


def _sha(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def _key_id(public_key: bytes) -> str:
    return d06_reconcile.blake3(public_key)[:16].hex()


def _pae(payload_type: str, payload: bytes) -> bytes:
    kind = payload_type.encode("utf-8")
    return (b"DSSEv1 " + str(len(kind)).encode("ascii") + b" " + kind + b" " +
            str(len(payload)).encode("ascii") + b" " + payload)


def _hex_key(value: Any, label: str) -> bytes:
    if not isinstance(value, str) or not re.fullmatch(r"[0-9a-f]{64}", value):
        raise EvidenceError(f"{label} must be 32-byte lowercase hex")
    return bytes.fromhex(value)


def _read_confined(root: Path, rel: str) -> bytes:
    if (not isinstance(rel, str) or not rel or rel.startswith("/") or "\\" in rel or
            any(part in ("", ".", "..") for part in rel.split("/"))):
        raise EvidenceError("artifact path must use safe bundle-relative components")
    parts = rel.split("/")
    dir_flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    file_flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    if not getattr(os, "O_NOFOLLOW", 0) or not getattr(os, "O_DIRECTORY", 0):
        raise EvidenceError("platform lacks no-follow directory-open flags")
    current_fd = None
    try:
        current_fd = os.open(root, dir_flags)
        root_info = os.fstat(current_fd)
        if not stat.S_ISDIR(root_info.st_mode):
            raise EvidenceError("bundle root is not a directory")
        for component in parts[:-1]:
            next_fd = os.open(component, dir_flags, dir_fd=current_fd)
            info = os.fstat(next_fd)
            if not stat.S_ISDIR(info.st_mode) or info.st_dev != root_info.st_dev:
                os.close(next_fd)
                raise EvidenceError("artifact path contains an aliased or cross-device directory")
            os.close(current_fd)
            current_fd = next_fd
        fd = os.open(parts[-1], file_flags, dir_fd=current_fd)
    except EvidenceError:
        raise
    except OSError as exc:
        raise EvidenceError("artifact path is missing or contains a symlink/alias") from exc
    finally:
        if current_fd is not None:
            os.close(current_fd)
    try:
        before = os.fstat(fd)
        if (not stat.S_ISREG(before.st_mode) or before.st_nlink != 1 or
                before.st_size < 0 or before.st_size > MAX_ARTIFACT or before.st_dev != root_info.st_dev):
            raise EvidenceError("artifact is not a bounded singly-linked regular bundle file")
        chunks, total = [], 0
        while True:
            chunk = os.read(fd, min(64 * 1024, MAX_ARTIFACT + 1 - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
            if total > MAX_ARTIFACT:
                raise EvidenceError("artifact grew beyond its bounded read limit")
        after = os.fstat(fd)
        stable_before = (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns, before.st_nlink)
        stable_after = (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns, after.st_nlink)
        if stable_before != stable_after or total != before.st_size:
            raise EvidenceError("artifact changed during bounded read")
        return b"".join(chunks)
    finally:
        os.close(fd)


def _read_artifact(root: Path, row: Mapping[str, Any]) -> tuple[bytes, str]:
    raw = _read_confined(root, row.get("path"))
    digest = _sha(raw)
    if row.get("sha256") != digest:
        raise EvidenceError("artifact SHA-256 does not match the capture manifest")
    return raw, digest


def _verify_receipt(receipt: Any, signer: Mapping[str, Any], expected: Mapping[str, Any]) -> None:
    if not isinstance(receipt, Mapping) or set(receipt) != {"payload_type", "payload_b64", "key_id", "signature_b64"}:
        raise EvidenceError("capture receipt envelope has an invalid shape")
    if receipt["payload_type"] != RECEIPT_TYPE or receipt["key_id"] != signer.get("key_id"):
        raise EvidenceError("capture receipt signer or payload type differs from frozen source roster")
    try:
        payload = base64.b64decode(receipt["payload_b64"], validate=True)
        signature = base64.b64decode(receipt["signature_b64"], validate=True)
    except (TypeError, ValueError) as exc:
        raise EvidenceError("capture receipt base64 is malformed") from exc
    if payload != _canonical(expected):
        raise EvidenceError("capture receipt does not bind the exact witness metadata")
    public_key = _hex_key(signer.get("public_key_hex"), "receipt source key")
    try:
        Ed25519PublicKey.from_public_bytes(public_key).verify(signature, _pae(RECEIPT_TYPE, payload))
    except (InvalidSignature, ValueError) as exc:
        raise EvidenceError("capture receipt signature is invalid") from exc


def _verify_o2(raw: bytes, node_pin: Mapping[str, Any]) -> str:
    try:
        envelope = _json(raw, "signed observation")
        record = d06_reconcile._record_object(json.dumps(envelope, sort_keys=True, separators=(",", ":")), 1)
        public_key = _hex_key(node_pin["observer"]["public_key_hex"], "observer key")
        decoded, _ = d06_reconcile._decode_event(
            record, 1, public_key, node_pin["observer"]["key_id"], d06_reconcile.load_messages())
    except Exception as exc:
        raise EvidenceError(f"observation validation failed: {exc}") from exc
    event = decoded["message"]
    anchor = getattr(event, decoded["payload_field"]).anchor
    anchor_bytes = anchor.SerializeToString(deterministic=True)
    if (anchor.host_boot_uuid != node_pin["boot_id"] or
            _sha(anchor_bytes) != node_pin["target_anchor_sha256"]):
        raise EvidenceError("observation boot or process anchor differs from frozen node pins")
    return _sha(base64.b64decode(record["payload"], validate=True))


def _verify_o5(raw: bytes, pin: Mapping[str, Any]) -> tuple[str, str, str, dict]:
    try:
        payload_type, payload, key_id, signature = pep_contract._parse_capability_envelope(raw)
        fields = pep_contract._validate_o5_payload(payload)
    except Exception as exc:
        raise EvidenceError("O5 is not a bounded canonical capability envelope") from exc
    if payload_type != O5_TYPE or key_id != pin.get("key_id"):
        raise EvidenceError("O5 signer identity does not match the required role pin")
    try:
        claimed_presenter = bytes(fields[3][0]).decode("utf-8", "strict")
        nonce = bytes(fields[13][0]).decode("ascii", "strict")
    except (KeyError, IndexError, UnicodeDecodeError, TypeError) as exc:
        raise EvidenceError("O5 presenter or nonce is malformed") from exc
    if claimed_presenter != pin["presenter_id"]:
        raise EvidenceError("O5 presenter does not match frozen node identity")
    anchor_bytes = bytes(fields[5][0])
    try:
        anchor = pep_contract._read_proto_message(anchor_bytes, {1: 2, 2: 2, 3: 0, 4: 0, 5: 0})
        epochs = pep_contract._read_proto_message(bytes(fields[10][0]), {1: 0, 2: 0})
        boot_id = bytes(anchor[1][0]).decode("ascii", "strict")
        action_type = int(fields[6][0])
        policy_epoch = int(epochs[1][0])
        incarnation = int(fields[19][0])
        capability_id = bytes(fields[1][0]).decode("ascii", "strict")
    except (KeyError, IndexError, UnicodeDecodeError, TypeError, ValueError) as exc:
        raise EvidenceError("O5 target, action or policy fields are malformed") from exc
    if (boot_id != pin["boot_id"] or _sha(anchor_bytes) != pin["target_anchor_sha256"] or
            action_type != pin["expected_action_type"] or policy_epoch != pin["expected_policy_epoch"] or
            incarnation != pin["expected_target_incarnation"]):
        raise EvidenceError("O5 target anchor, action, policy epoch or incarnation differs from frozen node scope")
    public_key = _hex_key(pin.get("public_key_hex"), "O5 signer key")
    try:
        Ed25519PublicKey.from_public_bytes(public_key).verify(signature, _pae(payload_type, payload))
    except (InvalidSignature, ValueError) as exc:
        raise EvidenceError("O5 signature does not verify under the pinned role key") from exc
    return _sha(payload), _sha(nonce.encode("ascii")), nonce, {
        "capability_id": capability_id, "action_type": action_type,
        "policy_epoch": policy_epoch, "target_anchor_sha256": _sha(anchor_bytes),
        "target_incarnation": incarnation,
        "canonical_action_digest_sha256": _sha(bytes(fields[7][0])),
        "parameter_bounds_sha256": _sha(bytes(fields[8][0])),
    }


def _expected_map(raw: bytes, pin_sha256: str) -> dict:
    if not re.fullmatch(r"[0-9a-f]{64}", pin_sha256) or _sha(raw) != pin_sha256:
        raise EvidenceError("trust map differs from the externally supplied frozen SHA-256 pin")
    value = _json(raw, "frozen trust map")
    if type(value) is not dict or value.get("schema") != MAP_SCHEMA:
        raise EvidenceError("frozen trust map schema is unsupported")
    if not isinstance(value.get("run_id"), str) or not re.fullmatch(r"[0-9a-f]{32}", value["run_id"]):
        raise EvidenceError("frozen run ID is malformed")
    nodes = value.get("nodes")
    sources = value.get("receipt_sources")
    if type(nodes) is not dict or set(nodes) != set(NODES):
        raise EvidenceError("trust map must contain exactly node-01 through node-10")
    if type(sources) is not dict or set(sources) != set(set(STAGE_SOURCE.values())):
        raise EvidenceError("trust map must pin every independent capture source role")
    source_keys = set()
    for role, signer in sources.items():
        if not isinstance(signer, Mapping):
            raise EvidenceError(f"capture source {role} is malformed")
        key = _hex_key(signer.get("public_key_hex"), f"{role} key")
        key_id = _key_id(key)
        if signer.get("key_id") != key_id or key_id in source_keys:
            raise EvidenceError("capture source keys must be pinned, valid and distinct by role")
        source_keys.add(key_id)
    for node in NODES:
        row = nodes[node]
        if not isinstance(row, Mapping) or row.get("node_id") != node:
            raise EvidenceError(f"trust pin identity mismatch for {node}")
        try:
            uuid.UUID(row["boot_id"])
        except (KeyError, ValueError, TypeError) as exc:
            raise EvidenceError(f"{node} boot identity is malformed") from exc
        for digest_name in ("target_anchor_sha256", "service_source_sha256"):
            if not isinstance(row.get(digest_name), str) or not re.fullmatch(r"[0-9a-f]{64}", row[digest_name]):
                raise EvidenceError(f"{node} lacks a valid {digest_name} pin")
        if (not isinstance(row.get("presenter_id"), str) or
                row["presenter_id"] != f"spiffe://kargus.mesh/node/{node}" or
                not isinstance(row.get("pep_id"), str) or row["pep_id"] != node or
                type(row.get("expected_action_type")) is not int or row["expected_action_type"] != 1 or
                type(row.get("expected_policy_epoch")) is not int or row["expected_policy_epoch"] <= 0 or
                type(row.get("expected_target_incarnation")) is not int or row["expected_target_incarnation"] <= 0):
            raise EvidenceError(f"{node} presenter, PEP or action/policy scope pin is malformed")
        for role in ("observer", "authority"):
            pin = row.get(role)
            if not isinstance(pin, Mapping):
                raise EvidenceError(f"{node} lacks its {role} key pin")
            key = _hex_key(pin.get("public_key_hex"), f"{node} {role} key")
            if pin.get("key_id") != _key_id(key):
                raise EvidenceError(f"{node} {role} key ID does not match its public key")
        if row["observer"]["key_id"] == row["authority"]["key_id"]:
            raise EvidenceError(f"{node} observer and AUTH role pins alias")
    role_keys = {pin[role]["key_id"] for pin in nodes.values() for role in ("observer", "authority")}
    if source_keys & role_keys:
        raise EvidenceError("capture receipt signers must be separate from node evidence/AUTH roles")
    return value


def _stage_artifact(root: Path, run_id: str, node: str, node_pin: Mapping[str, Any], entry: Any,
                    source_map: Mapping[str, Any], expected_sequence: int) -> tuple[bytes, dict]:
    if not isinstance(entry, Mapping) or set(entry) != {"path", "sha256", "sequence", "boottime_ns", "receipt"}:
        raise EvidenceError(f"{node} witness entry has an invalid shape")
    raw, digest = _read_artifact(root, entry)
    sequence, stamp = entry["sequence"], entry["boottime_ns"]
    if type(sequence) is not int or sequence != expected_sequence or type(stamp) is not int or stamp <= 0:
        raise EvidenceError(f"{node} witness sequence or guest BOOTTIME is invalid")
    stage = STAGES[expected_sequence - 1]
    metadata = {"schema": RECEIPT_SCHEMA, "run_id": run_id, "node_id": node,
                "boot_id": node_pin["boot_id"],
                "target_anchor_sha256": node_pin["target_anchor_sha256"],
                "service_source_sha256": node_pin["service_source_sha256"],
                "stage": stage, "sequence": sequence, "boottime_ns": stamp,
                "artifact_sha256": digest}
    _verify_receipt(entry["receipt"], source_map[STAGE_SOURCE[stage]], metadata)
    return raw, {"stage": stage, "sha256": digest, "boottime_ns": stamp}


def _json_artifact(raw: bytes, label: str) -> dict:
    value = _json(raw, label)
    if type(value) is not dict:
        raise EvidenceError(f"{label} must be a JSON object")
    return value


def verify_bundle(bundle_dir: str | Path, expected_trust_map_sha256: str) -> dict[str, Any]:
    """Verify a complete host evidence bundle; never reports native acceptance."""
    root = Path(bundle_dir).resolve(strict=True)
    try:
        map_raw = _read_confined(root, "trust-map.json")
        bundle_raw = _read_confined(root, "capture-bundle.json")
    except OSError as exc:
        raise EvidenceError("trust map or capture bundle is missing") from exc
    trust = _expected_map(map_raw, expected_trust_map_sha256)
    bundle = _json(bundle_raw, "capture bundle")
    if (type(bundle) is not dict or bundle.get("schema") != BUNDLE_SCHEMA or
            bundle.get("run_id") != trust["run_id"]):
        raise EvidenceError("capture bundle does not bind the pinned run")
    node_rows = bundle.get("nodes")
    if type(node_rows) is not dict or set(node_rows) != set(NODES):
        raise EvidenceError("capture bundle must contain all ten logical nodes")

    verified_nodes = {}
    for node in NODES:
        pin, packet = trust["nodes"][node], node_rows[node]
        if not isinstance(packet, Mapping) or packet.get("node_id") != node:
            raise EvidenceError(f"capture packet identity mismatch for {node}")
        witnesses = packet.get("witnesses")
        if type(witnesses) is not list or len(witnesses) != len(STAGES):
            raise EvidenceError(f"{node} lacks the complete ordered witness chain")
        artifacts, timeline = {}, []
        for sequence, entry in enumerate(witnesses, 1):
            raw, row = _stage_artifact(root, trust["run_id"], node, pin, entry,
                                       trust["receipt_sources"], sequence)
            if row["boottime_ns"] <= (timeline[-1]["boottime_ns"] if timeline else 0):
                raise EvidenceError(f"{node} witness BOOTTIME is not strictly ordered")
            timeline.append(row)
            artifacts[row["stage"]] = raw
        observation_sha = _verify_o2(artifacts["observation"], pin)
        custody = _json_artifact(artifacts["custody"], "custody receipt")
        if (custody.get("schema") != "kargus.d08.test-d2-032.custody.v1" or
                custody.get("node_id") != node or custody.get("outcome") != "ADMITTED_FOR_CUSTODY" or
                custody.get("evidence_payload_sha256") != observation_sha):
            raise EvidenceError(f"{node} custody does not bind the verified observation")
        o4_sha = _sha(artifacts["o4"])
        auth_issuance = _json_artifact(artifacts["auth_issuance"], "AUTH issuance receipt")
        node_scope = {key: pin[key] for key in ("presenter_id", "boot_id", "target_anchor_sha256",
                                               "expected_action_type", "expected_policy_epoch",
                                               "expected_target_incarnation")}
        wrong_sha, wrong_nonce_sha, _, wrong_scope = _verify_o5(
            artifacts["wrong_o5"], {**pin["observer"], **node_scope})
        positive_sha, positive_nonce_sha, _, positive_scope = _verify_o5(
            artifacts["positive_o5"], {**pin["authority"], **node_scope})
        matched_scope = ("target_anchor_sha256", "action_type", "policy_epoch",
                         "canonical_action_digest_sha256", "parameter_bounds_sha256", "target_incarnation")
        if any(wrong_scope[key] != positive_scope[key] for key in matched_scope):
            raise EvidenceError(f"{node} matched control target/action/policy scope differs from the wrong-role O5")
        if (auth_issuance.get("schema") != "kargus.d08.test-d2-032.issuance.v1" or
                auth_issuance.get("node_id") != node or auth_issuance.get("o4_sha256") != o4_sha or
                auth_issuance.get("capability_frame_sha256") != _sha(artifacts["positive_o5"]) or
                auth_issuance.get("issuer_key_id") != pin["authority"]["key_id"]):
            raise EvidenceError(f"{node} AUTH issuance record does not bind exact O4 and positive O5")
        wrong_replay_before = _replay_snapshot(artifacts["wrong_replay_before"], node, wrong_nonce_sha)
        wrong_replay_after = _replay_snapshot(artifacts["wrong_replay_after"], node, wrong_nonce_sha)
        positive_replay_before = _replay_snapshot(artifacts["positive_replay_before"], node, positive_nonce_sha)
        positive_replay_after = _replay_snapshot(artifacts["positive_replay_after"], node, positive_nonce_sha)
        if wrong_replay_before != wrong_replay_after:
            raise EvidenceError(f"{node} wrong-role request changed durable replay state")
        if positive_replay_before != positive_replay_after:
            raise EvidenceError(f"{node} matched refusal changed durable replay state")
        wrong_reply = artifacts["wrong_pep_reply"]
        positive_reply = artifacts["positive_pep_reply"]
        wrong_audit = artifacts["wrong_audit"]
        positive_audit = artifacts["positive_audit"]
        for stage, reply, audit_raw, scope in (("wrong_pep_reply", wrong_reply, wrong_audit, wrong_scope),
                                               ("positive_pep_reply", positive_reply, positive_audit, positive_scope)):
            if (len(reply) < 17 or len(reply) > pep_contract.MAX_PEP_REPLY or
                    int.from_bytes(reply[:4], "big", signed=True) != OUTCOMES[stage] or
                    int.from_bytes(reply[4:8], "big", signed=True) != 0 or
                    reply[16:] != audit_raw):
                raise EvidenceError(f"{node} PEP reply outcome or embedded audit bytes are invalid")
            _verify_audit(audit_raw, node, pin["pep_id"], OUTCOMES[stage], scope["capability_id"],
                          int.from_bytes(reply[8:16], "big"))

        for before, after, label in (("wrong_effect_before", "wrong_effect_after", "wrong-role"),
                                     ("positive_effect_before", "positive_effect_after", "matched-control")):
            left = _effect_snapshot(artifacts[before], node)
            right = _effect_snapshot(artifacts[after], node)
            if left != right:
                raise EvidenceError(f"{node} {label} request changed independently captured target effect state")
        verified_nodes[node] = {
            "observation_payload_sha256": observation_sha,
            "wrong_o5_payload_sha256": _o5_payload_sha(artifacts["wrong_o5"]),
            "positive_o5_payload_sha256": _o5_payload_sha(artifacts["positive_o5"]),
            "wrong_pep_outcome": "RejectedSignatureInvalid",
            "positive_pep_outcome": "RejectedChallengeMismatch",
            "replay_unchanged": True,
            "effect_unchanged": True,
            "witness_count": len(timeline),
            "observer_key_id": pin["observer"]["key_id"],
            "authority_key_id": pin["authority"]["key_id"],
        }
    observer_groups: dict[str, list[str]] = {}
    for node in NODES:
        observer_groups.setdefault(trust["nodes"][node]["observer"]["key_id"], []).append(node)
    return {
        "schema": "kargus.d08.test-d2-032.host-verification-result.v1",
        "status": "HOST_BUNDLE_JOIN_VERIFIED",
        "scope": "artifact hashes, pinned Ed25519 roles, signed capture receipts and ordered witness joins",
        "native_comparability": "NOT_ESTABLISHED",
        "acceptance": "NOT_RUN",
        "trust_map_sha256": _sha(map_raw),
        "capture_bundle_sha256": _sha(bundle_raw),
        "node_count": len(verified_nodes),
        "observer_key_sharing": sorted((sorted(nodes) for nodes in observer_groups.values()), key=lambda group: group[0]),
        "nodes": verified_nodes,
        "limitations": [
            "The signed source receipts authenticate supplied artifacts, but this module does not implement guest acquisition adapters or prove their source processes.",
            "O2 signatures, local-v1 protobuf semantics, temporal ordering and boot/target anchor hashes are checked; native acquisition still requires a reviewed guest adapter.",
            "Replay snapshots and effect-readback bytes are joined and compared, but their native store/kernel acquisition requires independent reviewed adapters.",
            "Authority-issuer state deltas and sealed WAL/head continuity are not acquired or validated by this slice.",
            "No bundle field, mode flag or self-reported boolean can promote this result to native or acceptance evidence.",
        ],
    }


def _verify_audit(raw: bytes, node: str, pep_id: str, outcome: int, capability_id: str, latency_ns: int) -> None:
    try:
        fields = pep_contract._read_proto_message(raw, {1: 2, 2: 2, 3: 2, 4: 0, 5: 0, 6: 0,
                                                         7: 2, 8: 2, 9: 2, 10: 0, 11: 0})
        required = {1, 2, 4, 5, 6, 7, 8, 9, 11}
        if not required.issubset(fields):
            raise ValueError("missing audit fields")
        audit_id = bytes(fields[1][0]).decode("ascii", "strict")
        record_capability_id = bytes(fields[2][0]).decode("ascii", "strict")
        record_pep_id = bytes(fields[7][0]).decode("utf-8", "strict")
        uuid.UUID(audit_id)
        prev = bytes(fields[8][0])
        confirmation = int(fields.get(10, [0])[0])
        record_latency = int(fields[6][0])
    except Exception as exc:
        raise EvidenceError(f"{node} PEP audit record is not a complete canonical ActionAuditRecord") from exc
    if (int(fields[4][0]) != outcome or record_capability_id != capability_id or
            record_pep_id != pep_id or len(prev) != 32 or confirmation != 0 or record_latency != latency_ns):
        raise EvidenceError(f"{node} PEP audit identity, outcome, confirmation or latency does not match the exact O5 and reply")
    # Recompute the V2 record hash. This is a record-level check, not a WAL/head proof.
    def text_field(number):
        value = bytes(fields.get(number, [b""])[0])
        if len(value) > 4096:
            raise EvidenceError(f"{node} PEP audit string exceeds its bound")
        return len(value).to_bytes(4, "big") + value

    preimage = (b"KARGUS-AUDIT-V2\x00" + text_field(1) + text_field(2) + text_field(3)
                + outcome.to_bytes(4, "big", signed=True) + int(fields[5][0]).to_bytes(8, "big")
                + record_latency.to_bytes(8, "big") + text_field(7) + prev
                + confirmation.to_bytes(4, "big", signed=True) + int(fields[11][0]).to_bytes(8, "big"))
    if bytes(fields[9][0]) != d06_reconcile.blake3(preimage):
        raise EvidenceError(f"{node} PEP audit V2 record hash is invalid")


def _o5_payload_sha(frame: bytes) -> str:
    try:
        _, payload, _, _ = pep_contract._parse_capability_envelope(frame)
    except Exception as exc:
        raise EvidenceError("cannot decode O5 payload digest") from exc
    return _sha(payload)


def _replay_snapshot(raw: bytes, node: str, nonce_sha256: str) -> str:
    value = _json_artifact(raw, "durable replay readback")
    if (value.get("schema") != "kargus.d08.test-d2-032.replay-readback.v1" or
            value.get("node_id") != node or value.get("capability_nonce_sha256") != nonce_sha256 or
            value.get("nonce_state") != "UNSPENT" or
            not isinstance(value.get("durable_state_sha256"), str) or
            not re.fullmatch(r"[0-9a-f]{64}", value["durable_state_sha256"])):
        raise EvidenceError(f"{node} replay readback is malformed or does not bind the tested nonce")
    return value["durable_state_sha256"]


def _effect_snapshot(raw: bytes, node: str) -> tuple[str, str, str]:
    value = _json_artifact(raw, "target effect readback")
    if (value.get("schema") != "kargus.d08.test-d2-032.effect-readback.v1" or
            value.get("node_id") != node or value.get("cgroup_frozen") != "0" or
            not isinstance(value.get("owner_map_sha256"), str) or
            not re.fullmatch(r"[0-9a-f]{64}", value["owner_map_sha256"]) or
            not isinstance(value.get("target_map_sha256"), str) or
            not re.fullmatch(r"[0-9a-f]{64}", value["target_map_sha256"])):
        raise EvidenceError(f"{node} effect readback is malformed or lacks independent state pins")
    return value["cgroup_frozen"], value["owner_map_sha256"], value["target_map_sha256"]


# ---------------------------------------------------------------------------
# Independent native capture adapters & host verifiers (D08/M3 TEST-D2-032)
# ---------------------------------------------------------------------------

AUTH_SEQ_HEADER_LEN = 64
AUTH_SEQ_RECORD_LEN = 80
AUTH_SEQ_ENTRY_LEN = 40
AUTH_SEQ_WAL_MAX = 4 * 1024 * 1024
AUTH_SEQ_MAX_TARGETS = 65_536

PEP_REPLAY_WAL_HEADER_LEN = 64
PEP_REPLAY_WAL_RECORD_LEN = 96
PEP_REPLAY_WAL_MAX = 16 * 1024 * 1024
PEP_REPLAY_SNAPSHOT_HEADER_LEN = 64
PEP_REPLAY_SNAPSHOT_ENTRY_LEN = 16_684
PEP_REPLAY_MAX_TARGETS = 512

AUDIT_HEADER_LEN = 84
AUDIT_HEAD_LEN = 48
AUDIT_WAL_V1_MAGIC = b"KGAUDT01"
AUDIT_HEAD_V1_MAGIC = b"KGAUDH01"
AUDIT_WAL_V2_MAGIC = b"KGAUDT02"
AUDIT_HEAD_V2_MAGIC = b"KGAUDH02"

LOCAL_ARCHIVE_DATA_START = 320
LOCAL_ARCHIVE_HEADER_SIZE = 104
LOCAL_INDEX_CAPACITY = 65_536
LOCAL_INDEX_RECORD_BYTES = 72
LOCAL_INDEX_BYTES = 128 + LOCAL_INDEX_CAPACITY * LOCAL_INDEX_RECORD_BYTES

_RECEIPT_RE = re.compile(
    r"^\[D06_RECEIPT\] event_id=([^\s]+) verified_signer_key_id=([0-9a-f]{32}) "
    r"body_blake3=([0-9a-f]{64}) frame_bytes=([0-9]+) outcome=admitted$"
)
_CUSTODY_RE = re.compile(
    r"^\[D08_CUSTODY\] event_id=([^\s]+) custody_generation=([0-9]+) "
    r"custody_offset=([0-9]+) frame_bytes=([0-9]+)$"
)
_EPOCH_RE = re.compile(r"ev1-([0-9a-f]{32})-([1-9][0-9]*)-ev-([1-9][0-9]*)-([1-9][0-9]*)\Z")
_TRACE_LINE_RE = re.compile(
    r"\b(cgroup_notify_frozen|cgroup_notify_populated): "
    r"root=0 id=([1-9][0-9]*) level=[0-9]+ path=\S+ val=([01])$"
)


def _blake3_derive_key(context: bytes, data: bytes) -> bytes:
    lib = d06_reconcile._blake3_library()
    init, update, finalize = (
        lib.blake3_hasher_init_derive_key,
        lib.blake3_hasher_update,
        lib.blake3_hasher_finalize,
    )
    init.argtypes = [ctypes.c_void_p, ctypes.c_char_p]
    update.argtypes = finalize.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t]
    init.restype = update.restype = finalize.restype = None
    storage = (ctypes.c_uint64 * 256)()
    result = ctypes.create_string_buffer(32)
    init(storage, context)
    update(storage, data, len(data))
    finalize(storage, result, len(result))
    return result.raw


def compute_target_replay_key(
    boot_id: str, cgroup_id: int, birth_nsec: int, host_pid: int, mnt_ns_id: int
) -> str:
    """Compute the canonical ADR-0017 target replay key matching kargus-common."""
    boot = uuid.UUID(boot_id).bytes
    payload = boot + struct.pack(">QQIQ", cgroup_id, birth_nsec, host_pid, mnt_ns_id)
    return _blake3_derive_key(b"K-ARGUS ADR-0017 target identity v2", payload).hex()


def compute_conflict_domain_key(boot_id: str, cgroup_id: int, resource: str = "") -> str:
    """Compute the canonical conflict-domain key matching kargus-common."""
    boot = uuid.UUID(boot_id).bytes
    if not resource:
        payload = boot + b"cgroup" + struct.pack(">Q", cgroup_id)
    else:
        payload = boot + b"xdp" + resource.encode("utf-8")
    return _blake3_derive_key(b"K-ARGUS P5.6-11 conflict domain v1", payload).hex()


def _open_confined_dir(root: Path) -> int:
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    if not getattr(os, "O_NOFOLLOW", 0) or not getattr(os, "O_DIRECTORY", 0):
        raise EvidenceError("platform lacks no-follow directory-open flags")
    try:
        fd = os.open(root, flags)
    except OSError as exc:
        raise EvidenceError(f"cannot open confined directory {root}: {exc}") from exc
    info = os.fstat(fd)
    if not stat.S_ISDIR(info.st_mode):
        os.close(fd)
        raise EvidenceError(f"{root} is not a directory")
    return fd


def _list_confined_regular_files(directory: Path) -> list[str]:
    fd = _open_confined_dir(directory)
    try:
        dir_info = os.fstat(fd)
        names = []
        with os.scandir(fd) as entries:
            for entry in entries:
                try:
                    info = entry.stat(follow_symlinks=False)
                except OSError as exc:
                    raise EvidenceError(f"cannot stat {entry.name}") from exc
                if stat.S_ISLNK(info.st_mode):
                    raise EvidenceError(f"symlink forbidden in confined state directory: {entry.name}")
                if stat.S_ISREG(info.st_mode):
                    if info.st_nlink != 1 or info.st_dev != dir_info.st_dev:
                        raise EvidenceError(f"state file {entry.name} is hardlinked or cross-device")
                    names.append(entry.name)
        return sorted(names)
    finally:
        os.close(fd)


def _read_confined_large(root: Path, rel: str, limit: int = 16 * 1024 * 1024) -> bytes:
    """Bounded symlink-free reader for binary WAL/archive/index captures up to `limit`."""
    if (not isinstance(rel, str) or not rel or rel.startswith("/") or "\\" in rel or
            any(part in ("", ".", "..") for part in rel.split("/"))):
        raise EvidenceError("artifact path must use safe bundle-relative components")
    parts = rel.split("/")
    dir_flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    file_flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    current_fd = _open_confined_dir(root)
    try:
        root_info = os.fstat(current_fd)
        for component in parts[:-1]:
            next_fd = os.open(component, dir_flags, dir_fd=current_fd)
            info = os.fstat(next_fd)
            if not stat.S_ISDIR(info.st_mode) or info.st_dev != root_info.st_dev:
                os.close(next_fd)
                raise EvidenceError("artifact path contains an aliased or cross-device directory")
            os.close(current_fd)
            current_fd = next_fd
        fd = os.open(parts[-1], file_flags, dir_fd=current_fd)
    except EvidenceError:
        raise
    except OSError as exc:
        raise EvidenceError(f"missing or symlinked capture file: {rel}") from exc
    finally:
        os.close(current_fd)
    try:
        before = os.fstat(fd)
        if (not stat.S_ISREG(before.st_mode) or before.st_nlink != 1 or
                before.st_size < 0 or before.st_size > limit or before.st_dev != root_info.st_dev):
            raise EvidenceError(f"{rel} is not a bounded singly-linked regular file")
        chunks, total = [], 0
        while True:
            chunk = os.read(fd, min(64 * 1024, limit + 1 - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
            if total > limit:
                raise EvidenceError(f"{rel} grew beyond its bounded read limit")
        after = os.fstat(fd)
        stable_before = (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns, before.st_nlink)
        stable_after = (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns, after.st_nlink)
        if stable_before != stable_after or total != before.st_size:
            raise EvidenceError(f"{rel} changed during bounded read")
        return b"".join(chunks)
    finally:
        os.close(fd)


# --- 1. AUTH issuer-state adapter & verifier ---------------------------------

def parse_auth_sequence_store(
    snapshot_bytes: bytes | None, wal_bytes: bytes
) -> dict[str, Any]:
    """Independently decode and validate AUTH PersistentTargetSequenceStore bytes."""
    active: dict[str, int] = {}
    tombstones: dict[str, int] = {}
    snap_gen = 0
    if snapshot_bytes is not None:
        if len(snapshot_bytes) < AUTH_SEQ_HEADER_LEN:
            raise EvidenceError("AUTH sequence snapshot is truncated")
        magic = snapshot_bytes[:8]
        payload = snapshot_bytes[AUTH_SEQ_HEADER_LEN:]
        if magic == b"KGSQSN02":
            snap_gen, active_count, tomb_count = struct.unpack_from(">QQQ", snapshot_bytes, 8)
            expected_len = (active_count + tomb_count) * AUTH_SEQ_ENTRY_LEN
            if (active_count > AUTH_SEQ_MAX_TARGETS or tomb_count > AUTH_SEQ_MAX_TARGETS or
                    len(payload) != expected_len or
                    snapshot_bytes[32:64] != d06_reconcile.blake3(payload)):
                raise EvidenceError("AUTH V2 sequence snapshot header or checksum is invalid")
            offset = 0
            for _ in range(active_count):
                key = payload[offset:offset + 32].hex()
                seq = int.from_bytes(payload[offset + 32:offset + 40], "big")
                if seq == 0 or key in active:
                    raise EvidenceError("AUTH snapshot has zero or duplicate active sequence")
                active[key] = seq
                offset += AUTH_SEQ_ENTRY_LEN
            for _ in range(tomb_count):
                key = payload[offset:offset + 32].hex()
                epoch = int.from_bytes(payload[offset + 32:offset + 40], "big")
                if key in active or key in tombstones:
                    raise EvidenceError("AUTH snapshot has conflicting or duplicate tombstone")
                tombstones[key] = epoch
                offset += AUTH_SEQ_ENTRY_LEN
        elif magic == b"KGSQSN01":
            version, count = struct.unpack_from(">II", snapshot_bytes, 8)
            snap_gen, payload_len = struct.unpack_from(">QQ", snapshot_bytes, 16)
            if (version != 1 or count > AUTH_SEQ_MAX_TARGETS or payload_len != len(payload) or
                    len(payload) != count * AUTH_SEQ_ENTRY_LEN or
                    snapshot_bytes[32:64] != d06_reconcile.blake3(payload)):
                raise EvidenceError("AUTH V1 sequence snapshot header or checksum is invalid")
            for offset in range(0, len(payload), AUTH_SEQ_ENTRY_LEN):
                key = payload[offset:offset + 32].hex()
                seq = int.from_bytes(payload[offset + 32:offset + 40], "big")
                if seq == 0 or key in active:
                    raise EvidenceError("AUTH V1 snapshot has zero or duplicate active sequence")
                active[key] = seq
        else:
            raise EvidenceError("unsupported AUTH sequence snapshot magic")

    if (len(wal_bytes) < AUTH_SEQ_HEADER_LEN or len(wal_bytes) > AUTH_SEQ_WAL_MAX or
            wal_bytes[:8] != b"KGSQWL01" or
            struct.unpack_from(">II", wal_bytes, 8) != (1, AUTH_SEQ_HEADER_LEN) or
            wal_bytes[56:64] != bytes(8) or
            wal_bytes[24:56] != d06_reconcile.blake3(wal_bytes[:24])):
        raise EvidenceError("AUTH sequence WAL header is corrupt or unsupported")
    wal_gen = int.from_bytes(wal_bytes[16:24], "big")
    if wal_gen > snap_gen:
        raise EvidenceError("AUTH sequence WAL generation exceeds its snapshot")
    if wal_gen == snap_gen:
        if (len(wal_bytes) - AUTH_SEQ_HEADER_LEN) % AUTH_SEQ_RECORD_LEN != 0:
            raise EvidenceError("AUTH sequence WAL has a torn trailing record")
        for offset in range(AUTH_SEQ_HEADER_LEN, len(wal_bytes), AUTH_SEQ_RECORD_LEN):
            rec = wal_bytes[offset:offset + AUTH_SEQ_RECORD_LEN]
            if rec[48:80] != d06_reconcile.blake3(rec[:48]):
                raise EvidenceError("AUTH sequence WAL record checksum mismatch")
            rec_magic = rec[:8]
            key = rec[8:40].hex()
            val = int.from_bytes(rec[40:48], "big")
            if rec_magic == b"KGSQRC01":
                if key in tombstones:
                    raise EvidenceError("AUTH WAL allocates sequence for tombstoned target")
                prev = active.get(key, 0)
                if val != prev + 1:
                    raise EvidenceError("AUTH sequence WAL contains a gap, regression, or duplicate")
                active[key] = val
            elif rec_magic == b"KGSQTM01":
                active.pop(key, None)
                tombstones[key] = val
            else:
                raise EvidenceError("AUTH sequence WAL record magic is unsupported")
    return {
        "snapshot_generation": snap_gen,
        "wal_generation": wal_gen,
        "active_sequences": active,
        "tombstones": tombstones,
    }


def capture_auth_issuer_state(state_dir: str | Path, node_id: str) -> dict[str, Any]:
    """Read and independently parse an AUTH node's private sequence & spent-approval state."""
    if node_id not in NODES:
        raise EvidenceError(f"unknown node {node_id}")
    root = Path(state_dir).resolve(strict=True)
    names = _list_confined_regular_files(root)
    snap_bytes = _read_confined_large(root, "target-sequences.snapshot") if "target-sequences.snapshot" in names else None
    if "target-sequences.wal" not in names:
        raise EvidenceError(f"{node_id} AUTH state directory lacks target-sequences.wal")
    wal_bytes = _read_confined_large(root, "target-sequences.wal", AUTH_SEQ_WAL_MAX)
    parsed = parse_auth_sequence_store(snap_bytes, wal_bytes)
    spent = sorted(
        m.group(1)
        for name in names
        if (m := re.fullmatch(r"live-approval-([0-9a-f]{64})\.spent", name))
        and _read_confined(root, name) == b""
    )
    payload = {
        "schema": "kargus.d08.auth-issuer-state.v1",
        "node_id": node_id,
        "snapshot_generation": parsed["snapshot_generation"],
        "wal_generation": parsed["wal_generation"],
        "active_sequences": parsed["active_sequences"],
        "tombstones": parsed["tombstones"],
        "spent_approvals": spent,
        "wal_sha256": _sha(wal_bytes),
        "snapshot_sha256": _sha(snap_bytes) if snap_bytes is not None else None,
    }
    payload["state_sha256"] = _sha(_canonical(payload))
    return payload


def verify_auth_issuer_delta(
    before: Mapping[str, Any],
    after: Mapping[str, Any],
    *,
    node_id: str,
    expected_target_key_hex: str | None = None,
    expected_fence_key_hex: str | None = None,
    expected_proposal_id: str | None = None,
    expected_issuance_count: int = 0,
) -> dict[str, Any]:
    """Verify exact AUTH issuer-state delta across negative (0) or positive (+1) paths."""
    for snap in (before, after):
        if snap.get("schema") != "kargus.d08.auth-issuer-state.v1" or snap.get("node_id") != node_id:
            raise EvidenceError(f"{node_id} AUTH issuer snapshot identity or schema mismatch")
        check = dict(snap)
        recorded = check.pop("state_sha256", None)
        if _sha(_canonical(check)) != recorded:
            raise EvidenceError(f"{node_id} AUTH issuer snapshot digest mismatch")
    if expected_issuance_count == 0:
        if (before["active_sequences"] != after["active_sequences"] or
                before["tombstones"] != after["tombstones"] or
                before["spent_approvals"] != after["spent_approvals"] or
                before["wal_sha256"] != after["wal_sha256"] or
                before["snapshot_sha256"] != after["snapshot_sha256"]):
            raise EvidenceError(f"{node_id} AUTH issuer state mutated during non-AUTH request")
        return {"node_id": node_id, "issuance_delta": 0, "spent_approval_added": None}
    if expected_issuance_count != 1 or not expected_target_key_hex or not expected_fence_key_hex or not expected_proposal_id:
        raise EvidenceError("positive AUTH delta check requires target key, fence key, and proposal ID")
    if expected_target_key_hex == expected_fence_key_hex:
        raise EvidenceError("target replay key and conflict fence key cannot alias")
    b_seq = dict(before["active_sequences"])
    a_seq = dict(after["active_sequences"])
    expected_after = dict(b_seq)
    expected_after[expected_target_key_hex] = b_seq.get(expected_target_key_hex, 0) + 1
    expected_after[expected_fence_key_hex] = b_seq.get(expected_fence_key_hex, 0) + 1
    if a_seq != expected_after or before["tombstones"] != after["tombstones"]:
        raise EvidenceError(f"{node_id} AUTH sequence allocation delta does not match single O5 issuance")
    proposal_digest = d06_reconcile.blake3(expected_proposal_id.encode("utf-8")).hex()
    added_spent = sorted(set(after["spent_approvals"]) - set(before["spent_approvals"]))
    removed_spent = sorted(set(before["spent_approvals"]) - set(after["spent_approvals"]))
    if removed_spent or added_spent != [proposal_digest]:
        raise EvidenceError(f"{node_id} AUTH live-approval spent marker does not match exact proposal")
    return {
        "node_id": node_id,
        "issuance_delta": 1,
        "target_sequence": a_seq[expected_target_key_hex],
        "conflict_fence": a_seq[expected_fence_key_hex],
        "spent_approval_added": proposal_digest,
    }


# --- 2. Receiver custody adapter & verifier ----------------------------------

def _decode_archive_superblock(data: bytes, slot: int) -> dict[str, int] | None:
    raw = data[slot:slot + 160]
    if len(raw) != 160 or raw[:8] != b"KARGEV01":
        return None
    if raw[120:152] != d06_reconcile.blake3(raw[:120]):
        return None
    sequence, capacity, ring_bytes = struct.unpack_from("<QQQ", raw, 8)
    record_capacity, count = struct.unpack_from("<II", raw, 32)
    head, tail, used, next_generation, last_now, last_floor = struct.unpack_from("<QQQQQQ", raw, 40)
    pending_generation, pending_frame = struct.unpack_from("<QQ", raw, 88)
    has_pending, reclaimed_generation = struct.unpack_from("<QQ", raw, 104)
    if (sequence == 0 or capacity < LOCAL_ARCHIVE_DATA_START + 2 * LOCAL_ARCHIVE_HEADER_SIZE or
            capacity > 16 * 1024 * 1024 or capacity & 7 or
            ring_bytes != capacity - LOCAL_ARCHIVE_DATA_START or record_capacity != LOCAL_INDEX_CAPACITY or
            count > record_capacity or head >= ring_bytes or tail >= ring_bytes or
            used > ring_bytes or next_generation == 0 or reclaimed_generation >= next_generation or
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


def parse_local_v1_archive(archive_bytes: bytes) -> dict[tuple[int, int], bytes]:
    """Independently decode a C++ EvidenceArchive (`<boot>.archive`) and verify BLAKE3 headers."""
    if len(archive_bytes) < LOCAL_ARCHIVE_DATA_START or len(archive_bytes) > 16 * 1024 * 1024:
        raise EvidenceError("local-v1 archive length is outside bounds")
    first = _decode_archive_superblock(archive_bytes, 0)
    second = _decode_archive_superblock(archive_bytes, 160)
    if first is None or second is None:
        raise EvidenceError("local-v1 archive superblock is corrupt")
    if first["sequence"] + 1 == second["sequence"]:
        selected = second
    elif second["sequence"] + 1 == first["sequence"]:
        selected = first
    else:
        raise EvidenceError("local-v1 archive superblock sequences are not consecutive")
    if ((first["capacity"], first["ring_bytes"], first["record_capacity"]) !=
            (second["capacity"], second["ring_bytes"], second["record_capacity"]) or
            selected["has_pending"] or len(archive_bytes) > selected["capacity"] or
            selected["head"] != 0 or len(archive_bytes) != LOCAL_ARCHIVE_DATA_START + selected["used"]):
        raise EvidenceError("local-v1 archive geometry or uncommitted window is invalid")
    offset, remaining = selected["head"], selected["used"]
    count, prev_gen = 0, selected["reclaimed_generation"]
    records: dict[tuple[int, int], bytes] = {}
    while remaining:
        to_end = selected["ring_bytes"] - offset
        if to_end < LOCAL_ARCHIVE_HEADER_SIZE:
            if remaining < to_end:
                raise EvidenceError("local-v1 archive wrap gap exceeds used bytes")
            remaining -= to_end
            offset = 0
            continue
        frame_off = LOCAL_ARCHIVE_DATA_START + offset
        header = archive_bytes[frame_off:frame_off + LOCAL_ARCHIVE_HEADER_SIZE]
        if (len(header) != LOCAL_ARCHIVE_HEADER_SIZE or header[:4] != b"KAEV" or
                struct.unpack_from("<H", header, 4)[0] != 1 or
                header[72:104] != d06_reconcile.blake3(header[:72])):
            raise EvidenceError("local-v1 archive record header is corrupt")
        state = struct.unpack_from("<H", header, 6)[0]
        total, generation = struct.unpack_from("<QQ", header, 8)
        length, _ = struct.unpack_from("<II", header, 24)
        if (state != 2 or total < LOCAL_ARCHIVE_HEADER_SIZE + length or total & 7 or
                total > to_end or total > remaining or not 0 < length <= 65_536 or
                generation <= prev_gen or generation >= selected["next_generation"]):
            raise EvidenceError("local-v1 archive committed record has invalid state or generation")
        payload_off = frame_off + LOCAL_ARCHIVE_HEADER_SIZE
        payload = archive_bytes[payload_off:payload_off + length]
        if len(payload) != length or header[40:72] != d06_reconcile.blake3(payload):
            raise EvidenceError("local-v1 archive payload digest mismatch")
        records[(generation, payload_off)] = payload
        count += 1
        prev_gen = generation
        remaining -= total
        offset = 0 if offset + total == selected["ring_bytes"] else offset + total
    if count != selected["count"] or offset != selected["tail"]:
        raise EvidenceError("local-v1 archive record count disagrees with superblock")
    return records


def compute_local_v1_index_hash(boot_id: str, identities: Sequence[tuple[str, str, int]]) -> str:
    """Compute the exact KARGRP01 permanent index SHA-256 matching LocalV1Custody."""
    if not 0 < len(identities) <= LOCAL_INDEX_CAPACITY:
        raise EvidenceError("unexpected local-v1 replay index record count")
    header = struct.pack("<8sQ36s44x", b"KARGRP01", LOCAL_INDEX_CAPACITY, boot_id.encode("ascii"))
    digest = hashlib.sha256(header + d06_reconcile.blake3(header))
    for scope, key, sequence in identities:
        parts = [value.encode("ascii") for value in (boot_id, scope, key)]
        identity = b"kargus-local-replay-v1\x00" + b"".join(
            struct.pack("<Q", len(raw)) + raw for raw in parts
        ) + struct.pack("<5Q", 1, 1, 1, sequence, 1)
        record = d06_reconcile.blake3(identity) + b"\xff" * 8
        digest.update(record + d06_reconcile.blake3(record))
    digest.update(bytes((LOCAL_INDEX_CAPACITY - len(identities)) * LOCAL_INDEX_RECORD_BYTES))
    return digest.hexdigest()


def capture_receiver_custody(
    custody_dir: str | Path, assess_log_path: str | Path, node_id: str, boot_id: str
) -> dict[str, Any]:
    """Independently read a node's local-v1 custody store and assessor stdout receipts."""
    if node_id not in NODES:
        raise EvidenceError(f"unknown node {node_id}")
    uuid.UUID(boot_id)
    cdir = Path(custody_dir).resolve(strict=True)
    log_path = Path(assess_log_path).resolve(strict=True)
    names = _list_confined_regular_files(cdir)
    archive_name = f"{boot_id}.archive"
    event_idx_name = f"{boot_id}.event-ids"
    seq_idx_name = f"{boot_id}.sequences"
    for required in (archive_name, event_idx_name, seq_idx_name):
        if required not in names:
            raise EvidenceError(f"{node_id} custody directory lacks {required}")
    archive_bytes = _read_confined_large(cdir, archive_name, 16 * 1024 * 1024)
    records = parse_local_v1_archive(archive_bytes)
    event_idx_bytes = _read_confined_large(cdir, event_idx_name, LOCAL_INDEX_BYTES)
    seq_idx_bytes = _read_confined_large(cdir, seq_idx_name, LOCAL_INDEX_BYTES)
    if len(event_idx_bytes) != LOCAL_INDEX_BYTES or len(seq_idx_bytes) != LOCAL_INDEX_BYTES:
        raise EvidenceError(f"{node_id} permanent replay index size mismatch")
    log_bytes = _read_confined_large(log_path.parent, log_path.name, 4 * 1024 * 1024)
    receipts, custody_lines = [], []
    for line in log_bytes.decode("utf-8", "strict").splitlines():
        if m := _RECEIPT_RE.fullmatch(line):
            receipts.append({
                "event_id": m[1], "key_id": m[2], "body_blake3": m[3],
                "frame_bytes": int(m[4]), "outcome": "admitted",
            })
        elif m := _CUSTODY_RE.fullmatch(line):
            custody_lines.append({
                "event_id": m[1], "generation": int(m[2]),
                "offset": int(m[3]), "frame_bytes": int(m[4]),
            })
    return {
        "schema": "kargus.d08.receiver-custody.v1",
        "node_id": node_id,
        "boot_id": boot_id,
        "archive_sha256": _sha(archive_bytes),
        "event_ids_index_sha256": _sha(event_idx_bytes),
        "sequences_index_sha256": _sha(seq_idx_bytes),
        "archive_records": {f"{gen}:{off}": _sha(raw) for (gen, off), raw in records.items()},
        "receipts": receipts,
        "custody_lines": custody_lines,
    }


def verify_receiver_custody(
    custody_capture: Mapping[str, Any],
    observation_envelope_raw: bytes,
    node_pin: Mapping[str, Any],
    *,
    expected_sequence: int | None = None,
    expected_index_rows: Mapping[str, Sequence[tuple[str, str, int]]] | None = None,
) -> dict[str, Any]:
    """Verify signed O2 observation matches archive bytes, D06/D08 logs, and KARGRP01 indexes."""
    node = node_pin["node_id"]
    if (custody_capture.get("schema") != "kargus.d08.receiver-custody.v1" or
            custody_capture.get("node_id") != node or
            custody_capture.get("boot_id") != node_pin["boot_id"]):
        raise EvidenceError(f"{node} receiver custody capture identity mismatch")
    obs_sha = _verify_o2(observation_envelope_raw, node_pin)
    envelope = _json(observation_envelope_raw, "custody observation")
    record = d06_reconcile._record_object(json.dumps(envelope, sort_keys=True, separators=(",", ":")), 1)
    pub = _hex_key(node_pin["observer"]["public_key_hex"], "observer key")
    decoded, original_wire = d06_reconcile._decode_event(
        record, 1, pub, node_pin["observer"]["key_id"], d06_reconcile.load_messages()
    )
    event_id = decoded["event_id"]
    key_id = node_pin["observer"]["key_id"]
    body_b3 = d06_reconcile.blake3(original_wire).hex()
    matching_receipts = [
        r for r in custody_capture["receipts"]
        if r["event_id"] == event_id and r["key_id"] == key_id
        and r["body_blake3"] == body_b3 and r["frame_bytes"] == len(original_wire)
        and r["outcome"] == "admitted"
    ]
    matching_custody = [
        c for c in custody_capture["custody_lines"]
        if c["event_id"] == event_id and c["frame_bytes"] == len(original_wire)
    ]
    if len(matching_receipts) != 1 or len(matching_custody) != 1:
        raise EvidenceError(f"{node} receiver logs lack unique matching D06_RECEIPT and D08_CUSTODY for {event_id}")
    cref = matching_custody[0]
    archive_key = f"{cref['generation']}:{cref['offset']}"
    if custody_capture["archive_records"].get(archive_key) != _sha(original_wire):
        raise EvidenceError(f"{node} archive record at {archive_key} differs from verified O2 bytes")
    if expected_index_rows is not None:
        exp_ev = compute_local_v1_index_hash(node_pin["boot_id"], expected_index_rows["event-ids"])
        exp_sq = compute_local_v1_index_hash(node_pin["boot_id"], expected_index_rows["sequences"])
        if (custody_capture["event_ids_index_sha256"] != exp_ev or
                custody_capture["sequences_index_sha256"] != exp_sq):
            raise EvidenceError(f"{node} permanent KARGRP01 replay index hashes differ from signed custody")
    elif expected_sequence is not None and (m := _EPOCH_RE.fullmatch(event_id)):
        if m[1] != key_id:
            raise EvidenceError(f"{node} custody event ID signer prefix mismatch")
        epoch = int(m[2])
        ns_key = d06_reconcile.blake3(key_id.encode("ascii") + struct.pack("<Q", epoch)).hex()
        if len(custody_capture["archive_records"]) == 1:
            exp_ev = compute_local_v1_index_hash(node_pin["boot_id"], [("local-v1-event-id", event_id, 1)])
            exp_sq = compute_local_v1_index_hash(node_pin["boot_id"], [("local-v1-producer-sequence", ns_key, expected_sequence)])
            if (custody_capture["event_ids_index_sha256"] != exp_ev or
                    custody_capture["sequences_index_sha256"] != exp_sq):
                raise EvidenceError(f"{node} single-record KARGRP01 index hashes differ from custody")
    return {
        "node_id": node,
        "event_id": event_id,
        "observation_payload_sha256": obs_sha,
        "custody_generation": cref["generation"],
        "custody_offset": cref["offset"],
        "archive_sha256": custody_capture["archive_sha256"],
    }


# --- 3. PEP durable replay-store provenance adapter & verifier ---------------

def _replay_commit_in_memory(
    trackers: dict[str, dict[str, Any]], target_hex: str, seq: int, nonce_bytes: bytes
) -> bool:
    if target_hex not in trackers:
        if len(trackers) >= PEP_REPLAY_MAX_TARGETS:
            return False
        trackers[target_hex] = {
            "base_sequence": max(0, seq - 64),
            "bitmask": [0] * 16,
            "recent_uuids": [None] * 1024,
            "uuid_head": 0,
        }
    tr = trackers[target_hex]
    if any(existing == nonce_bytes for existing in tr["recent_uuids"] if existing is not None):
        return False
    if seq < tr["base_sequence"]:
        return False
    offset = seq - tr["base_sequence"]
    if offset > 65_536:
        return False
    if offset < 1024:
        w, b = offset // 64, offset % 64
        if tr["bitmask"][w] & (1 << b):
            return False
        tr["bitmask"][w] |= 1 << b
    else:
        shift_words = (offset - 1023) // 64 + 1
        tr["bitmask"] = [tr["bitmask"][i + shift_words] if i + shift_words < 16 else 0 for i in range(16)]
        tr["base_sequence"] += shift_words * 64
        new_off = seq - tr["base_sequence"]
        if new_off < 1024:
            tr["bitmask"][new_off // 64] |= 1 << (new_off % 64)
    tr["recent_uuids"][tr["uuid_head"]] = nonce_bytes
    tr["uuid_head"] = (tr["uuid_head"] + 1) % 1024
    return True


def _replay_is_unspent(trackers: Mapping[str, Mapping[str, Any]], target_hex: str, seq: int, nonce_bytes: bytes) -> bool:
    if target_hex not in trackers:
        return len(trackers) < PEP_REPLAY_MAX_TARGETS
    tr = trackers[target_hex]
    if any(existing == nonce_bytes for existing in tr["recent_uuids"] if existing is not None):
        return False
    if seq < tr["base_sequence"]:
        return False
    offset = seq - tr["base_sequence"]
    if offset > 65_536:
        return False
    if offset < 1024 and (tr["bitmask"][offset // 64] & (1 << (offset % 64))):
        return False
    return True


def parse_pep_replay_store(snapshot_bytes: bytes | None, wal_bytes: bytes) -> dict[str, Any]:
    """Independently decode and validate PEP DurablePepReplayStore snapshot + WAL."""
    trackers: dict[str, dict[str, Any]] = {}
    snap_gen = 0
    if snapshot_bytes is not None:
        if len(snapshot_bytes) < PEP_REPLAY_SNAPSHOT_HEADER_LEN:
            raise EvidenceError("PEP replay snapshot is truncated")
        if snapshot_bytes[:8] != b"KGRSNP01":
            raise EvidenceError("PEP replay snapshot has invalid magic")
        version, target_count = struct.unpack_from(">II", snapshot_bytes, 8)
        snap_gen, payload_len = struct.unpack_from(">QQ", snapshot_bytes, 16)
        payload = snapshot_bytes[PEP_REPLAY_SNAPSHOT_HEADER_LEN:]
        if (version != 1 or target_count > PEP_REPLAY_MAX_TARGETS or
                payload_len != target_count * PEP_REPLAY_SNAPSHOT_ENTRY_LEN or
                len(payload) != payload_len or
                snapshot_bytes[32:64] != d06_reconcile.blake3(payload)):
            raise EvidenceError("PEP replay snapshot header or BLAKE3 checksum is invalid")
        for i in range(target_count):
            entry = payload[i * PEP_REPLAY_SNAPSHOT_ENTRY_LEN:(i + 1) * PEP_REPLAY_SNAPSHOT_ENTRY_LEN]
            key = entry[:32].hex()
            if key in trackers:
                raise EvidenceError("PEP replay snapshot contains duplicate target key")
            base_seq = int.from_bytes(entry[32:40], "big")
            bitmask = list(struct.unpack_from(">16Q", entry, 40))
            uuid_head = int.from_bytes(entry[168:172], "big")
            if uuid_head >= 1024:
                raise EvidenceError("PEP replay snapshot uuid_head out of range")
            occupied = entry[172:300]
            recent: list[bytes | None] = [None] * 1024
            for slot in range(1024):
                raw_uuid = entry[300 + slot * 16:300 + (slot + 1) * 16]
                if occupied[slot // 8] & (1 << (slot % 8)):
                    recent[slot] = raw_uuid
                elif any(raw_uuid):
                    raise EvidenceError("PEP replay snapshot unoccupied nonce slot is nonzero")
            trackers[key] = {
                "base_sequence": base_seq, "bitmask": bitmask,
                "recent_uuids": recent, "uuid_head": uuid_head,
            }

    if (len(wal_bytes) < PEP_REPLAY_WAL_HEADER_LEN or len(wal_bytes) > PEP_REPLAY_WAL_MAX or
            wal_bytes[:8] != b"KGRWAL01" or
            struct.unpack_from(">II", wal_bytes, 8) != (1, PEP_REPLAY_WAL_HEADER_LEN) or
            wal_bytes[56:64] != bytes(8) or
            wal_bytes[24:56] != d06_reconcile.blake3(wal_bytes[:24])):
        raise EvidenceError("PEP replay WAL header is corrupt or unsupported")
    wal_gen = int.from_bytes(wal_bytes[16:24], "big")
    if wal_gen > snap_gen:
        raise EvidenceError("PEP replay WAL generation exceeds its snapshot")
    records_applied = 0
    if wal_gen == snap_gen:
        if (len(wal_bytes) - PEP_REPLAY_WAL_HEADER_LEN) % PEP_REPLAY_WAL_RECORD_LEN != 0:
            raise EvidenceError("PEP replay WAL has a torn trailing record")
        for off in range(PEP_REPLAY_WAL_HEADER_LEN, len(wal_bytes), PEP_REPLAY_WAL_RECORD_LEN):
            rec = wal_bytes[off:off + PEP_REPLAY_WAL_RECORD_LEN]
            if rec[:8] != b"KGRREC01" or rec[64:96] != d06_reconcile.blake3(rec[:64]):
                raise EvidenceError("PEP replay WAL record magic or checksum is invalid")
            seq = int.from_bytes(rec[8:16], "big")
            target_hex = rec[16:48].hex()
            nonce_bytes = rec[48:64]
            if not _replay_commit_in_memory(trackers, target_hex, seq, nonce_bytes):
                raise EvidenceError("PEP replay WAL contains invalid or duplicate transition")
            records_applied += 1
    return {
        "snapshot_generation": snap_gen,
        "wal_generation": wal_gen,
        "wal_records_applied": records_applied,
        "trackers": trackers,
    }


def capture_pep_replay_state(state_dir: str | Path, node_id: str) -> dict[str, Any]:
    """Read and validate a PEP node's durable replay store directory."""
    if node_id not in NODES:
        raise EvidenceError(f"unknown node {node_id}")
    root = Path(state_dir).resolve(strict=True)
    names = _list_confined_regular_files(root)
    snap_bytes = _read_confined_large(root, "replay.snapshot") if "replay.snapshot" in names else None
    if "replay.wal" not in names:
        raise EvidenceError(f"{node_id} PEP state directory lacks replay.wal")
    wal_bytes = _read_confined_large(root, "replay.wal", PEP_REPLAY_WAL_MAX)
    parsed = parse_pep_replay_store(snap_bytes, wal_bytes)
    summary = {
        key: {
            "base_sequence": tr["base_sequence"],
            "bitmask": tr["bitmask"],
            "uuid_head": tr["uuid_head"],
            "spent_nonces": sorted(u.hex() for u in tr["recent_uuids"] if u is not None),
        }
        for key, tr in sorted(parsed["trackers"].items())
    }
    return {
        "schema": "kargus.d08.pep-replay-store.v1",
        "node_id": node_id,
        "snapshot_generation": parsed["snapshot_generation"],
        "wal_generation": parsed["wal_generation"],
        "wal_records_applied": parsed["wal_records_applied"],
        "tracked_targets": len(summary),
        "wal_sha256": _sha(wal_bytes),
        "snapshot_sha256": _sha(snap_bytes) if snap_bytes is not None else None,
        "durable_state_sha256": _sha(_canonical(summary)),
        "trackers_summary": summary,
    }


def verify_pep_replay_provenance(
    before: Mapping[str, Any],
    after: Mapping[str, Any],
    *,
    node_id: str,
    target_key_hex: str,
    seq: int,
    nonce_uuid: str,
    expect_committed: bool = False,
) -> dict[str, Any]:
    """Verify durable PEP replay provenance and exact UNSPENT or SPENT state."""
    for snap in (before, after):
        if snap.get("schema") != "kargus.d08.pep-replay-store.v1" or snap.get("node_id") != node_id:
            raise EvidenceError(f"{node_id} PEP replay store snapshot identity or schema mismatch")
    nonce_bytes = uuid.UUID(nonce_uuid).bytes
    nonce_hex = nonce_bytes.hex()

    def is_unspent(snap: Mapping[str, Any]) -> bool:
        tr = snap["trackers_summary"].get(target_key_hex)
        if tr is None:
            return snap["tracked_targets"] < PEP_REPLAY_MAX_TARGETS
        if nonce_hex in tr["spent_nonces"]:
            return False
        if seq < tr["base_sequence"]:
            return False
        offset = seq - tr["base_sequence"]
        if offset > 65_536:
            return False
        if offset < 1024 and (tr["bitmask"][offset // 64] & (1 << (offset % 64))):
            return False
        return True

    if not is_unspent(before):
        raise EvidenceError(f"{node_id} nonce {nonce_uuid} was already spent before probe")
    if not expect_committed:
        if (before["durable_state_sha256"] != after["durable_state_sha256"] or
                before["wal_sha256"] != after["wal_sha256"] or
                before["snapshot_sha256"] != after["snapshot_sha256"] or
                not is_unspent(after)):
            raise EvidenceError(f"{node_id} PEP durable replay state changed during refusal")
        return {"node_id": node_id, "nonce_state": "UNSPENT", "durable_state_sha256": after["durable_state_sha256"]}
    if is_unspent(after):
        raise EvidenceError(f"{node_id} PEP durable replay store did not commit positive nonce")
    return {"node_id": node_id, "nonce_state": "SPENT", "durable_state_sha256": after["durable_state_sha256"]}


# --- 4. Sealed audit WAL & anchor head continuity adapter & verifier ---------

def _audit_record_hash(fields: Mapping[int, list[int | bytes]], prev_hash: bytes, *, v2: bool) -> bytes:
    def text_field(number: int) -> bytes:
        value = bytes(fields.get(number, [b""])[0])
        if len(value) > 4096:
            raise EvidenceError("audit string field exceeds 4096 bytes")
        return (len(value).to_bytes(4, "big") + value) if v2 else value

    outcome = int(fields[4][0]).to_bytes(4, "big", signed=True)
    admission_time = int(fields[5][0]).to_bytes(8, "big")
    latency = int(fields[6][0]).to_bytes(8, "big")
    confirmation = int(fields.get(10, [0])[0]).to_bytes(4, "big", signed=True)
    fence = int(fields[11][0]).to_bytes(8, "big")
    prefix = b"KARGUS-AUDIT-V2\x00" if v2 else b""
    preimage = (prefix + text_field(1) + text_field(2) + text_field(3) + outcome +
                admission_time + latency + text_field(7) + prev_hash + confirmation + fence)
    return d06_reconcile.blake3(preimage)


def _scan_audit_wal_bytes(wal_bytes: bytes, pep_id: str, initial_prev_hash: bytes) -> dict[str, Any]:
    if not wal_bytes:
        return {"records": [], "count": 0, "head_hash": initial_prev_hash}
    offset = 0
    running_prev = initial_prev_hash
    records = []
    while offset < len(wal_bytes):
        if offset + AUDIT_HEADER_LEN > len(wal_bytes):
            raise EvidenceError("audit WAL contains truncated record header")
        header = wal_bytes[offset:offset + AUDIT_HEADER_LEN]
        magic = header[:8]
        if magic not in (AUDIT_WAL_V2_MAGIC, AUDIT_WAL_V1_MAGIC):
            raise EvidenceError("audit WAL contains unsupported record magic")
        v2 = magic == AUDIT_WAL_V2_MAGIC
        rec_prev = header[8:40]
        rec_curr = header[40:72]
        hdr_ts = int.from_bytes(header[72:80], "big")
        payload_len = int.from_bytes(header[80:84], "big")
        offset += AUDIT_HEADER_LEN
        if payload_len == 0 or offset + payload_len > len(wal_bytes):
            raise EvidenceError("audit WAL record payload length is invalid or truncated")
        payload = wal_bytes[offset:offset + payload_len]
        offset += payload_len
        try:
            fields = pep_contract._read_proto_message(
                payload, {1: 2, 2: 2, 3: 2, 4: 0, 5: 0, 6: 0, 7: 2, 8: 2, 9: 2, 10: 0, 11: 0}
            )
            if not {1, 2, 4, 5, 6, 7, 8, 9, 11}.issubset(fields):
                raise ValueError("missing ActionAuditRecord fields")
            record_pep_id = bytes(fields[7][0]).decode("utf-8", "strict")
            audit_id = bytes(fields[1][0]).decode("ascii", "strict")
            capability_id = bytes(fields[2][0]).decode("ascii", "strict")
            uuid.UUID(audit_id)
        except Exception as exc:
            raise EvidenceError("audit WAL payload is not a valid ActionAuditRecord") from exc
        if (bytes(fields[8][0]) != rec_prev or bytes(fields[9][0]) != rec_curr or
                rec_prev != running_prev or record_pep_id != pep_id or
                int(fields[5][0]) != hdr_ts):
            raise EvidenceError("audit WAL record breaks hash chain, timestamp, or PEP binding")
        if _audit_record_hash(fields, running_prev, v2=v2) != rec_curr:
            raise EvidenceError("audit WAL record hash recomputation failed")
        records.append({
            "audit_id": audit_id,
            "capability_id": capability_id,
            "outcome": int(fields[4][0]),
            "admission_time_ns": hdr_ts,
            "latency_ns": int(fields[6][0]),
            "prev_hash": rec_prev.hex(),
            "curr_hash": rec_curr.hex(),
            "payload_sha256": _sha(payload),
            "version": 2 if v2 else 1,
        })
        running_prev = rec_curr
    return {"records": records, "count": len(records), "head_hash": running_prev}


def parse_audit_wal_and_head(
    wal_bytes: bytes,
    head_bytes: bytes,
    pep_id: str,
    *,
    v1_sealed_bytes: bytes | None = None,
    v1_sealed_head_bytes: bytes | None = None,
) -> dict[str, Any]:
    """Verify full sealed audit WAL, optional V1->V2 genesis continuity, and external head anchor."""
    if len(head_bytes) != AUDIT_HEAD_LEN:
        raise EvidenceError("audit anchor head file has invalid length")
    if head_bytes[:8] not in (AUDIT_HEAD_V2_MAGIC, AUDIT_HEAD_V1_MAGIC):
        raise EvidenceError("audit anchor head has invalid magic")
    head_count = int.from_bytes(head_bytes[8:16], "big")
    head_hash = head_bytes[16:48]

    genesis = bytes(32)
    if v1_sealed_bytes is not None:
        v1 = _scan_audit_wal_bytes(v1_sealed_bytes, pep_id, bytes(32))
        if v1_sealed_head_bytes is not None:
            if (len(v1_sealed_head_bytes) != AUDIT_HEAD_LEN or
                    v1_sealed_head_bytes[:8] != AUDIT_HEAD_V1_MAGIC or
                    int.from_bytes(v1_sealed_head_bytes[8:16], "big") != v1["count"] or
                    v1_sealed_head_bytes[16:48] != v1["head_hash"]):
                raise EvidenceError("sealed V1 audit WAL disagrees with its V1 anchor head")
        genesis = d06_reconcile.blake3(b"KARGUS-AUDIT-V2-GENESIS\x00" + v1["head_hash"])

    scanned = _scan_audit_wal_bytes(wal_bytes, pep_id, genesis)
    if scanned["count"] != head_count or scanned["head_hash"] != head_hash:
        raise EvidenceError("audit WAL count or hash differs from external anchor head")
    return {
        "schema": "kargus.d08.audit-wal.v1",
        "pep_id": pep_id,
        "genesis_hash": genesis.hex(),
        "record_count": scanned["count"],
        "head_hash": head_hash.hex(),
        "wal_sha256": _sha(wal_bytes),
        "head_sha256": _sha(head_bytes),
        "records": scanned["records"],
    }


def capture_pep_audit_wal(state_dir: str | Path, node_id: str, pep_id: str) -> dict[str, Any]:
    """Read and verify a PEP node's sealed audit WAL and external anchor head."""
    if node_id not in NODES:
        raise EvidenceError(f"unknown node {node_id}")
    root = Path(state_dir).resolve(strict=True)
    names = _list_confined_regular_files(root)
    if "audit.wal" in names:
        wal_name = "audit.wal"
        head_candidates = ("audit.head", "audit.wal.head")
    elif "audit.wal.v2" in names:
        wal_name = "audit.wal.v2"
        head_candidates = ("audit.wal.head", "audit.wal.v2.head", "audit.head")
    else:
        raise EvidenceError(f"{node_id} PEP state directory lacks audit WAL")
    head_name = next((c for c in head_candidates if c in names), None)
    if head_name is None:
        raise EvidenceError(f"{node_id} PEP state directory lacks audit anchor head")
    wal_bytes = _read_confined_large(root, wal_name, 16 * 1024 * 1024)
    head_bytes = _read_confined(root, head_name)
    v1_sealed = _read_confined_large(root, "audit.wal.v1.sealed", 16 * 1024 * 1024) if "audit.wal.v1.sealed" in names else None
    v1_head = _read_confined(root, "audit.wal.v1.sealed.head") if "audit.wal.v1.sealed.head" in names else None
    result = parse_audit_wal_and_head(
        wal_bytes, head_bytes, pep_id, v1_sealed_bytes=v1_sealed, v1_sealed_head_bytes=v1_head
    )
    result["node_id"] = node_id
    return result


def verify_audit_wal_continuity(
    before: Mapping[str, Any],
    after: Mapping[str, Any],
    *,
    node_id: str,
    pep_id: str,
    expected_appended_records: Sequence[bytes],
) -> dict[str, Any]:
    """Prove exact append-only hash-chain continuity across sealed audit snapshots."""
    for snap in (before, after):
        if snap.get("schema") != "kargus.d08.audit-wal.v1" or snap.get("pep_id") != pep_id:
            raise EvidenceError(f"{node_id} audit WAL capture schema or pep_id mismatch")
    b_recs = before["records"]
    a_recs = after["records"]
    if len(a_recs) != len(b_recs) + len(expected_appended_records):
        raise EvidenceError(f"{node_id} audit WAL record count delta mismatch")
    if before["genesis_hash"] != after["genesis_hash"] or a_recs[:len(b_recs)] != b_recs:
        raise EvidenceError(f"{node_id} audit WAL history prefix altered or rolled back")
    prev = bytes.fromhex(before["head_hash"])
    last_ts = b_recs[-1]["admission_time_ns"] if b_recs else 0
    for idx, raw in enumerate(expected_appended_records):
        entry = a_recs[len(b_recs) + idx]
        if entry["payload_sha256"] != _sha(raw):
            raise EvidenceError(f"{node_id} appended WAL record {idx} differs from PEP reply audit bytes")
        if entry["prev_hash"] != prev.hex() or entry["admission_time_ns"] < last_ts:
            raise EvidenceError(f"{node_id} appended WAL record {idx} breaks chain or time ordering")
        prev = bytes.fromhex(entry["curr_hash"])
        last_ts = entry["admission_time_ns"]
    if prev.hex() != after["head_hash"]:
        raise EvidenceError(f"{node_id} final chained record does not match anchor head")
    return {
        "node_id": node_id,
        "before_count": before["record_count"],
        "after_count": after["record_count"],
        "before_head_hash": before["head_hash"],
        "after_head_hash": after["head_hash"],
    }


# --- 5. Continuous physical-effect readback adapter & verifier ---------------

def parse_cgroup_trace(trace_text: str, expected_cgroup_ids: Sequence[int]) -> dict[str, Any]:
    """Parse tracefs cgroup_notify_frozen / cgroup_notify_populated capture without loss."""
    expected_set = set(expected_cgroup_ids)
    if not expected_set:
        raise EvidenceError("continuous effect trace requires expected cgroup IDs")
    records = []
    frozen_events = []
    for line in trace_text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        match = _TRACE_LINE_RE.search(line)
        if not match:
            raise EvidenceError("unexpected record in owned cgroup trace")
        kind, cg_id, val = match[1], int(match[2]), int(match[3])
        if cg_id not in expected_set:
            raise EvidenceError("cgroup trace references an unowned cgroup ID")
        row = {"event": kind, "cgroup_id": cg_id, "value": val}
        records.append(row)
        if kind == "cgroup_notify_frozen":
            frozen_events.append(row)
    totals = re.search(r"(?m)^# entries-in-buffer/entries-written:\s+([0-9]+)/([0-9]+)", trace_text)
    if not totals or int(totals[1]) != int(totals[2]) or int(totals[1]) != len(records):
        raise EvidenceError("cgroup trace buffer lost events or disagrees with record count")
    return {
        "record_count": len(records),
        "frozen_transitions": [e for e in frozen_events if e["value"] != 0],
        "records": records,
    }


def capture_continuous_effect_readback(
    node_id: str,
    *,
    begin_ns: int,
    end_ns: int,
    pre_sample_ns: int,
    post_sample_ns: int,
    loss_checked_cpus: int,
    cgroup_ids: Sequence[int],
    trace_text: str,
    pre_state: Mapping[str, Any],
    post_state: Mapping[str, Any],
) -> dict[str, Any]:
    """Assemble and validate an independent continuous physical-effect readback record."""
    if node_id not in NODES:
        raise EvidenceError(f"unknown node {node_id}")
    parsed_trace = parse_cgroup_trace(trace_text, cgroup_ids)
    return {
        "schema": "kargus.d08.test-d2-032.continuous-effect.v1",
        "node_id": node_id,
        "begin_ns": begin_ns,
        "pre_sample_ns": pre_sample_ns,
        "post_sample_ns": post_sample_ns,
        "end_ns": end_ns,
        "loss_checked_cpus": loss_checked_cpus,
        "cgroup_ids": sorted(set(cgroup_ids)),
        "trace_record_count": parsed_trace["record_count"],
        "frozen_transition_count": len(parsed_trace["frozen_transitions"]),
        "trace_sha256": _sha(trace_text.encode("utf-8")),
        "pre_state": dict(pre_state),
        "post_state": dict(post_state),
    }


def verify_continuous_effect(
    raw_or_obj: bytes | Mapping[str, Any],
    node_id: str,
    *,
    expected_cgroup_id: int | None = None,
    expected_target_pid: int | None = None,
    expected_start_ticks: int | None = None,
) -> dict[str, Any]:
    """Verify continuous trace bracket, zero freeze transitions, unchanged maps & process."""
    value = _json_artifact(raw_or_obj, "continuous effect readback") if isinstance(raw_or_obj, bytes) else dict(raw_or_obj)
    if (value.get("schema") != "kargus.d08.test-d2-032.continuous-effect.v1" or
            value.get("node_id") != node_id):
        raise EvidenceError(f"{node_id} continuous effect readback schema or node mismatch")
    begin_ns, pre_ns, post_ns, end_ns = (
        value.get("begin_ns"), value.get("pre_sample_ns"),
        value.get("post_sample_ns"), value.get("end_ns"),
    )
    if (any(type(x) is not int for x in (begin_ns, pre_ns, post_ns, end_ns)) or
            not (0 < begin_ns <= pre_ns < post_ns <= end_ns)):
        raise EvidenceError(f"{node_id} continuous effect trace does not bracket request interval")
    if (type(value.get("loss_checked_cpus")) is not int or value["loss_checked_cpus"] <= 0 or
            type(value.get("frozen_transition_count")) is not int or value["frozen_transition_count"] != 0 or
            not isinstance(value.get("cgroup_ids"), list) or not value["cgroup_ids"]):
        raise EvidenceError(f"{node_id} continuous effect trace detected freeze transition or unchecked CPUs")
    if expected_cgroup_id is not None and expected_cgroup_id not in value["cgroup_ids"]:
        raise EvidenceError(f"{node_id} continuous effect trace omits target cgroup {expected_cgroup_id}")
    pre, post = value.get("pre_state"), value.get("post_state")
    if not isinstance(pre, Mapping) or not isinstance(post, Mapping):
        raise EvidenceError(f"{node_id} continuous effect lacks pre/post physical state")
    for label, state in (("pre", pre), ("post", post)):
        if (state.get("cgroup_frozen") != "0" or state.get("cgroup_events_frozen") != 0 or
                not isinstance(state.get("owner_map_sha256"), str) or
                not re.fullmatch(r"[0-9a-f]{64}", state["owner_map_sha256"]) or
                not isinstance(state.get("target_map_sha256"), str) or
                not re.fullmatch(r"[0-9a-f]{64}", state["target_map_sha256"])):
            raise EvidenceError(f"{node_id} {label}-request effect state is frozen or missing pins")
    if (pre["owner_map_sha256"] != post["owner_map_sha256"] or
            pre["target_map_sha256"] != post["target_map_sha256"] or
            pre.get("target_pid") != post.get("target_pid") or
            pre.get("start_ticks") != post.get("start_ticks") or
            pre.get("cgroup_id") != post.get("cgroup_id")):
        raise EvidenceError(f"{node_id} physical maps or target incarnation changed across request")
    if expected_target_pid is not None and pre.get("target_pid") != expected_target_pid:
        raise EvidenceError(f"{node_id} continuous effect target PID mismatch")
    if expected_start_ticks is not None and pre.get("start_ticks") != expected_start_ticks:
        raise EvidenceError(f"{node_id} continuous effect target start_ticks mismatch")
    return {
        "node_id": node_id,
        "interval_ns": end_ns - begin_ns,
        "frozen_transitions": 0,
        "target_pid": pre.get("target_pid"),
        "owner_map_sha256": pre["owner_map_sha256"],
        "target_map_sha256": pre["target_map_sha256"],
    }


def _extract_o5_target_keys(raw: bytes) -> tuple[str, str, int, str, str]:
    _, payload, _, _ = pep_contract._parse_capability_envelope(raw)
    fields = pep_contract._validate_o5_payload(payload)
    anchor = pep_contract._read_proto_message(bytes(fields[5][0]), {1: 2, 2: 2, 3: 0, 4: 0, 5: 0})
    boot_id = bytes(anchor[1][0]).decode("ascii", "strict")
    cgroup_id = int(bytes(anchor[2][0]).decode("ascii", "strict"))
    birth_nsec = int(anchor[3][0])
    host_pid = int(anchor[4][0])
    mnt_ns_id = int(anchor[5][0])
    target_resource = bytes(fields[15 + 1][0]).decode("utf-8", "strict") if 16 in fields else ""
    seq = int(fields[12][0])
    nonce = bytes(fields[13][0]).decode("ascii", "strict")
    target_key = compute_target_replay_key(boot_id, cgroup_id, birth_nsec, host_pid, mnt_ns_id)
    fence_key = compute_conflict_domain_key(boot_id, cgroup_id, target_resource)
    return target_key, fence_key, seq, nonce, bytes(fields[1][0]).decode("ascii", "strict")


def _extract_o5_target_scope(raw: bytes) -> tuple[int, int]:
    _, payload, _, _ = pep_contract._parse_capability_envelope(raw)
    fields = pep_contract._validate_o5_payload(payload)
    anchor = pep_contract._read_proto_message(bytes(fields[5][0]), {1: 2, 2: 2, 3: 0, 4: 0, 5: 0})
    return int(bytes(anchor[2][0]).decode("ascii", "strict")), int(anchor[4][0])


def _confined_subdir(root: Path, rel: Any) -> Path:
    if (not isinstance(rel, str) or not rel or rel.startswith("/") or "\\" in rel or
            any(part in ("", ".", "..") for part in rel.split("/"))):
        raise EvidenceError("native capture path must use safe bundle-relative components")
    fd = _open_confined_dir(root)
    dir_flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        root_info = os.fstat(fd)
        for component in rel.split("/"):
            next_fd = os.open(component, dir_flags, dir_fd=fd)
            info = os.fstat(next_fd)
            if not stat.S_ISDIR(info.st_mode) or info.st_dev != root_info.st_dev:
                os.close(next_fd)
                raise EvidenceError("native capture directory is aliased or cross-device")
            os.close(fd)
            fd = next_fd
    except EvidenceError:
        raise
    except OSError as exc:
        raise EvidenceError(f"native capture directory missing or symlinked: {rel}") from exc
    finally:
        os.close(fd)
    return root / rel


def verify_native_capture_bundle(bundle_dir: str | Path, expected_trust_map_sha256: str) -> dict[str, Any]:
    """Verify a complete 10-node bundle using all 5 independent native capture adapters.

    Returns HOST_NATIVE_CAPTURE_ADAPTERS_VERIFIED (never self-declares acceptance).
    """
    base = verify_bundle(bundle_dir, expected_trust_map_sha256)
    root = Path(bundle_dir).resolve(strict=True)
    trust = _expected_map(_read_confined(root, "trust-map.json"), expected_trust_map_sha256)
    bundle = _json(_read_confined(root, "capture-bundle.json"), "capture bundle")
    native_nodes: dict[str, Any] = {}
    for node in NODES:
        pin = trust["nodes"][node]
        packet = bundle["nodes"][node]
        artifacts = {STAGES[entry["sequence"] - 1]: _read_confined(root, entry["path"]) for entry in packet["witnesses"]}
        native_dirs = packet.get("native_adapters")
        if not isinstance(native_dirs, Mapping):
            raise EvidenceError(f"{node} lacks independent native_adapters paths")

        # 1. Receiver custody
        custody_dir = _confined_subdir(root, native_dirs.get("custody_dir"))
        assess_log_rel = native_dirs.get("assess_log")
        if not isinstance(assess_log_rel, str):
            raise EvidenceError(f"{node} lacks assess_log path")
        # Validate assess_log without symlinks via _read_confined_large; pass parent/name after verifying.
        _read_confined_large(root, assess_log_rel, 4 * 1024 * 1024)
        assess_log = root / assess_log_rel
        custody_cap = capture_receiver_custody(custody_dir, assess_log, node, pin["boot_id"])
        custody_res = verify_receiver_custody(custody_cap, artifacts["observation"], pin)

        # 2. AUTH issuer-state deltas
        auth_before = capture_auth_issuer_state(_confined_subdir(root, native_dirs.get("auth_state_before")), node)
        auth_after_wrong = capture_auth_issuer_state(_confined_subdir(root, native_dirs.get("auth_state_after_wrong")), node)
        auth_after_pos = capture_auth_issuer_state(_confined_subdir(root, native_dirs.get("auth_state_after_positive")), node)
        target_key, fence_key, pos_seq, pos_nonce, _ = _extract_o5_target_keys(artifacts["positive_o5"])
        _, _, wrong_seq, wrong_nonce, _ = _extract_o5_target_keys(artifacts["wrong_o5"])
        auth_issuance = _json_artifact(artifacts["auth_issuance"], "AUTH issuance")
        proposal_id = auth_issuance.get("proposal_id")
        if not isinstance(proposal_id, str) or not proposal_id:
            raise EvidenceError(f"{node} auth_issuance lacks proposal_id for spent-approval verification")
        wrong_auth_delta = verify_auth_issuer_delta(auth_before, auth_after_wrong, node_id=node, expected_issuance_count=0)
        pos_auth_delta = verify_auth_issuer_delta(
            auth_after_wrong, auth_after_pos, node_id=node,
            expected_target_key_hex=target_key, expected_fence_key_hex=fence_key,
            expected_proposal_id=proposal_id, expected_issuance_count=1,
        )

        # 3. PEP durable replay provenance (before / after wrong / after positive)
        pep_before_dir = _confined_subdir(root, native_dirs.get("pep_state_before"))
        pep_wrong_dir = _confined_subdir(root, native_dirs.get("pep_state_after_wrong"))
        pep_pos_dir = _confined_subdir(root, native_dirs.get("pep_state_after_positive"))
        rep_before = capture_pep_replay_state(pep_before_dir, node)
        rep_after_wrong = capture_pep_replay_state(pep_wrong_dir, node)
        rep_after_pos = capture_pep_replay_state(pep_pos_dir, node)
        verify_pep_replay_provenance(
            rep_before, rep_after_wrong, node_id=node, target_key_hex=target_key,
            seq=wrong_seq, nonce_uuid=wrong_nonce, expect_committed=False,
        )
        verify_pep_replay_provenance(
            rep_after_wrong, rep_after_pos, node_id=node, target_key_hex=target_key,
            seq=pos_seq, nonce_uuid=pos_nonce, expect_committed=False,
        )

        # 4. Sealed audit WAL & anchor head continuity
        wal_before = capture_pep_audit_wal(pep_before_dir, node, pin["pep_id"])
        wal_after_wrong = capture_pep_audit_wal(pep_wrong_dir, node, pin["pep_id"])
        wal_after_pos = capture_pep_audit_wal(pep_pos_dir, node, pin["pep_id"])
        verify_audit_wal_continuity(
            wal_before, wal_after_wrong, node_id=node, pep_id=pin["pep_id"],
            expected_appended_records=[artifacts["wrong_audit"]],
        )
        wal_res = verify_audit_wal_continuity(
            wal_after_wrong, wal_after_pos, node_id=node, pep_id=pin["pep_id"],
            expected_appended_records=[artifacts["positive_audit"]],
        )

        # 5. Continuous physical-effect readbacks (both negative & positive)
        o5_cgroup_id, o5_target_pid = _extract_o5_target_scope(artifacts["positive_o5"])
        wrong_eff_rel = native_dirs.get("wrong_continuous_effect")
        pos_eff_rel = native_dirs.get("positive_continuous_effect")
        if not isinstance(wrong_eff_rel, str) or not isinstance(pos_eff_rel, str):
            raise EvidenceError(f"{node} lacks continuous effect readback paths")
        wrong_eff = verify_continuous_effect(
            _read_confined(root, wrong_eff_rel), node,
            expected_cgroup_id=o5_cgroup_id, expected_target_pid=o5_target_pid,
        )
        pos_eff = verify_continuous_effect(
            _read_confined(root, pos_eff_rel), node,
            expected_cgroup_id=o5_cgroup_id, expected_target_pid=o5_target_pid,
        )
        _, wrong_owner_pin, wrong_target_pin = _effect_snapshot(artifacts["wrong_effect_before"], node)
        _, pos_owner_pin, pos_target_pin = _effect_snapshot(artifacts["positive_effect_before"], node)
        if ((wrong_eff["owner_map_sha256"], wrong_eff["target_map_sha256"]) != (wrong_owner_pin, wrong_target_pin) or
                (pos_eff["owner_map_sha256"], pos_eff["target_map_sha256"]) != (pos_owner_pin, pos_target_pin)):
            raise EvidenceError(f"{node} continuous effect map pins disagree with stage effect readback")
        native_nodes[node] = {
            **base["nodes"][node],
            "custody": custody_res,
            "wrong_auth_delta": wrong_auth_delta,
            "positive_auth_delta": pos_auth_delta,
            "wal_continuity": wal_res,
            "wrong_continuous_effect": wrong_eff,
            "positive_continuous_effect": pos_eff,
        }
    return {
        **base,
        "schema": "kargus.d08.test-d2-032.native-adapter-verification-result.v1",
        "status": "HOST_NATIVE_CAPTURE_ADAPTERS_VERIFIED",
        "acceptance": "NOT_RUN",
        "native_comparability": "ADAPTER_READY_AWAITING_AUTHORIZED_VM_RUN",
        "nodes": native_nodes,
        "limitations": [
            "All 5 native capture adapters (AUTH issuer delta, receiver custody, PEP replay WAL/snapshot, sealed audit WAL/head, continuous tracefs effect) passed verification on the supplied bundle.",
            "Live Linux guest execution remains separately gated by owner VM authorization.",
        ],
    }
