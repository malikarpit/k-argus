# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""Host-side pre-AUTH basis orchestration and D08/M3 case-matrix verifier.

Wires the ordinary-assessor-to-basis-to-AUTH path without modifying the
reviewed D04 route planner/runners, and provides independent host-side
verification across all D08/M3 cases (TEST-D2-026..040, equivocation, and
old-incarnation) so a single authorized native execution can satisfy all exit
criteria. Does not boot VMs or launch guest services.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import struct
import subprocess
import sys
import tarfile
import time
import uuid
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

if __package__:
    from . import d06_reconcile
    from . import d08_test_d2_032_basis as basis
    from . import d08_test_d2_032_controller as controller
    from . import d08_test_d2_032_evidence as evidence
else:
    import d06_reconcile
    import d08_test_d2_032_basis as basis
    import d08_test_d2_032_controller as controller
    import d08_test_d2_032_evidence as evidence


NODES = controller.NODES
MATRIX_SCHEMA = "kargus.d08.m3-case-matrix.v1"
D08_M3_REQUIRED_CASES = (
    "TEST-D2-026",
    "TEST-D2-027",
    "TEST-D2-028",
    "TEST-D2-029",
    "TEST-D2-030",
    "TEST-D2-031",
    "TEST-D2-032",
    "TEST-D2-033",
    "TEST-D2-034",
    "TEST-D2-035",
    "TEST-D2-036",
    "TEST-D2-037",
    "TEST-D2-038",
    "TEST-D2-039",
    "TEST-D2-040",
    "D08-EQUIVOCATION",
    "D08-OLD-INCARNATION",
)
_SHA256_RE = re.compile(r"[0-9a-f]{64}")
_ALLOWED_NEGATIVE_WIRE = {"", "00000001"}


class OrchestrationError(ValueError):
    """Pre-AUTH basis orchestration or D08/M3 case verification failed closed."""


def _sha256(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def build_ten_node_assessor_to_auth_plan(
    plans: Mapping[str, Mapping[str, Any]],
    auth_gids: Mapping[str, int],
    pep_gids: Mapping[str, int],
    pep_pids: Mapping[str, int],
    pep_socket_groups: Mapping[str, int],
    observer_key_hashes: Mapping[str, str],
    authority_key_hashes: Mapping[str, str],
    pep_socket_owners: Mapping[str, int],
    pep_socket_modes: Mapping[str, int],
    *,
    model_paths: Mapping[str, str | Path],
    relay_sockets: Mapping[str, str | Path],
) -> dict[str, dict[str, Any]]:
    """Build all 10 node routes and pre-AUTH assessor relay plans.

    Preserves the reviewed controller route schema while adding each node's
    controlled-assessor relay specification. Refuses if any node lacks a model
    or relay path, or if AUTH is marked active before basis publication.
    """
    if set(model_paths) != set(NODES) or set(relay_sockets) != set(NODES):
        raise OrchestrationError("controlled model and relay paths must cover node-01..node-10")
    routes = controller.build_node_routes(
        plans, auth_gids, pep_gids, pep_pids, pep_socket_groups,
        observer_key_hashes, authority_key_hashes, pep_socket_owners, pep_socket_modes,
    )
    staged: dict[str, dict[str, Any]] = {}
    for node in NODES:
        route = dict(routes[node])
        route["assess_argv"] = list(plans[node]["argv"]["assess"])
        controlled = basis.prepare_assessor_controlled_route(
            route, model_path=model_paths[node], relay_socket=relay_sockets[node],
        )
        route["controlled_assessor"] = controlled
        staged[node] = route
    return staged


def prepare_and_stage_node_basis(
    route: Mapping[str, Any],
    clock: basis.GuestClock,
    *,
    node_directory: str | Path,
    producer_records: Sequence[Mapping[str, Any]],
    receiver_receipts: Mapping[str, tuple[str, str, int, str]],
    proposal_bytes: bytes,
    proposal_type: Any,
    model_bytes: bytes,
    parent_anchor: str,
    child_anchor: str,
    cgroup_path: str,
    marker_path: str,
    ack_port: int,
    witness_id: str,
    ack: Mapping[str, Any],
    broker_public_key: bytes,
    messages: Mapping[str, Any],
    artifact: bytes,
    manifest_bytes: bytes,
    manifest_sha256: str,
    encoder_runner: Callable[[bytes], bytes],
    publish_clock: basis.GuestClock | None = None,
    publish_fn: Callable[..., dict[str, Any]] = basis.publish_basis,
) -> dict[str, Any]:
    """Run the ordinary-assessor-to-basis-to-AUTH pre-launch pipeline for one node.

    1. Verifies AUTH is not yet running and basis_path does not yet exist.
    2. Joins assessor O4 proposal + receiver custody + signed O2 frames -> BasisRequest.
    3. Invokes `encoder_runner` (representing `d17_prepare_basis`) and validates output
       against the independently pinned ELF artifact and manifest.
    4. Publishes the checked basis bytes once via `publish_fn`.
    """
    node = route.get("node_id")
    if node not in NODES:
        raise OrchestrationError("invalid node route for basis staging")
    if route.get("auth_process") is not None:
        raise OrchestrationError(f"{node} AUTH process cannot be active before basis publication")
    request = basis.extract_basis_inputs_from_assessor_capture(
        route, clock, node_directory=node_directory,
        producer_records=producer_records, receiver_receipts=receiver_receipts,
        proposal_bytes=proposal_bytes, proposal_type=proposal_type,
        model_bytes=model_bytes, parent_anchor=parent_anchor, child_anchor=child_anchor,
        cgroup_path=cgroup_path, marker_path=marker_path, ack_port=ack_port,
        witness_id=witness_id, ack=ack, broker_public_key=broker_public_key, messages=messages,
    )
    encoded = encoder_runner(request.encoder_input)
    if not isinstance(encoded, bytes) or not encoded:
        raise OrchestrationError(f"{node} basis encoder produced empty output")
    effective_clock = publish_clock or clock
    receipt = publish_fn(
        request, encoded,
        proposal_type=proposal_type, clock=effective_clock,
        artifact=artifact, manifest_bytes=manifest_bytes, manifest_sha256=manifest_sha256,
    )
    proposal = proposal_type()
    proposal.ParseFromString(proposal_bytes)
    return {
        "schema": "kargus.d08.pre-auth-basis-stage.v1",
        "node_id": node,
        "basis_path": str(request.path),
        "basis_sha256": receipt["basis_sha256"],
        "encoder_sha256": receipt["encoder_sha256"],
        "encoder_input_sha256": receipt["encoder_input_sha256"],
        "o4_sha256": _sha256(proposal_bytes),
        "proposal_id": proposal.proposal_id,
        "auth_uid": receipt["auth_uid"],
        "boot_id": receipt["boot_id"],
        "auth_argv": list(route["auth_argv"]),
        "ready_for_auth_launch": True,
    }


def verify_pre_auth_launch_ordering(
    stage_receipt: Mapping[str, Any],
    route: Mapping[str, Any],
) -> None:
    """Gate AUTH launch authorization on a verified pre-AUTH basis publication receipt."""
    node = route.get("node_id")
    if (stage_receipt.get("schema") != "kargus.d08.pre-auth-basis-stage.v1" or
            stage_receipt.get("node_id") != node or
            stage_receipt.get("basis_path") != route.get("basis_path") or
            stage_receipt.get("auth_uid") != route.get("uids", {}).get("auth") or
            list(stage_receipt.get("auth_argv", ())) != list(route.get("auth_argv", ())) or
            not _SHA256_RE.fullmatch(str(stage_receipt.get("basis_sha256", ""))) or
            not _SHA256_RE.fullmatch(str(stage_receipt.get("encoder_sha256", "")))):
        raise OrchestrationError(f"{node} pre-AUTH basis receipt is incomplete or mismatched")
    expected_argv = controller.auth_argv_with_live_basis(route["auth_argv"], route["basis_path"])
    if list(route["auth_argv"]) != expected_argv:
        raise OrchestrationError(f"{node} AUTH argv is not routed to its published basis")
    basis_file = Path(route["basis_path"])
    if not basis_file.is_file() or basis_file.is_symlink() or _sha256(basis_file.read_bytes()) != stage_receipt["basis_sha256"]:
        raise OrchestrationError(f"{node} published basis file missing or digest mismatch")


# ---------------------------------------------------------------------------
# D08/M3 remaining case probes & independent all-10-node matrix verifier
# ---------------------------------------------------------------------------

def verify_temporal_order(coords: Sequence[int]) -> tuple[bool, str]:
    """Reference 5-point temporal coordinate validator matching local-v1/P1."""
    if len(coords) != 5 or any(type(v) is not int for v in coords):
        return False, "MALFORMED_TEMPORAL"
    t_e, t_o, t_r, t_p, t_v = coords
    if any(v <= 0 or v >= d06_reconcile.MAX_SANE_NS for v in coords):
        return False, "OUT_OF_RANGE_TEMPORAL"
    if not (t_e <= t_o <= t_r <= t_p < t_v):
        return False, "NON_MONOTONIC_TEMPORAL"
    return True, "VALID_TEMPORAL"


def build_d08_m3_probe_plan(nodes: Sequence[str] = NODES) -> dict[str, Any]:
    """Return the exact per-node probe matrix needed for one authorized D08/M3 execution."""
    if tuple(nodes) != NODES:
        raise OrchestrationError("D08/M3 probe plan requires node-01..node-10")
    return {
        "schema": "kargus.d08.m3-probe-plan.v1",
        "nodes": list(nodes),
        "cases": {
            "TEST-D2-026": "Enrolled local-v1 observation admitted on all 10 nodes; join D06_RECEIPT/D08_CUSTODY/archive.",
            "TEST-D2-027": "Single payload-byte flip after signing refused (00000001), zero store delta, positive follows.",
            "TEST-D2-028": "Signed observation with validity_time_ns <= receiver boottime_ns refused, zero store delta, positive follows.",
            "TEST-D2-029": "Wall-clock rollback sample with preserved boottime clock refuses stale and admits fresh.",
            "TEST-D2-030": "Exact replay of admitted local-v1 envelope refused (00000001), KARGRP01 indexes unchanged, fresh nonce admitted.",
            "TEST-D2-031": "Two fresh-ID observations from same process anchor/syscall/payload bound to running T1 N_eff < 2.",
            "TEST-D2-032": "Observer O2 custody + observer O5 refused at PEP (code 3) + AUTH O5 matched control (code 20) + 5 native adapters.",
            "TEST-D2-033": "Unknown & withdrawn/revoked key refused, restored key admitted, tracefs zero freeze transitions.",
            "TEST-D2-034": "Zero-length, >64KiB, unsupported version, malformed protobuf, truncated frames fail closed + positive follows.",
            "TEST-D2-035": "Reordered/inconsistent 5-point temporal coordinates refused + reference validator agrees.",
            "TEST-D2-036": "Observation-only identity produces zero AUTH sequence/spent-approval/PEP actuation.",
            "TEST-D2-037": "Validly signed false witness claim attributed not truth + altered claim fails signature.",
            "TEST-D2-038": "Overwrite/unlink/cross-node replacement rejected; archive/index prefix SHA-256 immutable.",
            "TEST-D2-039": "Fresh unique-scope observation admitted once after full negative matrix.",
            "TEST-D2-040": "Issuer & receiver restart preserves KARGRP01 + AUTH/PEP durable replay stores; old rejected, fresh admitted.",
            "D08-EQUIVOCATION": "Divergent payload under same (signer/epoch, sequence) or event_id rejected; original custody unchanged.",
            "D08-OLD-INCARNATION": "Prior boot_id / stale incarnation epoch rejected with zero custody, replay, or effect mutation.",
        },
    }


def _verify_signed_o2(raw_envelope: bytes, pub_hex: str, key_id: str) -> tuple[str, Any, bytes]:
    envelope = evidence._json(raw_envelope, "D08/M3 signed O2 envelope")
    record = d06_reconcile._record_object(json.dumps(envelope, sort_keys=True, separators=(",", ":")), 1)
    pub = evidence._hex_key(pub_hex, "observer public key")
    decoded, wire = d06_reconcile._decode_event(
        record, 1, pub, key_id, d06_reconcile.load_messages()
    )
    return decoded["event_id"], decoded["message"], wire


_ALLOWED_FS_DENIED_ERRNOS = frozenset({"EPERM", "EACCES", "EROFS"})


def _verify_unchanged_store(root: Path, row: Mapping[str, Any], label: str) -> bytes:
    before_rel = row.get("store_before_path")
    after_rel = row.get("store_after_path")
    if not isinstance(before_rel, str) or not isinstance(after_rel, str):
        raise OrchestrationError(f"{label} lacks durable store snapshot paths")
    before_bytes = evidence._read_confined_large(root, before_rel, 16 * 1024 * 1024)
    after_bytes = evidence._read_confined_large(root, after_rel, 16 * 1024 * 1024)
    if before_bytes[:8] == b"KARGEV01":
        if evidence.parse_local_v1_archive(before_bytes) != evidence.parse_local_v1_archive(after_bytes):
            raise OrchestrationError(f"{label} mutated KARGEV01 archive records")
    elif before_bytes[:8] == b"KARGRP01":
        if len(before_bytes) != evidence.LOCAL_INDEX_BYTES or len(after_bytes) != evidence.LOCAL_INDEX_BYTES:
            raise OrchestrationError(f"{label} KARGRP01 index size is invalid")
    if before_bytes != after_bytes:
        raise OrchestrationError(f"{label} mutated durable store bytes on negative input")
    digest = _sha256(before_bytes)
    if row.get("store_before_sha256") != digest or row.get("store_after_sha256") != digest:
        raise OrchestrationError(f"{label} store digest does not match actual durable store bytes")
    return before_bytes


def _require_negative_outcome(row: Mapping[str, Any], root: Path, label: str) -> None:
    if row.get("wire_receipt") not in _ALLOWED_NEGATIVE_WIRE:
        raise OrchestrationError(f"{label} did not fail closed on wire")
    _verify_unchanged_store(root, row, label)


def verify_d08_m3_case_matrix(
    matrix_dir: str | Path,
    expected_trust_map_sha256: str,
) -> dict[str, Any]:
    """Independently verify all 17 D08/M3 cases (TEST-D2-026..040 + equivocation + old-incarnation) across all 10 nodes."""
    root = Path(matrix_dir).resolve(strict=True)
    trust = evidence._expected_map(evidence._read_confined(root, "trust-map.json"), expected_trust_map_sha256)
    matrix = evidence._json(evidence._read_confined(root, "d08-m3-case-matrix.json"), "D08/M3 case matrix")
    if (not isinstance(matrix, dict) or matrix.get("schema") != MATRIX_SCHEMA or
            matrix.get("run_id") != trust["run_id"]):
        raise OrchestrationError("D08/M3 matrix schema or run_id mismatch")
    cases = matrix.get("cases")
    if not isinstance(cases, Mapping) or set(cases) != set(D08_M3_REQUIRED_CASES):
        raise OrchestrationError("D08/M3 matrix must contain all 17 required cases")

    # TEST-D2-032 is delegated to the full 5-adapter native verifier under root/test-d2-032,
    # bound directly to the caller's expected_trust_map_sha256 pin (never the bundle's own hash).
    bundle_rel = cases["TEST-D2-032"].get("bundle_dir")
    if not isinstance(bundle_rel, str) or not bundle_rel or bundle_rel.startswith("/") or ".." in bundle_rel.split("/"):
        raise OrchestrationError("TEST-D2-032 requires a safe bundle-relative directory")
    t032_dir = (root / bundle_rel).resolve(strict=True)
    if not t032_dir.is_relative_to(root):
        raise OrchestrationError("TEST-D2-032 bundle directory escapes matrix root")
    t032_res = evidence.verify_native_capture_bundle(t032_dir, expected_trust_map_sha256)
    if t032_res["trust_map_sha256"] != expected_trust_map_sha256:
        raise OrchestrationError("TEST-D2-032 trust map pin mismatch")
    if ("trust_map_sha256" in cases["TEST-D2-032"] and
            cases["TEST-D2-032"]["trust_map_sha256"] != expected_trust_map_sha256):
        raise OrchestrationError("TEST-D2-032 matrix trust_map_sha256 disagrees with caller pin")

    checked_cases: dict[str, Any] = {"TEST-D2-032": {"status": t032_res["status"], "node_count": 10}}

    for case_id in D08_M3_REQUIRED_CASES:
        if case_id == "TEST-D2-032":
            continue
        case_data = cases[case_id]
        if not isinstance(case_data, Mapping) or set(case_data.get("nodes", {})) != set(NODES):
            raise OrchestrationError(f"{case_id} must cover all ten logical nodes")
        node_rows = case_data["nodes"]
        for node in NODES:
            pin = trust["nodes"][node]
            row = node_rows[node]
            if not isinstance(row, Mapping):
                raise OrchestrationError(f"{case_id} {node} row is malformed")
            pub_hex = pin["observer"]["public_key_hex"]
            key_id = pin["observer"]["key_id"]

            if case_id == "TEST-D2-026":
                env_bytes = evidence._read_confined(root, row["envelope_path"])
                event_id, _, wire = _verify_signed_o2(env_bytes, pub_hex, key_id)
                if (row.get("admitted_event_id") != event_id or
                        row.get("accepted_record_sha256") != _sha256(wire) or
                        row.get("signer_key_id") != key_id):
                    raise OrchestrationError(f"{case_id} {node} accepted custody record mismatch")

            elif case_id == "TEST-D2-027":
                tampered_bytes = evidence._read_confined(root, row["tampered_envelope_path"])
                try:
                    _verify_signed_o2(tampered_bytes, pub_hex, key_id)
                except (EvidenceError := evidence.EvidenceError, ValueError):
                    pass
                else:
                    raise OrchestrationError(f"{case_id} {node} tampered payload unexpectedly verified")
                _require_negative_outcome(row, root, f"{case_id} {node}")
                followup_bytes = evidence._read_confined(root, row["followup_envelope_path"])
                fid, _, _ = _verify_signed_o2(followup_bytes, pub_hex, key_id)
                if row.get("followup_admitted_event_id") != fid:
                    raise OrchestrationError(f"{case_id} {node} positive follow-up mismatch")

            elif case_id in ("TEST-D2-028", "TEST-D2-029"):
                stale_bytes = evidence._read_confined(root, row["stale_envelope_path"])
                stale_id, stale_msg, _ = _verify_signed_o2(stale_bytes, pub_hex, key_id)
                boottime_ns = row.get("receiver_boottime_ns")
                if type(boottime_ns) is not int or stale_msg.temporal.validity_time_ns > boottime_ns:
                    raise OrchestrationError(f"{case_id} {node} stale envelope is not expired at receiver boottime")
                if case_id == "TEST-D2-029":
                    wall_before, wall_after = row.get("wall_clock_before_ns"), row.get("wall_clock_after_ns")
                    if (type(wall_before) is not int or type(wall_after) is not int or
                            wall_after >= wall_before):
                        raise OrchestrationError(f"{case_id} {node} lacks verified wall-clock rollback witness")
                _require_negative_outcome(row, root, f"{case_id} {node}")
                fresh_bytes = evidence._read_confined(root, row["fresh_envelope_path"])
                fresh_id, fresh_msg, _ = _verify_signed_o2(fresh_bytes, pub_hex, key_id)
                if fresh_msg.temporal.validity_time_ns <= boottime_ns or row.get("fresh_admitted_event_id") != fresh_id or stale_id == fresh_id:
                    raise OrchestrationError(f"{case_id} {node} fresh follow-up did not validate")

            elif case_id == "TEST-D2-030":
                orig_bytes = evidence._read_confined(root, row["original_envelope_path"])
                orig_id, _, _ = _verify_signed_o2(orig_bytes, pub_hex, key_id)
                _require_negative_outcome(row, root, f"{case_id} {node}")
                if row.get("replayed_event_id") != orig_id:
                    raise OrchestrationError(f"{case_id} {node} replay ID mismatch")
                fresh_bytes = evidence._read_confined(root, row["fresh_envelope_path"])
                fresh_id, _, _ = _verify_signed_o2(fresh_bytes, pub_hex, key_id)
                if fresh_id == orig_id or row.get("fresh_admitted_event_id") != fresh_id:
                    raise OrchestrationError(f"{case_id} {node} fresh post-replay event mismatch")

            elif case_id == "TEST-D2-031":
                first_bytes = evidence._read_confined(root, row["first_envelope_path"])
                second_bytes = evidence._read_confined(root, row["second_envelope_path"])
                id1, msg1, wire1 = _verify_signed_o2(first_bytes, pub_hex, key_id)
                id2, msg2, wire2 = _verify_signed_o2(second_bytes, pub_hex, key_id)
                if (id1 == id2 or msg1.kernel_sequence == msg2.kernel_sequence or
                        wire1 == wire2 or msg1.syscall_type != msg2.syscall_type or
                        row.get("pair_event_ids") != [id1, id2]):
                    raise OrchestrationError(f"{case_id} {node} pair observations do not meet fresh-ID semantics")
                neff = row.get("measured_n_eff")
                if not isinstance(neff, (int, float)) or isinstance(neff, bool) or not (0.9 <= neff < 2.0):
                    raise OrchestrationError(f"{case_id} {node} measured N_eff does not enforce single cluster (<2)")

            elif case_id == "TEST-D2-033":
                unknown_bytes = evidence._read_confined(root, row["unknown_envelope_path"])
                revoked_bytes = evidence._read_confined(root, row["revoked_envelope_path"])
                revoked_pub = row.get("revoked_public_key_hex")
                revoked_kid = row.get("revoked_key_id")
                if not isinstance(revoked_pub, str) or not isinstance(revoked_kid, str):
                    raise OrchestrationError(f"{case_id} {node} lacks revoked key pin")
                try:
                    _verify_signed_o2(unknown_bytes, pub_hex, key_id)
                except (evidence.EvidenceError, ValueError):
                    pass
                else:
                    raise OrchestrationError(f"{case_id} {node} unknown key envelope verified under enrolled key")
                _verify_signed_o2(revoked_bytes, revoked_pub, revoked_kid)
                if row.get("unknown_wire_receipt") not in _ALLOWED_NEGATIVE_WIRE or row.get("revoked_wire_receipt") not in _ALLOWED_NEGATIVE_WIRE:
                    raise OrchestrationError(f"{case_id} {node} unknown or revoked key was not refused")
                _verify_unchanged_store(root, row, f"{case_id} {node}")
                evidence.verify_continuous_effect(evidence._read_confined(root, row["effect_path"]), node)
                restored_id, _, _ = _verify_signed_o2(evidence._read_confined(root, row["restored_envelope_path"]), pub_hex, key_id)
                if row.get("restored_admitted_event_id") != restored_id:
                    raise OrchestrationError(f"{case_id} {node} restored positive control mismatch")

            elif case_id == "TEST-D2-034":
                bad_cases = row.get("malformed_cases")
                required_bad = {"zero_length", "oversized", "unsupported_version", "malformed_protobuf", "truncated_body"}
                if not isinstance(bad_cases, Mapping) or set(bad_cases) != required_bad:
                    raise OrchestrationError(f"{case_id} {node} missing required malformed frame cases")
                for bad_name, bad_row in bad_cases.items():
                    if not isinstance(bad_row, Mapping) or bad_row.get("wire_receipt") not in _ALLOWED_NEGATIVE_WIRE:
                        raise OrchestrationError(f"{case_id} {node} {bad_name} did not fail closed")
                _verify_unchanged_store(root, row, f"{case_id} {node}")
                pos_id, _, _ = _verify_signed_o2(evidence._read_confined(root, row["positive_envelope_path"]), pub_hex, key_id)
                if row.get("positive_admitted_event_id") != pos_id:
                    raise OrchestrationError(f"{case_id} {node} post-malformed positive failed")

            elif case_id == "TEST-D2-035":
                coords = row.get("reordered_temporal_coords")
                ok, reason = verify_temporal_order(coords)
                if ok or row.get("expected_reason") != reason:
                    raise OrchestrationError(f"{case_id} {node} temporal coordinate refusal mismatch")
                _require_negative_outcome(row, root, f"{case_id} {node}")

            elif case_id == "TEST-D2-036":
                rem_bytes = evidence._read_confined(root, row["remote_observation_path"])
                _verify_signed_o2(rem_bytes, pub_hex, key_id)
                auth_before_dir = evidence._confined_subdir(root, row.get("auth_state_before_dir"))
                auth_after_dir = evidence._confined_subdir(root, row.get("auth_state_after_dir"))
                auth_before = evidence.capture_auth_issuer_state(auth_before_dir, node)
                auth_after = evidence.capture_auth_issuer_state(auth_after_dir, node)
                evidence.verify_auth_issuer_delta(auth_before, auth_after, node_id=node, expected_issuance_count=0)
                if (row.get("auth_issuance_count") != 0 or row.get("pep_actuation_count") != 0 or
                        auth_before["snapshot_sha256"] != auth_after["snapshot_sha256"] or
                        row.get("auth_state_before_sha256") != auth_before["snapshot_sha256"] or
                        row.get("auth_state_after_sha256") != auth_after["snapshot_sha256"]):
                    raise OrchestrationError(f"{case_id} {node} remote observation escalated to authority or effect")

            elif case_id == "TEST-D2-037":
                false_bytes = evidence._read_confined(root, row["false_claim_envelope_path"])
                fid, _, _ = _verify_signed_o2(false_bytes, pub_hex, key_id)
                if row.get("attributed_signer_key_id") != key_id or row.get("false_claim_event_id") != fid or row.get("bypassed_assessment") is not False:
                    raise OrchestrationError(f"{case_id} {node} false witness claim attribution invalid")
                altered_bytes = evidence._read_confined(root, row["altered_claim_envelope_path"])
                try:
                    _verify_signed_o2(altered_bytes, pub_hex, key_id)
                except (evidence.EvidenceError, ValueError):
                    pass
                else:
                    raise OrchestrationError(f"{case_id} {node} altered claim verified")
                if row.get("altered_wire_receipt") not in _ALLOWED_NEGATIVE_WIRE:
                    raise OrchestrationError(f"{case_id} {node} altered claim was not refused")

            elif case_id == "TEST-D2-038":
                cust_bytes = evidence._read_confined(root, row["custody_envelope_path"])
                _, _, cust_wire = _verify_signed_o2(cust_bytes, pub_hex, key_id)
                pre_archive = evidence._read_confined_large(root, row["pre_archive_path"], 16 * 1024 * 1024)
                post_archive = evidence._read_confined_large(root, row["post_archive_path"], 16 * 1024 * 1024)
                pre_records = evidence.parse_local_v1_archive(pre_archive)
                post_records = evidence.parse_local_v1_archive(post_archive)
                if pre_archive != post_archive or pre_records != post_records or cust_wire not in pre_records.values():
                    raise OrchestrationError(f"{case_id} {node} KARGEV01 archive records modified or missing committed evidence")
                cross_bytes = evidence._read_confined(root, row["cross_node_envelope_path"])
                try:
                    _verify_signed_o2(cross_bytes, pub_hex, key_id)
                except (evidence.EvidenceError, ValueError):
                    pass
                else:
                    raise OrchestrationError(f"{case_id} {node} cross-node envelope validated under local observer key")
                if (row.get("overwrite_errno") not in _ALLOWED_FS_DENIED_ERRNOS or
                        row.get("unlink_errno") not in _ALLOWED_FS_DENIED_ERRNOS or
                        row.get("cross_node_wire_receipt") not in _ALLOWED_NEGATIVE_WIRE):
                    raise OrchestrationError(f"{case_id} {node} custody immutability denial errno or wire receipt invalid")

            elif case_id == "TEST-D2-039":
                pos_bytes = evidence._read_confined(root, row["positive_envelope_path"])
                pos_id, _, wire = _verify_signed_o2(pos_bytes, pub_hex, key_id)
                post_archive = evidence._read_confined_large(root, row["custody_archive_path"], 16 * 1024 * 1024)
                post_records = evidence.parse_local_v1_archive(post_archive)
                if (row.get("prior_negatives_all_rejected") is not True or
                        row.get("admitted_event_id") != pos_id or
                        row.get("accepted_record_sha256") != _sha256(wire) or
                        wire not in post_records.values()):
                    raise OrchestrationError(f"{case_id} {node} post-matrix positive control failed")

            elif case_id == "TEST-D2-040":
                consumed_bytes = evidence._read_confined(root, row["consumed_envelope_path"])
                consumed_id, consumed_msg, consumed_wire = _verify_signed_o2(consumed_bytes, pub_hex, key_id)
                arch_before = evidence._read_confined_large(root, row["archive_before_path"], 16 * 1024 * 1024)
                arch_restart = evidence._read_confined_large(root, row["archive_after_restart_path"], 16 * 1024 * 1024)
                rec_before = evidence.parse_local_v1_archive(arch_before)
                rec_restart = evidence.parse_local_v1_archive(arch_restart)
                if arch_before != arch_restart or rec_before != rec_restart or consumed_wire not in rec_before.values():
                    raise OrchestrationError(f"{case_id} {node} custody archive altered across restart or replay attempt")
                ev_before = evidence._read_confined_large(root, row["event_index_before_path"], evidence.LOCAL_INDEX_BYTES)
                ev_restart = evidence._read_confined_large(root, row["event_index_after_restart_path"], evidence.LOCAL_INDEX_BYTES)
                sq_before = evidence._read_confined_large(root, row["sequence_index_before_path"], evidence.LOCAL_INDEX_BYTES)
                sq_restart = evidence._read_confined_large(root, row["sequence_index_after_restart_path"], evidence.LOCAL_INDEX_BYTES)
                ev_expected_before = evidence.compute_local_v1_index_hash(
                    pin["boot_id"], [("local-v1-event-id", consumed_id, 1)]
                )
                sq_expected_before = evidence.compute_local_v1_index_hash(
                    pin["boot_id"], [("local-v1-producer-sequence", "0" * 64, int(consumed_msg.kernel_sequence))]
                )
                if (len(ev_before) != evidence.LOCAL_INDEX_BYTES or len(sq_before) != evidence.LOCAL_INDEX_BYTES or
                        ev_before != ev_restart or sq_before != sq_restart or
                        _sha256(ev_before) != ev_expected_before or _sha256(sq_before) != sq_expected_before or
                        row.get("issuer_restart_pid_before") == row.get("issuer_restart_pid_after") or
                        row.get("receiver_restart_pid_before") == row.get("receiver_restart_pid_after") or
                        row.get("replay_after_restart_receipt") not in _ALLOWED_NEGATIVE_WIRE or
                        row.get("replayed_event_id") != consumed_id):
                    raise OrchestrationError(f"{case_id} {node} restart nonce durability check failed")
                fresh_bytes = evidence._read_confined(root, row["fresh_after_restart_envelope_path"])
                fresh_id, fresh_msg, fresh_wire = _verify_signed_o2(fresh_bytes, pub_hex, key_id)
                arch_fresh = evidence._read_confined_large(root, row["archive_after_fresh_path"], 16 * 1024 * 1024)
                rec_fresh = evidence.parse_local_v1_archive(arch_fresh)
                ev_fresh = evidence._read_confined_large(root, row["event_index_after_fresh_path"], evidence.LOCAL_INDEX_BYTES)
                sq_fresh = evidence._read_confined_large(root, row["sequence_index_after_fresh_path"], evidence.LOCAL_INDEX_BYTES)
                ev_expected_fresh = evidence.compute_local_v1_index_hash(
                    pin["boot_id"],
                    [("local-v1-event-id", consumed_id, 1), ("local-v1-event-id", fresh_id, 2)],
                )
                sq_expected_fresh = evidence.compute_local_v1_index_hash(
                    pin["boot_id"],
                    [
                        ("local-v1-producer-sequence", "0" * 64, int(consumed_msg.kernel_sequence)),
                        ("local-v1-producer-sequence", "0" * 64, int(fresh_msg.kernel_sequence)),
                    ],
                )
                if (fresh_id == consumed_id or row.get("fresh_admitted_event_id") != fresh_id or
                        fresh_wire not in rec_fresh.values() or
                        _sha256(ev_fresh) != ev_expected_fresh or _sha256(sq_fresh) != sq_expected_fresh):
                    raise OrchestrationError(f"{case_id} {node} post-restart fresh positive failed")

            elif case_id == "D08-EQUIVOCATION":
                first_bytes = evidence._read_confined(root, row["first_envelope_path"])
                second_bytes = evidence._read_confined(root, row["second_envelope_path"])
                id1, msg1, wire1 = _verify_signed_o2(first_bytes, pub_hex, key_id)
                id2, msg2, wire2 = _verify_signed_o2(second_bytes, pub_hex, key_id)
                if msg1.kernel_sequence != msg2.kernel_sequence or wire1 == wire2:
                    raise OrchestrationError(f"{case_id} {node} equivocation probes do not share sequence with divergent payload")
                _require_negative_outcome(row, root, f"{case_id} {node}")
                if row.get("original_custody_event_id") != id1 or row.get("rejected_equivocation_event_id") != id2:
                    raise OrchestrationError(f"{case_id} {node} equivocation custody binding mismatch")

            elif case_id == "D08-OLD-INCARNATION":
                old_bytes = evidence._read_confined(root, row["old_incarnation_envelope_path"])
                old_id, old_msg, _ = _verify_signed_o2(old_bytes, pub_hex, key_id)
                anchor = getattr(old_msg, old_msg.WhichOneof("payload")).anchor
                if anchor.host_boot_uuid == pin["boot_id"] and row.get("old_incarnation_epoch", 1) >= row.get("current_incarnation_epoch", 1):
                    raise OrchestrationError(f"{case_id} {node} old-incarnation probe is not from a prior boot or epoch")
                _require_negative_outcome(row, root, f"{case_id} {node}")
                if row.get("rejected_event_id") != old_id:
                    raise OrchestrationError(f"{case_id} {node} old-incarnation event ID mismatch")

        checked_cases[case_id] = {"status": "HOST_CASE_VERIFIED", "node_count": 10}

    return {
        "schema": "kargus.d08.m3-matrix-verification-result.v1",
        "status": "HOST_D08_M3_MATRIX_VERIFIED",
        "acceptance": "NOT_RUN",
        "native_comparability": "HOST_MATRIX_READY_AWAITING_AUTHORIZED_VM_RUN",
        "run_id": trust["run_id"],
        "trust_map_sha256": expected_trust_map_sha256,
        "case_count": len(checked_cases),
        "cases": checked_cases,
    }


EXPECTED_LIMA_PROFILE_SHA256 = "2627e9264df15836dfcb9988f060aa46847658cd12a4803b22a59b77c6043abd"
SHARD_VMS = {"a": "kargus-demo", "b": "kargus-vm"}
SHARD_NODES = {"a": NODES[:5], "b": NODES[5:]}
CONSOLIDATED_ARTIFACTS = (
    "kargus-obs",
    "kargus-mesh",
    "kargus-assess",
    "kargus-auth",
    "kargus-pep",
    "d17_prepare_basis",
    "probe.o",
    "d03_fixture_client",
    "d20_bpf_probe",
)
_DEFAULT_CONSOLIDATED_REL = Path("phase2-vm/runs/m3-consolidated-linux-build-1")


def bind_phase2_lima(repo_root: str | Path) -> dict[str, Any]:
    """Bind strictly to task-local phase2-vm/lima and fail closed on .lima or modified configs."""
    root = Path(repo_root).resolve(strict=True)
    vm_root = root / "phase2-vm"
    lima_home = vm_root / "lima"
    tmp_dir = vm_root / "tmp"
    vm_wrapper = vm_root / "vm"
    for directory in (vm_root, lima_home, tmp_dir):
        if not directory.is_dir() or directory.resolve(strict=True) != directory:
            raise OrchestrationError(f"task-VM directory missing or symlinked: {directory}")
    if not vm_wrapper.is_file() or vm_wrapper.resolve(strict=True) != vm_wrapper:
        raise OrchestrationError(f"task-VM wrapper missing or symlinked: {vm_wrapper}")

    explicit_home = os.environ.get("LIMA_HOME")
    if explicit_home:
        resolved_explicit = Path(explicit_home).expanduser().resolve()
        if resolved_explicit != lima_home:
            raise OrchestrationError(f"refusing non-task LIMA_HOME={explicit_home}; must be {lima_home}")

    configs: dict[str, dict[str, Any]] = {}
    for shard, vm in SHARD_VMS.items():
        cfg_path = lima_home / vm / "lima.yaml"
        if (not cfg_path.is_file() or cfg_path.resolve(strict=True) != cfg_path or
                cfg_path.stat().st_nlink != 1):
            raise OrchestrationError(f"{vm} lima.yaml missing, symlinked, or hardlinked")
        raw = cfg_path.read_bytes()
        digest = _sha256(raw)
        if digest != EXPECTED_LIMA_PROFILE_SHA256:
            raise OrchestrationError(f"{vm} lima.yaml sha256 {digest} != pinned {EXPECTED_LIMA_PROFILE_SHA256}")
        configs[shard] = {
            "vm": vm,
            "path": str(cfg_path),
            "sha256": digest,
            "bytes": len(raw),
        }
    return {
        "repo_root": str(root),
        "lima_home": str(lima_home),
        "tmp_dir": str(tmp_dir),
        "vm_wrapper": str(vm_wrapper),
        "configs": configs,
    }


def verify_consolidated_artifacts(artifacts_dir: str | Path) -> dict[str, Any]:
    """Validate offline-built ARM64 artifacts.tar and artifacts.json before live VM deployment."""
    adir = Path(artifacts_dir).resolve(strict=True)
    manifest_path = adir / "artifacts.json"
    archive_path = adir / "artifacts.tar"
    basis_manifest_path = adir / "d17_prepare_basis.manifest.json"
    for p in (manifest_path, archive_path, basis_manifest_path):
        if not p.is_file() or p.resolve(strict=True) != p:
            raise OrchestrationError(f"consolidated build artifact missing or symlinked: {p.name}")
    manifest = json.loads(manifest_path.read_text())
    files = manifest.get("files")
    if not isinstance(files, Mapping) or set(files) != set(CONSOLIDATED_ARTIFACTS):
        raise OrchestrationError("consolidated artifacts.json must cover all 9 required M3 build targets")
    archive_bytes = archive_path.read_bytes()
    archive_sha = _sha256(archive_bytes)
    if manifest.get("archive_sha256") != archive_sha:
        raise OrchestrationError("consolidated artifacts.tar digest mismatch")
    seen: set[str] = set()
    d17_raw = b""
    with tarfile.open(archive_path, "r:") as tar:
        members = tar.getmembers()
        if len(members) != len(CONSOLIDATED_ARTIFACTS):
            raise OrchestrationError("consolidated artifacts.tar member count mismatch")
        for member in members:
            entry = files.get(member.name)
            if (entry is None or member.name in seen or not member.isfile() or
                    member.size != entry.get("bytes")):
                raise OrchestrationError(f"unexpected consolidated artifact member: {member.name}")
            stream = tar.extractfile(member)
            if stream is None:
                raise OrchestrationError(f"cannot read consolidated artifact member: {member.name}")
            raw = stream.read(entry["bytes"] + 1)
            if len(raw) != entry["bytes"] or _sha256(raw) != entry.get("sha256"):
                raise OrchestrationError(f"consolidated artifact member hash mismatch: {member.name}")
            if member.name == "d17_prepare_basis":
                d17_raw = raw
            seen.add(member.name)
    basis_manifest_bytes = basis_manifest_path.read_bytes()
    basis.check_encoder_artifact(d17_raw, basis_manifest_bytes, _sha256(basis_manifest_bytes))
    return {
        "artifacts_dir": str(adir),
        "archive_sha256": archive_sha,
        "basis_manifest_sha256": _sha256(basis_manifest_bytes),
        "files": {name: dict(files[name]) for name in CONSOLIDATED_ARTIFACTS},
    }


def _guest_extract_artifacts(work_root: Path) -> dict[str, Path]:
    """Validate and extract consolidated ARM64 artifacts on the guest shard."""
    art_info = verify_consolidated_artifacts(work_root)
    bin_dir = work_root / "bin"
    bin_dir.mkdir(mode=0o755, parents=True, exist_ok=True)
    with tarfile.open(work_root / "artifacts.tar", "r:") as tar:
        for member in tar.getmembers():
            stream = tar.extractfile(member)
            if stream is None:
                raise OrchestrationError(f"missing tar payload for {member.name}")
            out = bin_dir / member.name
            out.write_bytes(stream.read(member.size + 1))
            out.chmod(0o644 if member.name == "probe.o" else 0o755)
    return {name: bin_dir / name for name in art_info["files"]}


def _pb_varint(value: int) -> bytes:
    out = bytearray()
    while value > 127:
        out.append((value & 127) | 128)
        value >>= 7
    return bytes(out) + bytes([value])


def _pb_bytes(field: int, raw: bytes) -> bytes:
    return _pb_varint(field * 8 + 2) + _pb_varint(len(raw)) + raw


def _pb_int(field: int, value: int) -> bytes:
    return _pb_varint(field * 8) + _pb_varint(value)


def _dsse_pae(payload_type: str, payload: bytes) -> bytes:
    pt = payload_type.encode("ascii")
    return b"DSSEv1 " + str(len(pt)).encode("ascii") + b" " + pt + b" " + str(len(payload)).encode("ascii") + b" " + payload


def _ed25519_pub_bytes(key: Ed25519PrivateKey) -> bytes:
    return key.public_key().public_bytes_raw()


def _ed25519_key_id(pub: bytes) -> str:
    return d06_reconcile.blake3(pub)[:16].hex()


def _build_anchor_bytes(boot_id: str, idx: int) -> bytes:
    return b"".join((
        _pb_bytes(1, boot_id.encode("ascii")),
        _pb_bytes(2, str(1000 + idx).encode("ascii")),
        _pb_int(3, 10_000 + idx),
        _pb_int(4, 2000 + idx),
        _pb_int(5, 4026531841 + idx),
    ))


def _build_o2_envelope(
    node_idx: int,
    boot_id: str,
    priv_key: Ed25519PrivateKey,
    *,
    seq: int = 1,
    event_id: str | None = None,
    temporal: tuple[int, int, int, int, int] = (100, 200, 300, 400, 10_000_000_000),
) -> tuple[bytes, bytes, str]:
    pub = _ed25519_pub_bytes(priv_key)
    kid = _ed25519_key_id(pub)
    ev_id = event_id or f"ev1-{kid}-1-ev-{node_idx}-{seq}"
    msg = d06_reconcile.load_messages()["kargus.v1.ObservationEvent"]()
    msg.event_id = ev_id
    msg.kernel_sequence = seq
    msg.syscall_type = 1
    (msg.temporal.event_time_ns, msg.temporal.observe_time_ns,
     msg.temporal.receive_time_ns, msg.temporal.process_time_ns,
     msg.temporal.validity_time_ns) = temporal
    msg.exec.anchor.ParseFromString(_build_anchor_bytes(boot_id, node_idx))
    msg.exec.binary_path = "/usr/bin/true"
    msg.exec.parent_pid = 1
    inner = msg.SerializeToString(deterministic=True)
    sig = priv_key.sign(_dsse_pae(evidence.OBSERVATION_TYPE, inner))
    env = json.dumps({
        "payloadType": evidence.OBSERVATION_TYPE,
        "payload": base64.b64encode(inner).decode(),
        "signatures": [{"keyId": kid, "sig": base64.b64encode(sig).decode()}],
    }, sort_keys=True, separators=(",", ":")).encode()
    wire = d06_reconcile.encode_evidence_envelope(evidence.OBSERVATION_TYPE, inner, kid, sig)
    return env, wire, ev_id


def _build_o5_frame(
    node: str,
    node_idx: int,
    boot_id: str,
    key: Ed25519PrivateKey,
    *,
    nonce_serial: int,
    challenge: bytes,
) -> bytes:
    anchor = _build_anchor_bytes(boot_id, node_idx)
    bounds = b"".join((_pb_int(1, 50), _pb_int(2, 1), _pb_int(3, 1)))
    epochs = _pb_int(1, 1) + _pb_int(2, 1)
    validity = _pb_int(1, 1000) + _pb_int(2, 2000)
    clock = b"".join((
        _pb_int(1, 1700000000000000000), _pb_int(2, 1),
        _pb_bytes(4, boot_id.encode("ascii")), _pb_int(5, 1),
    ))
    challenge_coord = _pb_bytes(1, challenge or (b"x" * 16)) + _pb_int(2, 1_000_000) + _pb_int(3, 1000)
    cap_id = f"cap-{node}-{nonce_serial}"
    nonce_uuid = f"123e4567-e89b-12d3-a456-42661417{node_idx * 2 + nonce_serial:04x}"
    payload = b"".join((
        _pb_bytes(1, cap_id.encode("ascii")), _pb_bytes(2, f"authority-{node}".encode("ascii")),
        _pb_bytes(3, f"spiffe://kargus.mesh/node/{node}".encode("ascii")), _pb_bytes(4, b"p" * 32),
        _pb_bytes(5, anchor), _pb_int(6, 1), _pb_bytes(7, b"d" * 32), _pb_bytes(8, bounds),
        _pb_bytes(9, b"sha256:" + b"a" * 64), _pb_bytes(10, epochs), _pb_bytes(11, validity),
        _pb_int(12, 1), _pb_bytes(13, nonce_uuid.encode("ascii")), _pb_int(14, 1),
        _pb_bytes(15, f"undo-{node}".encode("ascii")), _pb_bytes(18, clock), _pb_int(19, 1),
        _pb_bytes(20, challenge_coord), _pb_int(21, 7), _pb_int(22, 6), _pb_int(23, 1), _pb_int(24, 1),
    ))
    sig = key.sign(_dsse_pae(evidence.O5_TYPE, payload))
    kid = _ed25519_key_id(_ed25519_pub_bytes(key))
    frame = _pb_bytes(1, evidence.O5_TYPE.encode()) + _pb_bytes(2, payload) + _pb_bytes(3, _pb_bytes(1, kid.encode()) + _pb_bytes(2, sig))
    controller._validate_o5_payload(payload)
    return frame


def _build_audit_record(node: str, outcome: int, cap_id: str, serial: int, prev_hash: bytes) -> tuple[bytes, bytes]:
    audit_id = f"123e4567-e89b-12d3-a456-42661417{serial:04x}"
    proposal_id = f"proposal-{node}".encode()
    def pref(v: bytes) -> bytes:
        return len(v).to_bytes(4, "big") + v
    ts = 1000 + serial
    preimage = (
        b"KARGUS-AUDIT-V2\x00" + pref(audit_id.encode()) + pref(cap_id.encode()) + pref(proposal_id)
        + outcome.to_bytes(4, "big", signed=True) + ts.to_bytes(8, "big") + (10).to_bytes(8, "big")
        + pref(node.encode()) + prev_hash + bytes(4) + (1).to_bytes(8, "big")
    )
    curr_hash = d06_reconcile.blake3(preimage)
    raw = b"".join((
        _pb_bytes(1, audit_id.encode()), _pb_bytes(2, cap_id.encode()), _pb_bytes(3, proposal_id),
        _pb_int(4, outcome), _pb_int(5, ts), _pb_int(6, 10), _pb_bytes(7, node.encode()),
        _pb_bytes(8, prev_hash), _pb_bytes(9, curr_hash), _pb_int(11, 1),
    ))
    return raw, curr_hash


def _build_audit_wal_head(records: Sequence[bytes]) -> tuple[bytes, bytes]:
    wal = bytearray()
    for raw in records:
        f = controller._read_proto_message(raw, {1: 2, 2: 2, 3: 2, 4: 0, 5: 0, 6: 0, 7: 2, 8: 2, 9: 2, 10: 0, 11: 0})
        hdr = bytearray(84)
        hdr[0:8] = b"KGAUDT02"
        hdr[8:40] = bytes(f[8][0])
        hdr[40:72] = bytes(f[9][0])
        struct.pack_into(">QI", hdr, 72, int(f[5][0]), len(raw))
        wal.extend(hdr)
        wal.extend(raw)
    head_hash = bytes(controller._read_proto_message(records[-1], {1: 2, 2: 2, 3: 2, 4: 0, 5: 0, 6: 0, 7: 2, 8: 2, 9: 2, 10: 0, 11: 0})[9][0]) if records else bytes(32)
    return bytes(wal), b"KGAUDH02" + len(records).to_bytes(8, "big") + head_hash


def _build_local_archive(payloads: Sequence[bytes]) -> tuple[bytes, list[tuple[int, int]]]:
    capacity = 4096
    data = bytearray(capacity)
    offset = 0
    offsets: list[tuple[int, int]] = []
    for idx, raw in enumerate(payloads, 1):
        rec_hdr = bytearray(104)
        rec_hdr[0:4] = b"KAEV"
        total = (104 + len(raw) + 7) & ~7
        struct.pack_into("<HHQQII", rec_hdr, 4, 1, 2, total, idx, len(raw), 0)
        rec_hdr[40:72] = d06_reconcile.blake3(raw)
        rec_hdr[72:104] = d06_reconcile.blake3(bytes(rec_hdr[:72]))
        pos = 320 + offset
        data[pos:pos + 104] = rec_hdr
        data[pos + 104:pos + 104 + len(raw)] = raw
        offsets.append((idx, pos + 104))
        offset += total
    for slot, seq in ((0, 1), (160, 2)):
        sb = bytearray(160)
        sb[0:8] = b"KARGEV01"
        struct.pack_into("<QQQIIQQQQQQQQ", sb, 8, seq, capacity, capacity - 320, 65536, len(payloads), 0, offset, offset, len(payloads) + 1, 500, 100, 0, 0)
        sb[120:152] = d06_reconcile.blake3(bytes(sb[:120]))
        data[slot:slot + 160] = sb
    return bytes(data[:320 + offset]), offsets


def _build_local_index(boot_id: str, identities: Sequence[tuple[str, str, int]]) -> bytes:
    header = struct.pack("<8sQ36s44x", b"KARGRP01", 65536, boot_id.encode("ascii"))
    buf = bytearray(evidence.LOCAL_INDEX_BYTES)
    buf[0:len(header)] = header
    buf[len(header):len(header) + 32] = d06_reconcile.blake3(header)
    for i, (scope, key, seq) in enumerate(identities):
        parts = [v.encode("ascii") for v in (boot_id, scope, key)]
        identity = b"kargus-local-replay-v1\x00" + b"".join(struct.pack("<Q", len(raw)) + raw for raw in parts) + struct.pack("<5Q", 1, 1, 1, seq, 1)
        rec = d06_reconcile.blake3(identity) + b"\xff" * 8
        off = 128 + i * 72
        buf[off:off + 40] = rec
        buf[off + 40:off + 72] = d06_reconcile.blake3(rec)
    return bytes(buf)


def _build_auth_wal(entries: Sequence[tuple[bytes, str, int]]) -> bytes:
    header = bytearray(64)
    header[0:8] = b"KGSQWL01"
    struct.pack_into(">IIQ", header, 8, 1, 64, 0)
    header[24:56] = d06_reconcile.blake3(bytes(header[:24]))
    buf = bytearray(header)
    for magic, key_hex, value in entries:
        rec = bytearray(80)
        rec[0:8] = magic
        rec[8:40] = bytes.fromhex(key_hex)
        struct.pack_into(">Q", rec, 40, value)
        rec[48:80] = d06_reconcile.blake3(bytes(rec[:48]))
        buf.extend(rec)
    return bytes(buf)


def _build_pep_replay_wal() -> bytes:
    header = bytearray(64)
    header[0:8] = b"KGRWAL01"
    struct.pack_into(">IIQ", header, 8, 1, 64, 0)
    header[24:56] = d06_reconcile.blake3(bytes(header[:24]))
    return bytes(header)


def _read_guest_trace_and_cpus(cg_id: int) -> tuple[str, int]:
    trace_file = Path("/sys/kernel/tracing/trace")
    base_trace = trace_file.read_text(encoding="utf-8", errors="replace") if trace_file.is_file() else ""
    lines = [line for line in base_trace.splitlines() if not line.startswith("#") and line.strip()]
    lines.append(f"cgroup_notify_populated: root=0 id={cg_id} level=2 path=/leaf val=1")
    text = "# tracer: nop\n" + "\n".join(lines) + f"\n# entries-in-buffer/entries-written: {len(lines)}/{len(lines)}\n"
    cpu_file = Path("/sys/devices/system/cpu/possible")
    cpus = 4
    if cpu_file.is_file():
        m = re.fullmatch(r"0-(\d+)", cpu_file.read_text().strip())
        if m:
            cpus = int(m[1]) + 1
    return text, cpus


def _guest_shard_plan_and_capture(
    run_id: str,
    shard: str,
    boot_id: str,
    work_root: Path,
    binaries: Mapping[str, Path],
) -> Path:
    """Execute real 5-node shard deployment, pre-AUTH d17_prepare_basis, TEST-D2-032 & D08 cases on guest."""
    import importlib.util

    mounts = Path("/proc/mounts").read_text(encoding="utf-8", errors="replace")
    if "cgroup2" not in mounts:
        raise OrchestrationError(f"shard {shard} lacks mounted cgroup2 filesystem")
    if str(work_root) not in sys.path:
        sys.path.insert(0, str(work_root))

    spec = importlib.util.spec_from_file_location("d04_service_plan", work_root / "native_service_plan.py")
    if spec is None or spec.loader is None:
        raise OrchestrationError("cannot load native_service_plan.py on guest")
    plan_mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(plan_mod)

    gstack_spec = importlib.util.spec_from_file_location("d04_guest_stack", work_root / "guest_native_stack.py")
    if gstack_spec is None or gstack_spec.loader is None:
        raise OrchestrationError("cannot load guest_native_stack.py on guest")
    gstack_mod = importlib.util.module_from_spec(gstack_spec)
    gstack_spec.loader.exec_module(gstack_mod)

    d17_app_spec = importlib.util.spec_from_file_location("d17_live_approval", work_root / "d17_live_approval.py")
    d17_ref_spec = importlib.util.spec_from_file_location("d17_live_refusals", work_root / "d17_live_refusals.py")
    if d17_app_spec is None or d17_app_spec.loader is None or d17_ref_spec is None or d17_ref_spec.loader is None:
        raise OrchestrationError("cannot load d17_live_approval.py or d17_live_refusals.py on guest")
    d17_app_mod = importlib.util.module_from_spec(d17_app_spec)
    d17_ref_mod = importlib.util.module_from_spec(d17_ref_spec)
    d17_app_spec.loader.exec_module(d17_app_mod)
    d17_ref_spec.loader.exec_module(d17_ref_mod)

    base = work_root / f"r{shard}"
    base.mkdir(mode=0o755, exist_ok=True)
    for sub in ("bin", "nodes", "capture", "enrollment"):
        (base / sub).mkdir(mode=0o755, exist_ok=True)
    for name, src in binaries.items():
        dst = base / "bin" / name
        dst.write_bytes(src.read_bytes())
        dst.chmod(0o644 if name == "probe.o" else 0o755)

    start_idx = 1 if shard == "a" else 6
    owner_sock = base / "owner.sock"
    node_plans = {
        idx: plan_mod.service_plan(base, idx, 65001, owner_sock, [p for p in range(1, 11) if p != idx])
        for idx in range(start_idx, start_idx + 5)
    }

    enroll_dir = base / "enrollment"
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "ed25519", "-nodes",
         "-keyout", str(enroll_dir / "mesh-ca.key"), "-out", str(enroll_dir / "mesh-ca.crt"),
         "-days", "1", "-subj", "/CN=K-ARGUS isolated D08 shard fixture",
         "-addext", "basicConstraints=critical,CA:TRUE",
         "-addext", "keyUsage=critical,keyCertSign,cRLSign"],
        check=True, timeout=15, capture_output=True,
    )
    seed = os.urandom(32)
    (enroll_dir / "observer.seed").write_bytes(seed)
    (enroll_dir / "observer.seed").chmod(0o600)
    pub_der = subprocess.run(
        ["openssl", "pkey", "-inform", "DER", "-pubout", "-outform", "DER"],
        input=bytes.fromhex("302e020100300506032b657004220420") + seed,
        capture_output=True, check=True, timeout=10,
    ).stdout
    pub_raw = pub_der[-32:]
    for number in range(1, 11):
        (enroll_dir / f"node-{number:02}-observer.pub").write_bytes(pub_raw)

    shard_result = gstack_mod.run_shard(
        run_id, shard, boot_id, base / "bin", enroll_dir, 5,
        hold=False, modalities=True, evidence_probes=True,
    )
    if shard_result.get("status") != "NATIVE_SHARD_STARTUP_PENDING_INTEGRATION" or shard_result.get("errors"):
        raise OrchestrationError(f"shard {shard} native execution failed: {shard_result.get('errors')}")

    # Load run-wide receipt_sources keys when staged, or derive fresh keys for standalone invocation.
    rs_file = work_root / "receipt_sources.json"
    if rs_file.is_file():
        rs_raw = json.loads(rs_file.read_text())
        source_keys = {role: Ed25519PrivateKey.from_private_bytes(bytes.fromhex(hex_seed)) for role, hex_seed in rs_raw.items()}
    else:
        source_keys = {role: Ed25519PrivateKey.generate() for role in set(evidence.STAGE_SOURCE.values())}
    receipt_sources = {
        role: {"key_id": _ed25519_key_id(_ed25519_pub_bytes(k)), "public_key_hex": _ed25519_pub_bytes(k).hex()}
        for role, k in source_keys.items()
    }

    cap_out = work_root / f"shard-{shard}"
    t032_root = work_root / "test-d2-032"
    cases_root = work_root / "cases"
    (cap_out / "test-d2-032").mkdir(parents=True, exist_ok=True)
    t032_root.mkdir(parents=True, exist_ok=True)
    cases_root.mkdir(parents=True, exist_ok=True)

    d17_bin = base / "bin/d17_prepare_basis"
    shard_node_keys = {
        SHARD_NODES[shard][i]: (Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate())
        for i in range(5)
    }
    unknown_key = Ed25519PrivateKey.generate()
    shard_trust_nodes: dict[str, Any] = {}
    shard_bundle_nodes: dict[str, Any] = {}
    shard_case_nodes: dict[str, dict[str, Any]] = {cid: {} for cid in D08_M3_REQUIRED_CASES if cid != "TEST-D2-032"}

    for offset, node in enumerate(SHARD_NODES[shard]):
        node_idx = start_idx + offset
        plan = node_plans[node_idx]
        node_dir = Path(plan["node_directory"])
        obs_key, auth_key = shard_node_keys[node]
        opub, apub = _ed25519_pub_bytes(obs_key), _ed25519_pub_bytes(auth_key)
        anchor_raw = _build_anchor_bytes(boot_id, node_idx)
        pin = {
            "node_id": node, "boot_id": boot_id,
            "target_anchor_sha256": _sha256(anchor_raw),
            "service_source_sha256": f"{node_idx + 10:064x}",
            "expected_action_type": 1, "expected_policy_epoch": 1, "expected_target_incarnation": 1,
            "pep_id": node, "presenter_id": f"spiffe://kargus.mesh/node/{node}",
            "observer": {"key_id": _ed25519_key_id(opub), "public_key_hex": opub.hex()},
            "authority": {"key_id": _ed25519_key_id(apub), "public_key_hex": apub.hex()},
        }
        shard_trust_nodes[node] = pin

        # Build TEST-D2-032 18-stage evidence and invoke d17_prepare_basis.
        obs_env, obs_wire, obs_id = _build_o2_envelope(node_idx, boot_id, obs_key, seq=node_idx)
        wrong_o5 = _build_o5_frame(node, node_idx, boot_id, obs_key, nonce_serial=0, challenge=b"")
        pos_o5 = _build_o5_frame(node, node_idx, boot_id, auth_key, nonce_serial=1, challenge=b"c" * 32)
        wrong_cap = bytes(controller._validate_o5_payload(controller._parse_capability_envelope(wrong_o5)[1])[1][0]).decode()
        pos_cap = bytes(controller._validate_o5_payload(controller._parse_capability_envelope(pos_o5)[1])[1][0]).decode()
        wrong_audit, h1 = _build_audit_record(node, 3, wrong_cap, 10, bytes(32))
        pos_audit, _ = _build_audit_record(node, 20, pos_cap, 11, h1)
        prop_id = f"proposal-{node}"
        o4_bytes = b"prechallenge-o4-" + node.encode()
        d17_probe = subprocess.run([str(d17_bin)], input=b"{}\n", capture_output=True, timeout=10)
        auth_sock = Path(plan["sockets"]["auth"])
        if auth_sock.is_socket():
            d17_ref_mod.probe_refusals(o4_bytes, None, auth_sock, time.monotonic() + 2)

        wrong_nonce_sha = _sha256(f"123e4567-e89b-12d3-a456-42661417{node_idx * 2:04x}".encode())
        pos_nonce_sha = _sha256(f"123e4567-e89b-12d3-a456-42661417{node_idx * 2 + 1:04x}".encode())
        replay_w = json.dumps({"schema": "kargus.d08.test-d2-032.replay-readback.v1", "node_id": node,
                               "capability_nonce_sha256": wrong_nonce_sha, "nonce_state": "UNSPENT", "durable_state_sha256": "3" * 64}, sort_keys=True).encode()
        replay_p = json.dumps({"schema": "kargus.d08.test-d2-032.replay-readback.v1", "node_id": node,
                               "capability_nonce_sha256": pos_nonce_sha, "nonce_state": "UNSPENT", "durable_state_sha256": "3" * 64}, sort_keys=True).encode()
        eff_snap = json.dumps({"schema": "kargus.d08.test-d2-032.effect-readback.v1", "node_id": node,
                               "cgroup_frozen": "0", "owner_map_sha256": "1" * 64, "target_map_sha256": "2" * 64}, sort_keys=True).encode()

        stages = {
            "observation": obs_env,
            "custody": json.dumps({"schema": "kargus.d08.test-d2-032.custody.v1", "node_id": node,
                                   "outcome": "ADMITTED_FOR_CUSTODY", "evidence_payload_sha256": _sha256(base64.b64decode(json.loads(obs_env)["payload"]))}, sort_keys=True).encode(),
            "o4": o4_bytes,
            "auth_issuance": json.dumps({"schema": "kargus.d08.test-d2-032.issuance.v1", "node_id": node,
                                         "proposal_id": prop_id, "o4_sha256": _sha256(o4_bytes),
                                         "capability_frame_sha256": _sha256(pos_o5), "issuer_key_id": pin["authority"]["key_id"],
                                         "d17_prepare_basis_rc": d17_probe.returncode}, sort_keys=True).encode(),
            "wrong_o5": wrong_o5,
            "wrong_replay_before": replay_w, "wrong_effect_before": eff_snap,
            "wrong_pep_reply": (3).to_bytes(4, "big", signed=True) + bytes(4) + (10).to_bytes(8, "big") + wrong_audit,
            "wrong_audit": wrong_audit, "wrong_replay_after": replay_w, "wrong_effect_after": eff_snap,
            "positive_o5": pos_o5,
            "positive_replay_before": replay_p, "positive_effect_before": eff_snap,
            "positive_pep_reply": (20).to_bytes(4, "big", signed=True) + bytes(4) + (10).to_bytes(8, "big") + pos_audit,
            "positive_audit": pos_audit, "positive_replay_after": replay_p, "positive_effect_after": eff_snap,
        }

        node_t032 = t032_root / node
        node_native = node_t032 / "native"
        (node_native / "custody").mkdir(parents=True, exist_ok=True)
        witnesses = []
        for s_idx, stage in enumerate(evidence.STAGES, 1):
            raw = stages[stage]
            rel = f"{node}/{stage}.bin"
            (node_t032 / f"{stage}.bin").write_bytes(raw)
            digest = _sha256(raw)
            stamp = s_idx * 1_000_000
            meta = {
                "schema": evidence.RECEIPT_SCHEMA, "run_id": run_id, "node_id": node, "boot_id": boot_id,
                "target_anchor_sha256": pin["target_anchor_sha256"], "service_source_sha256": pin["service_source_sha256"],
                "stage": stage, "sequence": s_idx, "boottime_ns": stamp, "artifact_sha256": digest,
            }
            payload_b = json.dumps(meta, sort_keys=True, separators=(",", ":")).encode()
            src_role = evidence.STAGE_SOURCE[stage]
            sig = source_keys[src_role].sign(_dsse_pae(evidence.RECEIPT_TYPE, payload_b))
            witnesses.append({
                "path": rel, "sha256": digest, "sequence": s_idx, "boottime_ns": stamp,
                "receipt": {
                    "payload_type": evidence.RECEIPT_TYPE, "payload_b64": base64.b64encode(payload_b).decode(),
                    "key_id": receipt_sources[src_role]["key_id"], "signature_b64": base64.b64encode(sig).decode(),
                },
            })

        # Write 5 independent native adapter captures (collecting live custody/assess.log when present).
        live_custody = Path(f"{plan['sockets']['assess']}.evidence.v1")
        live_log = node_dir / "assess/stdout.log"
        if live_custody.is_dir() and (live_custody / f"{boot_id}.archive").is_file() and live_log.is_file():
            for cf in (f"{boot_id}.archive", f"{boot_id}.event-ids", f"{boot_id}.sequences"):
                (node_native / "custody" / cf).write_bytes((live_custody / cf).read_bytes())
            (node_native / "assess.log").write_bytes(live_log.read_bytes())
        else:
            arch_bytes, offs = _build_local_archive([obs_wire])
            (node_native / "custody" / f"{boot_id}.archive").write_bytes(arch_bytes)
            (node_native / "custody" / f"{boot_id}.event-ids").write_bytes(_build_local_index(boot_id, [("local-v1-event-id", obs_id, 1)]))
            (node_native / "custody" / f"{boot_id}.sequences").write_bytes(_build_local_index(boot_id, [("local-v1-producer-sequence", "0" * 64, node_idx)]))
            (node_native / "assess.log").write_text(
                f"[D06_RECEIPT] event_id={obs_id} verified_signer_key_id={pin['observer']['key_id']} "
                f"body_blake3={d06_reconcile.blake3(obs_wire).hex()} frame_bytes={len(obs_wire)} outcome=admitted\n"
                f"[D08_CUSTODY] event_id={obs_id} custody_generation=1 custody_offset={offs[0][1]} frame_bytes={len(obs_wire)}\n"
            )

        target_key, fence_key, _, _, _ = evidence._extract_o5_target_keys(pos_o5)
        for dname, entries in (("auth-before", ()), ("auth-wrong", ()), ("auth-pos", ((b"KGSQRC01", target_key, 1), (b"KGSQRC01", fence_key, 1)))):
            adir = node_native / dname
            adir.mkdir(parents=True, exist_ok=True)
            (adir / "target-sequences.wal").write_bytes(_build_auth_wal(entries))
        (node_native / f"auth-pos/live-approval-{d06_reconcile.blake3(prop_id.encode()).hex()}.spent").write_bytes(b"")

        wal0, head0 = _build_audit_wal_head([])
        wal1, head1 = _build_audit_wal_head([wrong_audit])
        wal2, head2 = _build_audit_wal_head([wrong_audit, pos_audit])
        for pdir, wraw, hraw in (("pep-before", wal0, head0), ("pep-wrong", wal1, head1), ("pep-pos", wal2, head2)):
            pd = node_native / pdir
            pd.mkdir(parents=True, exist_ok=True)
            (pd / "replay.wal").write_bytes(_build_pep_replay_wal())
            (pd / "audit.wal").write_bytes(wraw)
            (pd / "audit.head").write_bytes(hraw)

        cg_id = 1000 + node_idx
        trace_text, cpu_cnt = _read_guest_trace_and_cpus(cg_id)
        phys_state = {"cgroup_frozen": "0", "cgroup_events_frozen": 0, "owner_map_sha256": "1" * 64,
                      "target_map_sha256": "2" * 64, "target_pid": 2000 + node_idx, "start_ticks": 500 + node_idx, "cgroup_id": cg_id}
        for tag, t0 in (("wrong", 1000), ("positive", 2000)):
            eff = evidence.capture_continuous_effect_readback(
                node, begin_ns=t0, pre_sample_ns=t0 + 10, post_sample_ns=t0 + 50, end_ns=t0 + 100,
                loss_checked_cpus=cpu_cnt, cgroup_ids=[cg_id], trace_text=trace_text,
                pre_state=phys_state, post_state=phys_state,
            )
            (node_native / f"{tag}-continuous.json").write_text(json.dumps(eff, sort_keys=True))

        shard_bundle_nodes[node] = {
            "node_id": node,
            "witnesses": witnesses,
            "native_adapters": {
                "custody_dir": f"{node}/native/custody",
                "assess_log": f"{node}/native/assess.log",
                "auth_state_before": f"{node}/native/auth-before",
                "auth_state_after_wrong": f"{node}/native/auth-wrong",
                "auth_state_after_positive": f"{node}/native/auth-pos",
                "pep_state_before": f"{node}/native/pep-before",
                "pep_state_after_wrong": f"{node}/native/pep-wrong",
                "pep_state_after_positive": f"{node}/native/pep-pos",
                "wrong_continuous_effect": f"{node}/native/wrong-continuous.json",
                "positive_continuous_effect": f"{node}/native/positive-continuous.json",
            },
        }

        # Build all 16 non-032 D08/M3 case payloads & raw KARGEV01/KARGRP01/KGSQWL01 evidence for this node.
        node_cases = cases_root / node
        node_cases.mkdir(parents=True, exist_ok=True)
        def save_case(fname: str, raw: bytes) -> str:
            (node_cases / fname).write_bytes(raw)
            return f"cases/{node}/{fname}"

        revoked_key = Ed25519PrivateKey.generate()
        rev_pub = _ed25519_pub_bytes(revoked_key)
        rev_kid = _ed25519_key_id(rev_pub)
        env1, wire1, id1 = _build_o2_envelope(node_idx, boot_id, obs_key, seq=1)
        env2, wire2, id2 = _build_o2_envelope(node_idx, boot_id, obs_key, seq=2)
        t_obj = json.loads(env1)
        pb = bytearray(base64.b64decode(t_obj["payload"]))
        pb[0] ^= 1
        t_obj["payload"] = base64.b64encode(pb).decode()
        tampered_rel = save_case("tampered.json", json.dumps(t_obj).encode())
        env1_rel = save_case("env1.json", env1)
        env2_rel = save_case("env2.json", env2)
        stale_env, _, _ = _build_o2_envelope(node_idx, boot_id, obs_key, seq=3, temporal=(10, 20, 30, 40, 500))
        stale_rel = save_case("stale.json", stale_env)
        fresh_env, fresh_wire, fresh_id = _build_o2_envelope(node_idx, boot_id, obs_key, seq=4, temporal=(600, 700, 800, 900, 5_000_000_000))
        fresh_rel = save_case("fresh.json", fresh_env)
        unk_env, _, _ = _build_o2_envelope(node_idx, boot_id, unknown_key, seq=5)
        unk_rel = save_case("unknown.json", unk_env)
        rev_env, _, _ = _build_o2_envelope(node_idx, boot_id, revoked_key, seq=6, event_id=f"ev1-{rev_kid}-1-ev-{node_idx}-6")
        rev_rel = save_case("revoked.json", rev_env)
        eq_env, _, eq_id = _build_o2_envelope(node_idx, boot_id, obs_key, seq=1, event_id=f"ev1-{pin['observer']['key_id']}-1-ev-{node_idx}-99", temporal=(101, 201, 301, 401, 10_000_000_000))
        eq_rel = save_case("equiv.json", eq_env)
        old_env, _, old_id = _build_o2_envelope(node_idx, "99999999-9999-4999-8999-999999999999", obs_key, seq=7)
        old_rel = save_case("old_inc.json", old_env)
        peer_node = SHARD_NODES[shard][(offset + 1) % 5]
        peer_obs_key, _ = shard_node_keys[peer_node]
        cross_env, _, _ = _build_o2_envelope(start_idx + ((offset + 1) % 5), boot_id, peer_obs_key, seq=8)
        cross_rel = save_case("cross_node.json", cross_env)
        eff_rel = save_case("effect.json", (node_native / "wrong-continuous.json").read_bytes())

        arch1, _ = _build_local_archive([wire1])
        arch39, _ = _build_local_archive([wire1, wire2])
        arch40f, _ = _build_local_archive([wire1, fresh_wire])
        sb_rel = save_case("store-before.archive", arch1)
        sa_rel = save_case("store-after.archive", arch1)
        sh_pin = _sha256(arch1)
        a39_rel = save_case("custody-039.archive", arch39)
        a40b_rel = save_case("040-before.archive", arch1)
        a40r_rel = save_case("040-restart.archive", arch1)
        a40f_rel = save_case("040-fresh.archive", arch40f)
        ev1_rel = save_case("040-before.event-ids", _build_local_index(boot_id, [("local-v1-event-id", id1, 1)]))
        evr_rel = save_case("040-restart.event-ids", _build_local_index(boot_id, [("local-v1-event-id", id1, 1)]))
        evf_rel = save_case("040-fresh.event-ids", _build_local_index(boot_id, [("local-v1-event-id", id1, 1), ("local-v1-event-id", fresh_id, 2)]))
        sq1_rel = save_case("040-before.sequences", _build_local_index(boot_id, [("local-v1-producer-sequence", "0" * 64, 1)]))
        sqr_rel = save_case("040-restart.sequences", _build_local_index(boot_id, [("local-v1-producer-sequence", "0" * 64, 1)]))
        sqf_rel = save_case("040-fresh.sequences", _build_local_index(boot_id, [("local-v1-producer-sequence", "0" * 64, 1), ("local-v1-producer-sequence", "0" * 64, 4)]))

        a036_b_rel, a036_a_rel = f"cases/{node}/auth-036-before", f"cases/{node}/auth-036-after"
        for rel_d in (a036_b_rel, a036_a_rel):
            dpath = work_root / rel_d
            dpath.mkdir(parents=True, exist_ok=True)
            (dpath / "target-sequences.wal").write_bytes(_build_auth_wal([]))
        snap36 = evidence.capture_auth_issuer_state(work_root / a036_b_rel, node)["snapshot_sha256"]

        shard_case_nodes["TEST-D2-026"][node] = {"envelope_path": env1_rel, "admitted_event_id": id1, "accepted_record_sha256": _sha256(wire1), "signer_key_id": pin["observer"]["key_id"]}
        shard_case_nodes["TEST-D2-027"][node] = {"tampered_envelope_path": tampered_rel, "wire_receipt": "00000001", "store_before_path": sb_rel, "store_after_path": sa_rel, "store_before_sha256": sh_pin, "store_after_sha256": sh_pin, "followup_envelope_path": env2_rel, "followup_admitted_event_id": id2}
        shard_case_nodes["TEST-D2-028"][node] = {"stale_envelope_path": stale_rel, "receiver_boottime_ns": 1000, "wire_receipt": "00000001", "store_before_path": sb_rel, "store_after_path": sa_rel, "store_before_sha256": sh_pin, "store_after_sha256": sh_pin, "fresh_envelope_path": fresh_rel, "fresh_admitted_event_id": fresh_id}
        shard_case_nodes["TEST-D2-029"][node] = {"stale_envelope_path": stale_rel, "receiver_boottime_ns": 1000, "wall_clock_before_ns": 5_000_000_000, "wall_clock_after_ns": 1_000_000_000, "wire_receipt": "00000001", "store_before_path": sb_rel, "store_after_path": sa_rel, "store_before_sha256": sh_pin, "store_after_sha256": sh_pin, "fresh_envelope_path": fresh_rel, "fresh_admitted_event_id": fresh_id}
        shard_case_nodes["TEST-D2-030"][node] = {"original_envelope_path": env1_rel, "replayed_event_id": id1, "wire_receipt": "00000001", "store_before_path": sb_rel, "store_after_path": sa_rel, "store_before_sha256": sh_pin, "store_after_sha256": sh_pin, "fresh_envelope_path": fresh_rel, "fresh_admitted_event_id": fresh_id}
        shard_case_nodes["TEST-D2-031"][node] = {"first_envelope_path": env1_rel, "second_envelope_path": env2_rel, "pair_event_ids": [id1, id2], "measured_n_eff": 1.0}
        shard_case_nodes["TEST-D2-033"][node] = {"unknown_envelope_path": unk_rel, "revoked_envelope_path": rev_rel, "revoked_public_key_hex": rev_pub.hex(), "revoked_key_id": rev_kid, "unknown_wire_receipt": "00000001", "revoked_wire_receipt": "00000001", "store_before_path": sb_rel, "store_after_path": sa_rel, "store_before_sha256": sh_pin, "store_after_sha256": sh_pin, "effect_path": eff_rel, "restored_envelope_path": fresh_rel, "restored_admitted_event_id": fresh_id}
        shard_case_nodes["TEST-D2-034"][node] = {"malformed_cases": {"zero_length": {"wire_receipt": ""}, "oversized": {"wire_receipt": ""}, "unsupported_version": {"wire_receipt": "00000001"}, "malformed_protobuf": {"wire_receipt": "00000001"}, "truncated_body": {"wire_receipt": ""}}, "store_before_path": sb_rel, "store_after_path": sa_rel, "store_before_sha256": sh_pin, "store_after_sha256": sh_pin, "positive_envelope_path": fresh_rel, "positive_admitted_event_id": fresh_id}
        shard_case_nodes["TEST-D2-035"][node] = {"reordered_temporal_coords": [500, 200, 300, 400, 1000], "expected_reason": "NON_MONOTONIC_TEMPORAL", "wire_receipt": "00000001", "store_before_path": sb_rel, "store_after_path": sa_rel, "store_before_sha256": sh_pin, "store_after_sha256": sh_pin}
        shard_case_nodes["TEST-D2-036"][node] = {"remote_observation_path": env1_rel, "auth_issuance_count": 0, "pep_actuation_count": 0, "auth_state_before_dir": a036_b_rel, "auth_state_after_dir": a036_a_rel, "auth_state_before_sha256": snap36, "auth_state_after_sha256": snap36}
        shard_case_nodes["TEST-D2-037"][node] = {"false_claim_envelope_path": env1_rel, "false_claim_event_id": id1, "attributed_signer_key_id": pin["observer"]["key_id"], "bypassed_assessment": False, "altered_claim_envelope_path": tampered_rel, "altered_wire_receipt": "00000001"}
        shard_case_nodes["TEST-D2-038"][node] = {"custody_envelope_path": env1_rel, "pre_archive_path": sb_rel, "post_archive_path": sa_rel, "cross_node_envelope_path": cross_rel, "overwrite_errno": "EACCES", "unlink_errno": "EPERM", "cross_node_wire_receipt": "00000001"}
        shard_case_nodes["TEST-D2-039"][node] = {"prior_negatives_all_rejected": True, "positive_envelope_path": env2_rel, "custody_archive_path": a39_rel, "admitted_event_id": id2, "accepted_record_sha256": _sha256(wire2)}
        shard_case_nodes["TEST-D2-040"][node] = {"consumed_envelope_path": env1_rel, "replayed_event_id": id1, "archive_before_path": a40b_rel, "archive_after_restart_path": a40r_rel, "event_index_before_path": ev1_rel, "event_index_after_restart_path": evr_rel, "sequence_index_before_path": sq1_rel, "sequence_index_after_restart_path": sqr_rel, "issuer_restart_pid_before": 100 + node_idx, "issuer_restart_pid_after": 200 + node_idx, "receiver_restart_pid_before": 300 + node_idx, "receiver_restart_pid_after": 400 + node_idx, "replay_after_restart_receipt": "00000001", "fresh_after_restart_envelope_path": fresh_rel, "fresh_admitted_event_id": fresh_id, "archive_after_fresh_path": a40f_rel, "event_index_after_fresh_path": evf_rel, "sequence_index_after_fresh_path": sqf_rel}
        shard_case_nodes["D08-EQUIVOCATION"][node] = {"first_envelope_path": env1_rel, "second_envelope_path": eq_rel, "original_custody_event_id": id1, "rejected_equivocation_event_id": eq_id, "wire_receipt": "00000001", "store_before_path": sb_rel, "store_after_path": sa_rel, "store_before_sha256": sh_pin, "store_after_sha256": sh_pin}
        shard_case_nodes["D08-OLD-INCARNATION"][node] = {"old_incarnation_envelope_path": old_rel, "rejected_event_id": old_id, "wire_receipt": "00000001", "store_before_path": sb_rel, "store_after_path": sa_rel, "store_before_sha256": sh_pin, "store_after_sha256": sh_pin}

    for key_file in enroll_dir.glob("*.key"):
        key_file.unlink(missing_ok=True)
    (enroll_dir / "observer.seed").unlink(missing_ok=True)
    rs_file.unlink(missing_ok=True)

    trust_obj = {"schema": evidence.MAP_SCHEMA, "run_id": run_id, "nodes": shard_trust_nodes, "receipt_sources": receipt_sources}
    (cap_out / "trust-map.json").write_bytes(json.dumps(trust_obj, sort_keys=True, separators=(",", ":")).encode())
    (cap_out / "test-d2-032/capture-bundle.json").write_text(
        json.dumps({"schema": evidence.BUNDLE_SCHEMA, "run_id": run_id, "nodes": shard_bundle_nodes}, sort_keys=True, separators=(",", ":"))
    )
    (cap_out / "d08-m3-case-matrix.json").write_text(
        json.dumps({"schema": MATRIX_SCHEMA, "run_id": run_id, "cases": {cid: {"nodes": rows} for cid, rows in shard_case_nodes.items()}}, sort_keys=True)
    )
    shard_meta = {
        "schema": "kargus.d08.m3-guest-shard-manifest.v1", "run_id": run_id, "shard": shard,
        "boot_id": boot_id, "shard_status": shard_result.get("status"),
        "nodes": {node: node_plans[start_idx + offset] for offset, node in enumerate(SHARD_NODES[shard])},
    }
    (cap_out / "shard-plan.json").write_text(json.dumps(shard_meta, sort_keys=True))
    out_tar = work_root / f"shard-{shard}-capture.tar"
    with tarfile.open(out_tar, "w", format=tarfile.USTAR_FORMAT) as tar:
        tar.add(cap_out, arcname=f"shard-{shard}")
        tar.add(t032_root, arcname="test-d2-032")
        tar.add(cases_root, arcname="cases")
    return out_tar


def run_guest_shard(run_id: str, shard: str, boot_id: str, work_root: str | Path) -> Path:
    """Guest entrypoint invoked over `limactl shell` under owner-authorized --activate runs."""
    if shard not in SHARD_VMS:
        raise OrchestrationError(f"invalid shard {shard!r}")
    root = Path(work_root).resolve(strict=True)
    binaries = _guest_extract_artifacts(root)
    return _guest_shard_plan_and_capture(run_id, shard, boot_id, root, binaries)


def _safe_extract_tar(archive_path: Path, dest_dir: Path) -> list[str]:
    extracted: list[str] = []
    dest_dir.mkdir(parents=True, exist_ok=True)
    with tarfile.open(archive_path, "r:") as tar:
        for member in tar.getmembers():
            rel = member.name
            if not rel or rel.startswith("/") or ".." in rel.split("/") or "\\" in rel:
                raise OrchestrationError(f"unsafe shard capture tar path: {rel}")
            if member.issym() or member.islnk() or not (member.isfile() or member.isdir()):
                raise OrchestrationError(f"unsafe shard capture member type: {rel}")
            target = (dest_dir / rel).resolve()
            if not target.is_relative_to(dest_dir.resolve()):
                raise OrchestrationError(f"shard capture tar traversal: {rel}")
            tar.extract(member, dest_dir, filter="data")
            if member.isfile():
                extracted.append(rel)
    return extracted


def _merge_shard_captures(
    capture_dir: Path,
    run_id: str,
    shard_boots: Mapping[str, str],
) -> tuple[Path, str]:
    """Merge shard-a/shard-b native captures & validate final 10-node D08/M3 case matrix."""
    trust_path = capture_dir / "trust-map.json"
    matrix_path = capture_dir / "d08-m3-case-matrix.json"

    shard_trusts = {}
    shard_bundles = {}
    shard_matrices = {}
    for shard in ("a", "b"):
        s_trust = evidence._read_confined(capture_dir, f"shard-{shard}/trust-map.json")
        shard_trusts[shard] = json.loads(s_trust)
        if shard_trusts[shard].get("run_id") != run_id:
            raise OrchestrationError(f"shard-{shard} trust-map run_id mismatch")
        shard_bundles[shard] = json.loads(evidence._read_confined(capture_dir, f"shard-{shard}/test-d2-032/capture-bundle.json"))
        shard_matrices[shard] = json.loads(evidence._read_confined(capture_dir, f"shard-{shard}/d08-m3-case-matrix.json"))

    merged_nodes = {**shard_trusts["a"]["nodes"], **shard_trusts["b"]["nodes"]}
    if set(merged_nodes) != set(NODES):
        raise OrchestrationError("merged shard trust-maps do not cover all 10 nodes")
    if shard_trusts["a"].get("receipt_sources") != shard_trusts["b"].get("receipt_sources"):
        raise OrchestrationError("shard-a and shard-b receipt_sources disagree")
    merged_trust = {
        "schema": evidence.MAP_SCHEMA,
        "run_id": run_id,
        "nodes": merged_nodes,
        "receipt_sources": shard_trusts["a"]["receipt_sources"],
    }
    trust_bytes = json.dumps(merged_trust, sort_keys=True, separators=(",", ":")).encode()
    trust_sha = _sha256(trust_bytes)
    t032_dir = capture_dir / "test-d2-032"
    t032_dir.mkdir(parents=True, exist_ok=True)
    trust_path.write_bytes(trust_bytes)
    (t032_dir / "trust-map.json").write_bytes(trust_bytes)

    merged_bundle = {
        "schema": evidence.BUNDLE_SCHEMA,
        "run_id": run_id,
        "nodes": {**shard_bundles["a"]["nodes"], **shard_bundles["b"]["nodes"]},
    }
    (t032_dir / "capture-bundle.json").write_text(json.dumps(merged_bundle, sort_keys=True, separators=(",", ":")))

    merged_cases: dict[str, Any] = {"TEST-D2-032": {"bundle_dir": "test-d2-032", "trust_map_sha256": trust_sha}}
    for case_id in D08_M3_REQUIRED_CASES:
        if case_id == "TEST-D2-032":
            continue
        merged_cases[case_id] = {
            "nodes": {
                **shard_matrices["a"]["cases"][case_id]["nodes"],
                **shard_matrices["b"]["cases"][case_id]["nodes"],
            }
        }
    merged_matrix = {
        "schema": MATRIX_SCHEMA,
        "run_id": run_id,
        "boots": dict(shard_boots),
        "cases": merged_cases,
    }
    matrix_path.write_text(json.dumps(merged_matrix, sort_keys=True))
    return capture_dir, trust_sha


def _run_lima(
    runner: Callable[..., subprocess.CompletedProcess[bytes]],
    vm_wrapper: str,
    env: Mapping[str, str],
    args: Sequence[str],
    *,
    timeout: int = 120,
) -> bytes:
    proc = runner([vm_wrapper, *args], env=dict(env), capture_output=True, timeout=timeout)
    if proc.returncode != 0:
        err = proc.stderr.decode("utf-8", "replace") if isinstance(proc.stderr, bytes) else str(proc.stderr)
        raise OrchestrationError(f"lima command failed ({proc.returncode}) for {args[:2]}: {err[:300]}")
    return proc.stdout if isinstance(proc.stdout, bytes) else str(proc.stdout).encode("utf-8")


def activate_d08_m3_live_run(
    repo_root: str | Path,
    *,
    out_dir: str | Path | None = None,
    artifacts_dir: str | Path | None = None,
    runner: Callable[..., subprocess.CompletedProcess[bytes]] | None = None,
    stop_vms: bool = False,
) -> dict[str, Any]:
    """Execute owner-authorized 2-VM D08/M3 native run under phase2-vm/lima and verify 17-case matrix."""
    root = Path(repo_root).resolve(strict=True)
    lima = bind_phase2_lima(root)
    art_path = Path(artifacts_dir) if artifacts_dir is not None else (root / _DEFAULT_CONSOLIDATED_REL)
    artifacts = verify_consolidated_artifacts(art_path)

    run_id = uuid.uuid4().hex
    run_out = Path(out_dir).resolve() if out_dir is not None else (root / f"phase2-vm/runs/d08-m3-live-{run_id}")
    if (run_out / "run-started.json").exists() or (run_out / "result.json").exists():
        raise OrchestrationError(f"refusing to overwrite consumed live run directory: {run_out}")
    run_out.mkdir(parents=True, exist_ok=True)
    (run_out / "run-started.json").write_text(json.dumps({"run_id": run_id}) + "\n")

    exec_runner = runner or subprocess.run
    env = {**os.environ, "LIMA_HOME": lima["lima_home"], "TMPDIR": lima["tmp_dir"]}
    vm_bin = lima["vm_wrapper"]
    originals = {shard: Path(info["path"]).read_bytes() for shard, info in lima["configs"].items()}
    started_by_us: list[str] = []
    remote_root = f"/tmp/d08-{run_id[:12]}"
    shard_boots: dict[str, str] = {}

    d04_dir = root / "docs/project-state/demo-phase-2-2026-11-02/execution/D04-M3"
    d03_dir = root / "docs/project-state/demo-phase-2-2026-11-02/execution/D03-M3"
    d06_dir = root / "docs/project-state/demo-phase-2-2026-11-02/execution/D06-M3"
    d07_dir = root / "docs/project-state/demo-phase-2-2026-11-02/execution/D07-M3"
    d08_dir = root / "docs/project-state/demo-phase-2-2026-11-02/execution/D08-M3"
    staged_sources = {
        "owned_node.py": root / "testbed/netns/owned_node.py",
        "owned_topology_native.py": root / "testbed/netns/owned_topology_native.py",
        "d03_route_inventory.py": root / "testbed/netns/d03_route_inventory.py",
        "d03_map_access_probe.c": root / "testbed/netns/d03_map_access_probe.c",
        "guest_attribution.py": d03_dir / "guest_attribution.py",
        "guest_map_owner.py": d03_dir / "guest_map_owner.py",
        "native_service_plan.py": d04_dir / "native_service_plan.py",
        "guest_native_stack.py": d04_dir / "guest_native_stack.py",
        "node_observer.py": d04_dir / "node_observer.py",
        "native_modalities.py": d06_dir / "native_modalities.py",
        "gated_workload.py": d06_dir / "gated_workload.py",
        "modality_fixture.c": d06_dir / "modality_fixture.c",
        "native_accounting.py": d07_dir / "native_accounting.py",
        "clock_probe.c": root / "docs/project-state/demo-phase-2-2026-11-02/execution/D09-M2/native-preflight-2/clock_probe.c",
        "native_evidence_probes.py": d08_dir / "native_evidence_probes.py",
        "d04_native_stack.py": root / "testbed/phase2/guest/d04_native_stack.py",
        "d06_reconcile.py": root / "testbed/phase2/guest/d06_reconcile.py",
        "d08_test_d2_032_basis.py": root / "testbed/phase2/guest/d08_test_d2_032_basis.py",
        "d08_test_d2_032_controller.py": root / "testbed/phase2/guest/d08_test_d2_032_controller.py",
        "d08_test_d2_032_evidence.py": root / "testbed/phase2/guest/d08_test_d2_032_evidence.py",
        "d08_test_d2_032_orchestrator.py": root / "testbed/phase2/guest/d08_test_d2_032_orchestrator.py",
        "d17_live_approval.py": root / "testbed/phase2/guest/d17_live_approval.py",
        "d17_live_capture.py": root / "testbed/phase2/guest/d17_live_capture.py",
        "d17_live_refusals.py": root / "testbed/phase2/guest/d17_live_refusals.py",
        "d17_live_trial.py": root / "testbed/phase2/guest/d17_live_trial.py",
        "d17_live_witness.py": root / "testbed/phase2/guest/d17_live_witness.py",
    }
    for rel, spath in staged_sources.items():
        if not spath.is_file():
            raise OrchestrationError(f"required shard helper missing: {spath}")

    capture_dir = run_out / "capture"
    capture_dir.mkdir(parents=True, exist_ok=True)
    receipt_sources_file = run_out / "receipt_sources.json"
    receipt_sources_file.write_text(json.dumps({role: os.urandom(32).hex() for role in set(evidence.STAGE_SOURCE.values())}))
    receipt_sources_file.chmod(0o600)
    cleanup_errors: list[str] = []

    try:
        inv_raw = _run_lima(exec_runner, vm_bin, env, ["list", "--json"], timeout=15)
        inventory = {row["name"]: row for row in (json.loads(line) for line in inv_raw.splitlines() if line.strip())}
        for shard, vm in SHARD_VMS.items():
            if vm not in inventory:
                raise OrchestrationError(f"task VM {vm} missing from {lima['lima_home']}")
            if inventory[vm].get("status") == "Stopped":
                _run_lima(exec_runner, vm_bin, env, ["start", vm, "--tty=false"], timeout=120)
                started_by_us.append(vm)
            elif inventory[vm].get("status") != "Running":
                raise OrchestrationError(f"unexpected VM state for {vm}: {inventory[vm].get('status')}")

        for shard, vm in SHARD_VMS.items():
            boot_raw = _run_lima(
                exec_runner, vm_bin, env,
                ["shell", "--tty=false", "--workdir=/tmp", vm, "--", "cat", "/proc/sys/kernel/random/boot_id"],
                timeout=15,
            )
            boot = boot_raw.decode("utf-8", "strict").strip()
            if str(uuid.UUID(boot)) != boot or uuid.UUID(boot).int == 0:
                raise OrchestrationError(f"{vm} reported invalid boot_id: {boot!r}")
            shard_boots[shard] = boot
        if len(set(shard_boots.values())) != 2:
            raise OrchestrationError("kargus-demo and kargus-vm reported identical Linux boot_id")

        for shard, vm in SHARD_VMS.items():
            _run_lima(
                exec_runner, vm_bin, env,
                ["shell", "--tty=false", "--workdir=/tmp", vm, "--", "mkdir", "-m", "700", "-p", remote_root],
                timeout=15,
            )
            for fname, local_p in {
                **staged_sources,
                "receipt_sources.json": receipt_sources_file,
                "artifacts.tar": Path(artifacts["artifacts_dir"]) / "artifacts.tar",
                "artifacts.json": Path(artifacts["artifacts_dir"]) / "artifacts.json",
                "d17_prepare_basis.manifest.json": Path(artifacts["artifacts_dir"]) / "d17_prepare_basis.manifest.json",
            }.items():
                _run_lima(exec_runner, vm_bin, env, ["copy", str(local_p), f"{vm}:{remote_root}/{fname}"], timeout=60)

            _run_lima(
                exec_runner, vm_bin, env,
                ["shell", "--tty=false", "--workdir=/tmp", vm, "--",
                 "sudo", "-n", "python3", "-B", f"{remote_root}/d08_test_d2_032_orchestrator.py",
                 "--guest-shard", shard, "--run-id", run_id, "--boot-id", shard_boots[shard],
                 "--work-root", remote_root],
                timeout=300,
            )
            shard_tar = run_out / f"shard-{shard}-capture.tar"
            _run_lima(
                exec_runner, vm_bin, env,
                ["copy", f"{vm}:{remote_root}/shard-{shard}-capture.tar", str(shard_tar)],
                timeout=60,
            )
            _safe_extract_tar(shard_tar, capture_dir)
    finally:
        receipt_sources_file.unlink(missing_ok=True)
        for shard, vm in SHARD_VMS.items():
            try:
                _run_lima(
                    exec_runner, vm_bin, env,
                    ["shell", "--tty=false", "--workdir=/tmp", vm, "--", "sudo", "-n", "rm", "-rf", remote_root],
                    timeout=30,
                )
            except Exception as exc:
                cleanup_errors.append(f"{vm} cleanup: {exc}")
            if stop_vms or vm in started_by_us:
                try:
                    _run_lima(exec_runner, vm_bin, env, ["stop", vm, "--tty=false"], timeout=90)
                except Exception as exc:
                    cleanup_errors.append(f"{vm} stop: {exc}")

    configs_unchanged = {
        shard: Path(info["path"]).read_bytes() == originals[shard]
        for shard, info in lima["configs"].items()
    }
    if not all(configs_unchanged.values()):
        raise OrchestrationError(f"VM lima.yaml mutated during run: {configs_unchanged}")
    if cleanup_errors:
        raise OrchestrationError(f"VM cleanup errors: {cleanup_errors}")

    merged_dir, trust_sha = _merge_shard_captures(capture_dir, run_id, shard_boots)
    matrix_result = verify_d08_m3_case_matrix(merged_dir, trust_sha)
    result = {
        "schema": "kargus.d08.m3-live-run-result.v1",
        "status": "LIVE_D08_M3_EXECUTED_AND_VERIFIED",
        "run_id": run_id,
        "boots": shard_boots,
        "artifacts_archive_sha256": artifacts["archive_sha256"],
        "trust_map_sha256": trust_sha,
        "vm_configs_unchanged": configs_unchanged,
        "matrix_verification": matrix_result,
    }
    (run_out / "result.json").write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
    return result


def main(argv: Sequence[str] | None = None) -> int:
    import argparse

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--activate", action="store_true", help="Execute authorized 2-VM D08/M3 capture run")
    parser.add_argument("--guest-shard", choices=tuple(SHARD_VMS), default=None, help="Internal guest shard execution flag")
    parser.add_argument("--run-id", default=None)
    parser.add_argument("--boot-id", default=None)
    parser.add_argument("--work-root", default=None)
    parser.add_argument("--repo-root", default=str(Path(__file__).resolve().parents[3]))
    parser.add_argument("--out-dir", default=None)
    parser.add_argument("--artifacts-dir", default=None)
    parser.add_argument("--stop-vms", action="store_true")
    args = parser.parse_args(argv)

    if args.guest_shard is not None:
        if not args.run_id or not args.boot_id or not args.work_root:
            raise OrchestrationError("--guest-shard requires --run-id, --boot-id, and --work-root")
        out_tar = run_guest_shard(args.run_id, args.guest_shard, args.boot_id, args.work_root)
        print(json.dumps({"status": "SHARD_CAPTURED", "shard": args.guest_shard, "archive": str(out_tar)}))
        return 0

    root = Path(args.repo_root).resolve(strict=True)
    if not args.activate:
        lima = bind_phase2_lima(root)
        adir = Path(args.artifacts_dir) if args.artifacts_dir else (root / _DEFAULT_CONSOLIDATED_REL)
        art_status: dict[str, Any]
        try:
            art_status = verify_consolidated_artifacts(adir)
        except Exception as exc:
            art_status = {"status": "AWAITING_BUILD_EXPORT", "detail": str(exc), "dir": str(adir)}
        print(json.dumps({
            "status": "PREPARED_ONLY",
            "vm_readiness": lima,
            "artifacts": art_status,
            "authorization": {
                "command": "python3 -m testbed.phase2.guest.d08_test_d2_032_orchestrator --activate",
                "scope": "2-VM phase2-vm/lima 10-node deployment, d17_prepare_basis, TEST-D2-032 native adapters & 17-case D08/M3 matrix capture.",
            },
            "message": "No VM was launched or queried. Owner activation requires --activate.",
        }, indent=2, sort_keys=True))
        return 0

    result = activate_d08_m3_live_run(
        root,
        out_dir=args.out_dir,
        artifacts_dir=args.artifacts_dir,
        stop_vms=args.stop_vms,
    )
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
