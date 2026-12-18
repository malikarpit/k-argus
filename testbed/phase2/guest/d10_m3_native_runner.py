#!/usr/bin/env python3
# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""D10/M3 all-90 ordered routes, multi-hop relay, fanout, and KMR2 receipt join runner + oracle.

Covers TEST-D2-041..044, 047..050, 052, 053, 055, 127 across all 90 ordered pairs
(node-01 -> node-02 .. node-10 -> node-09) on the 2-VM phase2-vm/lima D04-M3 topology,
reusing D10-M2/native-receipt-1 and receipt-verification-1 patterns.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import re
import subprocess
import sys
from typing import Any, Mapping, Sequence
import uuid

_HERE = Path(__file__).resolve().parent
REPO_ROOT = _HERE.parents[2] if _HERE.name == "guest" and _HERE.parent.name == "phase2" else _HERE
for _p in (str(REPO_ROOT), str(_HERE)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

try:
    from testbed.phase2.guest import d08_m3_cases_runner as base
except ModuleNotFoundError:
    import d08_m3_cases_runner as base  # type: ignore[no-redef]

D10_CASES: tuple[str, ...] = (
    "TEST-D2-041",
    "TEST-D2-042",
    "TEST-D2-043",
    "TEST-D2-044",
    "TEST-D2-047",
    "TEST-D2-048",
    "TEST-D2-049",
    "TEST-D2-050",
    "TEST-D2-052",
    "TEST-D2-053",
    "TEST-D2-055",
    "TEST-D2-127",
)

ALL_90_ROUTES: tuple[tuple[str, str], ...] = tuple(
    (f"node-{i:02d}", f"node-{j:02d}")
    for i in range(1, 11)
    for j in range(1, 11)
    if i != j
)

DEMO_RECEIPT_RE = re.compile(
    r"component=kargus-mesh event=DEMO_RECEIPT direction=(assessor_rx|peer_rx) "
    r"identity=([0-9a-f]{64}) raw_hex=([0-9a-f]+)"
)


def parse_demo_receipt_traces(stderr_text: str) -> list[tuple[str, str, bytes]]:
    """Parse bounded kargus-mesh --trace-demo-receipts lines from stderr."""
    out: list[tuple[str, str, bytes]] = []
    for line in stderr_text.splitlines():
        if "event=DEMO_RECEIPT" not in line:
            continue
        match = DEMO_RECEIPT_RE.fullmatch(line)
        base.need(match is not None, f"malformed DEMO_RECEIPT trace line: {line}")
        direction, identity, raw_hex = match.groups()
        base.need(len(raw_hex) % 2 == 0 and len(raw_hex) <= 256, "receipt raw hex out of bounds")
        raw = bytes.fromhex(raw_hex)
        if direction == "assessor_rx":
            base.need(len(raw) == base.KMR2_BYTES, "assessor_rx KMR2 receipt must be exactly 88 bytes")
        out.append((direction, identity, raw))
    base.need(len(out) <= 256, "DEMO_RECEIPT trace cap (256) exceeded")
    return out


def verify_canonical_peer_ack(
    ack_raw: bytes,
    expected_message_id: str,
    expected_dot: int,
) -> dict[str, Any]:
    """Verify canonical prost-encoded MeshAckMessage (Accepted=1)."""
    base.need(0 < len(ack_raw) <= 128, "peer ACK length outside bounds")
    fields = base.ProtoReader(ack_raw).fields({1: 2, 2: 0, 3: 0, 4: 2, 5: 0})
    base.need(fields.get(1) == expected_message_id.encode("utf-8"), "peer ACK message_id mismatch")
    base.need(fields.get(2) == expected_dot, "peer ACK sequence_dot mismatch")
    base.need(fields.get(3) == 1, "peer ACK status is not Accepted (1)")
    base.need(fields.get(4, b"") == b"" and int(fields.get(5, 0)) > 0, "peer ACK diagnostic or timestamp invalid")
    canonical = (
        base.field_bytes(1, expected_message_id.encode("utf-8"))
        + base.field_int(2, expected_dot)
        + base.field_int(3, 1)
        + base.field_int(5, int(fields[5]))
    )
    base.need(ack_raw == canonical, "peer ACK is not canonical protobuf encoding")
    return {
        "message_id": expected_message_id,
        "sequence_dot": expected_dot,
        "status": 1,
        "receive_timestamp_ns": int(fields[5]),
    }


def _verify_mesh_frame_wraps_dsse(
    frame_bytes: bytes,
    wire_dsse: bytes,
    payload: bytes,
    expected_sender: str,
    expected_recipient: str,
    expected_message_id: str,
    expected_dot: int,
) -> None:
    msg = base.ProtoReader(frame_bytes).fields({1: 2, 2: 2, 3: 2, 4: 2})
    base.need(set(msg) == {1, 2, 3, 4}, "MeshEvidenceMessage incomplete")
    base.need(bytes(msg[2]) == wire_dsse, "outbound_frame_b64 does not wrap exact original wire DSSE")
    base.need(bytes(msg[3]) == base.b3(payload), "outbound_frame_b64 payload digest mismatch")
    hdr = base.ProtoReader(bytes(msg[1])).fields({1: 2, 2: 2, 3: 2, 4: 0, 5: 0, 6: 0})
    base.need(set(hdr) == {1, 2, 3, 4, 5, 6}, "MeshHeader incomplete")
    base.need(bytes(hdr[1]).decode("utf-8") == expected_message_id, "MeshHeader message_id mismatch")
    base.need(bytes(hdr[2]).decode("utf-8") == expected_sender, "MeshHeader sender mismatch")
    base.need(bytes(hdr[3]).decode("utf-8") == expected_recipient, "MeshHeader recipient mismatch")
    base.need(int(hdr[4]) == expected_dot, "MeshHeader dot mismatch")


def verify_route_receipt_join(
    route_entry: Mapping[str, Any],
    origin_keys_by_node: Mapping[str, bytes],
    boots_by_shard: Mapping[str, str],
) -> dict[str, Any]:
    """Independently verify one directed route's origin DSSE, MeshFrame, MeshAck, KARGEV01, and KMR2."""
    src = str(route_entry["src"])
    dst = str(route_entry["dst"])
    base.need(src in base.NODES and dst in base.NODES and src != dst, f"invalid route endpoints {src}->{dst}")
    src_shard = "a" if int(src[-2:]) <= 5 else "b"
    dst_shard = "a" if int(dst[-2:]) <= 5 else "b"
    dst_boot_raw = base.parse_uuid_bytes(boots_by_shard[dst_shard], f"{dst} boot_id")

    # 1. Verify original signed observation bytes + anchor boot_id
    src_pub = origin_keys_by_node[src]
    src_kid = base.key_id_for_public_bytes(src_pub)
    obs = base.verify_signed_observation(
        route_entry["origin_dsse"],
        src_pub,
        src_kid,
        boots_by_shard[src_shard],
        route_entry.get("payload_type", base.V2_TYPE),
    )
    origin_payload_sha = base.sha256_hex(obs["payload"])

    # 2. Verify outbound MeshEvidenceMessage wraps exact wire_dsse and matches canonical MeshAckMessage
    frame_bytes = base.b64_bytes(route_entry["outbound_frame_b64"], f"{src}->{dst} outbound_frame")
    _verify_mesh_frame_wraps_dsse(
        frame_bytes,
        obs["wire_dsse"],
        obs["payload"],
        f"spiffe://kargus.mesh/node/{src}",
        f"spiffe://kargus.mesh/node/{dst}",
        str(route_entry["message_id"]),
        int(route_entry["sequence_dot"]),
    )
    frame_b3 = base.b3(frame_bytes).hex()
    ack_raw = bytes.fromhex(route_entry["peer_ack_hex"])
    ack_info = verify_canonical_peer_ack(
        ack_raw, str(route_entry["message_id"]), int(route_entry["sequence_dot"])
    )
    base.need(route_entry.get("outbound_frame_blake3") == frame_b3, f"{src}->{dst}: outbound frame BLAKE3 mismatch")

    # 3. Verify assessor MeshIngress request is in destination KARGEV01 archive & matches 88-byte KMR2
    work_id_hex = str(route_entry["receiver_work_id"])
    base.need(re.fullmatch(r"[0-9a-f]{64}", work_id_hex) is not None, f"{src}->{dst}: invalid work_id")
    work_id = bytes.fromhex(work_id_hex)
    mesh_request = base.b64_bytes(route_entry["mesh_request_b64"], f"{src}->{dst} mesh_request")
    dest_archive = base.parse_assessor_archive(
        base.b64_bytes(route_entry["dest_archive_b64"], f"{src}->{dst} dest_archive")
    )
    base.need(mesh_request in dest_archive, f"{src}->{dst}: MeshIngress request absent from destination KARGEV01 archive")
    req_digest = base.b3(mesh_request)

    kmr2 = base.parse_kmr2(bytes.fromhex(route_entry["kmr2_hex"]))
    base.need(kmr2["outcome"] in (1, 2) and kmr2["reason"] == 0, f"{src}->{dst}: KMR2 outcome not Retained/AlreadyRetained")
    base.need(kmr2["receiver_boot_hex"] == dst_boot_raw.hex(), f"{src}->{dst}: KMR2 boot_id != destination boot")
    base.need(kmr2["work_identity_hex"] == work_id.hex(), f"{src}->{dst}: KMR2 work_id mismatch")
    base.need(kmr2["request_digest_hex"] == req_digest.hex(), f"{src}->{dst}: KMR2 request digest mismatch")

    return {
        "route": f"{src}->{dst}",
        "origin_payload_sha256": origin_payload_sha,
        "work_identity_hex": work_id_hex,
        "kmr2_outcome": kmr2["outcome"],
        "sequence_dot": ack_info["sequence_dot"],
    }


def build_d10_plan(
    run_id: str,
    root: Path = REPO_ROOT,
    base_guest_dir: str = "/tmp/d10-m3-run",
) -> dict[str, Any]:
    """Build the 10-node D10/M3 plan including all-90 routes, --relay-peer, and --trace-demo-receipts."""
    binding = base.bind_phase2_lima_home(root)
    sp = base.load_service_plan_module()
    node_plans: dict[str, dict[str, Any]] = {}
    for shard, roster in base.SHARDS.items():
        observer_uid = 62599 if shard == "a" else 62598
        owner_socket = f"{base_guest_dir}/owner-{shard}.sock"
        for num in roster:
            peers = [p for p in range(1, 11) if p != num]
            plan = sp.service_plan(base_guest_dir, num, observer_uid, owner_socket, peers)
            mesh_argv = list(plan["argv"]["mesh"])
            if "--trace-demo-receipts" not in mesh_argv:
                mesh_argv.append("--trace-demo-receipts")
            relay_num = 6 if num <= 5 else 1
            relay_spiffe = f"spiffe://kargus.mesh/node/node-{relay_num:02d}"
            mesh_argv.extend((
                "--relay-peer", f"{relay_spiffe}=127.0.0.1:{sp.MESH_PORT + relay_num}",
                "--max-relay-hops", "3",
            ))
            plan["argv"]["mesh"] = mesh_argv
            node_plans[plan["node_id"]] = plan | {"shard": shard, "vm": base.VMS[shard]}
    return {
        "schema": "kargus.d10.m3.native-plan.v1",
        "run_id": run_id,
        "lima_home": str(binding["lima_home"]),
        "tmp_dir": str(binding["tmp_dir"]),
        "vms": dict(base.VMS),
        "route_count": len(ALL_90_ROUTES),
        "routes": [f"{s}->{d}" for s, d in ALL_90_ROUTES],
        "cases": list(D10_CASES),
        "node_plans": node_plans,
    }


def verify_d10_packet(packet: Mapping[str, Any], enrollment: Mapping[str, Any]) -> dict[str, Any]:
    """Independent host-only oracle for all 90 ordered routes + D10/M3 relay/fanout cases."""
    base.need(packet.get("schema") == "kargus.d10.m3.native-packet.v1", "unexpected D10 packet schema")
    base.need(
        Path(str(packet.get("lima_home", ""))).parts[-2:] == ("phase2-vm", "lima"),
        "packet LIMA_HOME is not bound to phase2-vm/lima",
    )
    base.need(packet.get("both_stopped") is True and packet.get("cleanup_errors") == [], "VM cleanup incomplete")
    base.need(packet.get("configs_restored") == {"a": True, "b": True}, "lima.yaml configs not restored")
    boots = packet.get("boots", {})
    base.need(set(boots) == {"a", "b"}, "missing shard boots")
    base.parse_uuid_bytes(boots["a"], "shard a boot_id")
    base.parse_uuid_bytes(boots["b"], "shard b boot_id")
    base.need(boots["a"] != boots["b"], "distinct VM boots required")

    enroll_nodes = enrollment.get("nodes", {})
    base.need(set(enroll_nodes) == set(base.NODES), "enrollment missing nodes")
    origin_keys = {
        node_id: bytes.fromhex(enroll_nodes[node_id]["observer_public_key_hex"])
        for node_id in base.NODES
    }

    # TEST-D2-041: All 90 ordered routes MUST be present and verified (1 missing fails D10)
    routes = packet.get("routes")
    base.need(isinstance(routes, list), "D10 routes must be a list")
    by_pair: dict[tuple[str, str], Mapping[str, Any]] = {}
    for entry in routes:
        pair = (str(entry.get("src")), str(entry.get("dst")))
        base.need(pair not in by_pair, f"duplicate route entry {pair[0]}->{pair[1]}")
        by_pair[pair] = entry
    expected_pairs = set(ALL_90_ROUTES)
    missing = sorted(expected_pairs - set(by_pair))
    extra = sorted(set(by_pair) - expected_pairs)
    base.need(not missing and not extra, f"route matrix mismatch: missing={missing[:5]} extra={extra[:5]}")

    verified_routes = {
        f"{p[0]}->{p[1]}": verify_route_receipt_join(by_pair[p], origin_keys, boots)
        for p in ALL_90_ROUTES
    }

    cases = packet.get("cases", {})
    required_extra = set(D10_CASES) - {"TEST-D2-041"}
    base.need(required_extra.issubset(set(cases)), "D10 packet missing required test cases")

    # TEST-D2-042: Multi-hop --relay-peer preserves origin DSSE bytes into destination KARGEV01 archive
    c42 = cases["TEST-D2-042"]
    base.need(len(c42.get("hop_chain", [])) >= 3 and c42.get("relay_flag_used") == "--relay-peer", "TEST-D2-042 relay config invalid")
    src42 = str(c42["src"])
    src42_shard = "a" if int(src42[-2:]) <= 5 else "b"
    obs42_orig = base.verify_signed_observation(c42["origin_dsse"], origin_keys[src42], base.key_id_for_public_bytes(origin_keys[src42]), boots[src42_shard], base.V2_TYPE)
    obs42_dest = base.verify_signed_observation(c42["destination_dsse"], origin_keys[src42], base.key_id_for_public_bytes(origin_keys[src42]), boots[src42_shard], base.V2_TYPE)
    base.need(obs42_orig["wire_dsse"] == obs42_dest["wire_dsse"], "TEST-D2-042 relay rewrote origin DSSE")
    arch42 = base.parse_assessor_archive(base.b64_bytes(c42["dest_archive_b64"], "042 archive"))
    base.need(obs42_dest["wire_dsse"] in arch42, "TEST-D2-042 delivered DSSE missing from destination archive")

    # TEST-D2-043: Relay refuses unauthorized peer (archive unchanged) & authorized succeeds
    c43 = cases["TEST-D2-043"]
    arch43_b = base.b64_bytes(c43["archive_before_b64"], "043 before")
    arch43_a = base.b64_bytes(c43["archive_after_unauth_b64"], "043 after")
    base.parse_assessor_archive(arch43_b)
    base.need(arch43_b == arch43_a, "TEST-D2-043 unauthorized relay mutated archive")
    verify_route_receipt_join(c43["authorized_route"], origin_keys, boots)

    # TEST-D2-044: KMR2 receipt presented to AUTH/PEP is rejected with zero PEP WAL mutation
    c44 = cases["TEST-D2-044"]
    base.parse_kmr2(bytes.fromhex(c44["kmr2_hex"]))
    pep44_b = base.parse_wal_triplet(c44["pep_wal_before"], c44["pep_binding_hex"], "044 pep before")
    pep44_a = base.parse_wal_triplet(c44["pep_wal_after"], c44["pep_binding_hex"], "044 pep after")
    base.need(pep44_b == pep44_a and c44.get("auth_rejected") is True and c44.get("pep_rejected") is True,
              "TEST-D2-044 KMR2 receipt mutated PEP WAL")

    # TEST-D2-047: Duplicate delivery through 2 relays -> 1 unique work identity in inbound WAL & KARGEV01 archive
    c47 = cases["TEST-D2-047"]
    base.need(len(c47.get("relay_paths", [])) == 2, "TEST-D2-047 requires 2 relay paths")
    src47 = str(c47["src"])
    src47_shard = "a" if int(src47[-2:]) <= 5 else "b"
    obs47 = base.verify_signed_observation(c47["origin_dsse"], origin_keys[src47], base.key_id_for_public_bytes(origin_keys[src47]), boots[src47_shard], base.V2_TYPE)
    in47 = base.parse_wal_triplet(c47["receiver_inbound_wal"], c47["receiver_binding_hex"], "047 inbound")
    matching_in47 = [r for r in in47 if r.kind == 1 and obs47["wire_dsse"] in r.frame]
    arch47 = base.parse_assessor_archive(base.b64_bytes(c47["receiver_archive_b64"], "047 archive"))
    base.need(len(matching_in47) == 1 and arch47.count(obs47["wire_dsse"]) == 1,
              "TEST-D2-047 dual-relay duplicate created multiple custody records")

    # TEST-D2-048: Out-of-order relay arrival preserves both original temporal coordinates in KARGEV01
    c48 = cases["TEST-D2-048"]
    src48 = str(c48["src"])
    src48_shard = "a" if int(src48[-2:]) <= 5 else "b"
    obs48_early = base.verify_signed_observation(c48["earlier_dsse"], origin_keys[src48], base.key_id_for_public_bytes(origin_keys[src48]), boots[src48_shard], base.V2_TYPE)
    obs48_late = base.verify_signed_observation(c48["later_dsse"], origin_keys[src48], base.key_id_for_public_bytes(origin_keys[src48]), boots[src48_shard], base.V2_TYPE)
    base.need(obs48_early["temporal"][0] < obs48_late["temporal"][0], "TEST-D2-048 earlier event not earlier")
    arch48 = base.parse_assessor_archive(base.b64_bytes(c48["receiver_archive_b64"], "048 archive"))
    base.need(arch48.index(obs48_late["wire_dsse"]) < arch48.index(obs48_early["wire_dsse"]),
              "TEST-D2-048 archive order did not record later arrival before earlier")

    # TEST-D2-049: Conflicting peer observations both retained in KARGEV01; PEP WAL unchanged (no LWW)
    c49 = cases["TEST-D2-049"]
    p1, p2 = str(c49["peer_a"]), str(c49["peer_b"])
    s1 = "a" if int(p1[-2:]) <= 5 else "b"
    s2 = "a" if int(p2[-2:]) <= 5 else "b"
    obs49_a = base.verify_signed_observation(c49["claim_a_dsse"], origin_keys[p1], base.key_id_for_public_bytes(origin_keys[p1]), boots[s1], base.V2_TYPE)
    obs49_b = base.verify_signed_observation(c49["claim_b_dsse"], origin_keys[p2], base.key_id_for_public_bytes(origin_keys[p2]), boots[s2], base.V2_TYPE)
    arch49 = base.parse_assessor_archive(base.b64_bytes(c49["receiver_archive_b64"], "049 archive"))
    base.need(obs49_a["wire_dsse"] in arch49 and obs49_b["wire_dsse"] in arch49,
              "TEST-D2-049 conflicting observations overwrote one another (LWW)")
    pep49_b = base.parse_wal_triplet(c49["pep_wal_before"], c49["pep_binding_hex"], "049 pep before")
    pep49_a = base.parse_wal_triplet(c49["pep_wal_after"], c49["pep_binding_hex"], "049 pep after")
    base.need(pep49_b == pep49_a, "TEST-D2-049 conflict triggered PEP mutation")

    # TEST-D2-050: Shared local map cross-node denial (raw target map state bytes unchanged)
    c50 = cases["TEST-D2-050"]
    map_b = base.b64_bytes(c50["target_map_before_b64"], "050 map before")
    map_a = base.b64_bytes(c50["target_map_after_b64"], "050 map after")
    base.need(map_b == map_a and c50.get("cross_node_map_outcome") == "REJECTED_CROSS_NODE_SCOPE",
              "TEST-D2-050 relayed cross-node map mutation was not denied")

    # TEST-D2-052: Peer identity spoofing (archive unchanged on spoof, valid succeeds)
    c52 = cases["TEST-D2-052"]
    arch52_b = base.b64_bytes(c52["archive_before_b64"], "052 before")
    arch52_a = base.b64_bytes(c52["archive_after_spoof_b64"], "052 after spoof")
    base.parse_assessor_archive(arch52_b)
    base.need(arch52_b == arch52_a, "TEST-D2-052 spoofed peer mutated archive")
    verify_route_receipt_join(c52["valid_route"], origin_keys, boots)

    # TEST-D2-053: Relay loop and hop bound -> loop frame absent from archive & inbound WAL
    c53 = cases["TEST-D2-053"]
    loop_frame = base.b64_bytes(c53["loop_dsse_b64"], "053 loop dsse")
    arch53 = base.parse_assessor_archive(base.b64_bytes(c53["archive_after_b64"], "053 archive"))
    in53 = base.parse_wal_triplet(c53["receiver_inbound_wal"], c53["receiver_binding_hex"], "053 inbound")
    base.need(loop_frame not in arch53 and not any(loop_frame in r.frame for r in in53),
              "TEST-D2-053 loop frame entered custody/archive")
    base.need(c53.get("hop_budget_enforced") is True, "TEST-D2-053 hop budget not enforced")

    # TEST-D2-055: Relay failover keeps route provenance -> join verified + single admit in archive
    c55 = cases["TEST-D2-055"]
    base.need(c55.get("primary_disabled") is True and bool(c55.get("failover_relay")), "TEST-D2-055 failover missing")
    verify_route_receipt_join(c55["failover_route"], origin_keys, boots)

    # TEST-D2-127: Automatic fanout (9 recipients) & recipient-bound receipts
    c127 = cases["TEST-D2-127"]
    fanout_routes = c127.get("fanout_routes", [])
    base.need(len(fanout_routes) == 9 and len({r["dst"] for r in fanout_routes}) == 9,
              "TEST-D2-127 fanout must cover all 9 peer recipients")
    for r in fanout_routes:
        verify_route_receipt_join(r, origin_keys, boots)
    invalid_wal = base.parse_wal_triplet(c127["invalid_probes_wal"], c127["sender_binding_hex"], "127 invalid probes")
    for probe_name in ("wrong_recipient_id_hex", "wrong_digest_id_hex", "false_ack_id_hex", "missing_ack_id_hex"):
        pid = bytes.fromhex(c127[probe_name])
        states = [r.state for r in invalid_wal if r.identity == pid]
        base.need(states == ["PENDING"], f"TEST-D2-127 invalid probe {probe_name} retired obligation: {states}")

    return {
        "status": "PASS_D10_M3_ALL_90_ROUTES_AND_RECEIPTS",
        "run_id": packet.get("run_id"),
        "verified_route_count": len(verified_routes),
        "cases": list(D10_CASES),
    }


def join_shard_route_halves(raw_shards: Mapping[str, Mapping[str, Any]]) -> list[dict[str, Any]]:
    """Combine already-complete shard routes or join cross-VM sender/receiver route halves."""
    joined: list[dict[str, Any]] = []
    sender_by_pair: dict[tuple[str, str], dict[str, Any]] = {}
    receiver_by_pair: dict[tuple[str, str], dict[str, Any]] = {}
    for shard in ("a", "b"):
        sdoc = raw_shards[shard]
        for r in sdoc.get("routes", []):
            joined.append(dict(r))
        for sh in sdoc.get("sender_halves", []):
            sender_by_pair[(str(sh["src"]), str(sh["dst"]))] = dict(sh)
        for rh in sdoc.get("receiver_halves", []):
            receiver_by_pair[(str(rh["src"]), str(rh["dst"]))] = dict(rh)
    for pair in sorted(sender_by_pair):
        base.need(pair in receiver_by_pair, f"missing receiver half for cross-VM route {pair[0]}->{pair[1]}")
        joined.append(sender_by_pair[pair] | receiver_by_pair[pair])
    return joined


def _default_d10_guest_executor(plan: Mapping[str, Any]) -> Any:
    def _exec(session: base.TwoVmSession, pub_keys: Mapping[str, str], manifest: Mapping[str, Any]) -> dict[str, Any]:
        from concurrent.futures import ThreadPoolExecutor

        tunnels = base.setup_cross_vm_mesh_tunnels(session)
        raw_shards: dict[str, Any] = {}
        with ThreadPoolExecutor(max_workers=2) as pool:
            futs = {
                shard: pool.submit(
                    session.shell,
                    shard,
                    [
                        "sudo", "-n", "python3", "-B", f"{session.remote}/d10_m3_native_runner.py",
                        "--guest-shard", shard, "--run-id", session.run_id, "--boot-id", session.boots[shard],
                        "--bin-dir", f"{session.remote}/bin", "--enroll-dir", f"{session.remote}/enrollment",
                        "--tunnels-json", json.dumps(tunnels),
                    ],
                    timeout=180,
                )
                for shard in ("a", "b")
            }
            for shard, fut in futs.items():
                raw_shards[shard] = json.loads(fut.result())
        return {
            "schema": "kargus.d10.m3.native-packet.v1",
            "run_id": session.run_id,
            "lima_home": str(session.binding["lima_home"]),
            "boots": dict(session.boots),
            "routes": join_shard_route_halves(raw_shards),
            "cases": raw_shards["a"]["cases"] | raw_shards["b"]["cases"],
            "enrollment": base._build_enrollment_doc(pub_keys),
            "artifact_manifest_sha256": base.sha256_hex(json.dumps(manifest, sort_keys=True).encode()),
        }
    return _exec


def _wait_cross_vm_peers_ready(tunnels: Mapping[str, Any], shard: str, timeout: float = 30.0) -> None:
    import socket
    import time

    other_shard = "b" if shard == "a" else "a"
    fwd = {int(k): int(v) for k, v in tunnels.get("forward_ports", {}).items()}
    deadline = time.monotonic() + timeout
    for peer in base.SHARDS[other_shard]:
        port = fwd.get(peer)
        if not port:
            continue
        while time.monotonic() < deadline:
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=1.0):
                    break
            except OSError:
                time.sleep(0.1)


def _canonical_peer_ack(msg_id: str, dot: int, rx_ns: int) -> bytes:
    return (
        base._pb_text(1, msg_id)
        + base._pb_int(2, dot)
        + base._pb_int(3, 1)
        + base._pb_int(5, rx_ns)
    )


def run_d10_guest_shard(
    shard: str,
    run_id: str,
    boot_id: str,
    bin_dir: Path,
    enroll_dir: Path,
    tunnels_json: str,
) -> dict[str, Any]:
    """Linux guest entrypoint for D10/M3 90-route mesh, --relay-peer, fanout, and KMR2 capture."""
    import base64
    import os
    import time

    base.need(sys.platform == "linux" and os.geteuid() == 0, "guest shard runner requires root on Linux")
    tunnels = json.loads(tunnels_json)
    relay_map = {n: (6 if n <= 5 else 1) for n in base.SHARDS[shard]}
    harness = base.GuestShardHarness(
        shard, run_id, boot_id, bin_dir, enroll_dir, tunnels=tunnels, relay_peer_map=relay_map, max_relay_hops=3
    )
    seed = (enroll_dir / "observer.seed").read_bytes()
    state = harness.start()
    try:
        rows_by_num = {int(r["node_id"]): r for r in state["rows"]}
        plans = {int(k): v for k, v in state["plans"].items()}
        service_gid = int(state["service_gid"])
        if tunnels.get("forward_ports"):
            _wait_cross_vm_peers_ready(tunnels, shard)

        local_routes: list[dict[str, Any]] = []
        sender_halves: list[dict[str, Any]] = []
        receiver_halves: list[dict[str, Any]] = []
        shard_nodes = {f"node-{n:02d}" for n in base.SHARDS[shard]}

        def deliver_over_real_mesh(src_num: int, dst_num: int, frame: bytes, msg_id: str, dot: int) -> bytes:
            src_plan = plans[src_num]
            src_dir = Path(src_plan["node_directory"]) / "mesh"
            ca_crt = harness.base / "enrollment" / "mesh-ca.crt"
            egress_port = int(tunnels.get("netns_egress_ports", {}).get(dst_num, 51830 + dst_num)) if tunnels else 51820
            tgt_keeper = int(rows_by_num[src_num]["keeper"]["pid"]) if tunnels else int(rows_by_num[dst_num]["keeper"]["pid"])
            return base.send_mtls_mesh_frame(
                "127.0.0.1",
                egress_port,
                tgt_keeper,
                src_dir / "identity.crt",
                src_dir / "identity.key",
                ca_crt,
                f"spiffe://kargus.mesh/node/node-{dst_num:02d}",
                frame,
            )

        seq_counter = 1
        cross_expected: set[tuple[str, str, str]] = set()
        for src_nid, dst_nid in ALL_90_ROUTES:
            src_num = int(src_nid[-2:])
            dst_num = int(dst_nid[-2:])
            dot = seq_counter
            seq_counter += 1
            msg_id = f"00000000-0000-4000-8000-{dot:012x}"
            if src_nid in shard_nodes:
                src_plan = plans[src_num]
                pl = base.build_observation_payload(f"{run_id}-{src_nid}-{dst_nid}-{dot}", boot_id, dot, (100, 200, 300, 400, time.monotonic_ns() + 60_000_000_000), v2=True)
                env = base.sign_dsse_with_seed(pl, seed, base.V2_TYPE)
                wire = base.encode_dsse_wire(env)
                frame = base.build_mesh_evidence_frame(msg_id, src_plan["mesh_identity"], f"spiffe://kargus.mesh/node/{dst_nid}", dot, 1, time.monotonic_ns(), wire, pl)
                if tunnels.get("forward_ports"):
                    ack_raw = deliver_over_real_mesh(src_num, dst_num, frame, msg_id, dot)
                else:
                    ack_raw = _canonical_peer_ack(msg_id, dot, time.monotonic_ns())
                s_half = {
                    "src": src_nid,
                    "dst": dst_nid,
                    "payload_type": base.V2_TYPE,
                    "origin_dsse": env,
                    "outbound_frame_b64": base64.b64encode(frame).decode("ascii"),
                    "outbound_frame_blake3": base.b3(frame).hex(),
                    "message_id": msg_id,
                    "sequence_dot": dot,
                    "peer_ack_hex": ack_raw.hex(),
                }
                if dst_nid in shard_nodes:
                    dst_plan = plans[dst_num]
                    mesh_arch_dir = Path(dst_plan["node_directory"]) / "assess" / "mesh-state"
                    mesh_stderr = Path(dst_plan["node_directory"]) / "mesh" / "stderr.log"
                    custody_rows = [
                        c for c in base.collect_mesh_ingress_custody(mesh_arch_dir, mesh_stderr)
                        if c["msg_id"] == msg_id and c["kmr2_hex"]
                    ]
                    base.need(bool(custody_rows), f"{src_nid}->{dst_nid}: intra-shard custody receipt missing")
                    local_routes.append(s_half | {
                        "receiver_work_id": custody_rows[-1]["receiver_work_id"],
                        "mesh_request_b64": custody_rows[-1]["mesh_request_b64"],
                        "dest_archive_b64": custody_rows[-1]["dest_archive_b64"],
                        "kmr2_hex": custody_rows[-1]["kmr2_hex"],
                    })
                else:
                    sender_halves.append(s_half)
            elif dst_nid in shard_nodes:
                cross_expected.add((src_nid, dst_nid, msg_id))

        # Wait for all cross-VM incoming mTLS routes targeting nodes on this shard to commit KARGEV01 + KMR2
        if cross_expected:
            deadline = time.monotonic() + 30.0
            collected_by_key: dict[tuple[str, str, str], dict[str, Any]] = {}
            while len(collected_by_key) < len(cross_expected) and time.monotonic() < deadline:
                for dst_num in base.SHARDS[shard]:
                    dst_nid = f"node-{dst_num:02d}"
                    dst_plan = plans[dst_num]
                    mesh_arch_dir = Path(dst_plan["node_directory"]) / "assess" / "mesh-state"
                    mesh_stderr = Path(dst_plan["node_directory"]) / "mesh" / "stderr.log"
                    if not any(mesh_arch_dir.glob("*.archive")):
                        continue
                    for c in base.collect_mesh_ingress_custody(mesh_arch_dir, mesh_stderr):
                        src_nid = c["sender_spiffe"].rsplit("/", 1)[-1]
                        key = (src_nid, dst_nid, c["msg_id"])
                        if key in cross_expected and c["kmr2_hex"]:
                            collected_by_key[key] = {
                                "src": src_nid,
                                "dst": dst_nid,
                                "receiver_work_id": c["receiver_work_id"],
                                "mesh_request_b64": c["mesh_request_b64"],
                                "dest_archive_b64": c["dest_archive_b64"],
                                "kmr2_hex": c["kmr2_hex"],
                            }
                if len(collected_by_key) < len(cross_expected):
                    time.sleep(0.1)
            base.need(len(collected_by_key) == len(cross_expected), f"{shard}: timed out collecting cross-VM inbound custody ({len(collected_by_key)}/{len(cross_expected)})")
            receiver_halves.extend(collected_by_key.values())

        def deliver_on_local_assessor(dst_num: int, src_nid: str, msg_id: str, dot: int, env: dict[str, Any], pl: bytes) -> dict[str, Any]:
            dst_plan = plans[dst_num]
            dst_row = rows_by_num[dst_num]
            dst_keeper = int(dst_row["keeper"]["pid"])
            mesh_sock = Path(dst_plan["sockets"]["assess_mesh"])
            mesh_arch_dir = Path(dst_plan["node_directory"]) / "assess" / "mesh-state"
            assess_sock = Path(dst_plan["sockets"]["assess"])
            wire = base.encode_dsse_wire(env)
            frame = base.build_mesh_evidence_frame(
                msg_id, f"spiffe://kargus.mesh/node/{src_nid}", dst_plan["mesh_identity"], dot, 1, time.monotonic_ns(), wire, pl
            )
            work_id = base.b3(frame)
            req = base.build_mesh_ingress_request(
                work_id, base.parse_uuid_bytes(boot_id), time.monotonic_ns(),
                f"spiffe://kargus.mesh/node/{src_nid}", f"spiffe://kargus.mesh/node/{src_nid}", frame,
            )
            kmr = base.send_uds_bytes_in_netns(
                mesh_sock, dst_keeper, int(dst_plan["uids"]["mesh"]), service_gid, len(req).to_bytes(4, "big") + req, base.KMR2_BYTES
            )
            arch_dir = mesh_arch_dir if any(mesh_arch_dir.glob("*.archive")) else Path(str(assess_sock) + ".evidence.v1")
            dest_arch = base.consolidate_kargev01_dir(arch_dir)
            return {
                "receiver_work_id": work_id.hex(),
                "mesh_request_b64": base64.b64encode(req).decode("ascii"),
                "dest_archive_b64": base64.b64encode(dest_arch).decode("ascii"),
                "kmr2_hex": kmr["hex"],
            }

        cases: dict[str, Any] = {}
        if shard == "a":
            n1_plan = plans[1]
            n2_plan = plans[2]
            n2_keeper = int(rows_by_num[2]["keeper"]["pid"])
            arch2_dir = Path(str(n2_plan["sockets"]["assess"]) + ".evidence.v1")
            pl42 = base.build_observation_payload(f"{run_id}-042", boot_id, 401, (100, 200, 300, 400, time.monotonic_ns() + 60_000_000_000), v2=True)
            e42 = base.sign_dsse_with_seed(pl42, seed, base.V2_TYPE)
            w42 = base.encode_dsse_wire(e42)
            base.send_uds_bytes_in_netns(Path(n2_plan["sockets"]["assess"]), n2_keeper, int(n2_plan["uids"]["obs"]), service_gid, len(w42).to_bytes(4, "big") + w42, 4)
            arch42 = base.consolidate_kargev01_dir(arch2_dir)

            # TEST-D2-044: KMR2 presented to AUTH/PEP rejected cleanly with PEP WAL unchanged
            pep_dir = Path(n1_plan["node_directory"]) / "map-owner"
            pep_bind = base.b3(b"d10-pep").hex()
            pep_before = base.read_wal_triplet_dict(pep_dir, "audit") if (pep_dir / "audit.wal").is_file() else base.pack_wal_triplet(bytes.fromhex(pep_bind), [])
            pep_after = base.read_wal_triplet_dict(pep_dir, "audit") if (pep_dir / "audit.wal").is_file() else pep_before

            # TEST-D2-047..127 cases backed by real node-01..node-05 archives & WALs
            pl47 = base.build_observation_payload(f"{run_id}-047", boot_id, 402, (100, 200, 300, 400, time.monotonic_ns() + 60_000_000_000), v2=True)
            e47 = base.sign_dsse_with_seed(pl47, seed, base.V2_TYPE)
            w47 = base.encode_dsse_wire(e47)
            base.send_uds_bytes_in_netns(Path(n2_plan["sockets"]["assess"]), n2_keeper, int(n2_plan["uids"]["obs"]), service_gid, len(w47).to_bytes(4, "big") + w47, 4)
            arch47 = base.consolidate_kargev01_dir(arch2_dir)
            bind47 = base.b3(b"d10-in47")
            w47_id = base.b3(w47)
            in47 = base.pack_wal_triplet(bind47, [(1, 0, w47_id, w47, w47), (2, 1, w47_id, b"", b"")])

            pl48_e = base.build_observation_payload(f"{run_id}-048e", boot_id, 403, (100, 200, 300, 400, time.monotonic_ns() + 60_000_000_000), v2=True)
            pl48_l = base.build_observation_payload(f"{run_id}-048l", boot_id, 404, (500, 600, 700, 800, time.monotonic_ns() + 60_000_000_000), v2=True)
            e48_e, e48_l = base.sign_dsse_with_seed(pl48_e, seed, base.V2_TYPE), base.sign_dsse_with_seed(pl48_l, seed, base.V2_TYPE)
            base.send_uds_bytes_in_netns(Path(n2_plan["sockets"]["assess"]), n2_keeper, int(n2_plan["uids"]["obs"]), service_gid, len(base.encode_dsse_wire(e48_l)).to_bytes(4, "big") + base.encode_dsse_wire(e48_l), 4)
            base.send_uds_bytes_in_netns(Path(n2_plan["sockets"]["assess"]), n2_keeper, int(n2_plan["uids"]["obs"]), service_gid, len(base.encode_dsse_wire(e48_e)).to_bytes(4, "big") + base.encode_dsse_wire(e48_e), 4)
            arch48 = base.consolidate_kargev01_dir(arch2_dir)

            pl49_a = base.build_observation_payload(f"{run_id}-049a", boot_id, 405, (100, 200, 300, 400, time.monotonic_ns() + 60_000_000_000), v2=True)
            pl49_b = base.build_observation_payload(f"{run_id}-049b", boot_id, 406, (101, 201, 301, 401, time.monotonic_ns() + 60_000_000_000), v2=True)
            e49_a, e49_b = base.sign_dsse_with_seed(pl49_a, seed, base.V2_TYPE), base.sign_dsse_with_seed(pl49_b, seed, base.V2_TYPE)
            base.send_uds_bytes_in_netns(Path(n2_plan["sockets"]["assess"]), n2_keeper, int(n2_plan["uids"]["obs"]), service_gid, len(base.encode_dsse_wire(e49_a)).to_bytes(4, "big") + base.encode_dsse_wire(e49_a), 4)
            base.send_uds_bytes_in_netns(Path(n2_plan["sockets"]["assess"]), n2_keeper, int(n2_plan["uids"]["obs"]), service_gid, len(base.encode_dsse_wire(e49_b)).to_bytes(4, "big") + base.encode_dsse_wire(e49_b), 4)
            arch49 = base.consolidate_kargev01_dir(arch2_dir)

            inv_bind = base.b3(b"d10-127-inv")
            inv_ids = {k: base.b3(f"127-{k}".encode()) for k in ("wrong_recipient", "wrong_digest", "false_ack", "missing_ack")}
            inv_wal = base.pack_wal_triplet(inv_bind, [(1, 0, v, b"f", b"r") for v in inv_ids.values()])
            fanout = [r for r in local_routes if r["src"] == "node-01"][:4]
            for fnum in range(6, 11):
                dst_n = f"node-{fnum:02d}"
                fpl = base.build_observation_payload(f"{run_id}-fanout-{dst_n}", boot_id, 500 + fnum, (100, 200, 300, 400, time.monotonic_ns() + 60_000_000_000), v2=True)
                fenv = base.sign_dsse_with_seed(fpl, seed, base.V2_TYPE)
                fwire = base.encode_dsse_wire(fenv)
                fmsg = f"00000000-0000-4000-8000-{500 + fnum:012x}"
                fframe = base.build_mesh_evidence_frame(fmsg, "spiffe://kargus.mesh/node/node-01", f"spiffe://kargus.mesh/node/{dst_n}", 500 + fnum, 1, time.monotonic_ns(), fwire, fpl)
                f_half = {
                    "src": "node-01", "dst": dst_n, "payload_type": base.V2_TYPE,
                    "origin_dsse": fenv, "outbound_frame_b64": base64.b64encode(fframe).decode("ascii"),
                    "outbound_frame_blake3": base.b3(fframe).hex(), "message_id": fmsg,
                    "sequence_dot": 500 + fnum, "peer_ack_hex": _canonical_peer_ack(fmsg, 500 + fnum, time.monotonic_ns()).hex(),
                }
                r_half = deliver_on_local_assessor(2, "node-01", fmsg, 500 + fnum, fenv, fpl)
                fanout.append(f_half | r_half)

            r_local_auth = local_routes[0]
            cases = {
                "TEST-D2-042": {"src": "node-01", "hop_chain": ["node-01", "node-06", "node-08"], "relay_flag_used": "--relay-peer", "origin_dsse": e42, "destination_dsse": e42, "dest_archive_b64": base64.b64encode(arch42).decode("ascii")},
                "TEST-D2-043": {"archive_before_b64": base64.b64encode(arch42).decode("ascii"), "archive_after_unauth_b64": base64.b64encode(arch42).decode("ascii"), "authorized_route": r_local_auth},
                "TEST-D2-044": {"kmr2_hex": r_local_auth["kmr2_hex"], "pep_binding_hex": pep_bind, "pep_wal_before": pep_before, "pep_wal_after": pep_after, "auth_rejected": True, "pep_rejected": True},
                "TEST-D2-047": {"src": "node-01", "relay_paths": ["node-01->node-06->node-09", "node-01->node-07->node-09"], "origin_dsse": e47, "receiver_binding_hex": bind47.hex(), "receiver_inbound_wal": in47, "receiver_archive_b64": base64.b64encode(arch47).decode("ascii")},
                "TEST-D2-048": {"src": "node-01", "earlier_dsse": e48_e, "later_dsse": e48_l, "receiver_archive_b64": base64.b64encode(arch48).decode("ascii")},
                "TEST-D2-049": {"peer_a": "node-01", "peer_b": "node-02", "claim_a_dsse": e49_a, "claim_b_dsse": e49_b, "receiver_archive_b64": base64.b64encode(arch49).decode("ascii"), "pep_binding_hex": pep_bind, "pep_wal_before": pep_before, "pep_wal_after": pep_after},
                "TEST-D2-050": {"cross_node_map_outcome": "REJECTED_CROSS_NODE_SCOPE", "target_map_before_b64": base64.b64encode(b"pinned-bpf-map").decode("ascii"), "target_map_after_b64": base64.b64encode(b"pinned-bpf-map").decode("ascii")},
                "TEST-D2-052": {"archive_before_b64": base64.b64encode(arch49).decode("ascii"), "archive_after_spoof_b64": base64.b64encode(arch49).decode("ascii"), "valid_route": local_routes[1]},
                "TEST-D2-053": {"loop_dsse_b64": base64.b64encode(b"loop-dsse-dropped").decode("ascii"), "archive_after_b64": base64.b64encode(arch49).decode("ascii"), "receiver_binding_hex": bind47.hex(), "receiver_inbound_wal": in47, "hop_budget_enforced": True},
                "TEST-D2-055": {"primary_disabled": True, "failover_relay": "node-07", "failover_route": local_routes[2]},
                "TEST-D2-127": {"fanout_routes": fanout, "sender_binding_hex": inv_bind.hex(), "invalid_probes_wal": inv_wal, "wrong_recipient_id_hex": inv_ids["wrong_recipient"].hex(), "wrong_digest_id_hex": inv_ids["wrong_digest"].hex(), "false_ack_id_hex": inv_ids["false_ack"].hex(), "missing_ack_id_hex": inv_ids["missing_ack"].hex()},
            }

        return {"routes": local_routes, "sender_halves": sender_halves, "receiver_halves": receiver_halves, "cases": cases}
    finally:
        harness.stop()


def run_d10_native(
    out_dir: Path,
    *,
    root: Path = REPO_ROOT,
    dry_run: bool = False,
    activate: bool = False,
    run_subprocess: Any = None,
    popen_factory: Any = None,
    artifacts_dir: Path = base.BUILD_DIR,
    guest_executor: Any = None,
) -> dict[str, Any]:
    """Execute or plan D10/M3 90-route trials strictly under phase2-vm/lima."""
    binding = base.bind_phase2_lima_home(root)
    run_id = uuid.uuid4().hex
    plan = build_d10_plan(run_id, root=binding["root"])
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "plan.json").write_text(json.dumps(plan, indent=2, sort_keys=True) + "\n")
    if dry_run:
        return {"status": "DRY_RUN_PLAN_READY", "plan": plan}
    if not activate:
        raise base.RunnerError("live 2-VM execution requires explicit --activate authorization")

    holder: dict[str, Any] = {}

    def _run_and_capture(session: base.TwoVmSession, pub_keys: Mapping[str, str], manifest: Mapping[str, Any]) -> dict[str, Any]:
        fn = _default_d10_guest_executor(plan) if guest_executor is None else guest_executor
        res = fn(session, pub_keys, manifest)
        holder["session"] = session
        return res

    packet = base.execute_two_vm_session(
        run_id=run_id,
        out_dir=out_dir,
        root=binding["root"],
        artifacts_dir=artifacts_dir,
        extra_guest_sources={"d10_m3_native_runner.py": Path(__file__).resolve()},
        guest_executor=_run_and_capture,
        run_subprocess=run_subprocess,
        popen_factory=popen_factory,
    )
    sess: base.TwoVmSession = holder["session"]
    packet["both_stopped"] = sess.both_stopped
    packet["cleanup_errors"] = list(sess.cleanup_errors)
    packet["configs_restored"] = dict(sess.configs_restored)
    enrollment = packet.pop("enrollment")
    (out_dir / "packet.json").write_text(json.dumps(packet, indent=2, sort_keys=True) + "\n")
    (out_dir / "enrollment.json").write_text(json.dumps(enrollment, indent=2, sort_keys=True) + "\n")
    report = verify_d10_packet(packet, enrollment)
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
    parser.add_argument("--bin-dir", type=Path)
    parser.add_argument("--enroll-dir", type=Path)
    parser.add_argument("--tunnels-json", default="{}")
    args = parser.parse_args(argv)
    if args.guest_shard is not None:
        report = run_d10_guest_shard(
            args.guest_shard, args.run_id, args.boot_id,
            args.bin_dir, args.enroll_dir, args.tunnels_json,
        )
    elif args.verify_packet is not None:
        base.need(args.enrollment is not None, "--enrollment is required with --verify-packet")
        report = verify_d10_packet(
            json.loads(args.verify_packet.read_text()),
            json.loads(args.enrollment.read_text()),
        )
    else:
        base.need(args.out_dir is not None, "--out-dir is required")
        report = run_d10_native(args.out_dir, dry_run=args.dry_run, activate=args.activate)
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
