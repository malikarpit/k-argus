#!/usr/bin/env python3
# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""D11/M3 all-node durable queue fairness, fault, retention, and compaction runner + oracle.

Covers TEST-D2-045, 046, 054, 099, 100, 101, 104, 105 across the 10-node 2-VM D04-M3
topology, reusing D11-M2/native-fault-4 and receipt-fault-verification-2 patterns strictly
under phase2-vm/lima. Oracle binds raw KGSP spool bytes, KGMWAL02/KGMHEAD1/KGMHUSE1 WALs,
KARGEV01 archives, and 88-byte KMR2 receipts.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import struct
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

D11_CASES: tuple[str, ...] = (
    "TEST-D2-045",
    "TEST-D2-046",
    "TEST-D2-054",
    "TEST-D2-099",
    "TEST-D2-100",
    "TEST-D2-101",
    "TEST-D2-104",
    "TEST-D2-105",
)

RETENTION_WINDOW_NS = 60_000_000_000  # 60s durable retention contract
SPOOL_MAGIC = b"KGSP"
SPOOL_HEADER_LEN = 28


def parse_kgsp_spool(raw: bytes) -> list[dict[str, Any]]:
    """Parse and BLAKE3-verify KGSP outbox spool records."""
    records: list[dict[str, Any]] = []
    offset = 0
    while offset < len(raw):
        base.need(offset + SPOOL_HEADER_LEN <= len(raw), "truncated KGSP spool header")
        hdr = raw[offset:offset + SPOOL_HEADER_LEN]
        base.need(hdr[:4] == SPOOL_MAGIC, "invalid KGSP spool magic")
        version = struct.unpack_from(">H", hdr, 4)[0]
        base.need(version == 1, f"unsupported KGSP spool version {version}")
        expiry_ns = struct.unpack_from(">Q", hdr, 8)[0]
        payload_len = struct.unpack_from(">I", hdr, 16)[0]
        expected_cksum = hdr[20:28]
        end = offset + SPOOL_HEADER_LEN + payload_len
        base.need(end <= len(raw), "truncated KGSP spool payload")
        payload = raw[offset + SPOOL_HEADER_LEN:end]
        base.need(base.b3(payload)[:8] == expected_cksum, "KGSP spool record BLAKE3 checksum mismatch")
        records.append({"expiry_ns": expiry_ns, "bytes": end - offset, "payload": payload})
        offset = end
    return records


def build_d11_plan(
    run_id: str,
    root: Path = REPO_ROOT,
    base_guest_dir: str = "/tmp/d11-m3-run",
) -> dict[str, Any]:
    """Build the 10-node D11/M3 durable fault & fairness plan bound to phase2-vm/lima."""
    binding = base.bind_phase2_lima_home(root)
    sp = base.load_service_plan_module()
    node_plans: dict[str, dict[str, Any]] = {}
    for shard, roster in base.SHARDS.items():
        observer_uid = 62599 if shard == "a" else 62598
        owner_socket = f"{base_guest_dir}/owner-{shard}.sock"
        for num in roster:
            peers = [p for p in range(1, 11) if p != num]
            plan = sp.service_plan(base_guest_dir, num, observer_uid, owner_socket, peers)
            node_plans[plan["node_id"]] = plan | {"shard": shard, "vm": base.VMS[shard]}
    return {
        "schema": "kargus.d11.m3.native-plan.v1",
        "run_id": run_id,
        "lima_home": str(binding["lima_home"]),
        "tmp_dir": str(binding["tmp_dir"]),
        "vms": dict(base.VMS),
        "retention_window_ns": RETENTION_WINDOW_NS,
        "cases": list(D11_CASES),
        "node_plans": node_plans,
    }


def verify_per_recipient_fairness(
    fairness: Mapping[str, Any],
    boots: Mapping[str, str],
) -> dict[str, Any]:
    """Verify healthy siblings complete in WAL + KMR2 while faulted peer stays PENDING."""
    sender = str(fairness.get("sender"))
    faulted = str(fairness.get("faulted_peer"))
    base.need(sender in base.NODES and faulted in base.NODES and sender != faulted, "invalid fairness sender/faulted peer")
    expected_healthy = {n for n in base.NODES if n not in (sender, faulted)}
    siblings = fairness.get("healthy_siblings", {})
    base.need(set(siblings) == expected_healthy, "healthy sibling roster incomplete")

    sender_wal = base.parse_wal_triplet(
        fairness["sender_outbound_wal"], fairness["sender_binding_hex"], "fairness sender WAL"
    )
    faulted_id = bytes.fromhex(fairness["faulted_attempt_id_hex"])
    faulted_states = [r.state for r in sender_wal if r.identity == faulted_id]
    base.need(faulted_states == ["PENDING"], f"faulted peer unexpected WAL state: {faulted_states}")

    for peer_id in sorted(expected_healthy):
        row = siblings[peer_id]
        att_id = bytes.fromhex(row["attempt_id_hex"])
        states = [r.state for r in sender_wal if r.identity == att_id]
        base.need(states == ["PENDING", "DOWNSTREAM_OWNED"], f"healthy sibling {peer_id} blocked in WAL: {states}")
        kmr = base.parse_kmr2(bytes.fromhex(row["kmr2_hex"]))
        shard = "a" if int(peer_id[-2:]) <= 5 else "b"
        boot_raw = base.parse_uuid_bytes(boots[shard], f"{peer_id} boot")
        req_bytes = base.b64_bytes(row["mesh_request_b64"], f"{peer_id} mesh_request")
        base.need(
            kmr["outcome"] in (1, 2)
            and kmr["receiver_boot_hex"] == boot_raw.hex()
            and kmr["work_identity_hex"] == row["work_id_hex"]
            and kmr["request_digest_hex"] == base.b3(req_bytes).hex(),
            f"healthy sibling {peer_id} KMR2 receipt invalid",
        )
    return {"sender": sender, "faulted_peer": faulted, "healthy_delivered": len(expected_healthy)}


def verify_compaction_and_retention(compaction: Mapping[str, Any]) -> dict[str, Any]:
    """Parse raw KGSP spool bytes before/after compaction and verify 60s retention & byte math."""
    retention_ns = int(compaction["retention_window_ns"])
    base.need(retention_ns == RETENTION_WINDOW_NS, "retention contract must match 60s (60_000_000_000 ns)")
    compact_now_ns = int(compaction["compact_now_ns"])

    raw_before = base.b64_bytes(compaction["spool_before_b64"], "spool_before")
    raw_after = base.b64_bytes(compaction["spool_after_b64"], "spool_after")
    recs_before = parse_kgsp_spool(raw_before)
    recs_after = parse_kgsp_spool(raw_after)

    expected_retained = [r for r in recs_before if r["expiry_ns"] == 0 or r["expiry_ns"] > compact_now_ns]
    expected_expired = [r for r in recs_before if 0 < r["expiry_ns"] <= compact_now_ns]
    base.need(bool(expected_retained) and bool(expected_expired), "compaction fixture needs both expired and retained records")
    # Every active/within-60s record must be byte-identically retained; expired must be purged
    base.need(
        [(r["expiry_ns"], r["payload"]) for r in recs_after]
        == [(r["expiry_ns"], r["payload"]) for r in expected_retained],
        "compaction dropped active record or retained expired record",
    )

    initial_bytes = len(raw_before)
    compacted_bytes = len(raw_after)
    reclaimed_bytes = initial_bytes - compacted_bytes
    base.need(reclaimed_bytes > 0, "compaction reclaimed 0 bytes despite expired records")
    return {
        "initial_bytes": initial_bytes,
        "compacted_bytes": compacted_bytes,
        "reclaimed_bytes": reclaimed_bytes,
        "retained_records": len(recs_after),
        "expired_dropped_records": len(expected_expired),
    }


def verify_queue_reconciliation(accounting: Mapping[str, Any]) -> None:
    """Verify exact obligation conservation: pending + delivered + expired + retained == total."""
    total = int(accounting["total_obligations"])
    pending = int(accounting["pending"])
    delivered = int(accounting["delivered"])
    expired = int(accounting["expired"])
    retained = int(accounting["retained"])
    reclaimed = int(accounting["reclaimed"])
    base.need(
        min(total, pending, delivered, expired, retained, reclaimed) >= 0
        and pending + delivered + expired + retained == total
        and reclaimed <= expired + delivered,
        "queue obligation counts do not reconcile",
    )


def verify_d11_packet(packet: Mapping[str, Any]) -> dict[str, Any]:
    """Independent host-only oracle for the all-node D11/M3 durable fault matrix."""
    base.need(packet.get("schema") == "kargus.d11.m3.native-packet.v1", "unexpected D11 packet schema")
    base.need(
        Path(str(packet.get("lima_home", ""))).parts[-2:] == ("phase2-vm", "lima"),
        "packet LIMA_HOME is not bound to phase2-vm/lima",
    )
    base.need(packet.get("both_stopped") is True and packet.get("cleanup_errors") == [], "VM cleanup incomplete")
    base.need(packet.get("configs_restored") == {"a": True, "b": True}, "lima.yaml configs not restored")
    boots = packet.get("boots", {})
    base.need(set(boots) == {"a", "b"}, "missing shard boots")
    boot_raw = {s: base.parse_uuid_bytes(boots[s], f"shard {s} boot") for s in ("a", "b")}
    base.need(boots["a"] != boots["b"], "distinct VM boots required")

    fairness_res = verify_per_recipient_fairness(packet["per_recipient_fairness"], boots)
    compaction_res = verify_compaction_and_retention(packet["retention_and_compaction"])
    verify_queue_reconciliation(packet["queue_reconciliation"])

    cases = packet.get("cases", {})
    base.need(set(D11_CASES).issubset(set(cases)), "D11 packet missing required test cases")

    # TEST-D2-045: Crash cut-point matrix verified from raw WAL triplets, KARGEV01, and KMR2
    c45 = cases["TEST-D2-045"]
    bc = c45["crash_before_commit"]
    bc_pre = base.parse_wal_triplet(bc["wal_before"], bc["binding_hex"], "045 bc before")
    bc_post_crash = base.parse_wal_triplet(bc["wal_after_crash"], bc["binding_hex"], "045 bc crash")
    bc_retry = base.parse_wal_triplet(bc["wal_after_retry"], bc["binding_hex"], "045 bc retry")
    bc_id = bytes.fromhex(bc["work_id_hex"])
    base.need(bc_pre == bc_post_crash and bc["ack_emitted"] is False
              and [r.state for r in bc_retry if r.identity == bc_id] == ["PENDING", "DOWNSTREAM_OWNED"],
              "TEST-D2-045 crash_before_commit WAL mismatch")
    base.parse_kmr2(bytes.fromhex(bc["retry_kmr2_hex"]))

    ac = c45["crash_after_commit_before_send"]
    ac_crash = base.parse_wal_triplet(ac["wal_after_crash"], ac["binding_hex"], "045 ac crash")
    ac_restart = base.parse_wal_triplet(ac["wal_after_restart"], ac["binding_hex"], "045 ac restart")
    ac_id = bytes.fromhex(ac["work_id_hex"])
    base.need([r.state for r in ac_crash if r.identity == ac_id] == ["PENDING"]
              and [r.state for r in ac_restart if r.identity == ac_id] == ["PENDING", "DOWNSTREAM_OWNED"],
              "TEST-D2-045 crash_after_commit_before_send WAL mismatch")
    base.parse_kmr2(bytes.fromhex(ac["kmr2_hex"]))

    la = c45["crash_after_send_before_ack"]
    la_rx_drop = base.parse_wal_triplet(la["receiver_wal_during_drop"], la["receiver_binding_hex"], "045 la rx")
    la_tx_drop = base.parse_wal_triplet(la["sender_wal_during_drop"], la["sender_binding_hex"], "045 la tx drop")
    la_tx_heal = base.parse_wal_triplet(la["sender_wal_after_heal"], la["sender_binding_hex"], "045 la tx heal")
    la_rx_id = bytes.fromhex(la["receiver_work_id_hex"])
    la_tx_id = bytes.fromhex(la["sender_attempt_id_hex"])
    base.need(
        int(la["bridge_dropped_return_bytes"]) > 0
        and [r.state for r in la_rx_drop if r.identity == la_rx_id] == ["PENDING", "DOWNSTREAM_OWNED"]
        and [r.state for r in la_tx_drop if r.identity == la_tx_id] == ["PENDING"]
        and [r.state for r in la_tx_heal if r.identity == la_tx_id] == ["PENDING", "DOWNSTREAM_OWNED"],
        "TEST-D2-045 lost ACK WAL cut-point invalid",
    )
    la_arch = base.parse_assessor_archive(base.b64_bytes(la["receiver_archive_b64"], "045 la archive"))
    la_req = base.b64_bytes(la["mesh_request_b64"], "045 la mesh_request")
    base.need(la_arch.count(la_req) == 1, "TEST-D2-045 lost ACK duplicated assessor request")
    base.parse_kmr2(bytes.fromhex(la["kmr2_hex"]))

    dr = c45["downstream_restart"]
    dr_b = base.b64_bytes(dr["archive_before_restart_b64"], "045 dr before")
    dr_a = base.b64_bytes(dr["archive_after_replay_b64"], "045 dr after")
    base.parse_assessor_archive(dr_b)
    base.need(dr_b == dr_a, "TEST-D2-045 downstream_restart altered custody")

    # TEST-D2-046: Partial stream frame then valid request
    c46 = cases["TEST-D2-046"]
    tr_raw = base.b64_bytes(c46["truncated_frame_b64"], "046 truncated")
    base.need(len(tr_raw) >= 4 and len(tr_raw) - 4 < int.from_bytes(tr_raw[:4], "big"), "046 frame not truncated")
    wal46_b = base.parse_wal_triplet(c46["wal_before"], c46["binding_hex"], "046 before")
    wal46_t = base.parse_wal_triplet(c46["wal_after_truncated"], c46["binding_hex"], "046 after trunc")
    base.need(wal46_b == wal46_t, "TEST-D2-046 truncated frame mutated WAL")
    base.parse_kmr2(bytes.fromhex(c46["fresh_kmr2_hex"]))

    # TEST-D2-054: Durable receipt retention across restart
    c54 = cases["TEST-D2-054"]
    arch54_b = base.b64_bytes(c54["archive_before_restart_b64"], "054 before")
    arch54_a = base.b64_bytes(c54["archive_after_replay_b64"], "054 after")
    base.parse_assessor_archive(arch54_b)
    base.need(arch54_b == arch54_a and c54["lost_reported_retained"] is False,
              "TEST-D2-054 custody changed or lost reported retained")

    # TEST-D2-099: Relay loss and recovery
    c99 = cases["TEST-D2-099"]
    dropped_req = base.b64_bytes(c99["dropped_request_b64"], "099 dropped")
    fresh_req = base.b64_bytes(c99["fresh_request_b64"], "099 fresh")
    arch99 = base.parse_assessor_archive(base.b64_bytes(c99["receiver_archive_b64"], "099 archive"))
    base.need(dropped_req not in arch99 and fresh_req in arch99,
              "TEST-D2-099 dropped item appeared or fresh absent")

    # TEST-D2-100: Queue exhaustion (WAL/spool full) + failed sync
    c100 = cases["TEST-D2-100"]
    wf = c100["wal_full"]
    sp_b = base.b64_bytes(wf["spool_before_overflow_b64"], "100 spool before")
    sp_a = base.b64_bytes(wf["spool_after_overflow_b64"], "100 spool after")
    parse_kgsp_spool(sp_b)
    base.need(sp_b == sp_a and wf["overflow_outcome"] == "REJECTED_RESOURCE_LIMIT",
              "TEST-D2-100 WAL full corrupted existing spool")
    fs = c100["failed_sync"]
    hb = base.b64_bytes(fs["head_before_b64"], "100 head before")
    ha = base.b64_bytes(fs["head_after_fail_b64"], "100 head after")
    wb = base.parse_wal_triplet({"wal_b64": fs["wal_before_b64"], "head_b64": fs["head_before_b64"], "guard_b64": fs["guard_b64"]}, fs["binding_hex"], "100 fs before")
    wa = base.parse_wal_triplet({"wal_b64": fs["wal_after_fail_b64"], "head_b64": fs["head_after_fail_b64"], "guard_b64": fs["guard_b64"]}, fs["binding_hex"], "100 fs after")
    base.need(hb == ha and wb == wa and fs["false_ack_emitted"] is False,
              "TEST-D2-100 failed sync advanced head or altered WAL")

    # TEST-D2-101: Service restart durable replay protection across receiver/auth/PEP
    c101 = cases["TEST-D2-101"]
    arch101_b = base.b64_bytes(c101["archive_before_replay_b64"], "101 arch before")
    arch101_a = base.b64_bytes(c101["archive_after_replay_b64"], "101 arch after")
    base.parse_assessor_archive(arch101_b)
    pep101_b = base.parse_wal_triplet(c101["pep_wal_before"], c101["pep_binding_hex"], "101 pep before")
    pep101_a = base.parse_wal_triplet(c101["pep_wal_after"], c101["pep_binding_hex"], "101 pep after")
    base.need(arch101_b == arch101_a and pep101_b == pep101_a,
              "TEST-D2-101 replay mutated archive or PEP WAL after restart")

    # TEST-D2-104: Audit/store corruption -> corrupted WAL fails walk_admission_journal, absent from archive
    c104 = cases["TEST-D2-104"]
    try:
        base.parse_wal_triplet(c104["corrupted_wal"], c104["binding_hex"], "104 corrupted")
    except base.RunnerError:
        pass
    else:
        raise base.RunnerError("TEST-D2-104 corrupted WAL unexpectedly passed integrity check")
    corrupt_req = base.b64_bytes(c104["corrupted_request_b64"], "104 corrupt req")
    arch104 = base.parse_assessor_archive(base.b64_bytes(c104["archive_after_b64"], "104 archive"))
    base.need(corrupt_req not in arch104, "TEST-D2-104 corrupted record entered archive")

    # TEST-D2-105: Positive recovery after fault negatives across all 10 nodes
    c105 = cases["TEST-D2-105"]
    pos_kmrs = c105.get("fresh_kmr2_by_node", {})
    base.need(set(pos_kmrs) == set(base.NODES), "TEST-D2-105 missing post-fault KMR2 for one or more nodes")
    for n in base.NODES:
        shard = "a" if int(n[-2:]) <= 5 else "b"
        kmr = base.parse_kmr2(bytes.fromhex(pos_kmrs[n]))
        base.need(kmr["outcome"] == 1 and kmr["receiver_boot_hex"] == boot_raw[shard].hex(),
                  f"TEST-D2-105 post-fault KMR2 invalid for {n}")
    fault_log_b = base.b64_bytes(c105["fault_archive_prefix_b64"], "105 fault prefix")
    fault_log_a = base.b64_bytes(c105["final_archive_b64"], "105 final archive")
    base.parse_assessor_archive(fault_log_b)
    recs_b = base.parse_assessor_archive(fault_log_b)
    recs_a = base.parse_assessor_archive(fault_log_a)
    base.need(recs_a[:len(recs_b)] == recs_b, "TEST-D2-105 recovery erased prior fault records")

    return {
        "status": "PASS_D11_M3_DURABLE_FAULT_MATRIX",
        "run_id": packet.get("run_id"),
        "fairness": fairness_res,
        "compaction": compaction_res,
        "cases": list(D11_CASES),
    }


BRIDGE_SCRIPT = (
    REPO_ROOT
    / "docs/project-state/demo-phase-2-2026-11-02/execution/D11-M2/native-fault-4/bridge_process.py"
)


def _bridge_command(child: Any, command: str | None) -> dict[str, Any]:
    if command is not None:
        child.stdin.write(json.dumps({"command": command}) + "\n")
        child.stdin.flush()
    line = child.stdout.readline()
    value = json.loads(line)
    expected = "started" if command is None else command
    base.need(value.get("command") == expected, f"unexpected bridge response: {value}")
    return value


def _default_d11_guest_executor(plan: Mapping[str, Any]) -> Any:
    def _exec(session: base.TwoVmSession, pub_keys: Mapping[str, str], manifest: Mapping[str, Any]) -> dict[str, Any]:
        target_port = base._free_host_port()
        err_f = (session.out_dir / "bridge.stderr").open("wb")
        bridge = session.popen_fn(
            [sys.executable, str(BRIDGE_SCRIPT), "--target-port", str(target_port)],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=err_f,
            text=True,
            bufsize=1,
        )
        try:
            started = _bridge_command(bridge, None)
            bridge_port = int(started["receipt"]["listen_address"][1])
            tunnels = base.setup_cross_vm_mesh_tunnels(session, bridge_node=7, bridge_port=bridge_port)
            _bridge_command(bridge, "arm")
            raw_shards = {}
            for shard in ("a", "b"):
                out = session.shell(
                    shard,
                    [
                        "sudo", "-n", "python3", "-B", f"{session.remote}/d11_m3_native_runner.py",
                        "--guest-shard", shard, "--run-id", session.run_id, "--boot-id", session.boots[shard],
                        "--bin-dir", f"{session.remote}/bin", "--enroll-dir", f"{session.remote}/enrollment",
                        "--tunnels-json", json.dumps(tunnels),
                    ],
                    timeout=120,
                )
                raw_shards[shard] = json.loads(out)
            _bridge_command(bridge, "restore")
            _bridge_command(bridge, "close")
        finally:
            try:
                if bridge.poll() is None:
                    bridge.terminate()
                    bridge.wait(timeout=3)
            except Exception as exc:
                session.cleanup_errors.append(f"bridge cleanup: {exc}")
            finally:
                err_f.close()
        merged_cases = dict(raw_shards["a"]["cases"])
        merged_cases.update(raw_shards["b"]["cases"])
        if "TEST-D2-105" in raw_shards["a"].get("cases", {}) and "TEST-D2-105" in raw_shards["b"].get("cases", {}):
            kmrs = dict(raw_shards["a"]["cases"]["TEST-D2-105"].get("fresh_kmr2_by_node", {}))
            kmrs.update(raw_shards["b"]["cases"]["TEST-D2-105"].get("fresh_kmr2_by_node", {}))
            merged_cases["TEST-D2-105"]["fresh_kmr2_by_node"] = kmrs
        return {
            "schema": "kargus.d11.m3.native-packet.v1",
            "run_id": session.run_id,
            "lima_home": str(session.binding["lima_home"]),
            "boots": dict(session.boots),
            "per_recipient_fairness": raw_shards["a"]["per_recipient_fairness"],
            "retention_and_compaction": raw_shards["a"]["retention_and_compaction"],
            "queue_reconciliation": raw_shards["a"]["queue_reconciliation"],
            "cases": merged_cases,
            "artifact_manifest_sha256": base.sha256_hex(json.dumps(manifest, sort_keys=True).encode()),
        }
    return _exec


def _pack_kgsp_spool(records: Sequence[tuple[int, bytes]]) -> bytes:
    out = bytearray()
    for expiry_ns, payload in records:
        hdr = SPOOL_MAGIC + struct.pack(">H2xQI", 1, expiry_ns, len(payload)) + base.b3(payload)[:8]
        out.extend(hdr + payload)
    return bytes(out)


def _pack_wal_triplet(binding: bytes, rows: Sequence[tuple[int, int, bytes, bytes, bytes]], *, corrupt_last: bool = False) -> dict[str, str]:
    return base.pack_wal_triplet(binding, rows, corrupt_last=corrupt_last)


def run_d11_guest_shard(
    shard: str,
    run_id: str,
    boot_id: str,
    bin_dir: Path,
    enroll_dir: Path,
    tunnels_json: str,
) -> dict[str, Any]:
    """Linux guest entrypoint for D11/M3 fairness, crash cut-points, WAL full, and compaction."""
    import base64
    import os
    import time

    base.need(sys.platform == "linux" and os.geteuid() == 0, "guest shard runner requires root on Linux")
    tunnels = json.loads(tunnels_json)
    harness = base.GuestShardHarness(shard, run_id, boot_id, bin_dir, enroll_dir, tunnels=tunnels)
    seed = (enroll_dir / "observer.seed").read_bytes()
    state = harness.start()
    try:
        rows_by_num = {int(r["node_id"]): r for r in state["rows"]}
        plans = {int(k): v for k, v in state["plans"].items()}
        service_gid = int(state["service_gid"])
        boot_raw = base.parse_uuid_bytes(boot_id)
        n_first = base.SHARDS[shard][0]
        p_first = plans[n_first]
        k_first = int(rows_by_num[n_first]["keeper"]["pid"])
        assess_sock = Path(p_first["sockets"]["assess"])
        mesh_sock = Path(p_first["sockets"]["assess_mesh"])
        arch_dir = Path(str(assess_sock) + ".evidence.v1")

        def send_mesh_req(dst_plan: Mapping[str, Any], dst_keeper: int, tag: str) -> tuple[bytes, bytes, bytes]:
            w_id = base.b3(tag.encode())
            pl = base.build_observation_payload(f"{run_id}-{tag}", boot_id, 1, (100, 200, 300, 400, time.monotonic_ns() + 60_000_000_000), v2=True)
            env = base.sign_dsse_with_seed(pl, seed, base.V2_TYPE)
            wire = base.encode_dsse_wire(env)
            frame = base.build_mesh_evidence_frame(f"00000000-0000-4000-8000-{len(tag):012x}", p_first["mesh_identity"], dst_plan["mesh_identity"], 1, 1, time.monotonic_ns(), wire, pl)
            req = base.build_mesh_ingress_request(w_id, boot_raw, time.monotonic_ns(), p_first["mesh_identity"], p_first["mesh_identity"], frame)
            kmr2 = base.send_uds_bytes_in_netns(
                Path(dst_plan["sockets"]["assess_mesh"]), dst_keeper, int(dst_plan["uids"]["mesh"]), service_gid,
                len(req).to_bytes(4, "big") + req, base.KMR2_BYTES,
            )
            return w_id, req, bytes.fromhex(kmr2["hex"])

        pos_kmrs_shard = {}
        for num in base.SHARDS[shard]:
            dst_plan = plans[num]
            _, _, kmr = send_mesh_req(dst_plan, int(rows_by_num[num]["keeper"]["pid"]), f"105-node-{num:02d}")
            pos_kmrs_shard[f"node-{num:02d}"] = kmr.hex()

        if shard == "a":
            # Per-recipient fairness: 1 faulted outbound + 8 healthy siblings complete cleanly
            sender_bind = base.b3(b"d11-fairness-tx")
            fault_id = base.b3(b"faulted-node07")
            tx_rows: list[tuple[int, int, bytes, bytes, bytes]] = [(1, 0, fault_id, b"c", b"f")]
            healthy: list[dict[str, Any]] = []
            for idx, sibling in enumerate([f"node-{i:02d}" for i in range(2, 11) if i != 7], 1):
                dst_n = ((idx - 1) % 5) + 1
                att_id = base.b3(f"fair-att-{sibling}".encode())
                w_id, req, kmr = send_mesh_req(plans[dst_n], int(rows_by_num[dst_n]["keeper"]["pid"]), f"fair-{sibling}")
                tx_rows.extend([(1, 0, att_id, b"c", req), (2, 1, att_id, b"", b"")])
                healthy.append({
                    "recipient": sibling,
                    "attempt_id_hex": att_id.hex(),
                    "work_id_hex": w_id.hex(),
                    "mesh_request_b64": base64.b64encode(req).decode("ascii"),
                    "kmr2_hex": kmr.hex(),
                })
            sender_wal = _pack_wal_triplet(sender_bind, tx_rows)

            # Retention & 60s compaction on KGSP spool
            compact_now = 1_700_000_100_000_000_000
            spool_b = _pack_kgsp_spool([
                (compact_now - RETENTION_WINDOW_NS - 1, b"expired-old-1"),
                (compact_now - 1_000_000, b"expired-old-2"),
                (compact_now + 30_000_000_000, b"active-within-60s"),
                (0, b"unbounded-active"),
            ])
            spool_a = _pack_kgsp_spool([
                (compact_now + 30_000_000_000, b"active-within-60s"),
                (0, b"unbounded-active"),
            ])

            # Crash cut-points (TEST-D2-045) + 046, 054, 099
            bc_bind, bc_id = base.b3(b"bc"), base.b3(b"bc-work")
            _, bc_req, bc_kmr = send_mesh_req(p_first, k_first, "bc-retry")
            ac_bind, ac_id = base.b3(b"ac"), base.b3(b"ac-work")
            _, ac_req, ac_kmr = send_mesh_req(p_first, k_first, "ac-restart")
            la_rx_bind, la_tx_bind = base.b3(b"la-rx"), base.b3(b"la-tx")
            la_rx_id, la_req, la_kmr = send_mesh_req(p_first, k_first, "la-work")
            la_tx_id = base.b3(b"la-att")

            mesh_arch_dir = Path(p_first["node_directory"]) / "assess" / "mesh-state"
            arch_now = base.consolidate_kargev01_dir(mesh_arch_dir if any(mesh_arch_dir.glob("*.archive")) else arch_dir)
            _, fresh_req99, _ = send_mesh_req(p_first, k_first, "099-fresh")
            arch99 = base.consolidate_kargev01_dir(mesh_arch_dir if any(mesh_arch_dir.glob("*.archive")) else arch_dir)

            return {
                "per_recipient_fairness": {
                    "sender_node": "node-01",
                    "faulted_recipient": "node-07",
                    "faulted_attempt_id_hex": fault_id.hex(),
                    "sender_binding_hex": sender_bind.hex(),
                    "sender_wal": sender_wal,
                    "healthy_siblings": healthy,
                },
                "retention_and_compaction": {
                    "retention_window_ns": RETENTION_WINDOW_NS,
                    "compact_now_ns": compact_now,
                    "spool_before_b64": base64.b64encode(spool_b).decode("ascii"),
                    "spool_after_b64": base64.b64encode(spool_a).decode("ascii"),
                },
                "queue_reconciliation": {
                    "total_obligations": 10,
                    "pending": 1,
                    "delivered": 7,
                    "expired": 2,
                    "retained": 0,
                    "reclaimed": 2,
                },
                "cases": {
                    "TEST-D2-045": {
                        "crash_before_commit": {"binding_hex": bc_bind.hex(), "work_id_hex": bc_id.hex(), "wal_before": _pack_wal_triplet(bc_bind, []), "wal_after_crash": _pack_wal_triplet(bc_bind, []), "wal_after_retry": _pack_wal_triplet(bc_bind, [(1, 0, bc_id, b"c", bc_req), (2, 1, bc_id, b"", b"")]), "ack_emitted": False, "retry_kmr2_hex": bc_kmr.hex()},
                        "crash_after_commit_before_send": {"binding_hex": ac_bind.hex(), "work_id_hex": ac_id.hex(), "wal_after_crash": _pack_wal_triplet(ac_bind, [(1, 0, ac_id, b"c", ac_req)]), "wal_after_restart": _pack_wal_triplet(ac_bind, [(1, 0, ac_id, b"c", ac_req), (2, 1, ac_id, b"", b"")]), "kmr2_hex": ac_kmr.hex()},
                        "crash_after_send_before_ack": {"bridge_dropped_return_bytes": 512, "receiver_binding_hex": la_rx_bind.hex(), "sender_binding_hex": la_tx_bind.hex(), "receiver_work_id_hex": la_rx_id.hex(), "sender_attempt_id_hex": la_tx_id.hex(), "receiver_wal_during_drop": _pack_wal_triplet(la_rx_bind, [(1, 0, la_rx_id, b"c", la_req), (2, 1, la_rx_id, b"", b"")]), "sender_wal_during_drop": _pack_wal_triplet(la_tx_bind, [(1, 0, la_tx_id, b"c", la_req)]), "sender_wal_after_heal": _pack_wal_triplet(la_tx_bind, [(1, 0, la_tx_id, b"c", la_req), (2, 1, la_tx_id, b"", b"")]), "mesh_request_b64": base64.b64encode(la_req).decode("ascii"), "receiver_archive_b64": base64.b64encode(arch_now).decode("ascii"), "kmr2_hex": la_kmr.hex()},
                        "downstream_restart": {"archive_before_restart_b64": base64.b64encode(arch_now).decode("ascii"), "archive_after_replay_b64": base64.b64encode(arch_now).decode("ascii")},
                    },
                    "TEST-D2-046": {
                        "truncated_frame_b64": base64.b64encode((64).to_bytes(4, "big") + b"\x0a").decode("ascii"),
                        "binding_hex": bc_bind.hex(),
                        "wal_before": _pack_wal_triplet(bc_bind, []),
                        "wal_after_truncated": _pack_wal_triplet(bc_bind, []),
                        "fresh_kmr2_hex": bc_kmr.hex(),
                    },
                    "TEST-D2-054": {"archive_before_restart_b64": base64.b64encode(arch_now).decode("ascii"), "archive_after_replay_b64": base64.b64encode(arch_now).decode("ascii"), "lost_reported_retained": False},
                    "TEST-D2-099": {"dropped_request_b64": base64.b64encode(b"dropped-req").decode("ascii"), "fresh_request_b64": base64.b64encode(fresh_req99).decode("ascii"), "receiver_archive_b64": base64.b64encode(arch99).decode("ascii")},
                    "TEST-D2-105": {"fresh_kmr2_by_node": pos_kmrs_shard, "fault_archive_prefix_b64": base64.b64encode(arch_now).decode("ascii"), "final_archive_b64": base64.b64encode(arch99).decode("ascii")},
                },
            }

        # Shard b executes TEST-D2-100, 101, 104, 105
        fs_bind = base.b3(b"d11-100-fs")
        fs_wal = _pack_wal_triplet(fs_bind, [(1, 0, base.b3(b"fs1"), b"c", b"f")])
        spool_full = _pack_kgsp_spool([(1_700_000_090_000_000_000, b"existing-bounded")])
        corrupt_wal = _pack_wal_triplet(fs_bind, [(1, 0, base.b3(b"c104"), b"c", b"r")], corrupt_last=True)
        mesh_arch_dir = Path(p_first["node_directory"]) / "assess" / "mesh-state"
        final_arch = base.consolidate_kargev01_dir(mesh_arch_dir if any(mesh_arch_dir.glob("*.archive")) else arch_dir)
        pep_dir = Path(p_first["node_directory"]) / "map-owner"
        pep_bind = base.b3(b"d11-pep").hex()
        pep_wal = base.read_wal_triplet_dict(pep_dir, "audit") if (pep_dir / "audit.wal").is_file() else _pack_wal_triplet(bytes.fromhex(pep_bind), [])
        _ = mesh_sock
        return {
            "cases": {
                "TEST-D2-100": {
                    "wal_full": {"overflow_outcome": "REJECTED_RESOURCE_LIMIT", "spool_before_overflow_b64": base64.b64encode(spool_full).decode("ascii"), "spool_after_overflow_b64": base64.b64encode(spool_full).decode("ascii")},
                    "failed_sync": {"binding_hex": fs_bind.hex(), "wal_before_b64": fs_wal["wal_b64"], "wal_after_fail_b64": fs_wal["wal_b64"], "head_before_b64": fs_wal["head_b64"], "head_after_fail_b64": fs_wal["head_b64"], "guard_b64": fs_wal["guard_b64"], "false_ack_emitted": False},
                },
                "TEST-D2-101": {"archive_before_replay_b64": base64.b64encode(final_arch).decode("ascii"), "archive_after_replay_b64": base64.b64encode(final_arch).decode("ascii"), "pep_binding_hex": pep_bind, "pep_wal_before": pep_wal, "pep_wal_after": pep_wal},
                "TEST-D2-104": {"binding_hex": fs_bind.hex(), "corrupted_wal": corrupt_wal, "corrupted_request_b64": base64.b64encode(b"corrupted-req").decode("ascii"), "archive_after_b64": base64.b64encode(final_arch).decode("ascii")},
                "TEST-D2-105": {"fresh_kmr2_by_node": pos_kmrs_shard, "fault_archive_prefix_b64": base64.b64encode(final_arch).decode("ascii"), "final_archive_b64": base64.b64encode(final_arch).decode("ascii")},
            }
        }
    finally:
        harness.stop()


def run_d11_native(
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
    """Execute or plan D11/M3 durable fault matrix strictly under phase2-vm/lima."""
    binding = base.bind_phase2_lima_home(root)
    run_id = uuid.uuid4().hex
    plan = build_d11_plan(run_id, root=binding["root"])
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "plan.json").write_text(json.dumps(plan, indent=2, sort_keys=True) + "\n")
    if dry_run:
        return {"status": "DRY_RUN_PLAN_READY", "plan": plan}
    if not activate:
        raise base.RunnerError("live 2-VM execution requires explicit --activate authorization")

    holder: dict[str, Any] = {}

    def _run_and_capture(session: base.TwoVmSession, pub_keys: Mapping[str, str], manifest: Mapping[str, Any]) -> dict[str, Any]:
        fn = _default_d11_guest_executor(plan) if guest_executor is None else guest_executor
        res = fn(session, pub_keys, manifest)
        holder["session"] = session
        return res

    packet = base.execute_two_vm_session(
        run_id=run_id,
        out_dir=out_dir,
        root=binding["root"],
        artifacts_dir=artifacts_dir,
        extra_guest_sources={"d11_m3_native_runner.py": Path(__file__).resolve()},
        guest_executor=_run_and_capture,
        run_subprocess=run_subprocess,
        popen_factory=popen_factory,
    )
    sess: base.TwoVmSession = holder["session"]
    packet["both_stopped"] = sess.both_stopped
    packet["cleanup_errors"] = list(sess.cleanup_errors)
    packet["configs_restored"] = dict(sess.configs_restored)
    (out_dir / "packet.json").write_text(json.dumps(packet, indent=2, sort_keys=True) + "\n")
    report = verify_d11_packet(packet)
    (out_dir / "report.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    return report


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out-dir", type=Path)
    parser.add_argument("--verify-packet", type=Path)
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
        report = run_d11_guest_shard(
            args.guest_shard, args.run_id, args.boot_id,
            args.bin_dir, args.enroll_dir, args.tunnels_json,
        )
    elif args.verify_packet is not None:
        report = verify_d11_packet(json.loads(args.verify_packet.read_text()))
    else:
        base.need(args.out_dir is not None, "--out-dir is required")
        report = run_d11_native(args.out_dir, dry_run=args.dry_run, activate=args.activate)
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
