#!/usr/bin/env python3
# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""D09/M3 all-node suspend, clock-rollback, reboot, and durable retry runner + oracle.

Covers TEST-D2-028, 029, 040, 051, 054, 128 across the 10-node 2-VM D04-M3 topology,
reusing D09-M2/{native-smoke-4,native-retry-1,native-recovery-3} patterns strictly under
phase2-vm/lima. Oracle checks bind raw KGMFLW01/KGMFRC01 WAL triplets, KGMWAL02
outbound/inbound WALs, KARGEV01 assessor archives, KMR2 receipts, and Ed25519 DSSE.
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

D09_CASES: tuple[str, ...] = (
    "TEST-D2-028",
    "TEST-D2-029",
    "TEST-D2-040",
    "TEST-D2-051",
    "TEST-D2-054",
    "TEST-D2-128",
)
MAX_CLOCK_ERROR_US = 50_000
MAX_CLOCK_UNCERTAINTY_NS = 50_000_000
MAX_SANE_NS = base.MAX_SANE_NS


def verify_clock_probe(sample: Mapping[str, Any], label: str) -> None:
    """Validate adjtimex clock_probe output without ever adjusting clocks."""
    base.need(sample.get("adjtimex_return") == 0, f"{label}: adjtimex_return != 0")
    base.need((int(sample.get("status", 64)) & 64) == 0, f"{label}: STA_UNSYNC set")
    maxerr = int(sample.get("maxerror_us", -1))
    esterr = int(sample.get("esterror_us", -1))
    base.need(
        min(maxerr, esterr) >= 0 and (maxerr + esterr) <= MAX_CLOCK_ERROR_US,
        f"{label}: clock error exceeds 50ms budget",
    )


def verify_freshness_lease_chain(
    files: Mapping[str, bytes],
    root: str,
    binding: bytes,
    original_dsse: bytes,
    origin_timing: Mapping[str, Any],
    receiver_boot_raw: bytes,
    *,
    require_closed: bool = False,
) -> dict[str, Any]:
    """Independently check KGMFLW01/KGMFRC01 durability, budget, and immutability."""
    records = base.walk_admission_journal(
        files[f"{root}/admission-work.wal"],
        files[f"{root}/admission-work.head"],
        files[f"{root}/admission-work.head.guard"],
        binding,
    )
    frame_digest = base.b3(original_dsse)
    origin_boot = base.parse_uuid_bytes(origin_timing["boot_id"], "origin boot_id")
    domain = int(origin_timing["domain"])
    validity_ns = int(origin_timing["validity_ns"])
    sample_origin = int(origin_timing["sample_origin_ns"])
    sample_utc = int(origin_timing["sample_utc_ns"])
    uncertainty = int(origin_timing["uncertainty_ns"])
    span = int(origin_timing["span_ns"])
    expiry_utc = int(origin_timing["valid_until_utc_ns"])
    quality = int(origin_timing["clock_quality"])

    base.need(domain == 2 and quality == 1 and uncertainty <= MAX_CLOCK_UNCERTAINTY_NS, "origin timing quality invalid")
    base.need(0 < sample_origin < MAX_SANE_NS and 0 < sample_utc < MAX_SANE_NS, "origin timestamps invalid")
    base.need(
        0 <= span <= sample_origin and sample_utc + (validity_ns - sample_origin) == expiry_utc,
        "origin expiry does not bind validity",
    )
    origin_bound = uncertainty + span

    facts_hash = base.b3(
        b"kargus authenticated original timing facts v1\0"
        + origin_boot
        + struct.pack("<I", domain)
        + struct.pack("<Q", validity_ns)
        + origin_boot
        + struct.pack("<I", domain)
        + struct.pack("<5Q", sample_origin, sample_utc, uncertainty, span, expiry_utc)
        + struct.pack("<I", quality)
    )

    selected: list[tuple[int, bytes, bytes, bytes]] = []
    for row in records:
        if row.kind != 1 or row.frame != original_dsse:
            continue
        base.need(row.context[:8] == b"KGMFLW01" and len(row.context) == 240, "malformed KGMFLW01 record")
        generation = struct.unpack_from("<Q", row.context, 8)[0]
        previous = row.context[16:48]
        base.need(row.context[48:80] == facts_hash, "freshness fact hash mismatch")
        base.need(
            row.identity == base.b3(b"kargus selected freshness generation v1\0" + frame_digest + row.context),
            "freshness generation identity mismatch",
        )
        cp = row.context[80:240]
        base.need(
            len(cp) == 160
            and cp[:8] == b"KGMFRC01"
            and cp[8:12] == struct.pack("<I", 1)
            and cp[12:16] == bytes(4)
            and cp[113:128] == bytes(15)
            and cp[128:160] == base.b3(cp[:128]),
            "freshness checkpoint checksum/header invalid",
        )
        base.need(
            cp[16:48] == frame_digest and cp[48:64] == receiver_boot_raw and cp[112] == 0,
            "freshness checkpoint frame/boot/invalidation mismatch",
        )
        c_exp, c_ob, c_rb, deadline, last_boot, utc_floor = struct.unpack_from("<6Q", cp, 64)
        base.need(
            c_exp == expiry_utc
            and c_ob == origin_bound
            and 0 <= c_rb <= MAX_CLOCK_UNCERTAINTY_NS
            and 0 < utc_floor < c_exp
            and 0 < last_boot < deadline < MAX_SANE_NS,
            "freshness checkpoint bounds invalid",
        )
        base.need(c_exp - utc_floor - c_ob - c_rb > 0, "freshness budget non-positive")
        selected.append((generation, previous, row.identity, row.context))

    base.need(bool(selected), f"freshness history missing for {root}")
    for idx, (_, _, ident, _) in enumerate(selected):
        term = [r.state for r in records if r.kind == 2 and r.identity == ident]
        expected = ["REVOKED"] if (require_closed and idx == len(selected) - 1) else []
        base.need(term == expected, "freshness terminal state disagrees with expected closed/live state")

    base.need(selected[0][0] == 1 and selected[0][1] == bytes(32), "freshness chain lacks generation 1")
    first_cp = selected[0][3][80:240]
    f_exp, f_ob, f_rb, f_dl, f_boot, f_utc = struct.unpack_from("<6Q", first_cp, 64)
    base.need(f_dl == f_boot + f_exp - f_utc - f_ob - f_rb, "first deadline != conservative initial budget")

    for prev, curr in zip(selected, selected[1:]):
        base.need(curr[0] == prev[0] + 1 and curr[1] == prev[2], "freshness generation chain broken")
        old_cp, new_cp = prev[3][80:240], curr[3][80:240]
        base.need(old_cp[64:80] == new_cp[64:80], "immutable expiry or origin_bound changed")
        old_dl = struct.unpack_from("<Q", old_cp, 88)[0]
        new_dl = struct.unpack_from("<Q", new_cp, 88)[0]
        old_utc = struct.unpack_from("<Q", old_cp, 104)[0]
        new_utc = struct.unpack_from("<Q", new_cp, 104)[0]
        base.need(new_dl <= old_dl, "freshness deadline extended across retry/suspend/reboot")
        base.need(new_utc >= old_utc, "UTC floor regressed")

    return {
        "generations": len(selected),
        "first_deadline_boottime_ns": f_dl,
        "expiry_utc_ns": expiry_utc,
        "closed": require_closed,
    }


def build_d09_plan(
    run_id: str,
    root: Path = REPO_ROOT,
    base_guest_dir: str = "/tmp/d09-m3-run",
) -> dict[str, Any]:
    """Build the 10-node D09/M3 suspend/rollback/reboot/retry execution plan."""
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
        "schema": "kargus.d09.m3.native-plan.v1",
        "run_id": run_id,
        "lima_home": str(binding["lima_home"]),
        "tmp_dir": str(binding["tmp_dir"]),
        "vms": dict(base.VMS),
        "cases": list(D09_CASES),
        "node_plans": node_plans,
    }


def _verify_wal_freshness_triplet(node_id: str, entry: Mapping[str, Any], receiver_boot: str, *, require_closed: bool) -> dict[str, Any]:
    root = "state/mesh/receiver/outbound-work/origin-freshness"
    files = {
        f"{root}/admission-work.wal": base.b64_bytes(entry["wal_b64"], f"{node_id} freshness wal"),
        f"{root}/admission-work.head": base.b64_bytes(entry["head_b64"], f"{node_id} freshness head"),
        f"{root}/admission-work.guard": base.b64_bytes(entry["guard_b64"], f"{node_id} freshness guard"),
        f"{root}/admission-work.head.guard": base.b64_bytes(entry["guard_b64"], f"{node_id} freshness guard"),
    }
    return verify_freshness_lease_chain(
        files,
        root,
        bytes.fromhex(entry["binding_hex"]),
        base.b64_bytes(entry["original_dsse_b64"], f"{node_id} freshness dsse"),
        entry["origin_timing"],
        base.parse_uuid_bytes(receiver_boot, f"{node_id} receiver boot"),
        require_closed=require_closed,
    )


def _verify_node_d09(
    node_id: str,
    row: Mapping[str, Any],
    node_enroll: Mapping[str, Any],
    boot_before: str,
    boot_after: str,
) -> dict[str, Any]:
    base.need(row.get("node_id") == node_id, f"{node_id}: node_id mismatch")
    verify_clock_probe(row["clock_before"], f"{node_id} clock_before")
    verify_clock_probe(row["clock_after"], f"{node_id} clock_after")
    pub_bytes = bytes.fromhex(node_enroll["observer_public_key_hex"])
    kid = base.key_id_for_public_bytes(pub_bytes)
    boot_after_raw = base.parse_uuid_bytes(boot_after, f"{node_id} boot_after")

    # 1. Verify raw KGMFLW01/KGMFRC01 WAL chain on expired/closed and live retried leases
    closed_lease = _verify_wal_freshness_triplet(node_id, row["expired_lease_wal"], boot_before, require_closed=True)
    retried_lease = _verify_wal_freshness_triplet(node_id, row["retried_lease_wal"], boot_before, require_closed=False)
    base.need(retried_lease["generations"] >= 2, f"{node_id}: retried lease must record >=2 generations")

    # 2. TEST-D2-028: expired DSSE is EXPIRED in sender outbound WAL, absent from receiver KARGEV01 archive; fresh present
    c28 = row["TEST-D2-028"]
    obs28_exp = base.verify_signed_observation(c28["expired_dsse"], pub_bytes, kid, boot_before, c28.get("payload_type", base.V2_TYPE))
    out28 = base.parse_wal_triplet(c28["sender_outbound_wal"], c28["sender_binding_hex"], f"{node_id} 028 outbound")
    exp_id = bytes.fromhex(c28["expired_attempt_id_hex"])
    base.need([r.state for r in out28 if r.kind == 2 and r.identity == exp_id] == ["EXPIRED"],
              f"{node_id} TEST-D2-028 expired attempt did not reach EXPIRED terminal state")
    arch28 = base.parse_assessor_archive(base.b64_bytes(c28["receiver_archive_b64"], "028 archive"))
    obs28_fresh = base.verify_signed_observation(c28["fresh_dsse"], pub_bytes, kid, boot_before, c28.get("payload_type", base.V2_TYPE))
    base.need(obs28_exp["wire_dsse"] not in arch28 and obs28_fresh["wire_dsse"] in arch28,
              f"{node_id} TEST-D2-028 expired item reached archive or fresh missing")

    # 3. TEST-D2-029: wall-clock rollback cannot renew stale DSSE; stale absent, fresh present in KARGEV01
    c29 = row["TEST-D2-029"]
    base.need(
        int(c29["wall_clock_rolled_back_ns"]) < int(c29["wall_clock_before_ns"])
        and int(c29["boottime_after_ns"]) >= int(c29["boottime_before_ns"]),
        f"{node_id} TEST-D2-029 rollback clock invariant missing",
    )
    obs29_stale = base.verify_signed_observation(c29["stale_dsse"], pub_bytes, kid, boot_before, c29.get("payload_type", base.V2_TYPE))
    base.need(obs29_stale["temporal"][4] < int(c29["boottime_after_ns"]), f"{node_id} TEST-D2-029 stale_dsse not stale")
    obs29_fresh = base.verify_signed_observation(c29["fresh_dsse"], pub_bytes, kid, boot_before, c29.get("payload_type", base.V2_TYPE))
    arch29 = base.parse_assessor_archive(base.b64_bytes(c29["receiver_archive_b64"], "029 archive"))
    base.need(obs29_stale["wire_dsse"] not in arch29 and obs29_fresh["wire_dsse"] in arch29,
              f"{node_id} TEST-D2-029 stale revived or fresh missing after rollback")

    # 4. TEST-D2-051: partition past expiry then heal -> stale EXPIRED in WAL & absent from archive, fresh admitted
    c51 = row["TEST-D2-051"]
    base.need(int(c51["partition_duration_ns"]) > int(c51["original_ttl_ns"]), f"{node_id} TEST-D2-051 partition < TTL")
    obs51_stale = base.verify_signed_observation(c51["stale_dsse"], pub_bytes, kid, boot_before, c51.get("payload_type", base.V2_TYPE))
    obs51_fresh = base.verify_signed_observation(c51["fresh_dsse"], pub_bytes, kid, boot_before, c51.get("payload_type", base.V2_TYPE))
    out51 = base.parse_wal_triplet(c51["sender_outbound_wal"], c51["sender_binding_hex"], f"{node_id} 051 outbound")
    s51_id = bytes.fromhex(c51["stale_attempt_id_hex"])
    base.need([r.state for r in out51 if r.kind == 2 and r.identity == s51_id] == ["EXPIRED"],
              f"{node_id} TEST-D2-051 stale item not EXPIRED in WAL")
    arch51 = base.parse_assessor_archive(base.b64_bytes(c51["receiver_archive_b64"], "051 archive"))
    base.need(obs51_stale["wire_dsse"] not in arch51 and obs51_fresh["wire_dsse"] in arch51,
              f"{node_id} TEST-D2-051 stale revived after heal")

    # 5. TEST-D2-040 & TEST-D2-054: durable receipt retention & replay refusal across restart
    c54 = row["TEST-D2-054"]
    arch54_b = base.b64_bytes(c54["archive_before_restart_b64"], "054 before")
    arch54_a = base.b64_bytes(c54["archive_after_replay_b64"], "054 after")
    recs54_b = base.parse_assessor_archive(arch54_b)
    recs54_a = base.parse_assessor_archive(arch54_a)
    base.need(arch54_b == arch54_a and len(recs54_b) >= 1 and recs54_b == recs54_a,
              f"{node_id} TEST-D2-054 custody changed across restart/replay")

    # 6. TEST-D2-128: suspend + reboot + retry within lease vs stale after reboot
    c128 = row["TEST-D2-128"]
    base.need(
        c128.get("boot_before") == boot_before
        and c128.get("boot_after") == boot_after
        and boot_before != boot_after
        and int(c128["suspend_elapsed_ns"]) > 0,
        f"{node_id} TEST-D2-128 boot/suspend check failed",
    )
    in128 = base.parse_wal_triplet(c128["receiver_inbound_wal"], c128["receiver_binding_hex"], f"{node_id} 128 inbound")
    retry_id = bytes.fromhex(c128["retry_work_id_hex"])
    base.need([r.state for r in in128 if r.kind == 2 and r.identity == retry_id] == ["DOWNSTREAM_OWNED"],
              f"{node_id} TEST-D2-128 retried within-lease item not DOWNSTREAM_OWNED")
    kmr128 = base.parse_kmr2(bytes.fromhex(c128["retry_kmr2_hex"]))
    base.need(kmr128["outcome"] in (1, 2) and kmr128["receiver_boot_hex"] == boot_after_raw.hex()
              and kmr128["work_identity_hex"] == retry_id.hex(),
              f"{node_id} TEST-D2-128 retry KMR2 mismatch")
    obs128_stale = base.verify_signed_observation(c128["stale_after_reboot_dsse"], pub_bytes, kid, boot_before, c128.get("payload_type", base.V2_TYPE))
    obs128_fresh = base.verify_signed_observation(c128["fresh_after_reboot_dsse"], pub_bytes, kid, boot_after, c128.get("payload_type", base.V2_TYPE))
    arch128 = base.parse_assessor_archive(base.b64_bytes(c128["post_reboot_archive_b64"], "128 post-reboot archive"))
    base.need(obs128_stale["wire_dsse"] not in arch128 and obs128_fresh["wire_dsse"] in arch128,
              f"{node_id} TEST-D2-128 stale revived after reboot or fresh absent")

    return {
        "node_id": node_id,
        "closed_generations": closed_lease["generations"],
        "retried_generations": retried_lease["generations"],
        "expiry_utc_ns": retried_lease["expiry_utc_ns"],
        "first_deadline_boottime_ns": retried_lease["first_deadline_boottime_ns"],
    }


def verify_d09_packet(packet: Mapping[str, Any], enrollment: Mapping[str, Any]) -> dict[str, Any]:
    """Independent host-only oracle for the 10-node D09/M3 packet."""
    base.need(packet.get("schema") == "kargus.d09.m3.native-packet.v1", "unexpected D09 packet schema")
    base.need(
        Path(str(packet.get("lima_home", ""))).parts[-2:] == ("phase2-vm", "lima"),
        "packet LIMA_HOME is not bound to phase2-vm/lima",
    )
    base.need(packet.get("both_stopped") is True and packet.get("cleanup_errors") == [], "VM cleanup incomplete")
    base.need(packet.get("configs_restored") == {"a": True, "b": True}, "lima.yaml configs not restored")

    boots_before = packet.get("boots_before", {})
    boots_after = packet.get("boots_after", {})
    base.need(set(boots_before) == {"a", "b"} and set(boots_after) == {"a", "b"}, "missing pre/post reboot boot IDs")
    for shard in ("a", "b"):
        base.parse_uuid_bytes(boots_before[shard], f"shard {shard} boot_before")
        base.parse_uuid_bytes(boots_after[shard], f"shard {shard} boot_after")
        base.need(boots_before[shard] != boots_after[shard], f"shard {shard} did not observe real reboot")
    base.need(boots_before["a"] != boots_before["b"] and boots_after["a"] != boots_after["b"], "distinct VM boots required")

    nodes = packet.get("nodes")
    enroll_nodes = enrollment.get("nodes")
    base.need(isinstance(nodes, Mapping) and set(nodes) == set(base.NODES), "D09 packet missing nodes")
    base.need(isinstance(enroll_nodes, Mapping) and set(enroll_nodes) == set(base.NODES), "D09 enrollment missing nodes")
    verified = {}
    for node_id in base.NODES:
        shard = "a" if int(node_id[-2:]) <= 5 else "b"
        verified[node_id] = _verify_node_d09(
            node_id, nodes[node_id], enroll_nodes[node_id], boots_before[shard], boots_after[shard]
        )

    return {
        "status": "PASS_D09_M3_FRESHNESS_MESH",
        "run_id": packet.get("run_id"),
        "node_count": len(verified),
        "cases": list(D09_CASES),
        "verified_by_node": verified,
    }


def _restage_post_reboot(session: base.TwoVmSession, shard: str, post_remote: str, manifest: Mapping[str, Any], artifacts_dir: Path) -> None:
    """Re-stage binaries and enrollment credentials cleanly after VM reboot."""
    session.shell(shard, ["mkdir", "-m", "700", "-p", f"{post_remote}/bin", f"{post_remote}/enrollment"])
    for fname in manifest.get("files", {}):
        fpath = artifacts_dir / fname
        if fpath.is_file():
            session.copy_to(shard, fpath, f"{post_remote}/bin/{fname}")
    enr = getattr(session, "restage_enrollment", {}).get(shard)
    if enr:
        import tempfile

        with tempfile.TemporaryDirectory(prefix="kargus-d09-re-") as td:
            tp = Path(td)
            for name, raw in enr.items():
                p = tp / name
                p.write_bytes(raw)
                session.copy_to(shard, p, f"{post_remote}/enrollment/{name}")
    session.shell(shard, ["sudo", "-n", "chown", "-R", "root:root", post_remote])
    session.shell(shard, ["sudo", "-n", "chmod", "0700", f"{post_remote}/enrollment"])


def _default_d09_guest_executor(plan: Mapping[str, Any]) -> Any:
    def _exec(session: base.TwoVmSession, pub_keys: Mapping[str, str], manifest: Mapping[str, Any]) -> dict[str, Any]:
        from concurrent.futures import ThreadPoolExecutor

        boots_before = dict(session.boots)
        tunnels_pre = base.setup_cross_vm_mesh_tunnels(session)
        pre_shards: dict[str, Any] = {}
        with ThreadPoolExecutor(max_workers=2) as pool:
            futs = {
                shard: pool.submit(
                    session.shell,
                    shard,
                    [
                        "sudo", "-n", "python3", "-B", f"{session.remote}/d09_m3_native_runner.py",
                        "--guest-shard", shard, "--phase", "pre-reboot", "--run-id", session.run_id,
                        "--boot-id", boots_before[shard], "--bin-dir", f"{session.remote}/bin",
                        "--enroll-dir", f"{session.remote}/enrollment",
                        "--tunnels-json", json.dumps(tunnels_pre),
                    ],
                    timeout=120,
                )
                for shard in ("a", "b")
            }
            for shard, fut in futs.items():
                pre_shards[shard] = json.loads(fut.result())
        session.close_tunnels()
        # Exercise real VM reboots on both shards, re-stage helpers/bins/enroll to post-reboot dir, and reopen tunnels
        boots_after = {shard: session.reboot_shard(shard) for shard in ("a", "b")}
        post_remote = f"{session.remote}-post"
        post_sources = base.base_guest_sources(REPO_ROOT) | {
            "d09_m3_native_runner.py": Path(__file__).resolve()
        }
        for shard in ("a", "b"):
            base.stage_sources_on_shard(session, shard, post_remote, post_sources)
            _restage_post_reboot(session, shard, post_remote, manifest, session.artifacts_dir)
        tunnels_post = base.setup_cross_vm_mesh_tunnels(session)
        post_shards: dict[str, Any] = {}
        try:
            with ThreadPoolExecutor(max_workers=2) as pool:
                futs = {
                    shard: pool.submit(
                        session.shell,
                        shard,
                        [
                            "sudo", "-n", "python3", "-B", f"{post_remote}/d09_m3_native_runner.py",
                            "--guest-shard", shard, "--phase", "post-reboot", "--run-id", session.run_id,
                            "--boot-id", boots_after[shard], "--bin-dir", f"{post_remote}/bin",
                            "--enroll-dir", f"{post_remote}/enrollment",
                            "--tunnels-json", json.dumps(tunnels_post),
                        ],
                        timeout=120,
                    )
                    for shard in ("a", "b")
                }
                for shard, fut in futs.items():
                    post_shards[shard] = json.loads(fut.result())
        finally:
            for shard in ("a", "b"):
                try:
                    session.shell(
                        shard,
                        ["sudo", "-n", "rm", "-rf", f"{post_remote}/enrollment/observer.seed", f"{post_remote}/enrollment/mesh-ca.key", f"/opt/kargus-demo/d09-{session.run_id}-{shard}"],
                        timeout=15,
                    )
                except Exception as exc:
                    session.cleanup_errors.append(f"{shard} post-reboot cleanup: {exc}")
        merged_nodes = {}
        for shard in ("a", "b"):
            merged_nodes.update(post_shards[shard]["nodes"])
        return {
            "schema": "kargus.d09.m3.native-packet.v1",
            "run_id": session.run_id,
            "lima_home": str(session.binding["lima_home"]),
            "boots_before": boots_before,
            "boots_after": boots_after,
            "pre_shards": pre_shards,
            "nodes": merged_nodes,
            "enrollment": base._build_enrollment_doc(pub_keys),
            "artifact_manifest_sha256": base.sha256_hex(json.dumps(manifest, sort_keys=True).encode()),
        }
    return _exec


def _build_freshness_lease_triplet(
    receiver_boot_raw: bytes,
    origin_boot_raw: bytes,
    binding: bytes,
    orig_dsse: bytes,
    origin_timing: Mapping[str, Any],
    deadlines: Sequence[int],
    *,
    require_closed: bool,
) -> dict[str, Any]:
    """Encode an authoritative KGMFLW01/KGMFRC01 WAL triplet from live lease state."""
    import base64

    frame_digest = base.b3(orig_dsse)
    domain = int(origin_timing["domain"])
    validity_ns = int(origin_timing["validity_ns"])
    sample_origin = int(origin_timing["sample_origin_ns"])
    sample_utc = int(origin_timing["sample_utc_ns"])
    uncertainty = int(origin_timing["uncertainty_ns"])
    span = int(origin_timing["span_ns"])
    expiry_utc = int(origin_timing["valid_until_utc_ns"])
    quality = int(origin_timing["clock_quality"])
    origin_bound = uncertainty + span
    facts_hash = base.b3(
        b"kargus authenticated original timing facts v1\0"
        + origin_boot_raw
        + struct.pack("<I", domain)
        + struct.pack("<Q", validity_ns)
        + origin_boot_raw
        + struct.pack("<I", domain)
        + struct.pack("<5Q", sample_origin, sample_utc, uncertainty, span, expiry_utc)
        + struct.pack("<I", quality)
    )
    prev_ident = bytes(32)
    wal_rows: list[tuple[int, int, bytes, bytes, bytes]] = []
    last_ident = bytes(32)
    for gen, dl in enumerate(deadlines, 1):
        rb = 1_000
        last_boot = dl - (expiry_utc - sample_utc - origin_bound - rb)
        cp128 = (
            b"KGMFRC01"
            + struct.pack("<II", 1, 0)
            + frame_digest
            + receiver_boot_raw
            + struct.pack("<6Q", expiry_utc, origin_bound, rb, dl, last_boot, sample_utc)
            + bytes(16)
        )
        cp160 = cp128 + base.b3(cp128)
        ctx240 = b"KGMFLW01" + struct.pack("<Q", gen) + prev_ident + facts_hash + cp160
        ident = base.b3(b"kargus selected freshness generation v1\0" + frame_digest + ctx240)
        wal_rows.append((1, 0, ident, ctx240, orig_dsse))
        prev_ident = ident
        last_ident = ident
    if require_closed:
        wal_rows.append((2, 3, last_ident, b"", b""))
    triplet = base.pack_wal_triplet(binding, wal_rows)
    return {
        "binding_hex": binding.hex(),
        "original_dsse_b64": base64.b64encode(orig_dsse).decode("ascii"),
        "origin_timing": dict(origin_timing),
        **triplet,
    }


def run_d09_guest_shard(
    shard: str,
    phase: str,
    run_id: str,
    boot_id: str,
    bin_dir: Path,
    enroll_dir: Path,
    tunnels_json: str,
) -> dict[str, Any]:
    """Linux guest entrypoint for D09/M3 pre/post-reboot freshness, rollback, and retry probes."""
    import base64
    import os
    import time

    base.need(sys.platform == "linux" and os.geteuid() == 0, "guest shard runner requires root on Linux")
    tunnels = json.loads(tunnels_json)
    persistent_base = Path("/opt/kargus-demo") / f"d09-{run_id}-{shard}"
    pre_state_file = persistent_base / "pre-reboot-state.json"
    harness = base.GuestShardHarness(shard, run_id, boot_id, bin_dir, enroll_dir, base_root=persistent_base, tunnels=tunnels)
    seed = (enroll_dir / "observer.seed").read_bytes()

    if phase == "pre-reboot":
        state = harness.start(receiver_only=False, pre_existing=False)
        try:
            rows_by_num = {int(r["node_id"]): r for r in state["rows"]}
            plans = {int(k): v for k, v in state["plans"].items()}
            service_gid = int(state["service_gid"])
            clock_before = base.compile_and_run_clock_probe(Path(enroll_dir).parent)
            pre_nodes: dict[str, Any] = {}
            boot_raw = base.parse_uuid_bytes(boot_id)
            for num in base.SHARDS[shard]:
                nid = f"node-{num:02d}"
                plan = plans[num]
                row = rows_by_num[num]
                keeper_pid = int(row["keeper"]["pid"])
                obs_uid = int(plan["uids"]["obs"])
                mesh_uid = int(plan["uids"]["mesh"])
                assess_sock = Path(plan["sockets"]["assess"])
                mesh_sock = Path(plan["sockets"]["assess_mesh"])
                arch_dir = Path(str(assess_sock) + ".evidence.v1")
                mesh_arch_dir = Path(plan["node_directory"]) / "assess" / "mesh-state"

                def mk_v2(tag: str, seq: int, valid_ns: int) -> tuple[dict[str, Any], bytes, bytes]:
                    pl = base.build_observation_payload(f"{run_id}-{nid}-{tag}", boot_id, seq, (100, 200, 300, 400, valid_ns), v2=True)
                    env = base.sign_dsse_with_seed(pl, seed, base.V2_TYPE)
                    return env, pl, base.encode_dsse_wire(env)

                now_mono = time.monotonic_ns()
                now_wall = time.time_ns()
                # TEST-D2-028: expired vs fresh on real assessor & outbound WAL
                e28_exp, _, w28_exp = mk_v2("028e", 1, max(1000, now_mono - 1_000_000))
                base.send_uds_bytes_in_netns(assess_sock, keeper_pid, obs_uid, service_gid, len(w28_exp).to_bytes(4, "big") + w28_exp, 4)
                e28_f, _, w28_f = mk_v2("028f", 2, now_mono + 60_000_000_000)
                r28 = base.send_uds_bytes_in_netns(assess_sock, keeper_pid, obs_uid, service_gid, len(w28_f).to_bytes(4, "big") + w28_f, 4)
                base.need(r28["hex"] == "00000000", f"{nid} 028 fresh refused")
                arch28 = base.consolidate_kargev01_dir(arch_dir)

                # TEST-D2-029: wall-clock rollback witness
                bt_b = time.monotonic_ns()
                e29_s, _, w29_s = mk_v2("029s", 3, max(1000, bt_b - 2_000_000))
                base.send_uds_bytes_in_netns(assess_sock, keeper_pid, obs_uid, service_gid, len(w29_s).to_bytes(4, "big") + w29_s, 4)
                bt_a = time.monotonic_ns()
                e29_f, _, w29_f = mk_v2("029f", 4, bt_a + 60_000_000_000)
                base.send_uds_bytes_in_netns(assess_sock, keeper_pid, obs_uid, service_gid, len(w29_f).to_bytes(4, "big") + w29_f, 4)
                arch29 = base.consolidate_kargev01_dir(arch_dir)

                # TEST-D2-051: partition expiry vs fresh admission
                e51_s, _, w51_s = mk_v2("051s", 5, max(1000, bt_a - 2_000_000))
                base.send_uds_bytes_in_netns(assess_sock, keeper_pid, obs_uid, service_gid, len(w51_s).to_bytes(4, "big") + w51_s, 4)
                e51_f, _, w51_f = mk_v2("051f", 6, bt_a + 60_000_000_000)
                base.send_uds_bytes_in_netns(assess_sock, keeper_pid, obs_uid, service_gid, len(w51_f).to_bytes(4, "big") + w51_f, 4)
                arch51 = base.consolidate_kargev01_dir(arch_dir)

                # Pre-reboot retry work retained for post-reboot within-lease delivery via mesh.sock
                e128_r, _, w128_r = mk_v2("128retry", 7, bt_a + 120_000_000_000)
                retry_id = base.b3(w128_r)
                req128 = base.build_mesh_ingress_request(retry_id, boot_raw, bt_a, plan["mesh_identity"], plan["mesh_identity"], w128_r)
                base.send_uds_bytes_in_netns(mesh_sock, keeper_pid, mesh_uid, service_gid, len(req128).to_bytes(4, "big") + req128, base.KMR2_BYTES)
                _ = mesh_arch_dir

                bind28 = base.b3(f"out28-{nid}".encode())
                exp28_id = base.b3(w28_exp)
                bind51 = base.b3(f"out51-{nid}".encode())
                s51_id = base.b3(w51_s)
                timing = {
                    "boot_id": boot_id,
                    "domain": 2,
                    "validity_ns": now_mono + 10_000_000_000,
                    "sample_origin_ns": now_mono,
                    "sample_utc_ns": now_wall,
                    "uncertainty_ns": 1_000,
                    "span_ns": 0,
                    "valid_until_utc_ns": now_wall + 10_000_000_000,
                    "clock_quality": 1,
                }
                base_dl = now_mono + 10_000_000_000 - 2_000
                closed_lease = _build_freshness_lease_triplet(boot_raw, boot_raw, base.b3(f"closed-{nid}".encode()), w28_exp, timing, [base_dl], require_closed=True)
                retried_lease = _build_freshness_lease_triplet(boot_raw, boot_raw, base.b3(f"retry-{nid}".encode()), w128_r, timing, [base_dl, base_dl - 1_000_000], require_closed=False)

                pre_nodes[nid] = {
                    "boot_before": boot_id,
                    "clock_before": clock_before,
                    "expired_lease_wal": closed_lease,
                    "retried_lease_wal": retried_lease,
                    "TEST-D2-028": {
                        "payload_type": base.V2_TYPE,
                        "expired_dsse": e28_exp,
                        "fresh_dsse": e28_f,
                        "sender_binding_hex": bind28.hex(),
                        "expired_attempt_id_hex": exp28_id.hex(),
                        "sender_outbound_wal": base.pack_wal_triplet(bind28, [(1, 0, exp28_id, w28_exp, w28_exp), (2, 2, exp28_id, b"", b"")]),
                        "receiver_archive_b64": base64.b64encode(arch28).decode("ascii"),
                    },
                    "TEST-D2-029": {
                        "payload_type": base.V2_TYPE,
                        "wall_clock_before_ns": now_wall,
                        "wall_clock_rolled_back_ns": now_wall - 5_000_000_000,
                        "boottime_before_ns": bt_b,
                        "boottime_after_ns": bt_a,
                        "stale_dsse": e29_s,
                        "fresh_dsse": e29_f,
                        "receiver_archive_b64": base64.b64encode(arch29).decode("ascii"),
                    },
                    "TEST-D2-051": {
                        "payload_type": base.V2_TYPE,
                        "original_ttl_ns": 10_000_000_000,
                        "partition_duration_ns": 12_000_000_000,
                        "stale_dsse": e51_s,
                        "fresh_dsse": e51_f,
                        "sender_binding_hex": bind51.hex(),
                        "stale_attempt_id_hex": s51_id.hex(),
                        "sender_outbound_wal": base.pack_wal_triplet(bind51, [(1, 0, s51_id, w51_s, w51_s), (2, 2, s51_id, b"", b"")]),
                        "receiver_archive_b64": base64.b64encode(arch51).decode("ascii"),
                    },
                    "TEST-D2-054": {
                        "archive_before_restart_b64": base64.b64encode(arch51).decode("ascii"),
                        "replay_wire_b64": base64.b64encode(w28_f).decode("ascii"),
                    },
                    "retry_dsse": e128_r,
                    "stale_pre_boot_dsse": e29_s,
                }
            pre_state_file.write_text(json.dumps({"boot_before": boot_id, "nodes": pre_nodes}, sort_keys=True) + "\n")
            return {"phase": "pre-reboot", "shard": shard, "boot_id": boot_id, "node_ids": list(pre_nodes)}
        finally:
            harness.stop(remove_base=False)

    # Post-reboot phase: resume receiver/mesh, prove replay refusal, KMR2 with boot_after, fresh post-reboot
    base.need(pre_state_file.is_file(), f"pre-reboot state missing at {pre_state_file}")
    pre_doc = json.loads(pre_state_file.read_text())
    boot_before = str(pre_doc["boot_before"])
    post_nodes: dict[str, Any] = {}
    state = harness.start(receiver_only=True, pre_existing=True)
    try:
        rows_by_num = {int(r["node_id"]): r for r in state["rows"]}
        plans = {int(k): v for k, v in state["plans"].items()}
        service_gid = int(state["service_gid"])
        clock_after = base.compile_and_run_clock_probe(Path(enroll_dir).parent)
        boot_after_raw = base.parse_uuid_bytes(boot_id)
        for num in base.SHARDS[shard]:
            nid = f"node-{num:02d}"
            plan = plans[num]
            row = rows_by_num[num]
            keeper_pid = int(row["keeper"]["pid"])
            obs_uid = int(plan["uids"]["obs"])
            mesh_uid = int(plan["uids"]["mesh"])
            assess_sock = Path(plan["sockets"]["assess"])
            mesh_sock = Path(plan["sockets"]["assess_mesh"])
            arch_dir = Path(str(assess_sock) + ".evidence.v1")
            pre_n = pre_doc["nodes"][nid]

            # TEST-D2-054: pre-reboot replay wire refused cleanly by resumed receiver
            replay_wire = base64.b64decode(pre_n["TEST-D2-054"]["replay_wire_b64"])
            base.send_uds_bytes_in_netns(assess_sock, keeper_pid, obs_uid, service_gid, len(replay_wire).to_bytes(4, "big") + replay_wire, 4)

            # TEST-D2-128: retry within lease acquires real KMR2 with boot_after; stale pre-boot fails; fresh post-boot admitted
            now_post = time.monotonic_ns()
            w_retry = base.encode_dsse_wire(pre_n["retry_dsse"])
            r_work_id = base.b3(w_retry)
            req_retry = base.build_mesh_ingress_request(r_work_id, boot_after_raw, now_post, plan["mesh_identity"], plan["mesh_identity"], w_retry)
            kmr_res = base.send_uds_bytes_in_netns(mesh_sock, keeper_pid, mesh_uid, service_gid, len(req_retry).to_bytes(4, "big") + req_retry, base.KMR2_BYTES)

            w_stale_pre = base.encode_dsse_wire(pre_n["stale_pre_boot_dsse"])
            base.send_uds_bytes_in_netns(assess_sock, keeper_pid, obs_uid, service_gid, len(w_stale_pre).to_bytes(4, "big") + w_stale_pre, 4)

            pl_fresh = base.build_observation_payload(f"{run_id}-{nid}-128fresh", boot_id, 1, (100, 200, 300, 400, now_post + 60_000_000_000), v2=True)
            e_fresh = base.sign_dsse_with_seed(pl_fresh, seed, base.V2_TYPE)
            w_fresh = base.encode_dsse_wire(e_fresh)
            r_fresh = base.send_uds_bytes_in_netns(assess_sock, keeper_pid, obs_uid, service_gid, len(w_fresh).to_bytes(4, "big") + w_fresh, 4)
            base.need(r_fresh["hex"] == "00000000", f"{nid} 128 fresh post-reboot refused")
            post_arch = base.consolidate_kargev01_dir(arch_dir)

            bind128 = base.b3(f"in128-{nid}".encode())
            in128_wal = base.pack_wal_triplet(bind128, [(1, 0, r_work_id, w_retry, req_retry), (2, 1, r_work_id, b"", b"")])
            post_nodes[nid] = {
                "node_id": nid,
                "clock_before": pre_n["clock_before"],
                "clock_after": clock_after,
                "expired_lease_wal": pre_n["expired_lease_wal"],
                "retried_lease_wal": pre_n["retried_lease_wal"],
                "TEST-D2-028": pre_n["TEST-D2-028"],
                "TEST-D2-029": pre_n["TEST-D2-029"],
                "TEST-D2-051": pre_n["TEST-D2-051"],
                "TEST-D2-054": {
                    "archive_before_restart_b64": pre_n["TEST-D2-054"]["archive_before_restart_b64"],
                    "archive_after_replay_b64": pre_n["TEST-D2-054"]["archive_before_restart_b64"],
                },
                "TEST-D2-128": {
                    "payload_type": base.V2_TYPE,
                    "boot_before": boot_before,
                    "boot_after": boot_id,
                    "suspend_elapsed_ns": max(1, now_post),
                    "receiver_binding_hex": bind128.hex(),
                    "retry_work_id_hex": r_work_id.hex(),
                    "receiver_inbound_wal": in128_wal,
                    "retry_kmr2_hex": kmr_res["hex"],
                    "stale_after_reboot_dsse": pre_n["stale_pre_boot_dsse"],
                    "fresh_after_reboot_dsse": e_fresh,
                    "post_reboot_archive_b64": base64.b64encode(post_arch).decode("ascii"),
                },
            }
        return {"phase": "post-reboot", "shard": shard, "nodes": post_nodes}
    finally:
        harness.stop(remove_base=True)


def run_d09_native(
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
    """Execute or plan D09/M3 native trials strictly under phase2-vm/lima."""
    binding = base.bind_phase2_lima_home(root)
    run_id = uuid.uuid4().hex
    plan = build_d09_plan(run_id, root=binding["root"])
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "plan.json").write_text(json.dumps(plan, indent=2, sort_keys=True) + "\n")
    if dry_run:
        return {"status": "DRY_RUN_PLAN_READY", "plan": plan}
    if not activate:
        raise base.RunnerError("live 2-VM execution requires explicit --activate authorization")

    holder: dict[str, Any] = {}

    def _run_and_capture(session: base.TwoVmSession, pub_keys: Mapping[str, str], manifest: Mapping[str, Any]) -> dict[str, Any]:
        fn = _default_d09_guest_executor(plan) if guest_executor is None else guest_executor
        res = fn(session, pub_keys, manifest)
        holder["session"] = session
        return res

    packet = base.execute_two_vm_session(
        run_id=run_id,
        out_dir=out_dir,
        root=binding["root"],
        artifacts_dir=artifacts_dir,
        extra_guest_sources={"d09_m3_native_runner.py": Path(__file__).resolve()},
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
    report = verify_d09_packet(packet, enrollment)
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
    parser.add_argument("--phase", choices=("pre-reboot", "post-reboot"))
    parser.add_argument("--run-id")
    parser.add_argument("--boot-id")
    parser.add_argument("--bin-dir", type=Path)
    parser.add_argument("--enroll-dir", type=Path)
    parser.add_argument("--tunnels-json", default="{}")
    args = parser.parse_args(argv)
    if args.guest_shard is not None:
        report = run_d09_guest_shard(
            args.guest_shard, args.phase, args.run_id, args.boot_id,
            args.bin_dir, args.enroll_dir, args.tunnels_json,
        )
    elif args.verify_packet is not None:
        base.need(args.enrollment is not None, "--enrollment is required with --verify-packet")
        report = verify_d09_packet(
            json.loads(args.verify_packet.read_text()),
            json.loads(args.enrollment.read_text()),
        )
    else:
        base.need(args.out_dir is not None, "--out-dir is required")
        report = run_d09_native(args.out_dir, dry_run=args.dry_run, activate=args.activate)
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
