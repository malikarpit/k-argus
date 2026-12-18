#!/usr/bin/env python3
# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""D22/M3 all-enabled-backends crash/SIGKILL/expiry/authority-loss/replay/partial-undo
recovery matrix runner and verifier.

Verifies raw signed O5 capabilities, binary PEP replies, V2 BLAKE3 ``ActionAuditRecord``s,
durable journal/lease transitions, raw ``bpftool -j`` map dumps / ``cgroup.freeze`` /
heartbeat readbacks, raw bystander heartbeat progress, and discrepancy-driven UNKNOWN
handling across all 21 backend×scenario cells on ``phase2-vm/lima``
(``TEST-D2-094, 095, 101..105, 130, 139``).
"""
from __future__ import annotations

import argparse
import base64
import json
from pathlib import Path
from typing import Any, Mapping, Sequence

if __package__:
    from . import d17_m3_native_runner as d17
else:
    import d17_m3_native_runner as d17


BACKENDS = ("CgroupFreeze", "BpfLsmBlock", "NetworkIsolate")
FAULT_SCENARIOS = (
    "EXPIRY",
    "PEP_SIGKILL",
    "AUTHORITY_LOSS",
    "REPLAY_AFTER_RESTART",
    "PARTIAL_EFFECT",
    "FAILED_UNDO",
    "AMBIGUOUS_ORACLE",
)
REQUIRED_D22_CASES = (
    "TEST-D2-094",
    "TEST-D2-095",
    "TEST-D2-101",
    "TEST-D2-102",
    "TEST-D2-103",
    "TEST-D2-104",
    "TEST-D2-105",
    "TEST-D2-130",
    "TEST-D2-139",
)
MAX_RECOVERY_DEADLINE_NS = 2_000_000_000
EXPECTED_TIMELINE = ("before", "active", "fault", "held", "recovered", "summary")


def _verify_timeline(cell_id: str, timeline: Sequence[Mapping[str, Any]]) -> dict[str, Mapping[str, Any]]:
    d17.require([row.get("event") for row in timeline] == list(EXPECTED_TIMELINE),
                f"{cell_id}: timeline events must match {EXPECTED_TIMELINE}")
    d17.require(
        all(timeline[i]["boottime_ns"] < timeline[i + 1]["boottime_ns"] for i in range(len(timeline) - 1)),
        f"{cell_id}: timeline boottime_ns must strictly advance",
    )
    return {row["event"]: row for row in timeline}


def _verify_bystander_progress(
    cell_id: str,
    by_event: Mapping[str, Mapping[str, Any]],
    bystanders: Sequence[str],
) -> None:
    before_hb = by_event["before"].get("bystander_heartbeats", {})
    held_hb = by_event["held"].get("bystander_heartbeats", {})
    rec_hb = by_event["recovered"].get("bystander_heartbeats", {})
    for phase_name, hb in (("before", before_hb), ("held", held_hb), ("recovered", rec_hb)):
        d17.require(isinstance(hb, Mapping) and set(hb) == set(bystanders),
                    f"{cell_id}/{phase_name}: must record raw heartbeats for all 9 bystanders")
    for bnode in bystanders:
        d17.require(
            type(before_hb[bnode]) is int and type(held_hb[bnode]) is int and type(rec_hb[bnode]) is int
            and before_hb[bnode] < held_hb[bnode] <= rec_hb[bnode],
            f"{cell_id}: bystander {bnode} stalled or regressed during fault recovery",
        )


def _verify_backend_post_state(
    cell_id: str,
    backend: str,
    cid: int,
    cell: Mapping[str, Any],
    *,
    expect_cleared: bool,
) -> None:
    """Verify raw independent kernel/oracle readbacks rather than booleans."""
    if backend == "CgroupFreeze":
        post_freeze = cell.get("post_freeze_readback")
        d17.require(post_freeze == ("0" if expect_cleared else "1"),
                    f"{cell_id}: post_freeze_readback={post_freeze} (expected cleared={expect_cleared})")
    else:
        _, map_during = d17.parse_bpftool_map_raw(cell["map_during_raw"])
        _, map_after = d17.parse_bpftool_map_raw(cell["map_after_raw"])
        peer_keys = {int(k) for k in cell.get("preserved_peer_map_keys", ())}
        d17.require(bool(peer_keys) and peer_keys.issubset(set(map_during)),
                    f"{cell_id}: missing peer map baseline")
        for pk in peer_keys:
            d17.require(pk in map_after and map_after[pk] == map_during[pk],
                        f"{cell_id}: peer map rule {pk} disrupted (broad cleanup prohibited)")
        if expect_cleared:
            d17.require(cid not in map_after or map_after[cid]["flags"] == 0,
                        f"{cell_id}: target BPF/network rule still active after recovery")
        else:
            d17.require(cid in map_after and map_after[cid]["flags"] != 0,
                        f"{cell_id}: target rule unexpectedly cleared while held/ambiguous")


def verify_matrix_cell(
    backend: str,
    scenario: str,
    cell: Mapping[str, Any],
    enrolled: Mapping[str, Mapping[str, Any]],
) -> dict[str, Any]:
    d17.require(backend in BACKENDS, f"unknown backend: {backend}")
    d17.require(scenario in FAULT_SCENARIOS, f"unknown fault scenario: {scenario}")
    cell_id = f"{backend}/{scenario}"
    d17.reject_self_reported_only(cell, f"D22/{cell_id}")

    node = cell.get("node_id")
    d17.require(node in enrolled, f"{cell_id}: invalid node_id {node}")
    node_info = enrolled[node]
    cid = node_info["cgroup_id"]
    d17.require(cell.get("backend") == backend and cell.get("scenario") == scenario,
                f"{cell_id}: mismatched cell backend/scenario fields")

    by_event = _verify_timeline(cell_id, cell.get("timeline", ()))
    elapsed_ns = by_event["recovered"]["boottime_ns"] - by_event["fault"]["boottime_ns"]
    d17.require(0 < elapsed_ns <= MAX_RECOVERY_DEADLINE_NS,
                f"{cell_id}: recovery elapsed {elapsed_ns}ns exceeds {MAX_RECOVERY_DEADLINE_NS}ns")

    bystanders = [n for n in d17.NODES if n != node]
    _verify_bystander_progress(cell_id, by_event, bystanders)

    # Verify initial capability O5 signature + decoded fields + binary PEP reply + V2 audit.
    o5_raw = bytes.fromhex(cell["initial_o5_payload_hex"])
    d17.verify_dsse_signature(
        node_info["authority_public_key_hex"],
        "application/vnd.kargus.capability+proto",
        o5_raw,
        base64.b64decode(cell["initial_o5_sig_b64"], validate=True),
    )
    dec_o5 = d17.decode_o5_capability(o5_raw)
    d17.require(dec_o5["action_type"] == d17.M3_ACTION_TYPES[backend]
                and dec_o5["anchor"]["host_boot_uuid"] == node_info["boot_id"]
                and dec_o5["anchor"]["cgroup_uuid"] == str(cid),
                f"{cell_id}: initial O5 action/anchor mismatch")
    init_pep = d17.decode_pep_binary_reply(cell["initial_pep_reply_hex"])
    init_audit = d17.verify_audit_v2_record(cell["initial_audit_record_hex"])
    d17.require(init_audit["capability_id"] == dec_o5["capability_id"],
                f"{cell_id}: initial V2 audit capability_id mismatch")

    terminal = cell.get("terminal_state")
    journal = cell.get("journal_after", {})

    if scenario == "EXPIRY":
        d17.require(init_pep["outcome_code"] == 1 and terminal == "RECOVERED_ON_EXPIRY",
                    f"{cell_id}: wrong initial outcome or terminal_state")
        d17.require(journal.get("state") == "RecoveredOnExpiry"
                    and journal.get("lease_valid_until_unix_ns") < by_event["held"]["wall_ns"],
                    f"{cell_id}: journal lease did not expire before recovery")
        replay_pep = d17.decode_pep_binary_reply(cell["post_expiry_replay_pep_reply_hex"])
        d17.require(replay_pep["outcome_code"] in (7, 9, 20),
                    f"{cell_id}: post-expiry replay was not rejected")
        _verify_backend_post_state(cell_id, backend, cid, cell, expect_cleared=True)

    elif scenario == "PEP_SIGKILL":
        d17.require(init_pep["outcome_code"] == 1
                    and terminal in ("RECOVERED_ON_STARTUP_EXPIRY", "RECOVERED_AFTER_RECONCILE"),
                    f"{cell_id}: wrong terminal_state {terminal}")
        old_pep, new_pep = cell.get("old_pep", {}), cell.get("new_pep", {})
        d17.require(
            type(old_pep.get("pid")) is int and type(new_pep.get("pid")) is int
            and old_pep["pid"] != new_pep["pid"]
            and old_pep.get("invocation") != new_pep.get("invocation"),
            f"{cell_id}: PEP_SIGKILL did not produce a distinct restarted PEP process",
        )
        d17.require(journal.get("pep_pid") == old_pep["pid"] and journal.get("state") == "RecoveredOnExpiry",
                    f"{cell_id}: journal does not bind old_pep pid and RecoveredOnExpiry")
        _verify_backend_post_state(cell_id, backend, cid, cell, expect_cleared=True)

    elif scenario == "AUTHORITY_LOSS":
        d17.require(init_pep["outcome_code"] == 1
                    and terminal in ("SAFE_HOLD_TO_EXPIRY", "RECOVERED_ON_EXPIRY"),
                    f"{cell_id}: wrong terminal_state {terminal}")
        d17.require(cell.get("outage_proposal_wire_reply_hex") == "",
                    f"{cell_id}: authority outage minted bytes on proposal socket")
        _verify_backend_post_state(cell_id, backend, cid, cell, expect_cleared=True)

    elif scenario == "REPLAY_AFTER_RESTART":
        d17.require(init_pep["outcome_code"] == 1 and terminal == "REPLAY_REJECTED",
                    f"{cell_id}: wrong terminal_state {terminal}")
        replay_pep = d17.decode_pep_binary_reply(cell["replay_pep_reply_hex"])
        d17.require(replay_pep["outcome_code"] in (9, 20),
                    f"{cell_id}: post-restart replay must return NonceReplayed(9) or ChallengeMismatch(20)")
        replay_audit = d17.verify_audit_v2_record(cell["replay_audit_record_hex"])
        d17.require(replay_audit["outcome"] == replay_pep["outcome_code"],
                    f"{cell_id}: replay V2 audit disagrees with replay PEP reply")
        _verify_backend_post_state(cell_id, backend, cid, cell, expect_cleared=True)

    elif scenario == "PARTIAL_EFFECT":
        d17.require(terminal == "RECONCILED_SAFE_ROLLBACK", f"{cell_id}: wrong terminal_state {terminal}")
        # Corrupt audit record MUST fail BLAKE3 verification!
        corrupt_failed = False
        try:
            d17.verify_audit_v2_record(cell["corrupt_audit_record_hex"])
        except d17.RunnerError:
            corrupt_failed = True
        d17.require(corrupt_failed, f"{cell_id}: corrupt_audit_record_hex unexpectedly passed BLAKE3 check")
        # Privileged repair must present a valid O5 undo capability admitted via PEP.
        repair_o5 = bytes.fromhex(cell["repair_o5_payload_hex"])
        d17.verify_dsse_signature(
            node_info["authority_public_key_hex"],
            "application/vnd.kargus.capability+proto",
            repair_o5,
            base64.b64decode(cell["repair_o5_sig_b64"], validate=True),
        )
        d17.decode_o5_capability(repair_o5)
        repair_pep = d17.decode_pep_binary_reply(cell["repair_pep_reply_hex"])
        d17.require(repair_pep["outcome_code"] == 1, f"{cell_id}: repair capability was not admitted")
        _verify_backend_post_state(cell_id, backend, cid, cell, expect_cleared=True)

    elif scenario == "FAILED_UNDO":
        d17.require(init_pep["outcome_code"] == 1 and terminal == "UNDO_REFUSED_BOUNDED_EXPIRY",
                    f"{cell_id}: wrong terminal_state {terminal}")
        wrong_undo_pep = d17.decode_pep_binary_reply(cell["wrong_undo_pep_reply_hex"])
        d17.require(wrong_undo_pep["outcome_code"] in (5, 8, 10, 15),
                    f"{cell_id}: wrong/stale undo must fail closed")
        ctx_pep = d17.decode_pep_binary_reply(cell["changed_context_rollback_pep_reply_hex"])
        d17.require(ctx_pep["outcome_code"] in (8, 10, 15),
                    f"{cell_id}: changed-context blind rollback must fail closed")
        _verify_backend_post_state(cell_id, backend, cid, cell, expect_cleared=True)

    elif scenario == "AMBIGUOUS_ORACLE":
        # Derive false-green contradiction from PEP reply vs raw independent state readback.
        d17.require(init_pep["outcome_code"] == 1, f"{cell_id}: expected self-reported PEP AdmittedAndEnforced")
        d17.require(terminal == "UNKNOWN",
                    f"{cell_id}: ambiguous oracle must keep terminal_state='UNKNOWN' (got {terminal})")
        d17.require(cell.get("verdict") == "BLOCKED_UNKNOWN",
                    f"{cell_id}: ambiguous oracle must emit verdict='BLOCKED_UNKNOWN'")
        _verify_backend_post_state(cell_id, backend, cid, cell, expect_cleared=False)

    stages = cell["stages"]
    d17.require(stages["applied"].get("cgroup_id") == cid, f"{cell_id}: applied stage cgroup_id mismatch")
    d17.require(stages["admitted"].get("audit_hash_hex") == init_audit["current_audit_record_hash"].hex(),
                f"{cell_id}: admitted stage audit_hash_hex mismatch")
    return {
        "cell": cell_id,
        "node_id": node,
        "terminal_state": terminal,
        "recovery_elapsed_ns": elapsed_ns,
    }


def verify_fleet_fault_controls(data: Mapping[str, Any], enrolled: Mapping[str, Mapping[str, Any]]) -> dict[str, Any]:
    """Verify TEST-D2-102 shared-VM failure injection & TEST-D2-105 post-fault positive recovery."""
    shared_vm = data.get("shared_vm_failure")
    d17.require(isinstance(shared_vm, Mapping), "missing shared_vm_failure (TEST-D2-102) record")
    failed_shard = shared_vm.get("stopped_shard")
    d17.require(failed_shard in ("a", "b"), "stopped_shard must be 'a' or 'b'")
    surviving_shard = "b" if failed_shard == "a" else "a"
    vm_inv = shared_vm.get("vm_inventory", {})
    d17.require(vm_inv.get(d17.VMS[failed_shard]) == "Stopped" and vm_inv.get(d17.VMS[surviving_shard]) == "Running",
                "TEST-D2-102: hypervisor inventory does not match single-VM outage")

    failed_nodes = {f"node-{n:02d}" for n in d17.SHARD_NODES[failed_shard]}
    surviving_nodes = {f"node-{n:02d}" for n in d17.SHARD_NODES[surviving_shard]}
    hb = shared_vm.get("peer_heartbeat_ages_ns", {})
    d17.require(set(hb) == set(d17.NODES), "TEST-D2-102: must report peer_heartbeat_ages_ns for all 10 nodes")
    for n in failed_nodes:
        d17.require(hb[n] is None or hb[n] > 2_000_000_000,
                    f"TEST-D2-102: stopped VM node {n} reported fresh heartbeat age {hb[n]}")
    statuses = shared_vm.get("node_statuses", {})
    d17.require(set(statuses) == set(d17.NODES), "TEST-D2-102: missing node_statuses")
    for n in failed_nodes:
        d17.require(statuses[n] == "UNAVAILABLE_COMMON_DOMAIN", f"TEST-D2-102: {n} wrong status")
    for n in surviving_nodes:
        d17.require(statuses[n] == "LIVE_DEGRADED_PEER_PARTITION", f"TEST-D2-102: {n} wrong status")
    d17.require(shared_vm.get("neff_independent_fresh_nodes") == 1,
                "TEST-D2-102: surviving VM kernel provides at most 1 independent failure domain")

    post = data.get("post_fault_positive_recovery")
    d17.require(isinstance(post, Mapping), "missing post_fault_positive_recovery (TEST-D2-105)")
    preserved_audits = post.get("preserved_prior_audit_records_hex", ())
    d17.require(len(preserved_audits) >= 1, "TEST-D2-105: missing preserved prior fault audit records")
    for raw_hex in preserved_audits:
        d17.verify_audit_v2_record(raw_hex)
    pos_o5 = bytes.fromhex(post["positive_o5_payload_hex"])
    pos_node = post["positive_node_id"]
    d17.verify_dsse_signature(
        enrolled[pos_node]["authority_public_key_hex"],
        "application/vnd.kargus.capability+proto",
        pos_o5,
        base64.b64decode(post["positive_o5_sig_b64"], validate=True),
    )
    d17.decode_o5_capability(pos_o5)
    pos_pep = d17.decode_pep_binary_reply(post["positive_pep_reply_hex"])
    d17.require(pos_pep["outcome_code"] == 1, "TEST-D2-105: post-fault positive control not admitted")
    d17.require(set(post.get("ready_nodes_ping_boottime_ns", ())) == set(d17.NODES),
                "TEST-D2-105: all 10 nodes must report post-recovery boottime_ns")
    return {
        "failed_shard": failed_shard,
        "failed_nodes_count": len(failed_nodes),
        "preserved_fault_audits": len(preserved_audits),
    }


def verify_d22_m3_capture(capture_dir: Path, *, repo_root: Path = d17.REPO_ROOT) -> dict[str, Any]:
    binding = d17.bind_phase2_lima(repo_root)
    summary_path = capture_dir / "d22-m3-result.json"
    d17.require(summary_path.is_file(), f"missing {summary_path}")
    data = json.loads(summary_path.read_text())
    d17.require(data.get("schema") == "kargus.d22.m3.native-result.v1", "unexpected D22/M3 result schema")
    d17.require(data.get("lima_home") == str(binding.lima_home), "result lima_home does not match phase2-vm/lima")
    d17.require(set(data.get("cases", ())) >= set(REQUIRED_D22_CASES), "missing required D22/M3 case IDs")

    enrolled = d17.verify_all_node_enrollment(data["enrollment"], data["boots"])
    matrix = data.get("matrix")
    d17.require(isinstance(matrix, Mapping) and set(matrix) == set(BACKENDS),
                "D22/M3 matrix must cover CgroupFreeze, BpfLsmBlock, and NetworkIsolate")

    cell_summaries: list[dict[str, Any]] = []
    covered_nodes: set[str] = set()
    for backend in BACKENDS:
        scenarios = matrix[backend]
        d17.require(isinstance(scenarios, Mapping) and set(scenarios) == set(FAULT_SCENARIOS),
                    f"{backend}: D22/M3 must cover all 7 fault scenarios")
        for scenario in FAULT_SCENARIOS:
            summary = verify_matrix_cell(backend, scenario, scenarios[scenario], enrolled)
            cell_summaries.append(summary)
            covered_nodes.add(summary["node_id"])

    fleet_controls = verify_fleet_fault_controls(data, enrolled)
    return {
        "status": "PASS_D22_M3_HOST_VERIFIED",
        "lima_home": str(binding.lima_home),
        "matrix_cells_verified": len(cell_summaries),
        "distinct_nodes_exercised": sorted(covered_nodes),
        "cases": sorted(set(data["cases"])),
        "fleet_controls": fleet_controls,
        "cells": cell_summaries,
    }


def _d22_while_shard_a_live_outage(ctx: Mapping[str, Any]) -> dict[str, Any]:
    """Execute TEST-D2-102 shared-VM outage while kargus-demo (shard a) stack is LIVE."""
    exec_fn = ctx["exec_fn"]
    limactl = ctx["limactl"]
    env = ctx["env"]
    remote = ctx["remote_dir"]
    vm_a = d17.VMS["a"]
    vm_b = d17.VMS["b"]
    # Wait until shard a signals live readiness for outage, then stop kargus-vm while shard a stays live.
    exec_fn([limactl, "shell", "--workdir=/tmp", vm_a, "--",
             "test", "-f", f"{remote}/d22-ready-for-outage.json"], env, 30)
    exec_fn([limactl, "stop", vm_b, "--tty=false"], env, 90)
    inv = d17._lima_inventory(exec_fn, limactl, env)
    d17.require(inv.get(vm_b, {}).get("status") == "Stopped"
                and inv.get(vm_a, {}).get("status") == "Running",
                "TEST-D2-102: expected kargus-vm Stopped and kargus-demo Running during outage")
    exec_fn([limactl, "shell", "--workdir=/tmp", vm_a, "--",
             "sudo", "-n", "touch", f"{remote}/d22-outage-trigger"], env, 20)
    exec_fn([limactl, "shell", "--workdir=/tmp", vm_a, "--",
             "test", "-f", f"{remote}/d22-outage-observed.json"], env, 30)
    exec_fn([limactl, "start", vm_b, "--tty=false"], env, 120)
    exec_fn([limactl, "shell", "--workdir=/tmp", vm_a, "--",
             "sudo", "-n", "touch", f"{remote}/d22-outage-restored"], env, 20)
    return {
        "shared_vm_failure": {
            "vm_inventory": {vm_a: inv[vm_a]["status"], vm_b: inv[vm_b]["status"]},
        }
    }


def run_live_d22_m3(
    *,
    activate: bool = False,
    out_dir: Path,
    build_dir: Path | None = None,
    repo_root: Path = d17.REPO_ROOT,
    env: Mapping[str, str] | None = None,
    limactl: str = "/opt/homebrew/bin/limactl",
    guest_shard_fn: Any = None,
    lima_exec: Any = None,
) -> dict[str, Any]:
    return d17.activate_live_2vm_pass(
        pass_name="D22-M3",
        activate=activate,
        out_dir=out_dir,
        verify_fn=lambda d: verify_d22_m3_capture(d, repo_root=repo_root),
        build_dir=build_dir,
        repo_root=repo_root,
        env=env,
        limactl=limactl,
        extra_sources={
            "d20_bpf_probe.c": Path(__file__).with_name("d20_bpf_probe.c"),
            "d21_sink_probe.py": Path(__file__).with_name("d21_sink_probe.py"),
        },
        guest_shard_fn=guest_shard_fn,
        while_shard_a_live_fn=_d22_while_shard_a_live_outage,
        lima_exec=lima_exec,
    )


def generate_live_plan(*, repo_root: Path = d17.REPO_ROOT, out_dir: Path) -> dict[str, Any]:
    binding = d17.bind_phase2_lima(repo_root)
    return {
        "schema": "kargus.d22.m3.plan.v1",
        "lima_home": str(binding.lima_home),
        "tmp_dir": str(binding.tmp_dir),
        "configs": {shard: str(path) for shard, path in binding.configs.items()},
        "out_dir": str(out_dir),
        "backends": list(BACKENDS),
        "fault_scenarios": list(FAULT_SCENARIOS),
        "matrix_cells": len(BACKENDS) * len(FAULT_SCENARIOS),
        "recovery_deadline_ns": MAX_RECOVERY_DEADLINE_NS,
        "required_cases": list(REQUIRED_D22_CASES),
    }


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="D22/M3 all-backends fault recovery matrix runner & verifier")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--verify", type=Path, help="Verify captured D22/M3 directory offline")
    group.add_argument("--plan", type=Path, help="Emit D22/M3 phase2-vm/lima plan JSON to directory")
    group.add_argument("--activate", action="store_true", help="Execute live 2-VM D22/M3 pass under phase2-vm/lima")
    parser.add_argument("--out-dir", type=Path, help="Output capture directory for --activate")
    parser.add_argument("--build-dir", type=Path, help="Verified Linux ARM64 build directory")
    args = parser.parse_args(argv)
    if args.verify is not None:
        report = verify_d22_m3_capture(args.verify.resolve())
        print(json.dumps(report, indent=2, sort_keys=True))
        return 0
    if args.activate:
        d17.require(args.out_dir is not None, "--activate requires --out-dir")
        report = run_live_d22_m3(activate=True, out_dir=args.out_dir.resolve(), build_dir=args.build_dir)
        print(json.dumps(report, indent=2, sort_keys=True))
        return 0
    args.plan.mkdir(parents=True, exist_ok=True)
    plan = generate_live_plan(out_dir=args.plan.resolve())
    (args.plan / "d22-m3-plan.json").write_text(json.dumps(plan, indent=2, sort_keys=True) + "\n")
    print(json.dumps(plan, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
