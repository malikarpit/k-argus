#!/usr/bin/env python3
# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""D19/M3 all-node scoped cgroup freeze/thaw, external heartbeat/incarnation oracle,
and 9-bystander + control/oracle liveness verifier/runner.

Verifies signed O5 freeze (and thaw when ``admitted_thaw``) capabilities, binary PEP
replies, V2 BLAKE3 audit records, ``boottime_ns`` ordering for pre-positive negatives,
raw ``cgroup.freeze`` readbacks, same-incarnation target identity, control process
continuity, and 9-bystander heartbeat progress across all 10 nodes on ``phase2-vm/lima``
(``TEST-D2-095, 122, 124``).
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


REQUIRED_D19_CASES = ("TEST-D2-095", "TEST-D2-122", "TEST-D2-124")
IDENTITY_FIELDS = (
    "pid",
    "start_ticks",
    "uid",
    "gid",
    "host_boot_uuid",
    "mount_namespace",
    "netns_inode",
    "cgroup",
    "cgroup_id",
)
CONTROL_ROLES = ("obs", "assess", "auth", "pep")


def _same_incarnation(left: Mapping[str, Any], right: Mapping[str, Any]) -> bool:
    return all(left.get(field) == right.get(field) for field in IDENTITY_FIELDS)


def _verify_controls(
    node: str,
    controls: Sequence[Mapping[str, Any]],
    target_cgroup_id: int,
    boot_id: str,
) -> dict[str, Any]:
    d17.require([row.get("phase") for row in controls] == ["before", "frozen", "after"],
                f"{node}: control liveness must cover ['before', 'frozen', 'after']")
    baseline: dict[str, Mapping[str, Any]] = {}
    for row in controls:
        procs = row.get("processes")
        d17.require(isinstance(procs, Mapping) and set(CONTROL_ROLES).issubset(procs),
                    f"{node}/{row.get('phase')}: missing control service process identity")
        for role in CONTROL_ROLES:
            proc = procs[role]
            d17.require(proc.get("host_boot_uuid") == boot_id, f"{node}/{role}: wrong boot_id")
            d17.require(proc.get("cgroup_id") != target_cgroup_id,
                        f"{node}/{role}: control shares target cgroup_id")
            if role in baseline:
                d17.require(_same_incarnation(proc, baseline[role]),
                            f"{node}/{role}: control restarted or moved during freeze")
            else:
                baseline[role] = proc
        d17.require(type(row.get("oracle_heartbeat")) is int and row["oracle_heartbeat"] > 0,
                    f"{node}/{row.get('phase')}: invalid oracle_heartbeat")
    for i in range(len(controls) - 1):
        d17.require(controls[i + 1]["oracle_heartbeat"] > controls[i]["oracle_heartbeat"],
                    f"{node}: external oracle stalled across freeze/thaw phases")
    return {"control_roles": list(CONTROL_ROLES), "unchanged_across_phases": True}


def _verify_samples(
    node: str,
    samples: Sequence[Mapping[str, Any]],
    bystanders: Sequence[str],
) -> dict[str, Any]:
    d17.require(len(samples) >= 5, f"{node}: insufficient oracle samples")
    d17.require(
        all(samples[i]["boottime_ns"] < samples[i + 1]["boottime_ns"] for i in range(len(samples) - 1)),
        f"{node}: oracle sample boottime_ns is not strictly monotonic",
    )

    phases: list[bool] = []
    for row in samples:
        d17.require(type(row.get("frozen")) is bool, f"{node}: frozen flag must be bool")
        d17.require(row.get("cgroup_freeze_readback") == ("1" if row["frozen"] else "0"),
                    f"{node}: cgroup_freeze_readback disagrees with sample phase")
        d17.require(type(row.get("heartbeat")) is int and row["heartbeat"] > 0,
                    f"{node}: invalid target heartbeat")
        bh = row.get("bystander_heartbeats")
        d17.require(isinstance(bh, Mapping) and set(bh) == set(bystanders),
                    f"{node}: sample must cover all 9 bystander heartbeats")
        for bnode, val in bh.items():
            d17.require(type(val) is int and val > 0, f"{node}: invalid bystander {bnode} heartbeat")
        if not phases or phases[-1] != row["frozen"]:
            phases.append(row["frozen"])

    d17.require(phases == [False, True, False],
                f"{node}: expected phase transitions [False, True, False], got {phases}")

    frozen_indices = [idx for idx, row in enumerate(samples) if row["frozen"]]
    first_frozen, last_frozen = frozen_indices[0], frozen_indices[-1]
    before_rows = samples[:first_frozen]
    frozen_rows = samples[first_frozen : last_frozen + 1]
    after_rows = samples[last_frozen + 1 :]
    d17.require(bool(before_rows) and len(frozen_rows) >= 2 and bool(after_rows),
                f"{node}: missing before/frozen/after oracle rows")
    if len(before_rows) >= 2:
        d17.require(before_rows[-1]["heartbeat"] > before_rows[0]["heartbeat"],
                    f"{node}: target was not progressing before freeze")
    frozen_hb_values = {row["heartbeat"] for row in frozen_rows}
    d17.require(len(frozen_hb_values) == 1,
                f"{node}: target heartbeat continued changing while frozen: {frozen_hb_values}")
    paused_hb = frozen_rows[0]["heartbeat"]
    d17.require(after_rows[-1]["heartbeat"] > paused_hb,
                f"{node}: target heartbeat did not resume after thaw/expiry")

    for bnode in bystanders:
        before_b = before_rows[-1]["bystander_heartbeats"][bnode]
        during_end_b = frozen_rows[-1]["bystander_heartbeats"][bnode]
        after_b = after_rows[-1]["bystander_heartbeats"][bnode]
        d17.require(during_end_b > before_b and after_b >= during_end_b,
                    f"{node}: bystander {bnode} stalled during target freeze")

    return {
        "sample_count": len(samples),
        "paused_heartbeat": paused_hb,
        "resumed_heartbeat": after_rows[-1]["heartbeat"],
        "bystanders_live": len(bystanders),
    }


def _verify_signed_action(
    node: str,
    label: str,
    bundle: Mapping[str, Any],
    enrolled: Mapping[str, Any],
    expected_action: int,
) -> dict[str, Any]:
    o5_raw = bytes.fromhex(bundle["o5_payload_hex"])
    d17.verify_dsse_signature(
        enrolled["authority_public_key_hex"],
        "application/vnd.kargus.capability+proto",
        o5_raw,
        base64.b64decode(bundle["o5_sig_b64"], validate=True),
    )
    decoded = d17.decode_o5_capability(o5_raw)
    d17.require(decoded["action_type"] == expected_action,
                f"{node}/{label}: O5 action_type mismatch (expected {expected_action})")
    d17.require(decoded["anchor"]["host_boot_uuid"] == enrolled["boot_id"]
                and decoded["anchor"]["cgroup_uuid"] == str(enrolled["cgroup_id"]),
                f"{node}/{label}: O5 target anchor mismatch")
    pep_r = d17.decode_pep_binary_reply(bundle["pep_reply_hex"])
    d17.require(pep_r["outcome_code"] == 1, f"{node}/{label}: PEP did not admit action")
    audit = d17.verify_audit_v2_record(bundle["audit_record_hex"])
    d17.require(audit["capability_id"] == decoded["capability_id"] and audit["outcome"] == 1,
                f"{node}/{label}: V2 audit disagrees with O5/PEP")
    return {"capability_id": decoded["capability_id"], "audit_hash": audit["current_audit_record_hash"].hex()}


def verify_d19_m3_node(
    node: str,
    record: Mapping[str, Any],
    enrolled: Mapping[str, Any],
) -> dict[str, Any]:
    d17.require(record.get("node_id") == node, f"{node}: node_id mismatch")
    d17.reject_self_reported_only(record, f"D19/{node}")
    bystanders = [n for n in d17.NODES if n != node]

    recovery_mode = record.get("recovery_mode")
    d17.require(recovery_mode in ("admitted_thaw", "bounded_expiry"),
                f"{node}: recovery_mode must be admitted_thaw or bounded_expiry")

    freeze_info = _verify_signed_action(
        node, "freeze", record["freeze_action"], enrolled, d17.M3_ACTION_TYPES["CgroupFreeze"]
    )
    freeze_boot_ns = record["freeze_action"].get("boottime_ns")
    d17.require(type(freeze_boot_ns) is int and freeze_boot_ns > 0, f"{node}: invalid freeze boottime_ns")

    if recovery_mode == "admitted_thaw":
        _verify_signed_action(
            node, "thaw", record["thaw_action"], enrolled, d17.M3_ACTION_TYPES["CgroupThaw"]
        )
    else:
        d17.require("Supervised restoration for expired lease" in record.get("pep_stdout", "")
                    and "FullyThawed" in record.get("pep_stdout", ""),
                    f"{node}: bounded_expiry missing supervised restoration PEP log")

    # Verify negative refusals executed before freeze with raw PEP/readback checks.
    negatives = record.get("negatives")
    expected_negs = ("parent_cgroup_write_refused", "control_cgroup_write_refused", "wrong_target_undo_refused")
    d17.require(isinstance(negatives, Mapping) and set(negatives) == set(expected_negs),
                f"{node}: missing D19 negative refusal records")
    for neg in expected_negs:
        entry = negatives[neg]
        d17.require(type(entry.get("boottime_ns")) is int and 0 < entry["boottime_ns"] < freeze_boot_ns,
                    f"{node}/{neg}: negative boottime_ns must precede freeze")
        neg_pep = d17.decode_pep_binary_reply(entry["pep_reply_hex"])
        d17.require(neg_pep["outcome_code"] in (5, 10),
                    f"{node}/{neg}: expected TargetMismatch(5) or LocalInvariantVeto(10)")
        d17.require(entry.get("post_freeze_readback") == "0",
                    f"{node}/{neg}: cgroup.freeze readback non-zero after negative")

    before_id = record.get("target_identity_before")
    after_id = record.get("target_identity_after")
    d17.require(isinstance(before_id, Mapping) and isinstance(after_id, Mapping),
                f"{node}: missing target_identity_before/after")
    d17.require(_same_incarnation(before_id, after_id),
                f"{node}: target process restarted or changed incarnation across freeze/thaw")
    d17.require(before_id.get("cgroup_id") == enrolled["cgroup_id"]
                and before_id.get("host_boot_uuid") == enrolled["boot_id"],
                f"{node}: target identity does not match enrolled cgroup/boot")

    ctrl_summary = _verify_controls(node, record.get("controls", ()), enrolled["cgroup_id"], enrolled["boot_id"])
    sample_summary = _verify_samples(node, record.get("samples", ()), bystanders)

    stages = record["stages"]
    d17.require(stages["admitted"].get("capability_id") == freeze_info["capability_id"],
                f"{node}: admitted stage capability_id mismatch")
    d17.require(stages["applied"].get("freeze_written") == "1", f"{node}: freeze write missing")
    d17.require(stages["observed"].get("paused_heartbeat") == sample_summary["paused_heartbeat"],
                f"{node}: observed stage paused_heartbeat disagrees with independent oracle")
    d17.require(stages["recovered"].get("resumed_heartbeat") == sample_summary["resumed_heartbeat"]
                and stages["recovered"].get("post_freeze_state") == "0",
                f"{node}: recovered stage disagrees with independent oracle")

    return {
        "node_id": node,
        "recovery_mode": recovery_mode,
        "target_pid": before_id["pid"],
        "cgroup_id": enrolled["cgroup_id"],
        **ctrl_summary,
        **sample_summary,
    }


def verify_d19_m3_capture(capture_dir: Path, *, repo_root: Path = d17.REPO_ROOT) -> dict[str, Any]:
    binding = d17.bind_phase2_lima(repo_root)
    summary_path = capture_dir / "d19-m3-result.json"
    d17.require(summary_path.is_file(), f"missing {summary_path}")
    data = json.loads(summary_path.read_text())
    d17.require(data.get("schema") == "kargus.d19.m3.native-result.v1", "unexpected D19/M3 result schema")
    d17.require(data.get("lima_home") == str(binding.lima_home), "result lima_home does not match phase2-vm/lima")
    d17.require(set(data.get("cases", ())) >= set(REQUIRED_D19_CASES), "missing required D19/M3 case IDs")

    enrolled = d17.verify_all_node_enrollment(data["enrollment"], data["boots"])
    nodes_data = data.get("nodes")
    d17.require(isinstance(nodes_data, Mapping) and set(nodes_data) == set(d17.NODES),
                "D19/M3 result must contain all 10 nodes")
    node_summaries = {
        node: verify_d19_m3_node(node, nodes_data[node], enrolled[node])
        for node in d17.NODES
    }
    modes = {summary["recovery_mode"] for summary in node_summaries.values()}
    d17.require("admitted_thaw" in modes and "bounded_expiry" in modes,
                "D19/M3 fleet sweep must cover both admitted_thaw and bounded_expiry recovery")
    return {
        "status": "PASS_D19_M3_HOST_VERIFIED",
        "lima_home": str(binding.lima_home),
        "boots": dict(data["boots"]),
        "nodes_verified": len(node_summaries),
        "cases": sorted(set(data["cases"])),
        "node_summaries": node_summaries,
    }


def run_live_d19_m3(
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
        pass_name="D19-M3",
        activate=activate,
        out_dir=out_dir,
        verify_fn=lambda d: verify_d19_m3_capture(d, repo_root=repo_root),
        build_dir=build_dir,
        repo_root=repo_root,
        env=env,
        limactl=limactl,
        extra_sources={"d19_live_oracle.py": Path(__file__).with_name("d19_live_oracle.py")},
        guest_shard_fn=guest_shard_fn,
        lima_exec=lima_exec,
    )


def generate_live_plan(*, repo_root: Path = d17.REPO_ROOT, out_dir: Path) -> dict[str, Any]:
    binding = d17.bind_phase2_lima(repo_root)
    return {
        "schema": "kargus.d19.m3.plan.v1",
        "lima_home": str(binding.lima_home),
        "tmp_dir": str(binding.tmp_dir),
        "configs": {shard: str(path) for shard, path in binding.configs.items()},
        "out_dir": str(out_dir),
        "required_cases": list(REQUIRED_D19_CASES),
        "bystander_count_per_node": 9,
    }


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="D19/M3 all-node freeze/thaw runner & verifier")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--verify", type=Path, help="Verify captured D19/M3 directory offline")
    group.add_argument("--plan", type=Path, help="Emit D19/M3 phase2-vm/lima plan JSON to directory")
    group.add_argument("--activate", action="store_true", help="Execute live 2-VM D19/M3 pass under phase2-vm/lima")
    parser.add_argument("--out-dir", type=Path, help="Output capture directory for --activate")
    parser.add_argument("--build-dir", type=Path, help="Verified Linux ARM64 build directory")
    args = parser.parse_args(argv)
    if args.verify is not None:
        report = verify_d19_m3_capture(args.verify.resolve())
        print(json.dumps(report, indent=2, sort_keys=True))
        return 0
    if args.activate:
        d17.require(args.out_dir is not None, "--activate requires --out-dir")
        report = run_live_d19_m3(activate=True, out_dir=args.out_dir.resolve(), build_dir=args.build_dir)
        print(json.dumps(report, indent=2, sort_keys=True))
        return 0
    args.plan.mkdir(parents=True, exist_ok=True)
    plan = generate_live_plan(out_dir=args.plan.resolve())
    (args.plan / "d19-m3-plan.json").write_text(json.dumps(plan, indent=2, sort_keys=True) + "\n")
    print(json.dumps(plan, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
