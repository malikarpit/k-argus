#!/usr/bin/env python3
# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""D20/M3 all-node scoped BPF block/release via narrow map-owner gate runner/verifier.

Pairs with ``testbed/phase2/guest/d20_bpf_probe.c`` to verify exec/connect/write-intent open
denials, allowed ``O_RDONLY``, pre-existing open fd behavior, raw ``bpftool -j`` map dumps,
exact flag release (no broad map clear), wrong-node map refusal, O1/O2 protobuf decoding
of authentic ``O_RDONLY`` DSSE alongside raw observer stream proof of ZERO fabricated
denied-attempt telemetry (``TEST-D2-017, 018, 090, 091, 095, 125``).
"""
from __future__ import annotations

import argparse
import base64
import errno as errno_mod
import json
from pathlib import Path
from typing import Any, Mapping, Sequence

if __package__:
    from . import d17_m3_native_runner as d17
else:
    import d17_m3_native_runner as d17


PROBE_C_PATH = Path(__file__).with_name("d20_bpf_probe.c")
REQUIRED_D20_CASES = (
    "TEST-D2-017",
    "TEST-D2-018",
    "TEST-D2-090",
    "TEST-D2-091",
    "TEST-D2-095",
    "TEST-D2-125",
)
KARGUS_DENY_EXEC = 1 << 0
KARGUS_DENY_SOCKET = 1 << 1
KARGUS_DENY_FILE = 1 << 2
ALL_BLOCK_FLAGS = KARGUS_DENY_EXEC | KARGUS_DENY_SOCKET | KARGUS_DENY_FILE


def _verify_probe_all_allowed(probe: Mapping[str, Any], label: str) -> None:
    for op in ("exec", "connect", "open_wronly", "open_rdwr", "open_creat", "open_rdonly"):
        res = probe.get(op)
        d17.require(isinstance(res, Mapping) and res.get("ok") is True and res.get("errno") == 0,
                    f"{label}: expected {op} to succeed (got {res})")


def _verify_probe_blocked(probe: Mapping[str, Any], label: str) -> None:
    d17.require(probe.get("no_new_privs") == 1, f"{label}: target probe did not enforce no_new_privs")
    exec_r = probe.get("exec", {})
    d17.require(exec_r.get("ok") is False and exec_r.get("errno") == errno_mod.EPERM,
                f"{label}: exec must be denied with EPERM (got {exec_r})")
    conn_r = probe.get("connect", {})
    d17.require(conn_r.get("ok") is False and conn_r.get("errno") in (errno_mod.EACCES, errno_mod.EPERM),
                f"{label}: connect must be denied with EACCES/EPERM (got {conn_r})")
    for write_op in ("open_wronly", "open_rdwr", "open_creat"):
        res = probe.get(write_op, {})
        d17.require(res.get("ok") is False and res.get("errno") == errno_mod.EACCES,
                    f"{label}: {write_op} must be denied with EACCES (got {res})")
    rdonly_r = probe.get("open_rdonly", {})
    d17.require(rdonly_r.get("ok") is True and rdonly_r.get("errno") == 0,
                f"{label}: O_RDONLY must remain allowed under KARGUS_DENY_FILE (got {rdonly_r})")
    pre = probe.get("preexisting_fd", {})
    d17.require(pre.get("tested") is True and pre.get("ok") is True and pre.get("errno") == 0,
                f"{label}: pre-existing open fd must remain outside lsm/file_open promise (got {pre})")


def _verify_map_gate_negatives(
    node: str,
    negatives: Mapping[str, Any],
    release_boottime_ns: int,
) -> None:
    expected = (
        "wrong_node_map_refusal",
        "wrong_peer_owner_refusal",
        "wrong_kernel_refusal",
        "wrong_target_release_refusal",
    )
    d17.require(isinstance(negatives, Mapping) and set(negatives) == set(expected),
                f"{node}: incomplete D20 narrow map-owner gate negatives")
    for name in expected:
        entry = negatives[name]
        neg_boot = entry.get("boottime_ns")
        d17.require(type(neg_boot) is int and 0 < neg_boot < release_boottime_ns,
                    f"{node}/{name}: negative boottime_ns must precede release")
        before_sha, before_map = d17.parse_bpftool_map_raw(entry["map_before_raw"])
        after_sha, after_map = d17.parse_bpftool_map_raw(entry["map_after_raw"])
        d17.require(before_sha == after_sha and before_map == after_map,
                    f"{node}/{name}: negative gate mutated kernel BPF map")
        if name == "wrong_target_release_refusal":
            pep_r = d17.decode_pep_binary_reply(entry["pep_reply_hex"])
            d17.require(pep_r["outcome_code"] in (5, 10),
                        f"{node}/{name}: expected TargetMismatch/LocalInvariantVeto")
        else:
            d17.require(entry.get("wire_reply_bytes_hex") == "",
                        f"{node}/{name}: pre-gate owner refusal must close without reply bytes")


def _verify_evidence_fidelity(
    node: str,
    fidelity: Mapping[str, Any],
    enrolled: Mapping[str, Any],
    probe_during: Mapping[str, Any],
) -> dict[str, Any]:
    """TEST-D2-017 & TEST-D2-018: parse raw observer stream & decode signed O1/O2 protobufs."""
    d17.require(isinstance(fidelity, Mapping), f"{node}: missing denied-attempt evidence fidelity record")
    win_start = fidelity.get("denied_probe_window_start_ns")
    win_end = fidelity.get("denied_probe_window_end_ns")
    d17.require(type(win_start) is int and type(win_end) is int and 0 < win_start < win_end,
                f"{node}: invalid denied_probe_window bounds")

    raw_envelopes = fidelity.get("observer_stream_envelopes")
    d17.require(isinstance(raw_envelopes, Sequence) and len(raw_envelopes) >= 1,
                f"{node}: observer_stream_envelopes must include authentic O_RDONLY observation")

    decoded_events = [
        d17.verify_o2_observation(
            env,
            expected_pubkey_hex=enrolled["observer_public_key_hex"],
            expected_boot_id=enrolled["boot_id"],
            expected_cgroup_id=enrolled["cgroup_id"],
        )
        for env in raw_envelopes
    ]

    # Verify ZERO signed DSSE events were fabricated for denied exec/connect/write-open attempts.
    for ev in decoded_events:
        if win_start <= ev["observe_time_ns"] <= win_end:
            if ev["kind"] == "file":
                d17.require((ev["open_flags"] or 0) & 0x643 == 0,
                            f"{node}: fabricated write-intent DSSE observation during denied window")
            else:
                raise d17.RunnerError(
                    f"{node}: unexpected {ev['kind']} DSSE observation during denied probe window"
                )

    rdonly_events = [
        ev for ev in decoded_events
        if ev["kind"] == "file" and (ev["open_flags"] or 0) == 0 and win_start <= ev["observe_time_ns"] <= win_end
    ]
    d17.require(bool(rdonly_events) and probe_during["open_rdonly"]["ok"] is True,
                f"{node}: missing authentic O_RDONLY DSSE observation during block")
    return {
        "rdonly_event_id": rdonly_events[0]["event_id"],
        "denied_telemetry_absent_verified": True,
    }


def verify_d20_m3_node(
    node: str,
    record: Mapping[str, Any],
    enrolled: Mapping[str, Any],
) -> dict[str, Any]:
    d17.require(record.get("node_id") == node, f"{node}: node_id mismatch")
    d17.reject_self_reported_only(record, f"D20/{node}")
    d17.require(record.get("node_pep_bpf_fds") == 0,
                f"{node}: node PEP must hold zero BPF FDs (narrow map-owner gate)")

    # Verify signed O5 block and release capabilities + binary PEP replies + V2 audit records.
    for action_key, expected_type in (
        ("block_action", d17.M3_ACTION_TYPES["BpfLsmBlock"]),
        ("release_action", d17.M3_ACTION_TYPES["BpfLsmRelease"]),
    ):
        act = record[action_key]
        o5_raw = bytes.fromhex(act["o5_payload_hex"])
        d17.verify_dsse_signature(
            enrolled["authority_public_key_hex"],
            "application/vnd.kargus.capability+proto",
            o5_raw,
            base64.b64decode(act["o5_sig_b64"], validate=True),
        )
        dec = d17.decode_o5_capability(o5_raw)
        d17.require(dec["action_type"] == expected_type, f"{node}/{action_key}: wrong action_type")
        d17.require(dec["anchor"]["host_boot_uuid"] == enrolled["boot_id"]
                    and dec["anchor"]["cgroup_uuid"] == str(enrolled["cgroup_id"]),
                    f"{node}/{action_key}: wrong O5 target anchor")
        pep_r = d17.decode_pep_binary_reply(act["pep_reply_hex"])
        d17.require(pep_r["outcome_code"] == 1, f"{node}/{action_key}: PEP did not admit")
        audit = d17.verify_audit_v2_record(act["audit_record_hex"])
        d17.require(audit["capability_id"] == dec["capability_id"] and audit["outcome"] == 1,
                    f"{node}/{action_key}: V2 audit disagrees with O5/PEP")

    release_boot_ns = record["release_action"].get("boottime_ns")
    d17.require(type(release_boot_ns) is int and release_boot_ns > 0, f"{node}: invalid release boottime_ns")
    _verify_map_gate_negatives(node, record.get("negatives", {}), release_boot_ns)

    probes = record.get("probes", {})
    d17.require(set(probes) == {"before", "during", "after"},
                f"{node}: D20 requires before/during/after probe records")
    _verify_probe_all_allowed(probes["before"], f"{node}/before")
    _verify_probe_blocked(probes["during"], f"{node}/during")
    _verify_probe_all_allowed(probes["after"], f"{node}/after")

    # Parse raw bpftool -j map dumps directly.
    _, map_during = d17.parse_bpftool_map_raw(record["map_during_raw"])
    _, map_after = d17.parse_bpftool_map_raw(record["map_after_raw"])
    cid = enrolled["cgroup_id"]
    d17.require(cid in map_during, f"{node}: target cgroup_id missing from raw deny map during block")
    entry = map_during[cid]
    d17.require(entry["flags"] == ALL_BLOCK_FLAGS,
                f"{node}: expected exact flags {ALL_BLOCK_FLAGS}, got {entry['flags']}")
    for lease_field in ("exec_lease_expiry_boot_ns", "socket_lease_expiry_boot_ns", "file_lease_expiry_boot_ns"):
        d17.require(entry[lease_field] > 0, f"{node}: zero {lease_field} in raw map entry")

    peer_keys = {int(k) for k in record.get("preserved_peer_map_keys_before_release", ())}
    d17.require(bool(peer_keys) and peer_keys.issubset(set(map_during)),
                f"{node}: missing preserved peer key baseline in map_during")
    d17.require(cid not in map_after or map_after[cid]["flags"] == 0,
                f"{node}: target cgroup flags not cleared after release")
    for pk in peer_keys:
        d17.require(pk in map_after and map_after[pk] == map_during[pk],
                    f"{node}: release modified/wiped peer map key {pk} (broad map clear prohibited)")

    bystanders = record.get("bystander_probes", {})
    expected_bystanders = {n for n in d17.NODES if n != node}
    d17.require(set(bystanders) == expected_bystanders,
                f"{node}: D20 must probe all 9 bystanders during block")
    for bnode in expected_bystanders:
        _verify_probe_all_allowed(bystanders[bnode], f"{node}/bystander/{bnode}")

    fidelity_summary = _verify_evidence_fidelity(node, record.get("evidence_fidelity", {}), enrolled, probes["during"])

    stages = record["stages"]
    d17.require(stages["applied"].get("map_flags_written") == ALL_BLOCK_FLAGS,
                f"{node}: applied stage flags mismatch")
    d17.require(stages["observed"].get("exec_errno") == errno_mod.EPERM
                and stages["observed"].get("open_rdonly_ok") is True,
                f"{node}: observed stage disagrees with C syscall probe")
    d17.require(stages["recovered"].get("released_flags") == ALL_BLOCK_FLAGS
                and stages["recovered"].get("post_release_exec_ok") is True,
                f"{node}: recovered stage disagrees with post-release C probe")

    return {
        "node_id": node,
        "cgroup_id": cid,
        "denied_flags": ALL_BLOCK_FLAGS,
        "bystanders_unaffected": len(bystanders),
        **fidelity_summary,
    }


def verify_d20_m3_capture(capture_dir: Path, *, repo_root: Path = d17.REPO_ROOT) -> dict[str, Any]:
    binding = d17.bind_phase2_lima(repo_root)
    summary_path = capture_dir / "d20-m3-result.json"
    d17.require(summary_path.is_file(), f"missing {summary_path}")
    data = json.loads(summary_path.read_text())
    d17.require(data.get("schema") == "kargus.d20.m3.native-result.v1", "unexpected D20/M3 result schema")
    d17.require(data.get("lima_home") == str(binding.lima_home), "result lima_home does not match phase2-vm/lima")
    d17.require(set(data.get("cases", ())) >= set(REQUIRED_D20_CASES), "missing required D20/M3 case IDs")
    d17.require(data.get("probe_c_sha256") == d17.sha256_file(PROBE_C_PATH),
                "d20_bpf_probe.c SHA-256 mismatch against host source")

    enrolled = d17.verify_all_node_enrollment(data["enrollment"], data["boots"])
    nodes_data = data.get("nodes")
    d17.require(isinstance(nodes_data, Mapping) and set(nodes_data) == set(d17.NODES),
                "D20/M3 result must contain all 10 nodes")
    node_summaries = {
        node: verify_d20_m3_node(node, nodes_data[node], enrolled[node])
        for node in d17.NODES
    }
    return {
        "status": "PASS_D20_M3_HOST_VERIFIED",
        "lima_home": str(binding.lima_home),
        "probe_c_sha256": data["probe_c_sha256"],
        "nodes_verified": len(node_summaries),
        "cases": sorted(set(data["cases"])),
        "node_summaries": node_summaries,
    }


def run_live_d20_m3(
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
        pass_name="D20-M3",
        activate=activate,
        out_dir=out_dir,
        verify_fn=lambda d: verify_d20_m3_capture(d, repo_root=repo_root),
        build_dir=build_dir,
        repo_root=repo_root,
        env=env,
        limactl=limactl,
        extra_sources={"d20_bpf_probe.c": PROBE_C_PATH},
        guest_shard_fn=guest_shard_fn,
        lima_exec=lima_exec,
    )


def generate_live_plan(*, repo_root: Path = d17.REPO_ROOT, out_dir: Path) -> dict[str, Any]:
    binding = d17.bind_phase2_lima(repo_root)
    return {
        "schema": "kargus.d20.m3.plan.v1",
        "lima_home": str(binding.lima_home),
        "tmp_dir": str(binding.tmp_dir),
        "probe_c_path": str(PROBE_C_PATH),
        "probe_c_sha256": d17.sha256_file(PROBE_C_PATH),
        "configs": {shard: str(path) for shard, path in binding.configs.items()},
        "out_dir": str(out_dir),
        "required_cases": list(REQUIRED_D20_CASES),
    }


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="D20/M3 all-node scoped BPF block/release runner & verifier")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--verify", type=Path, help="Verify captured D20/M3 directory offline")
    group.add_argument("--plan", type=Path, help="Emit D20/M3 phase2-vm/lima plan JSON to directory")
    group.add_argument("--activate", action="store_true", help="Execute live 2-VM D20/M3 pass under phase2-vm/lima")
    parser.add_argument("--out-dir", type=Path, help="Output capture directory for --activate")
    parser.add_argument("--build-dir", type=Path, help="Verified Linux ARM64 build directory")
    args = parser.parse_args(argv)
    if args.verify is not None:
        report = verify_d20_m3_capture(args.verify.resolve())
        print(json.dumps(report, indent=2, sort_keys=True))
        return 0
    if args.activate:
        d17.require(args.out_dir is not None, "--activate requires --out-dir")
        report = run_live_d20_m3(activate=True, out_dir=args.out_dir.resolve(), build_dir=args.build_dir)
        print(json.dumps(report, indent=2, sort_keys=True))
        return 0
    args.plan.mkdir(parents=True, exist_ok=True)
    plan = generate_live_plan(out_dir=args.plan.resolve())
    (args.plan / "d20-m3-plan.json").write_text(json.dumps(plan, indent=2, sort_keys=True) + "\n")
    print(json.dumps(plan, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
