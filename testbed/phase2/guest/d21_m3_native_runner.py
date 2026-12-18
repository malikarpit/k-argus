#!/usr/bin/env python3
# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""D21/M3 all-node cgroup-scoped new-connect isolation & exact release runner/verifier.

Pairs with ``testbed/phase2/guest/d21_sink_probe.py`` across all 10 nodes on ``phase2-vm/lima``
(``TEST-D2-019, 020, 092, 093, 095, 126``). Parses raw ``d21_sink_probe.py`` NDJSON
sink logs directly (``tcp_accept``, ``tcp_data``, ``udp_datagram``), verifies signed O5
capabilities + binary PEP replies + V2 BLAKE3 audit records + raw ``bpftool -j`` map
dumps, enforces ``boottime_ns`` ordering on negatives, and rejects mislabeling as
all-packet XDP isolation.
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


SINK_PROBE_PATH = Path(__file__).with_name("d21_sink_probe.py")
REQUIRED_D21_CASES = (
    "TEST-D2-019",
    "TEST-D2-020",
    "TEST-D2-092",
    "TEST-D2-093",
    "TEST-D2-095",
    "TEST-D2-126",
)
KARGUS_DENY_SOCKET = 1 << 1


def _verify_new_connects_ok(connects: Sequence[Mapping[str, Any]], label: str) -> list[tuple[int, int]]:
    d17.require(len(connects) >= 2, f"{label}: must probe at least 2 controlled sink endpoints")
    pairs: list[tuple[int, int]] = []
    for item in connects:
        d17.require(item.get("connected") is True and item.get("errno") == 0 and item.get("echo_matched") is True,
                    f"{label}: expected new TCP connect to succeed (got {item})")
        d17.require(type(item.get("local_port")) is int and item["local_port"] > 0,
                    f"{label}: missing probed local_port")
        pairs.append((item["local_port"], item["port"]))
    return pairs


def _verify_new_connects_denied(connects: Sequence[Mapping[str, Any]], label: str) -> None:
    d17.require(len(connects) >= 2, f"{label}: must probe at least 2 controlled sink endpoints")
    for item in connects:
        d17.require(
            item.get("connected") is False
            and item.get("errno") in (errno_mod.EACCES, errno_mod.EPERM)
            and item.get("echo_matched") is False,
            f"{label}: expected new TCP connect denial (got {item})",
        )


def _verify_boundaries_declared(record: Mapping[str, Any], node: str) -> None:
    bounds = record.get("scope_boundaries")
    d17.require(isinstance(bounds, Mapping), f"{node}: missing explicit scope_boundaries declaration")
    d17.require(bounds.get("isolation_mechanism") == "cgroup_socket_connect_lsm",
                f"{node}: isolation_mechanism must be cgroup_socket_connect_lsm")
    d17.require(bounds.get("not_all_packet_xdp") is True,
                f"{node}: must explicitly declare not_all_packet_xdp=True")
    d17.require(bounds.get("established_flows_outside_scope") is True,
                f"{node}: must explicitly declare established_flows_outside_scope=True")
    d17.require(bounds.get("connectionless_udp_outside_scope") is True,
                f"{node}: must explicitly declare connectionless_udp_outside_scope=True")


def _parse_and_cross_check_sink_ndjson(
    node: str,
    raw_ndjson: str,
    *,
    isolate_ns: int,
    release_ns: int,
    before_pairs: list[tuple[int, int]],
    after_pairs: list[tuple[int, int]],
    established_local_port: int,
    control_ports: list[tuple[int, int]],
    bystander_ports: list[tuple[int, int]],
) -> dict[str, int]:
    """Parse raw ``d21_sink_probe.py`` NDJSON events and cross-check every phase."""
    d17.require(isinstance(raw_ndjson, str) and len(raw_ndjson.strip()) > 0,
                f"{node}: missing raw sink NDJSON log")
    events = [json.loads(line) for line in raw_ndjson.splitlines() if line.strip()]
    accepts = [e for e in events if e.get("kind") == "tcp_accept"]
    tcp_data = [e for e in events if e.get("kind") == "tcp_data"]
    udp_events = [e for e in events if e.get("kind") == "udp_datagram"]

    def accept_matches(pairs: list[tuple[int, int]], lo: int, hi: int) -> int:
        found = 0
        for lp, dp in pairs:
            if any(
                a.get("peer_port") == lp and a.get("dst_port") == dp
                and lo <= a.get("boottime_ns", -1) <= hi
                for a in accepts
            ):
                found += 1
        return found

    before_hits = accept_matches(before_pairs, 0, isolate_ns - 1)
    d17.require(before_hits == len(before_pairs),
                f"{node}: sink NDJSON missing pre-isolation tcp_accept for probed endpoints")

    during_target_accepts = [
        a for a in accepts
        if isolate_ns <= a.get("boottime_ns", -1) <= release_ns
        and (a.get("peer_port"), a.get("dst_port")) not in set(control_ports) | set(bystander_ports)
    ]
    d17.require(len(during_target_accepts) == 0,
                f"{node}: sink NDJSON recorded unexpected target tcp_accept during isolation")

    during_controls = accept_matches(control_ports, isolate_ns, release_ns)
    d17.require(during_controls == len(control_ports),
                f"{node}: sink NDJSON missing control tcp_accept during isolation")

    during_bystanders = accept_matches(bystander_ports, isolate_ns, release_ns)
    d17.require(during_bystanders == len(bystander_ports),
                f"{node}: sink NDJSON missing bystander tcp_accept during isolation")

    est_data = [
        d for d in tcp_data
        if d.get("peer_port") == established_local_port
        and "est-during-" in d.get("payload_utf8", "")
    ]
    d17.require(bool(est_data), f"{node}: sink NDJSON missing established TCP flow data during isolation")

    during_udp = [
        u for u in udp_events
        if isolate_ns <= u.get("boottime_ns", -1) <= release_ns
        and "udp-during-" in u.get("payload_utf8", "")
    ]
    d17.require(bool(during_udp), f"{node}: sink NDJSON missing connectionless UDP datagram during isolation")

    after_hits = accept_matches(after_pairs, release_ns + 1, 2**63)
    d17.require(after_hits == len(after_pairs),
                f"{node}: sink NDJSON missing post-release tcp_accept for probed endpoints")

    return {
        "before_accept_count": before_hits,
        "during_new_target_accept_count": 0,
        "during_udp_datagram_count": len(during_udp),
        "after_accept_count": after_hits,
    }


def verify_d21_m3_node(
    node: str,
    record: Mapping[str, Any],
    enrolled: Mapping[str, Any],
) -> dict[str, Any]:
    d17.require(record.get("node_id") == node, f"{node}: node_id mismatch")
    d17.reject_self_reported_only(record, f"D21/{node}")
    _verify_boundaries_declared(record, node)

    # Verify signed O5 isolate & release capabilities + binary PEP replies + V2 audit records.
    for action_key, expected_type in (
        ("isolate_action", d17.M3_ACTION_TYPES["NetworkIsolate"]),
        ("release_action", d17.M3_ACTION_TYPES["NetworkRelease"]),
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
        d17.require(dec["action_type"] == expected_type and dec["target_resource"] == "",
                    f"{node}/{action_key}: wrong action_type or non-empty target_resource")
        d17.require(dec["anchor"]["host_boot_uuid"] == enrolled["boot_id"]
                    and dec["anchor"]["cgroup_uuid"] == str(enrolled["cgroup_id"]),
                    f"{node}/{action_key}: O5 target anchor mismatch")
        pep_r = d17.decode_pep_binary_reply(act["pep_reply_hex"])
        d17.require(pep_r["outcome_code"] == 1, f"{node}/{action_key}: PEP did not admit")
        audit = d17.verify_audit_v2_record(act["audit_record_hex"])
        d17.require(audit["capability_id"] == dec["capability_id"] and audit["outcome"] == 1,
                    f"{node}/{action_key}: V2 audit disagrees with O5/PEP")

    isolate_ns = record["isolate_action"]["boottime_ns"]
    release_ns = record["release_action"]["boottime_ns"]
    d17.require(type(isolate_ns) is int and type(release_ns) is int and 0 < isolate_ns < release_ns,
                f"{node}: invalid isolate/release boottime_ns ordering")

    # Verify negative controls executed before release with raw map/reply checks.
    negatives = record.get("negatives", {})
    expected_negs = (
        "non_empty_target_resource_refused",
        "protected_control_cgroup_refused",
        "protected_mesh_cgroup_refused",
        "protected_recovery_cgroup_refused",
        "wrong_target_release_refused",
    )
    d17.require(isinstance(negatives, Mapping) and set(negatives) == set(expected_negs),
                f"{node}: incomplete D21 negative safety matrix")
    for neg_name in expected_negs:
        entry = negatives[neg_name]
        d17.require(type(entry.get("boottime_ns")) is int and 0 < entry["boottime_ns"] < release_ns,
                    f"{node}/{neg_name}: negative boottime_ns must precede release")
        b_sha, _ = d17.parse_bpftool_map_raw(entry["map_before_raw"])
        a_sha, _ = d17.parse_bpftool_map_raw(entry["map_after_raw"])
        d17.require(b_sha == a_sha, f"{node}/{neg_name}: negative mutated map")
        pep_r = d17.decode_pep_binary_reply(entry["pep_reply_hex"])
        d17.require(pep_r["outcome_code"] in (5, 6, 10, 11),
                    f"{node}/{neg_name}: unexpected refusal code {pep_r['outcome_code']}")

    probes = record.get("probes", {})
    d17.require(set(probes) == {"before", "during", "after"},
                f"{node}: D21 requires before/during/after probe records")
    before_pairs = _verify_new_connects_ok(probes["before"].get("new_tcp_connects", ()), f"{node}/before")
    during = probes["during"]
    _verify_new_connects_denied(during.get("new_tcp_connects", ()), f"{node}/during")
    est = during.get("established_flow", {})
    d17.require(est.get("pre_echo") is True and est.get("post_echo") is True and est.get("errno") == 0,
                f"{node}/during: established TCP flow failed")
    udp = during.get("connectionless_udp", {})
    d17.require(udp.get("echo_matched") is True and udp.get("errno") == 0,
                f"{node}/during: connectionless UDP limitation mismatch")
    after_pairs = _verify_new_connects_ok(probes["after"].get("new_tcp_connects", ()), f"{node}/after")

    controls = record.get("control_probes", {})
    d17.require(set(controls) == {"management", "mesh", "recovery"},
                f"{node}: must probe management/mesh/recovery controls during isolation")
    control_pairs = []
    for role, cprobe in controls.items():
        d17.require(cprobe.get("connected") is True and cprobe.get("errno") == 0,
                    f"{node}/control/{role}: protected control blocked")
        control_pairs.append((cprobe["local_port"], cprobe["port"]))

    bystanders = record.get("bystander_probes", {})
    expected_bystanders = {n for n in d17.NODES if n != node}
    d17.require(set(bystanders) == expected_bystanders,
                f"{node}: D21 must probe all 9 bystanders during isolation")
    bystander_pairs = []
    for bnode in sorted(expected_bystanders):
        bprobe = bystanders[bnode]
        d17.require(bprobe.get("connected") is True and bprobe.get("errno") == 0,
                    f"{node}/bystander/{bnode}: bystander connect failed during isolation")
        bystander_pairs.append((bprobe["local_port"], bprobe["port"]))

    sink_summary = _parse_and_cross_check_sink_ndjson(
        node,
        record["sink_ndjson"],
        isolate_ns=isolate_ns,
        release_ns=release_ns,
        before_pairs=before_pairs,
        after_pairs=after_pairs,
        established_local_port=est["local_port"],
        control_ports=control_pairs,
        bystander_ports=bystander_pairs,
    )

    _, map_during = d17.parse_bpftool_map_raw(record["rule_during_raw"])
    _, map_after = d17.parse_bpftool_map_raw(record["rule_after_raw"])
    cid = enrolled["cgroup_id"]
    d17.require(cid in map_during and map_during[cid]["flags"] == KARGUS_DENY_SOCKET,
                f"{node}: expected KARGUS_DENY_SOCKET in raw map during isolation")
    peer_keys = {int(k) for k in record.get("preserved_peer_rules_before_release", ())}
    d17.require(bool(peer_keys) and peer_keys.issubset(set(map_during)),
                f"{node}: missing preserved peer rules baseline")
    d17.require(cid not in map_after or map_after[cid]["flags"] == 0,
                f"{node}: target rule not cleared after release")
    for pk in peer_keys:
        d17.require(pk in map_after and map_after[pk] == map_during[pk],
                    f"{node}: network release modified/wiped peer rule {pk}")

    stages = record["stages"]
    d17.require(stages["applied"].get("flags_written") == KARGUS_DENY_SOCKET,
                f"{node}: applied stage flags mismatch")
    d17.require(stages["observed"].get("during_new_target_accept_count") == 0,
                f"{node}: observed stage disagrees with sink NDJSON")
    d17.require(stages["recovered"].get("after_accept_count") == sink_summary["after_accept_count"],
                f"{node}: recovered stage disagrees with sink NDJSON")

    return {
        "node_id": node,
        "cgroup_id": cid,
        "bystanders_live": len(bystanders),
        **sink_summary,
    }


def verify_d21_m3_capture(capture_dir: Path, *, repo_root: Path = d17.REPO_ROOT) -> dict[str, Any]:
    binding = d17.bind_phase2_lima(repo_root)
    summary_path = capture_dir / "d21-m3-result.json"
    d17.require(summary_path.is_file(), f"missing {summary_path}")
    data = json.loads(summary_path.read_text())
    d17.require(data.get("schema") == "kargus.d21.m3.native-result.v1", "unexpected D21/M3 result schema")
    d17.require(data.get("lima_home") == str(binding.lima_home), "result lima_home does not match phase2-vm/lima")
    d17.require(set(data.get("cases", ())) >= set(REQUIRED_D21_CASES), "missing required D21/M3 case IDs")
    d17.require(data.get("sink_probe_sha256") == d17.sha256_file(SINK_PROBE_PATH),
                "d21_sink_probe.py SHA-256 mismatch against host source")

    enrolled = d17.verify_all_node_enrollment(data["enrollment"], data["boots"])
    nodes_data = data.get("nodes")
    d17.require(isinstance(nodes_data, Mapping) and set(nodes_data) == set(d17.NODES),
                "D21/M3 result must contain all 10 nodes")
    node_summaries = {
        node: verify_d21_m3_node(node, nodes_data[node], enrolled[node])
        for node in d17.NODES
    }
    return {
        "status": "PASS_D21_M3_HOST_VERIFIED",
        "lima_home": str(binding.lima_home),
        "sink_probe_sha256": data["sink_probe_sha256"],
        "nodes_verified": len(node_summaries),
        "cases": sorted(set(data["cases"])),
        "node_summaries": node_summaries,
    }


def run_live_d21_m3(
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
        pass_name="D21-M3",
        activate=activate,
        out_dir=out_dir,
        verify_fn=lambda d: verify_d21_m3_capture(d, repo_root=repo_root),
        build_dir=build_dir,
        repo_root=repo_root,
        env=env,
        limactl=limactl,
        extra_sources={"d21_sink_probe.py": SINK_PROBE_PATH},
        guest_shard_fn=guest_shard_fn,
        lima_exec=lima_exec,
    )


def generate_live_plan(*, repo_root: Path = d17.REPO_ROOT, out_dir: Path) -> dict[str, Any]:
    binding = d17.bind_phase2_lima(repo_root)
    return {
        "schema": "kargus.d21.m3.plan.v1",
        "lima_home": str(binding.lima_home),
        "tmp_dir": str(binding.tmp_dir),
        "sink_probe_path": str(SINK_PROBE_PATH),
        "sink_probe_sha256": d17.sha256_file(SINK_PROBE_PATH),
        "configs": {shard: str(path) for shard, path in binding.configs.items()},
        "out_dir": str(out_dir),
        "required_cases": list(REQUIRED_D21_CASES),
    }


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="D21/M3 all-node new-connect isolation runner & verifier")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--verify", type=Path, help="Verify captured D21/M3 directory offline")
    group.add_argument("--plan", type=Path, help="Emit D21/M3 phase2-vm/lima plan JSON to directory")
    group.add_argument("--activate", action="store_true", help="Execute live 2-VM D21/M3 pass under phase2-vm/lima")
    parser.add_argument("--out-dir", type=Path, help="Output capture directory for --activate")
    parser.add_argument("--build-dir", type=Path, help="Verified Linux ARM64 build directory")
    args = parser.parse_args(argv)
    if args.verify is not None:
        report = verify_d21_m3_capture(args.verify.resolve())
        print(json.dumps(report, indent=2, sort_keys=True))
        return 0
    if args.activate:
        d17.require(args.out_dir is not None, "--activate requires --out-dir")
        report = run_live_d21_m3(activate=True, out_dir=args.out_dir.resolve(), build_dir=args.build_dir)
        print(json.dumps(report, indent=2, sort_keys=True))
        return 0
    args.plan.mkdir(parents=True, exist_ok=True)
    plan = generate_live_plan(out_dir=args.plan.resolve())
    (args.plan / "d21-m3-plan.json").write_text(json.dumps(plan, indent=2, sort_keys=True) + "\n")
    print(json.dumps(plan, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
