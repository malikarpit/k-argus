#!/usr/bin/env python3
# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""D18/M3 all-node fresh challenge, presenter DPoP proof, and target admission runner/verifier.

Verifies BOTH the authority Ed25519 DSSE signature over ``CapabilityToken`` bytes AND the
presenter Ed25519 DPoP proof, decodes signed O5 fields (``capability_id``, ``action_type``,
``presenter_spiffe_id``, ``host_boot_uuid``, ``cgroup_uuid``, ``target_challenge_nonce``),
verifies 16-byte binary PEP replies and V2 BLAKE3 ``ActionAuditRecord``s, enforces
``boottime_ns`` ordering for pre-positive negatives, and inspects raw cgroup/proc readbacks
across all 10 nodes on ``phase2-vm/lima`` (``TEST-D2-081..089, 122, 123``).
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
from pathlib import Path
from typing import Any, Mapping, Sequence

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

if __package__:
    from . import d17_m3_native_runner as d17
else:
    import d17_m3_native_runner as d17


REQUIRED_D18_CASES = (
    "TEST-D2-081",
    "TEST-D2-082",
    "TEST-D2-083",
    "TEST-D2-084",
    "TEST-D2-085",
    "TEST-D2-086",
    "TEST-D2-087",
    "TEST-D2-088",
    "TEST-D2-089",
    "TEST-D2-122",
    "TEST-D2-123",
)

EXPECTED_SCENARIO_OUTCOMES: dict[str, set[int]] = {
    "proposal_only": {3, 4, 10},
    "forged_signature": {3},
    "wrong_issuer": {3, 14},
    "expired_lease": {4, 7},
    "nonce_replay": {9, 20},
    "missing_proof": {4},
    "bad_proof": {4},
    "cross_node_target": {5},
    "wrong_cgroup": {5},
    "wrong_boot": {5},
    "target_exit": {5, 16},
    "target_restart": {5, 16},
    "target_move": {5},
    "wrong_action_scope": {5, 6},
    "blast_radius_veto": {10, 12},
    "stale_policy_epoch": {8},
    "unknown_local_policy": {10},
    "partition_sovereignty_expired": {4, 7},
    "partition_sovereignty_valid": {1},
    "normal_positive": {1},
}


def dpop_message(o5_payload: bytes, execution_time_ns: int) -> bytes:
    """Canonical presenter DPoP message: SHA-256(O5 payload) || execution_time_ns (u64 BE)."""
    return hashlib.sha256(o5_payload).digest() + int(execution_time_ns).to_bytes(8, "big")


def verify_dpop_proof(
    presenter_public_key_hex: str,
    o5_payload: bytes,
    execution_time_ns: int,
    proof_sig: bytes,
) -> None:
    d17.require(bool(d17.HEX64_RE.fullmatch(presenter_public_key_hex)), "invalid presenter public key hex")
    d17.require(type(execution_time_ns) is int and execution_time_ns > 0, "invalid execution_time_ns")
    d17.require(len(proof_sig) == 64, "DPoP signature must be 64 bytes")
    pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(presenter_public_key_hex))
    try:
        pub.verify(proof_sig, dpop_message(o5_payload, execution_time_ns))
    except InvalidSignature as exc:
        raise d17.RunnerError("presenter DPoP Ed25519 signature verification failed") from exc


def _verify_scenario_entry(
    node: str,
    scenario: str,
    entry: Mapping[str, Any],
    enrolled: Mapping[str, Any],
    positive_boottime_ns: int,
) -> dict[str, Any]:
    d17.reject_self_reported_only(entry, f"D18/{node}/{scenario}")
    allowed_codes = EXPECTED_SCENARIO_OUTCOMES[scenario]
    scen_boot_ns = entry.get("boottime_ns")
    d17.require(type(scen_boot_ns) is int and scen_boot_ns > 0, f"{node}/{scenario}: invalid boottime_ns")

    o5_payload = bytes.fromhex(entry["o5_payload_hex"])
    decoded_o5 = d17.decode_o5_capability(o5_payload)
    o5_sig = base64.b64decode(entry["o5_sig_b64"], validate=True)

    if scenario == "proposal_only":
        # Raw proposal without authority capability: must fail before minting/enforcing.
        d17.require(entry.get("wire_reply_bytes_hex") == "" and entry.get("post_freeze_readback") == "0",
                    f"{node}/{scenario}: proposal_only produced reply or freeze")
        d17.require(scen_boot_ns < positive_boottime_ns,
                    f"{node}/{scenario}: negative must precede normal_positive")
        return {"scenario": scenario, "outcome_code": 10, "outcome_name": d17.OUTCOME_NAMES[10]}

    # Verify binary 16-byte PEP reply and V2 BLAKE3 audit record.
    pep_reply = d17.decode_pep_binary_reply(entry["pep_reply_hex"])
    code = pep_reply["outcome_code"]
    d17.require(code in allowed_codes,
                f"{node}/{scenario}: binary PEP outcome_code {code} not in {sorted(allowed_codes)}")
    audit = d17.verify_audit_v2_record(entry["audit_record_hex"])
    d17.require(audit["outcome"] == code and audit["capability_id"] == decoded_o5["capability_id"],
                f"{node}/{scenario}: audit V2 outcome or capability_id disagrees with PEP reply/O5")
    d17.require(audit["actuation_latency_ns"] == pep_reply["latency_ns"],
                f"{node}/{scenario}: audit V2 latency disagrees with binary PEP reply")

    # Bind challenge nonce inside decoded O5 payload to challenge_sha256.
    chal_nonce = decoded_o5["target_challenge_nonce"]
    d17.require(len(chal_nonce) == 16, f"{node}/{scenario}: O5 missing 16-byte target_challenge_nonce")
    d17.require(d17.sha256_bytes(chal_nonce) == entry.get("challenge_sha256"),
                f"{node}/{scenario}: O5 challenge nonce SHA-256 disagrees with challenge_sha256")

    if scenario in {"missing_proof", "bad_proof"}:
        d17.require(entry.get("request_sha256") != entry.get("transmitted_sha256"),
                    f"{node}/{scenario}: proof mutation did not alter transmitted frame")
    else:
        d17.require(entry.get("request_sha256") == entry.get("transmitted_sha256"),
                    f"{node}/{scenario}: request_sha256 != transmitted_sha256")

    # Authority Ed25519 DSSE verification (expected to pass except forged_signature / wrong_issuer).
    if scenario not in {"forged_signature", "wrong_issuer"}:
        d17.verify_dsse_signature(
            enrolled["authority_public_key_hex"],
            "application/vnd.kargus.capability+proto",
            o5_payload,
            o5_sig,
            claimed_key_id=entry.get("authority_key_id"),
        )

    stages = entry["stages"]
    if 1 in allowed_codes:
        # Positive or partition-local valid admission: BOTH authority DSSE and presenter DPoP must verify,
        # and decoded O5 anchor/presenter must bind directly to the enrolled target.
        d17.require(decoded_o5["presenter_spiffe_id"] == enrolled["presenter_spiffe_id"],
                    f"{node}/{scenario}: O5 presenter_spiffe_id mismatch")
        d17.require(decoded_o5["anchor"]["host_boot_uuid"] == enrolled["boot_id"]
                    and decoded_o5["anchor"]["cgroup_uuid"] == str(enrolled["cgroup_id"]),
                    f"{node}/{scenario}: O5 target anchor disagrees with enrolled node")
        verify_dpop_proof(
            enrolled["presenter_public_key_hex"],
            o5_payload,
            entry["execution_time_ns"],
            bytes.fromhex(entry["dpop_sig_hex"]),
        )
        d17.require(entry.get("auth_challenge_count", 0) >= 1,
                    f"{node}/{scenario}: missing fresh challenge acquisition")
        d17.require(stages["admitted"].get("outcome_code") == 1
                    and stages["admitted"].get("audit_hash_hex") == audit["current_audit_record_hash"].hex(),
                    f"{node}/{scenario}: admitted stage disagrees with V2 audit")
        d17.require(stages["observed"].get("freeze_readback") == "1"
                    and stages["observed"].get("target_cgroup_id") == enrolled["cgroup_id"],
                    f"{node}/{scenario}: observed stage missing physical freeze readback")
        d17.require(stages["recovered"].get("freeze_readback") == "0",
                    f"{node}/{scenario}: recovered stage did not verify thaw readback")
    else:
        d17.require(scen_boot_ns < positive_boottime_ns,
                    f"{node}/{scenario}: negative boottime_ns must precede normal_positive")
        d17.require(entry.get("post_freeze_readback") == "0"
                    and stages["observed"].get("post_freeze_readback") == "0",
                    f"{node}/{scenario}: negative scenario left non-zero freeze readback")
        if scenario in {"target_move", "target_restart", "target_exit", "wrong_cgroup", "wrong_boot"}:
            post = entry.get("post_delivery_observation")
            d17.require(isinstance(post, Mapping), f"{node}/{scenario}: missing post_delivery_observation")
            d17.require(post.get("freeze_state") == "0", f"{node}/{scenario}: post-refusal freeze != 0")
            if scenario == "target_move":
                d17.require(post.get("observed_cgroup_id") != enrolled["cgroup_id"],
                            f"{node}/{scenario}: target_move cgroup_id did not change")
            if scenario in {"target_exit", "target_restart"}:
                d17.require(post.get("old_pidfd_exited") is True,
                            f"{node}/{scenario}: old pidfd must be exited")

    return {
        "scenario": scenario,
        "outcome_code": code,
        "outcome_name": pep_reply["outcome_name"],
        "audit_hash_hex": audit["current_audit_record_hash"].hex(),
    }


def verify_d18_m3_node(
    node: str,
    record: Mapping[str, Any],
    enrolled: Mapping[str, Any],
) -> dict[str, Any]:
    d17.require(record.get("node_id") == node, f"{node}: node_id mismatch")
    scenarios = record.get("scenarios")
    d17.require(isinstance(scenarios, Mapping) and set(scenarios) == set(EXPECTED_SCENARIO_OUTCOMES),
                f"{node}: D18/M3 must cover all {len(EXPECTED_SCENARIO_OUTCOMES)} scenarios")
    positive_boot_ns = scenarios["normal_positive"].get("boottime_ns")
    d17.require(type(positive_boot_ns) is int and positive_boot_ns > 0,
                f"{node}: invalid normal_positive boottime_ns")

    # Action-specific admission must also bind decoded O5 payloads for BPF & NetworkIsolate.
    action_proofs = record.get("action_class_proofs", {})
    d17.require(set(action_proofs) >= {"CgroupFreeze", "BpfLsmBlock", "NetworkIsolate"},
                f"{node}: missing action_class_proofs for CgroupFreeze/BpfLsmBlock/NetworkIsolate")
    for action_name in ("CgroupFreeze", "BpfLsmBlock", "NetworkIsolate"):
        ap = action_proofs[action_name]
        o5_raw = bytes.fromhex(ap["o5_payload_hex"])
        d17.verify_dsse_signature(
            enrolled["authority_public_key_hex"],
            "application/vnd.kargus.capability+proto",
            o5_raw,
            base64.b64decode(ap["o5_sig_b64"], validate=True),
        )
        decoded = d17.decode_o5_capability(o5_raw)
        d17.require(decoded["action_type"] == d17.M3_ACTION_TYPES[action_name],
                    f"{node}/{action_name}: O5 action_type mismatch")
        pep_r = d17.decode_pep_binary_reply(ap["pep_reply_hex"])
        d17.require(pep_r["outcome_code"] == 1, f"{node}/{action_name}: action-specific admission failed")

    verified = {
        name: _verify_scenario_entry(node, name, scenarios[name], enrolled, positive_boot_ns)
        for name in sorted(EXPECTED_SCENARIO_OUTCOMES)
    }
    return {
        "node_id": node,
        "scenarios_verified": len(verified),
        "action_classes_admitted": sorted(action_proofs),
        "outcomes": {k: v["outcome_name"] for k, v in verified.items()},
    }


def verify_d18_m3_capture(capture_dir: Path, *, repo_root: Path = d17.REPO_ROOT) -> dict[str, Any]:
    binding = d17.bind_phase2_lima(repo_root)
    summary_path = capture_dir / "d18-m3-result.json"
    d17.require(summary_path.is_file(), f"missing {summary_path}")
    data = json.loads(summary_path.read_text())
    d17.require(data.get("schema") == "kargus.d18.m3.native-result.v1", "unexpected D18/M3 result schema")
    d17.require(data.get("lima_home") == str(binding.lima_home), "result lima_home does not match phase2-vm/lima")
    d17.require(set(data.get("cases", ())) >= set(REQUIRED_D18_CASES), "missing required D18/M3 case IDs")

    enrolled = d17.verify_all_node_enrollment(data["enrollment"], data["boots"])
    nodes_data = data.get("nodes")
    d17.require(isinstance(nodes_data, Mapping) and set(nodes_data) == set(d17.NODES),
                "D18/M3 result must contain all 10 nodes")
    node_summaries = {
        node: verify_d18_m3_node(node, nodes_data[node], enrolled[node])
        for node in d17.NODES
    }
    return {
        "status": "PASS_D18_M3_HOST_VERIFIED",
        "lima_home": str(binding.lima_home),
        "boots": dict(data["boots"]),
        "nodes_verified": len(node_summaries),
        "cases": sorted(set(data["cases"])),
        "node_summaries": node_summaries,
    }


def run_live_d18_m3(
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
        pass_name="D18-M3",
        activate=activate,
        out_dir=out_dir,
        verify_fn=lambda d: verify_d18_m3_capture(d, repo_root=repo_root),
        build_dir=build_dir,
        repo_root=repo_root,
        env=env,
        limactl=limactl,
        extra_sources={"d18_live_delivery.py": Path(__file__).with_name("d18_live_delivery.py")},
        guest_shard_fn=guest_shard_fn,
        lima_exec=lima_exec,
    )


def generate_live_plan(*, repo_root: Path = d17.REPO_ROOT, out_dir: Path) -> dict[str, Any]:
    binding = d17.bind_phase2_lima(repo_root)
    return {
        "schema": "kargus.d18.m3.plan.v1",
        "lima_home": str(binding.lima_home),
        "tmp_dir": str(binding.tmp_dir),
        "configs": {shard: str(path) for shard, path in binding.configs.items()},
        "out_dir": str(out_dir),
        "required_cases": list(REQUIRED_D18_CASES),
        "scenarios": sorted(EXPECTED_SCENARIO_OUTCOMES),
    }


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="D18/M3 all-node target admission runner & verifier")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--verify", type=Path, help="Verify captured D18/M3 directory offline")
    group.add_argument("--plan", type=Path, help="Emit D18/M3 phase2-vm/lima plan JSON to directory")
    group.add_argument("--activate", action="store_true", help="Execute live 2-VM D18/M3 pass under phase2-vm/lima")
    parser.add_argument("--out-dir", type=Path, help="Output capture directory for --activate")
    parser.add_argument("--build-dir", type=Path, help="Verified Linux ARM64 build directory")
    args = parser.parse_args(argv)
    if args.verify is not None:
        report = verify_d18_m3_capture(args.verify.resolve())
        print(json.dumps(report, indent=2, sort_keys=True))
        return 0
    if args.activate:
        d17.require(args.out_dir is not None, "--activate requires --out-dir")
        report = run_live_d18_m3(activate=True, out_dir=args.out_dir.resolve(), build_dir=args.build_dir)
        print(json.dumps(report, indent=2, sort_keys=True))
        return 0
    args.plan.mkdir(parents=True, exist_ok=True)
    plan = generate_live_plan(out_dir=args.plan.resolve())
    (args.plan / "d18-m3-plan.json").write_text(json.dumps(plan, indent=2, sort_keys=True) + "\n")
    print(json.dumps(plan, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
