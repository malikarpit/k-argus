#!/usr/bin/env python3
"""
tools/validate_fault_freeze.py — Validates the Problem 11 / Phase ENG-13 Parameter Freeze Manifest
Asserts operational timing thresholds, resource limits, protobuf contracts, and invariants.
Conforms to ADR-0010, ADR-0012, ADR-0016, and Phase ENG-13 Batch B01.
"""

from __future__ import annotations
import json
import os
import sys
from pathlib import Path

def validate_freeze() -> bool:
    root = Path(__file__).resolve().parent.parent
    lockfile_path = root / "research" / "manifests" / "eng13_environment_lock.json"
    p11_spec_path = root / "specs" / "core-problems" / "11_Problem_11_Failure_and_Partition_Testing.md"
    contracts_proto = root / "contracts" / "protobuf" / "kargus" / "v1" / "failure.proto"
    proto_proto = root / "proto" / "kargus" / "v1" / "failure.proto"

    print(f"[*] Validating Phase ENG-13 Parameter Freeze: {lockfile_path}")

    if not lockfile_path.exists():
        print(f"  [\033[31mFAIL\033[0m] Parameter lockfile missing: {lockfile_path}")
        return False

    with open(lockfile_path, "r", encoding="utf-8") as f:
        lock = json.load(f)

    errors = []

    # 1. Schema & Phase metadata
    if lock.get("roadmap_phase") != "ENG-13":
        errors.append("Invalid roadmap_phase (expected ENG-13)")
    if lock.get("maturity_increment") != "Post-MVP: Research & Release":
        errors.append("Invalid maturity_increment")

    # 2. Timing Thresholds
    timing = lock.get("operational_timing_thresholds", {})
    if timing.get("tau_hb_ms") != 100:
        errors.append(f"tau_hb_ms must be 100, got {timing.get('tau_hb_ms')}")
    if timing.get("k_fail_missed_heartbeats") != 3:
        errors.append(f"k_fail_missed_heartbeats must be 3, got {timing.get('k_fail_missed_heartbeats')}")
    if timing.get("tau_lease_max_ms") != 500:
        errors.append(f"tau_lease_max_ms must be 500, got {timing.get('tau_lease_max_ms')}")
    if timing.get("tau_dwell_min_seconds") != 5.0:
        errors.append(f"tau_dwell_min_seconds must be 5.0, got {timing.get('tau_dwell_min_seconds')}")
    if timing.get("tau_watchdog_timeout_seconds") != 15.0:
        errors.append(f"tau_watchdog_timeout_seconds must be 15.0, got {timing.get('tau_watchdog_timeout_seconds')}")

    # 3. Resource Ceilings
    res = lock.get("resource_starvation_ceilings", {})
    if res.get("resident_memory_max_bytes") != 33554432:
        errors.append(f"resident_memory_max_bytes must be 33554432 (32MB), got {res.get('resident_memory_max_bytes')}")
    if res.get("cpu_quota_nominal_pct") != 0.5:
        errors.append(f"cpu_quota_nominal_pct must be 0.5, got {res.get('cpu_quota_nominal_pct')}")
    if res.get("max_tracked_senders") != 10000:
        errors.append(f"max_tracked_senders must be 10000, got {res.get('max_tracked_senders')}")

    # 4. Invariant presence in P11 Spec
    if not p11_spec_path.exists():
        errors.append(f"P11 specification not found at {p11_spec_path}")
    else:
        spec_text = p11_spec_path.read_text(encoding="utf-8")
        for inv in lock.get("governing_invariants", []):
            if inv not in spec_text:
                errors.append(f"Governing invariant {inv} not declared in P11 spec")

    # 5. Protobuf Contracts Synchronization & Content
    if not contracts_proto.exists():
        errors.append(f"Missing {contracts_proto}")
    if not proto_proto.exists():
        errors.append(f"Missing {proto_proto}")
    if contracts_proto.exists() and proto_proto.exists():
        c_text = contracts_proto.read_text(encoding="utf-8")
        p_text = proto_proto.read_text(encoding="utf-8")
        if c_text != p_text:
            errors.append("contracts failure.proto and proto failure.proto are out of sync")

        required_symbols = [
            "EpistemicStatus",
            "NodePartitionState",
            "EpochFencingHeader",
            "PeerHeartbeat",
            "FaultClass",
            "PartitionTopology",
            "NodeOperationalMode",
            "FaultParameters",
            "StimulusCommand",
            "StateReconciliationExchange",
            "HistoryLedgerRecord",
        ]
        for sym in required_symbols:
            if sym not in c_text:
                errors.append(f"Missing symbol {sym} in failure.proto")

    # 6. Confidentiality verification
    conf = lock.get("confidentiality_and_reproducibility", {})
    if not conf.get("zero_telemetry"):
        errors.append("zero_telemetry flag must be true")
    if not conf.get("air_gapped_build"):
        errors.append("air_gapped_build flag must be true")

    if errors:
        for err in errors:
            print(f"  [\033[31mFAIL\033[0m] {err}")
        return False

    print("  [\033[32mPASS\033[0m] Phase ENG-13 parameter freeze and wire contracts 100% compliant!")
    return True

if __name__ == "__main__":
    if not validate_freeze():
        sys.exit(1)
    sys.exit(0)
