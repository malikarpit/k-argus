#!/usr/bin/env python3
"""
tools/validate_benchmark_freeze.py — Validates the Problem 12 / Phase ENG-14 Workload Freeze Manifest
Asserts operational SLA budgets, resource ceilings, baseline ladder, and invariant alignment.
Conforms to ADR-0010, ADR-0012, ADR-0016, and Phase ENG-14 Batch B01.
"""

from __future__ import annotations
import json
import os
import sys
from pathlib import Path

def validate_freeze() -> bool:
    root = Path(__file__).resolve().parent.parent
    lockfile_path = root / "research" / "manifests" / "eng14_workload_freeze.json"
    p12_spec_path = root / "specs" / "core-problems" / "12_Problem_12_Performance_and_Scalability.md"
    contracts_proto = root / "contracts" / "protobuf" / "kargus" / "v1" / "benchmark.proto"
    proto_proto = root / "proto" / "kargus" / "v1" / "benchmark.proto"

    print(f"[*] Validating Phase ENG-14 Workload Freeze: {lockfile_path}")

    if not lockfile_path.exists():
        print(f"  [\033[31mFAIL\033[0m] Workload lockfile missing: {lockfile_path}")
        return False

    with open(lockfile_path, "r", encoding="utf-8") as f:
        lock = json.load(f)

    errors = []

    # 1. Schema & Phase metadata
    if lock.get("roadmap_phase") != "ENG-14":
        errors.append("Invalid roadmap_phase (expected ENG-14)")
    if lock.get("maturity_increment") != "Post-MVP: Research & Release":
        errors.append("Invalid maturity_increment")

    # 2. Baseline Ladder Tiers (B0..B4)
    tiers = lock.get("baseline_ladder_tiers", {})
    expected_tiers = ["B0", "B1", "B2", "B3", "B4"]
    for tier in expected_tiers:
        if tier not in tiers:
            errors.append(f"Missing baseline ladder tier: {tier}")

    # 3. Workload Profiles (W1..W4)
    profiles = lock.get("workload_profiles", {})
    expected_profiles = ["W1_quiescent_idle", "W2_nominal_normal", "W3_adversarial_burst", "W4_endurance_soak"]
    for prof in expected_profiles:
        if prof not in profiles:
            errors.append(f"Missing workload profile: {prof}")

    # 4. Latency Budgets
    budgets = lock.get("stagewise_latency_budgets_ns", {})
    if budgets.get("l_obs_max_ns") != 5000:
        errors.append(f"l_obs_max_ns must be 5000ns (5us), got {budgets.get('l_obs_max_ns')}")
    if budgets.get("l_fast_path_veto_max_ns") != 5000:
        errors.append(f"l_fast_path_veto_max_ns must be 5000ns (5us), got {budgets.get('l_fast_path_veto_max_ns')}")
    if budgets.get("l_act_max_ns") != 2000000:
        errors.append(f"l_act_max_ns must be 2000000ns (2ms), got {budgets.get('l_act_max_ns')}")
    if budgets.get("l_e2e_total_max_ns") != 10000000:
        errors.append(f"l_e2e_total_max_ns must be 10000000ns (10ms), got {budgets.get('l_e2e_total_max_ns')}")

    # 5. Resource Ceilings
    res = lock.get("resource_ceilings", {})
    if res.get("total_rss_max_bytes") != 33554432:
        errors.append(f"total_rss_max_bytes must be 33554432 (32MB), got {res.get('total_rss_max_bytes')}")
    if res.get("nominal_cpu_max_pct") != 0.5:
        errors.append(f"nominal_cpu_max_pct must be 0.5, got {res.get('nominal_cpu_max_pct')}")
    if res.get("drift_reconciler_cpu_max_pct") != 0.1:
        errors.append(f"drift_reconciler_cpu_max_pct must be 0.1, got {res.get('drift_reconciler_cpu_max_pct')}")

    # 6. Protobuf contracts parity
    if not contracts_proto.exists():
        errors.append(f"contracts proto missing: {contracts_proto}")
    if not proto_proto.exists():
        errors.append(f"public proto missing: {proto_proto}")
    if contracts_proto.exists() and proto_proto.exists():
        with open(contracts_proto, "rb") as f1, open(proto_proto, "rb") as f2:
            if f1.read() != f2.read():
                errors.append("contracts/ and proto/ benchmark.proto content divergence")

    # 7. Governing Invariants check (INV-P12-01..16)
    invariants = lock.get("governing_invariants", [])
    if len(invariants) < 16:
        errors.append(f"Expected 16 governing invariants, found {len(invariants)}")
    for i in range(1, 17):
        inv_code = f"INV-P12-{i:02d}"
        if inv_code not in invariants:
            errors.append(f"Missing governing invariant: {inv_code}")

    if errors:
        for err in errors:
            print(f"  [\033[31mFAIL\033[0m] {err}")
        return False

    print("  [\033[32mPASS\033[0m] Phase ENG-14 workload freeze and benchmark contracts 100% compliant!")
    return True

if __name__ == "__main__":
    success = validate_freeze()
    sys.exit(0 if success else 1)
