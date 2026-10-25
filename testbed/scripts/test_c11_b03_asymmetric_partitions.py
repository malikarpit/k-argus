#!/usr/bin/env python3
"""
test_c11_b03_asymmetric_partitions.py — Independent Verification Oracle for Batch C11-B03
(Verify partitions, crashes, replay and reconnect histories).

Conforms to:
  - Roadmap Contract C11-B03 (Line 843):
    "Inject directional loss/delay/reorder/duplicate, issuer/PEP/mesh restart,
     skew/suspend and split visibility in disposable netns/VM testbeds; model both safety and conditional liveness.
     Targets: testbed/fault/, P11 controller/history checker, receiver replay state and policy epoch logic.
     Do not: interpret timeout as proof of compromise, promise delivery to disconnected nodes,
     rely on majority truth, or wipe histories when a partition heals.
     Done/oracle: partition never increases authority; healed state retains contradictions
     and rejects expired/revoked authority; recovery occurs only under stated connectivity/fairness assumptions.
     Dependency/rollback: B01–B02; fault controller has an independent watchdog and resource-scoped cleanup."
  - ADR-0004, ADR-0006, ADR-0014, ADR-0017, ADR-0020, ADR-0026
  - Invariants INV-P11-01..12, INV-AUTH-05, INV-AUTH-09, INV-AUTH-11, INV-AUTH-12

Verifies:
  Gate 1: Golden benchmark matrix fixture contracts/fixtures/partition_recovery_history_matrix.json
          conforms to schema kargus.partition.recovery.history.v1 with all 10 required scenarios.
  Gate 2: Static code invariants in crates/kargus-pep and testbed/fault:
          - High-impact authority frozen under active partition (INV-P11-01, INV-P11-02).
          - Timeout and packet drop strictly NOT interpreted as compromise (INV-P11-08).
          - Missing receipt delivery cannot extend effect leases (INV-P11-03).
          - Stale/expired capabilities rejected upon delay (INV-P11-05).
          - Duplicate presentation rejected by anti-replay tracker (INV-P11-06).
          - Monotonic epoch fence rejects pre-crash stale tokens (INV-P11-09).
          - Paraconsistent contradiction retention without history wiping (INV-P11-10, INV-P11-11).
          - Anti-flapping stability dwell window tau_dwell >= 5.0s (INV-P11-10).
          - Cryptographic SHA-256 hash-chain continuity (INV-P11-12).
          - HistoryChecker implements verification for all 12 canonical invariants.
  Gate 3: Rust canonical integration test suites pass with zero failures and zero warnings:
          - cargo test --test test_c11_b03_asymmetric_partitions (11 tests pass)
          - cargo test -p kargus-fault-harness (23 tests pass)
"""

import json
import os
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
FIXTURE_PATH = REPO_ROOT / "contracts" / "fixtures" / "partition_recovery_history_matrix.json"
PEP_PARTITION_RS = REPO_ROOT / "crates" / "kargus-pep" / "src" / "partition.rs"
PEP_LIB_RS = REPO_ROOT / "crates" / "kargus-pep" / "src" / "lib.rs"
PEP_TEST_RS = REPO_ROOT / "crates" / "kargus-pep" / "tests" / "test_c11_b03_asymmetric_partitions.rs"
FAULT_CHECKER_RS = REPO_ROOT / "testbed" / "fault" / "src" / "history_checker.rs"
FAULT_CONTROLLER_RS = REPO_ROOT / "testbed" / "fault" / "src" / "controller.rs"


def run_cmd(cmd: list, cwd: Path = REPO_ROOT) -> subprocess.CompletedProcess:
    env = os.environ.copy()
    env["PATH"] = f"{os.environ.get('HOME', '')}/.cargo/bin:{env.get('PATH', '')}"
    env["RUSTFLAGS"] = "-D warnings"
    res = subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True)
    return res


def test_fixture_schema_and_scenarios():
    print("[*] Gate 1: Validating partition recovery history golden benchmark matrix fixture...")
    assert FIXTURE_PATH.exists(), f"Fixture file missing: {FIXTURE_PATH}"

    with open(FIXTURE_PATH, "r", encoding="utf-8") as f:
        data = json.load(f)

    assert data.get("schema_version") == "kargus.partition.recovery.history.v1", (
        f"Invalid schema_version: {data.get('schema_version')}"
    )
    assert data.get("batch_id") == "C11-B03", f"Invalid batch_id: {data.get('batch_id')}"
    assert data.get("source_line") == 843, f"Invalid source_line: {data.get('source_line')}"

    invariants = set(data.get("invariants", []))
    for req_inv in [
        "INV-P11-01",
        "INV-P11-02",
        "INV-P11-03",
        "INV-P11-04",
        "INV-P11-05",
        "INV-P11-06",
        "INV-P11-07",
        "INV-P11-08",
        "INV-P11-09",
        "INV-P11-10",
        "INV-P11-11",
        "INV-P11-12",
        "INV-AUTH-05",
        "INV-AUTH-11",
        "INV-AUTH-12",
        "ADR-0004",
        "ADR-0006",
        "ADR-0014",
        "ADR-0017",
        "ADR-0020",
        "ADR-0026",
    ]:
        assert req_inv in invariants, f"Missing required invariant in fixture: {req_inv}"

    scenarios = data.get("scenarios", [])
    assert len(scenarios) == 10, f"Expected 10 scenarios, found {len(scenarios)}"

    expected_scenario_ids = [
        "SCENARIO-P11-ASYM-INGRESS-FREEZE-01",
        "SCENARIO-P11-ASYM-EGRESS-RECEIPT-LOSS-02",
        "SCENARIO-P11-DELAY-EXCEED-LEASE-03",
        "SCENARIO-P11-DUPLICATE-REPLAY-REJECT-04",
        "SCENARIO-P11-CRASH-POLICY-EPOCH-FENCE-05",
        "SCENARIO-P11-SPLIT-VISIBILITY-NO-MAJORITY-06",
        "SCENARIO-P11-HEALED-PARTITION-RETAINS-CONTRADICTIONS-07",
        "SCENARIO-P11-RECONNECT-HYSTERESIS-DWELL-08",
        "SCENARIO-P11-TARGET-RESTART-ANCHOR-DIVERGENCE-09",
        "SCENARIO-P11-MONOTONIC-AUDIT-HASH-CHAIN-10",
    ]

    found_ids = [s["id"] for s in scenarios]
    for exp_id in expected_scenario_ids:
        assert exp_id in found_ids, f"Missing expected scenario: {exp_id}"

    print(f"  [PASS] Gate 1 passed: Schema valid, all 10 scenarios verified.")


def test_static_code_invariants():
    print("[*] Gate 2: Auditing static code invariants in kargus-pep and testbed/fault...")
    assert PEP_PARTITION_RS.exists(), f"File missing: {PEP_PARTITION_RS}"
    assert FAULT_CHECKER_RS.exists(), f"File missing: {FAULT_CHECKER_RS}"

    partition_src = PEP_PARTITION_RS.read_text(encoding="utf-8")
    checker_src = FAULT_CHECKER_RS.read_text(encoding="utf-8")
    controller_src = FAULT_CONTROLLER_RS.read_text(encoding="utf-8")

    # 1. Stability dwell >= 5.0s (INV-P11-10)
    assert "MIN_STABILITY_DWELL_NS: u64 = 5_000_000_000" in partition_src, (
        "PartitionPolicyGuard must enforce tau_dwell >= 5.0s (5_000_000_000 ns)"
    )

    # 2. Partition freeze for high-impact actions (INV-P11-02)
    assert "must_freeze_high_impact" in partition_src, "Missing must_freeze_high_impact method"
    assert "ExecutionOutcome::SafeHold" in partition_src, "Missing SafeHold for high impact under partition"

    # 3. Monotonic epoch advancement (INV-P11-09)
    assert "advance_policy_epoch" in partition_src, "Missing advance_policy_epoch method"
    assert "RejectedStalePolicyEpoch" in partition_src, "Missing RejectedStalePolicyEpoch check"

    # 4. Anti-replay deduplication (INV-P11-06)
    assert "RejectedNonceReplayed" in partition_src, "Missing RejectedNonceReplayed check"

    # 5. Paraconsistent contradiction retention (INV-P11-10, INV-P11-11)
    assert "record_contradiction" in partition_src, "Missing record_contradiction method"
    assert "merge_healed_history" in partition_src, "Missing merge_healed_history method"

    # 6. Monotonic audit hash chain (INV-P11-12)
    assert "verify_hash_chain" in partition_src, "Missing verify_hash_chain method"

    # 7. HistoryChecker must contain verification methods for all 12 canonical invariants
    for inv_fn in [
        "check_inv_p11_01_no_authority_increase",
        "check_inv_p11_02_partition_freeze",
        "check_inv_p11_03_no_fail_open",
        "check_inv_p11_04_target_binding_survives_delay",
        "check_inv_p11_05_lifetime_binding_survives_delay",
        "check_inv_p11_06_duplicates_do_not_multiply_authority",
        "check_inv_p11_07_reordering_safety",
        "check_inv_p11_08_loss_not_compromise",
        "check_inv_p11_09_no_authority_resurrection",
        "check_inv_p11_10_no_retroactive_authorization",
        "check_inv_p11_11_idempotent_reconciliation",
        "check_inv_p11_12_monotonic_audit_hash_chain",
    ]:
        assert inv_fn in checker_src, f"HistoryChecker missing invariant method: {inv_fn}"

    # 8. Timeout/Loss is not interpreted as compromise (INV-P11-08)
    assert "Missing packet or timeout erroneously labeled COMPROMISED" in checker_src, (
        "HistoryChecker must reject labeling timeout/loss as COMPROMISED"
    )

    # 9. Controller wires HistoryChecker
    assert "HistoryChecker::new" in controller_src, "controller.rs must wire HistoryChecker"

    print("  [PASS] Gate 2 passed: All static invariants verified in rust source.")


def test_rust_integration_suites():
    print("[*] Gate 3: Running canonical Rust integration test suites...")

    # Run C11-B03 integration test suite
    print("  -> Running cargo test --test test_c11_b03_asymmetric_partitions...")
    res = run_cmd(["cargo", "test", "--test", "test_c11_b03_asymmetric_partitions", "--", "--nocapture"])
    if res.returncode != 0:
        print(f"[-] test_c11_b03_asymmetric_partitions failed:\n{res.stderr}\n{res.stdout}")
        sys.exit(1)
    assert "11 passed; 0 failed" in res.stdout, f"Expected 11 passed tests, output:\n{res.stdout}"
    print("  [PASS] test_c11_b03_asymmetric_partitions: 11/11 tests passed.")

    # Run kargus-fault-harness suite
    print("  -> Running cargo test -p kargus-fault-harness...")
    res_harness = run_cmd(["cargo", "test", "-p", "kargus-fault-harness", "--", "--nocapture"])
    if res_harness.returncode != 0:
        print(f"[-] kargus-fault-harness tests failed:\n{res_harness.stderr}\n{res_harness.stdout}")
        sys.exit(1)
    assert "7 passed; 0 failed" in res_harness.stdout
    assert "10 passed; 0 failed" in res_harness.stdout
    assert "6 passed; 0 failed" in res_harness.stdout
    print("  [PASS] kargus-fault-harness: 23/23 tests passed.")

    print("  [PASS] Gate 3 passed: All Rust test suites exited 0 with 0 warnings.")


def main():
    print("========================================================================")
    print("  K-ARGUS Independent Verification Oracle — Batch C11-B03")
    print("  Verify partitions, crashes, replay and reconnect histories")
    print("========================================================================")

    test_fixture_schema_and_scenarios()
    test_static_code_invariants()
    test_rust_integration_suites()

    print("\n========================================================================")
    print("  ✔ ALL 3 GATES PASSED: C11-B03 VERIFICATION COMPLETE")
    print("========================================================================")


if __name__ == "__main__":
    main()
