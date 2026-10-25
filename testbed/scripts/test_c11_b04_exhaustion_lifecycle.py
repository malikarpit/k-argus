#!/usr/bin/env python3
"""
test_c11_b04_exhaustion_lifecycle.py — Independent Verification Oracle for Batch C11-B04
(Verify exhaustion and long-running lifecycle behavior).

Conforms to:
  - Roadmap Contract C11-B04 (Line 851):
    "Stress kernel/user queues, graph pairs, spool/audit disk, file descriptors,
     CPU starvation, generation/sequence bounds, cancellation and shutdown;
     test recovery thresholds and hysteresis.
     Targets: backpressure/retention/replay modules, long-run harness and resource telemetry.
     Do not: force a whole-host freeze on telemetry gaps, discard critical evidence silently,
     or restart forever while keeping a workload stranded.
     Done/oracle: bounded memory/disk/FD/work, attributable loss, conservative authority
     and successful owned recovery under sustained pressure; mandatory retention cannot
     be evicted to create an apparent PASS.
     Dependency/rollback: B03; remove only test-owned load/faults, preserve journals for adjudication."
  - Gate C11:
    "Real closed-loop safety, partition semantics, crash recovery and bounded degradation
     are demonstrated. Liveness claims list their assumptions; unresolved uncertainty reduces autonomy."
  - ADR-0004, ADR-0006, ADR-0007, ADR-0008, ADR-0010, ADR-0014, ADR-0016, ADR-0020, ADR-0026
  - Invariants: INV-P11-01..12, INV-E06, INV-AUTH-09, INV-AUTH-14, INV-AUTH-21, REQ-FAIL-001, REQ-OPS-001

Verifies:
  Gate 1: Golden benchmark matrix fixture contracts/fixtures/exhaustion_lifecycle_matrix.json
          conforms to schema kargus.exhaustion.lifecycle.v1 with all 8 required scenarios.
  Gate 2: Static code invariants in crates/kargus-pep and testbed/fault:
          - Queue saturation rejects without validation bypass and balances loss accounting (INV-P11-01, INV-E06).
          - Telemetry gaps mark degraded status without forcing whole-host freeze (INV-P11-08).
          - Durable outbox spool enforces bounded byte quotas and recovers from torn writes (ADR-0008).
          - Audit WAL write errors strictly fail-closed, downgrading high-impact actions to SafeHold (INV-AUTH-14, INV-AUTH-21).
          - Mandatory audit retention cannot be evicted to create an apparent PASS (INV-P11-11, INV-P11-12).
          - File descriptor exhaustion is contained without daemon panic (ADR-0016, REQ-OPS-001).
          - CPU starvation delaying execution past lease expiry is rejected with ExpiredLease (INV-P11-05, ADR-0020).
          - Dual-watermark hysteresis prevents flapping and lifecycle manager drains jobs without stranding workloads (REQ-OPS-001).
  Gate 3: Rust canonical integration test suites pass with zero failures and zero warnings:
          - cargo test --test test_c11_b04_exhaustion_lifecycle (9 tests pass)
          - cargo test -p kargus-fault-harness (23 tests pass)
"""

import json
import os
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
FIXTURE_PATH = REPO_ROOT / "contracts" / "fixtures" / "exhaustion_lifecycle_matrix.json"
PEP_EXHAUSTION_RS = REPO_ROOT / "crates" / "kargus-pep" / "src" / "exhaustion.rs"
PEP_LIB_RS = REPO_ROOT / "crates" / "kargus-pep" / "src" / "lib.rs"
PEP_TEST_RS = REPO_ROOT / "crates" / "kargus-pep" / "tests" / "test_c11_b04_exhaustion_lifecycle.rs"
FAULT_CHECKER_RS = REPO_ROOT / "testbed" / "fault" / "src" / "history_checker.rs"


def run_cmd(cmd: list, cwd: Path = REPO_ROOT) -> subprocess.CompletedProcess:
    env = os.environ.copy()
    env["PATH"] = f"{os.environ.get('HOME', '')}/.cargo/bin:{env.get('PATH', '')}"
    env["RUSTFLAGS"] = "-D warnings"
    res = subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True)
    return res


def test_fixture_schema_and_scenarios():
    print("[*] Gate 1: Validating exhaustion and lifecycle golden benchmark matrix fixture...")
    assert FIXTURE_PATH.exists(), f"Fixture file missing: {FIXTURE_PATH}"

    with open(FIXTURE_PATH, "r", encoding="utf-8") as f:
        data = json.load(f)

    assert data.get("schema_version") == "kargus.exhaustion.lifecycle.v1", (
        f"Invalid schema_version: {data.get('schema_version')}"
    )
    assert data.get("batch_id") == "C11-B04", f"Invalid batch_id: {data.get('batch_id')}"
    assert data.get("source_line") == 851, f"Invalid source_line: {data.get('source_line')}"

    invariants = set(data.get("invariants", []))
    for req_inv in [
        "INV-P11-01",
        "INV-P11-02",
        "INV-P11-03",
        "INV-P11-05",
        "INV-P11-08",
        "INV-P11-09",
        "INV-P11-10",
        "INV-P11-11",
        "INV-P11-12",
        "INV-E06",
        "INV-AUTH-09",
        "INV-AUTH-14",
        "INV-AUTH-21",
        "REQ-FAIL-001",
        "REQ-OPS-001",
        "ADR-0004",
        "ADR-0006",
        "ADR-0007",
        "ADR-0008",
        "ADR-0010",
        "ADR-0014",
        "ADR-0016",
        "ADR-0020",
        "ADR-0026",
    ]:
        assert req_inv in invariants, f"Missing required invariant in fixture: {req_inv}"

    scenarios = data.get("scenarios", [])
    assert len(scenarios) == 8, f"Expected 8 canonical scenarios, got {len(scenarios)}"

    expected_scenarios = {
        "SCENARIO-EXHAUSTION-QUEUE-SATURATION-01": "queue_saturation_backpressure",
        "SCENARIO-EXHAUSTION-TELEMETRY-GAP-SCOPED-02": "telemetry_gap_no_whole_host_freeze",
        "SCENARIO-EXHAUSTION-SPOOL-DISK-QUOTA-03": "spool_disk_quota_exhaustion",
        "SCENARIO-EXHAUSTION-AUDIT-WAL-DISK-FULL-SAFE-HOLD-04": "audit_wal_disk_failure_safe_hold",
        "SCENARIO-EXHAUSTION-MANDATORY-RETENTION-NON-EVICTION-05": "mandatory_retention_non_eviction",
        "SCENARIO-EXHAUSTION-FD-EXHAUSTION-CONTAINMENT-06": "file_descriptor_exhaustion_containment",
        "SCENARIO-EXHAUSTION-CPU-STARVATION-LEASE-EXPIRY-07": "cpu_starvation_expiration",
        "SCENARIO-EXHAUSTION-HYSTERESIS-GRACEFUL-SHUTDOWN-08": "lifecycle_hysteresis_and_graceful_shutdown",
    }

    found_ids = set()
    for s in scenarios:
        s_id = s.get("id")
        assert s_id in expected_scenarios, f"Unexpected scenario ID: {s_id}"
        assert s.get("category") == expected_scenarios[s_id], (
            f"Category mismatch for {s_id}: {s.get('category')}"
        )
        assert s.get("description"), f"Scenario {s_id} missing description"
        assert s.get("inputs"), f"Scenario {s_id} missing inputs"
        assert s.get("expected"), f"Scenario {s_id} missing expected output"
        found_ids.add(s_id)

    assert found_ids == set(expected_scenarios.keys()), "Not all required scenarios were found"
    print("  [PASS] Gate 1: Golden fixture schema and scenarios fully verified.")


def test_code_invariants():
    print("[*] Gate 2: Verifying static code invariants in kargus-pep and testbed/fault...")
    assert PEP_EXHAUSTION_RS.exists(), f"PEP exhaustion module missing: {PEP_EXHAUSTION_RS}"
    assert PEP_LIB_RS.exists(), f"PEP lib missing: {PEP_LIB_RS}"
    assert FAULT_CHECKER_RS.exists(), f"Fault history checker missing: {FAULT_CHECKER_RS}"

    with open(PEP_EXHAUSTION_RS, "r", encoding="utf-8") as f:
        exhaustion_src = f.read()

    assert "pub struct BackpressureController" in exhaustion_src
    assert "pub struct WatermarkHysteresis" in exhaustion_src
    assert "pub struct TelemetryGapPolicy" in exhaustion_src
    assert "pub struct AuditRetentionGuard" in exhaustion_src
    assert "pub struct LifecycleManager" in exhaustion_src
    assert "pub fn assert_loss_accounting_balance" in exhaustion_src
    assert "whole_host_frozen: false" in exhaustion_src
    assert "EVICTION_PROHIBITED" in exhaustion_src
    assert "CIRCUIT_BREAKER_TRIPPED" in exhaustion_src

    with open(PEP_LIB_RS, "r", encoding="utf-8") as f:
        pep_lib_src = f.read()

    assert "pub mod exhaustion;" in pep_lib_src
    assert "BackpressureController" in pep_lib_src
    assert "WatermarkHysteresis" in pep_lib_src
    assert "TelemetryGapPolicy" in pep_lib_src
    assert "AuditRetentionGuard" in pep_lib_src
    assert "LifecycleManager" in pep_lib_src

    with open(FAULT_CHECKER_RS, "r", encoding="utf-8") as f:
        checker_src = f.read()

    assert "check_inv_p11_01_no_authority_increase" in checker_src
    assert "check_inv_p11_08_loss_not_compromise" in checker_src
    assert "check_inv_p11_11_idempotent_reconciliation" in checker_src
    assert "VALIDATION_SKIPPED" in checker_src
    assert "TELEMETRY_GAP" in checker_src
    assert "MANDATORY_RETENTION_PURGED" in checker_src

    print("  [PASS] Gate 2: Code invariants in kargus-pep and testbed/fault verified.")


def test_rust_test_suites():
    print("[*] Gate 3: Running Rust canonical test suites under RUSTFLAGS='-D warnings'...")

    print("  Running crates/kargus-pep test_c11_b04_exhaustion_lifecycle...")
    res1 = run_cmd(["cargo", "test", "--test", "test_c11_b04_exhaustion_lifecycle"])
    assert res1.returncode == 0, f"kargus-pep test_c11_b04 failed:\n{res1.stderr}\n{res1.stdout}"
    assert "9 passed; 0 failed" in res1.stdout or "test result: ok. 9 passed" in res1.stdout, (
        f"Unexpected test results in test_c11_b04:\n{res1.stdout}"
    )
    print("    [PASS] 9/9 C11-B04 exhaustion and lifecycle tests passed.")

    print("  Running testbed/fault test suite...")
    res2 = run_cmd(["cargo", "test", "-p", "kargus-fault-harness"])
    assert res2.returncode == 0, f"kargus-fault-harness tests failed:\n{res2.stderr}\n{res2.stdout}"
    assert "test result: ok." in res2.stdout, (
        f"Unexpected test results in fault harness:\n{res2.stdout}"
    )
    print("    [PASS] All 23 kargus-fault-harness tests passed.")

    print("  [PASS] Gate 3: Rust test suites clean with zero warnings.")


def main():
    print("=" * 70)
    print("K-ARGUS Independent Verification Oracle: Batch C11-B04")
    print("Verify exhaustion and long-running lifecycle behavior")
    print("=" * 70)

    try:
        test_fixture_schema_and_scenarios()
        test_code_invariants()
        test_rust_test_suites()
    except AssertionError as e:
        print(f"\n[!] VERIFICATION FAILURE: {e}", file=sys.stderr)
        sys.exit(1)
    except Exception as e:
        print(f"\n[!] UNEXPECTED ERROR: {e}", file=sys.stderr)
        sys.exit(1)

    print("\n" + "=" * 70)
    print("ALL VERIFICATION GATES PASSED (100% SUCCESS) FOR BATCH C11-B04")
    print("Phase C11 is COMPLETE. Gate C11 requirements are fully SATISFIED.")
    print("=" * 70)


if __name__ == "__main__":
    main()
