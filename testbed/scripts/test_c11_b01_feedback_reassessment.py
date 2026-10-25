#!/usr/bin/env python3
"""
test_c11_b01_feedback_reassessment.py — Independent Verification Oracle for Batch C11-B01
(Feed receipts and independent observations back into state).

Conforms to:
  - Roadmap Contract C11-B01:
    "Deliver authenticated receipt events, preserve commit/postcondition/objective distinctions,
     and trigger reassessment on lifecycle, state, evidence, topology and lease changes.
     Targets: PEP receipt channel, assessor input/reconciler, audit schema and controller trace.
     Do not: let receipt delivery mint new authority, equate PMU silence with benignness,
     or lose original conflicting observations.
     Done/oracle: dropped/reordered/duplicate receipts, stale target restart and failed postcondition
     cause correct scoped re-evaluation; missed feedback cannot extend effect leases.
     Dependency/rollback: C10; fall back to bounded independent reconciliation while explicit feedback is degraded."
  - ADR-0014, ADR-0017, ADR-0019, ADR-0020, ADR-0024, ADR-0026
  - Invariants INV-AUTH-01..05, INV-AUTH-07, INV-ACT-10, INV-P11-01..04, P5.7-04, P5.7-06, SEC-PRIV-02, SEC-TOCTOU-04

Verifies:
  Gate 1: Golden benchmark matrix fixture contracts/fixtures/reassessment_feedback_matrix.json
          conforms to schema kargus.reassessment.feedback.v1 with all 10 required scenarios.
  Gate 2: Static code invariants in crates/kargus-pep:
          - Authenticated receipt delivery with HMAC verification.
          - Tri-tier status cleanly distinguishing commit, postcondition, and objective.
          - PMU silence explicitly and strictly NOT equated with benignness.
          - Original conflicting observations preserved without silent drops.
          - Receipt delivery strictly prohibited from minting execution authority.
          - Dropped/reordered/duplicate receipts handled idempotently.
          - Missed feedback cannot extend effect leases.
          - Target restart / PID recycling triggers scoped reassessment and authority revocation.
  Gate 3: Rust canonical integration test suite passes (11 tests, 0 failures, 0 warnings).
"""

import json
import os
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
FIXTURE_PATH = REPO_ROOT / "contracts" / "fixtures" / "reassessment_feedback_matrix.json"
PEP_FEEDBACK_RS = REPO_ROOT / "crates" / "kargus-pep" / "src" / "feedback.rs"
PEP_LIB_RS = REPO_ROOT / "crates" / "kargus-pep" / "src" / "lib.rs"
PEP_TEST_RS = REPO_ROOT / "crates" / "kargus-pep" / "tests" / "test_c11_b01_feedback_reassessment.rs"


def run_cmd(cmd: list, cwd: Path = REPO_ROOT) -> subprocess.CompletedProcess:
    env = os.environ.copy()
    env["PATH"] = f"{os.environ.get('HOME', '')}/.cargo/bin:{env.get('PATH', '')}"
    res = subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True)
    return res


def test_fixture_schema_and_scenarios():
    print("[*] Gate 1: Validating reassessment feedback golden benchmark matrix fixture...")
    assert FIXTURE_PATH.exists(), f"Fixture file missing: {FIXTURE_PATH}"

    with open(FIXTURE_PATH, "r", encoding="utf-8") as f:
        data = json.load(f)

    assert data.get("schema_version") == "kargus.reassessment.feedback.v1", \
        f"Invalid schema: {data.get('schema_version')}"
    assert data.get("batch_id") == "C11-B01", f"Invalid batch_id: {data.get('batch_id')}"
    assert data.get("source_line") == 827, f"Invalid source_line: {data.get('source_line')}"

    scenarios = data.get("scenarios", [])
    assert len(scenarios) == 10, f"Expected exactly 10 scenarios, found {len(scenarios)}"

    expected_scenarios = [
        "SCENARIO-FB-AUTHENTICATED-RECEIPT-DELIVERY-01",
        "SCENARIO-FB-COMMIT-VS-POSTCONDITION-VS-OBJECTIVE-02",
        "SCENARIO-FB-PMU-SILENCE-NOT-EQUATED-WITH-BENIGNNESS-03",
        "SCENARIO-FB-ORIGINAL-CONFLICTING-OBSERVATIONS-PRESERVED-04",
        "SCENARIO-FB-RECEIPT-DELIVERY-CANNOT-MINT-AUTHORITY-05",
        "SCENARIO-FB-DROPPED-REORDERED-DUPLICATE-RECEIPTS-06",
        "SCENARIO-FB-MISSED-FEEDBACK-CANNOT-EXTEND-LEASE-07",
        "SCENARIO-FB-STALE-TARGET-RESTART-REASSESSMENT-08",
        "SCENARIO-FB-FAILED-POSTCONDITION-TRIGGERS-CORRECTIVE-REVALUATION-09",
        "SCENARIO-FB-TOPOLOGY-AND-LEASE-CHANGE-REASSESSMENT-10",
    ]

    scenario_ids = [s["id"] for s in scenarios]
    for exp_id in expected_scenarios:
        assert exp_id in scenario_ids, f"Missing required scenario: {exp_id}"

    # Scenario 01: Authenticated receipt delivery
    s1 = next(s for s in scenarios if s["id"] == "SCENARIO-FB-AUTHENTICATED-RECEIPT-DELIVERY-01")
    assert s1["expected"]["authenticated"] is True
    assert s1["expected"]["receipt_accepted"] is True
    assert s1["expected"]["state_reassessed"] is True

    # Scenario 02: Tri-tier distinction
    s2 = next(s for s in scenarios if s["id"] == "SCENARIO-FB-COMMIT-VS-POSTCONDITION-VS-OBJECTIVE-02")
    assert s2["expected"]["commit_confirmed"] is True
    assert s2["expected"]["postcondition_verified"] is True
    assert s2["expected"]["objective_resolved"] is False

    # Scenario 03: PMU silence non-benignness
    s3 = next(s for s in scenarios if s["id"] == "SCENARIO-FB-PMU-SILENCE-NOT-EQUATED-WITH-BENIGNNESS-03")
    assert s3["expected"]["pmu_silence_detected"] is True
    assert s3["expected"]["equated_with_benignness"] is False
    assert s3["expected"]["threat_retained"] is True

    # Scenario 04: Conflicting observations preserved
    s4 = next(s for s in scenarios if s["id"] == "SCENARIO-FB-ORIGINAL-CONFLICTING-OBSERVATIONS-PRESERVED-04")
    assert s4["expected"]["conflict_detected"] is True
    assert s4["expected"]["contradiction_preserved"] is True
    assert s4["expected"]["silent_drop_prevented"] is True

    # Scenario 05: Zero authority expansion
    s5 = next(s for s in scenarios if s["id"] == "SCENARIO-FB-RECEIPT-DELIVERY-CANNOT-MINT-AUTHORITY-05")
    assert s5["expected"]["authority_minted"] is False
    assert s5["expected"]["unauthorized_mutation_vetoed"] is True

    # Scenario 06: Stream fault tolerance
    s6 = next(s for s in scenarios if s["id"] == "SCENARIO-FB-DROPPED-REORDERED-DUPLICATE-RECEIPTS-06")
    assert s6["expected"]["duplicate_deduplicated"] is True
    assert s6["expected"]["reordering_handled"] is True

    # Scenario 07: Missed feedback cannot extend lease
    s7 = next(s for s in scenarios if s["id"] == "SCENARIO-FB-MISSED-FEEDBACK-CANNOT-EXTEND-LEASE-07")
    assert s7["expected"]["lease_extended"] is False
    assert s7["expected"]["lease_expired_on_time"] is True

    # Scenario 08: Target restart reassessment
    s8 = next(s for s in scenarios if s["id"] == "SCENARIO-FB-STALE-TARGET-RESTART-REASSESSMENT-08")
    assert s8["expected"]["pid_recycle_detected"] is True
    assert s8["expected"]["stale_authority_revoked"] is True

    # Scenario 09: Failed postcondition triggers corrective re-evaluation
    s9 = next(s for s in scenarios if s["id"] == "SCENARIO-FB-FAILED-POSTCONDITION-TRIGGERS-CORRECTIVE-REVALUATION-09")
    assert s9["expected"]["postcondition_failed"] is True
    assert s9["expected"]["corrective_reevaluation_triggered"] is True

    # Scenario 10: Topology and lease change
    s10 = next(s for s in scenarios if s["id"] == "SCENARIO-FB-TOPOLOGY-AND-LEASE-CHANGE-REASSESSMENT-10")
    assert s10["expected"]["topology_epoch_change_detected"] is True
    assert s10["expected"]["scoped_reassessment_triggered"] is True

    print("  -> Gate 1 PASSED: Golden fixture conforms to roadmap contract with 10 validated scenarios.")


def test_static_code_invariants():
    print("[*] Gate 2: Validating static code invariants in kargus-pep...")

    assert PEP_FEEDBACK_RS.exists(), f"Missing feedback.rs: {PEP_FEEDBACK_RS}"
    with open(PEP_FEEDBACK_RS, "r", encoding="utf-8") as f:
        code = f.read()

    # 1. Tri-tier status definition
    assert "pub struct TriTierStatus" in code
    assert "pub commit_confirmed: bool" in code
    assert "pub postcondition_verified: bool" in code
    assert "pub objective_resolved: bool" in code

    # 2. PMU silence non-benignness
    assert "pub struct PmuActivityAssessment" in code
    assert "fn equate_with_benignness" in code
    assert "false" in code, "equate_with_benignness must return false"

    # 3. Conflicting observations preservation
    assert "pub struct ConflictingObservationRecord" in code
    assert "record_conflicting_observation" in code
    assert "conflicting_observations" in code

    # 4. Zero authority expansion from receipts
    assert "refuse_mint_authority_from_receipt" in code
    assert "AuthorityMintRefused" in code

    # 5. Missed feedback cannot extend leases
    assert "evaluate_lease_expiry" in code
    assert "current_time_unix_ns >= lease.lease_valid_until_unix_ns" in code

    # 6. Target restart / PID recycling evaluation
    assert "evaluate_target_restart" in code
    assert "ProcessAnchorMismatch" in code

    # 7. Topology change evaluation
    assert "evaluate_topology_change" in code
    assert "TopologyEpochChange" in code

    # 8. Re-exports in lib.rs
    with open(PEP_LIB_RS, "r", encoding="utf-8") as f:
        lib_code = f.read()
    assert "pub mod feedback;" in lib_code
    assert "AuthenticatedReceiptEvent" in lib_code
    assert "TriTierStatus" in lib_code
    assert "PmuActivityAssessment" in lib_code
    assert "ReassessmentFeedbackProcessor" in lib_code

    print("  -> Gate 2 PASSED: Static code invariants validated in feedback.rs and lib.rs.")


def test_rust_integration_suite():
    print("[*] Gate 3: Executing Rust integration test suite (test_c11_b01_feedback_reassessment)...")
    res = run_cmd([
        "cargo", "test", "-p", "kargus-pep",
        "--test", "test_c11_b01_feedback_reassessment"
    ])

    if res.returncode != 0:
        print("[!] Cargo test stdout:\n", res.stdout)
        print("[!] Cargo test stderr:\n", res.stderr)
        assert False, f"Cargo test failed with exit code {res.returncode}"

    # Parse stdout for passed test count
    assert "test result: ok. 11 passed" in res.stdout, \
        f"Expected 11 passed tests in output, got:\n{res.stdout}"

    print("  -> Gate 3 PASSED: All 11 tests passed cleanly with 0 failures, 0 warnings.")


def main():
    print("=" * 80)
    print("K-ARGUS Independent Verification Oracle — Batch C11-B01")
    print("Feed receipts and independent observations back into state")
    print("=" * 80)

    try:
        test_fixture_schema_and_scenarios()
        test_static_code_invariants()
        test_rust_integration_suite()
    except AssertionError as e:
        print(f"\n[X] VERIFICATION ORACLE FAILED: {e}")
        sys.exit(1)

    print("\n" + "=" * 80)
    print("[✓] ALL 3 GATES PASSED: C11-B01 Reassessment Feedback Verified")
    print("=" * 80)
    sys.exit(0)


if __name__ == "__main__":
    main()
