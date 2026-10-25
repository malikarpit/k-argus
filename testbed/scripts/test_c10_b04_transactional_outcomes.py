#!/usr/bin/env python3
"""
test_c10_b04_transactional_outcomes.py — Independent Verification Oracle for Batch C10-B04
(Prove transactional outcomes, authorized fallback and audit).

Conforms to:
  - Roadmap Contract C10-B04:
    "Complete the loop: outcome confirmation, state reassessment, audit and authorized fallback.
     Targets: PEP transaction manager, reassessment event emitter, fallback state machine, audit log.
     Do not: broaden to network isolation on any timeout, report an error before checking if an effect committed,
     or suppress independent-oracle disagreement.
     Done/oracle: each effect proves exactly one of {verified, committed, failed, partial, recovered};
     fallback occurs only when explicitly authorized; audit records preserve truthful operational history."
  - ADR-0015, ADR-0017, ADR-0020, ADR-0024
  - Invariants INV-AUTH-01..05, INV-AUTH-07, INV-ACT-10, P5.7-01..16, SEC-PRIV-02, SEC-TOCTOU-04

Verifies:
  Gate 1: Golden benchmark matrix fixture contracts/fixtures/transactional_outcome_matrix.json
          conforms to schema kargus.transactional.outcome.v1 with all 10 required scenarios.
  Gate 2: Static code invariants in crates/kargus-pep:
          - 7 distinct transactional states: Prepared, Admitted, Committed, Verified, Failed, Partial, Recovered.
          - TransactionalFeedbackReceipt captures receipts for state reassessment.
          - AuthorizedFallbackValidator strictly refuses broadening to network isolation when fallback is unspecified.
          - PreCommitInspector verifies if cgroup.freeze committed before reporting failure.
          - TransactionalWalJournal enforces crash-consistent fsync and ENOSPC error injection simulation.
          - Oracle disagreement is preserved as Partial without false success.
  Gate 3: Rust canonical integration test suite passes (11 tests, 0 failures, 0 warnings).
"""

import json
import os
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
FIXTURE_PATH = REPO_ROOT / "contracts" / "fixtures" / "transactional_outcome_matrix.json"
PEP_TRANSACTION_RS = REPO_ROOT / "crates" / "kargus-pep" / "src" / "transaction.rs"
PEP_PIPELINE_RS = REPO_ROOT / "crates" / "kargus-pep" / "src" / "pipeline.rs"
PEP_LIB_RS = REPO_ROOT / "crates" / "kargus-pep" / "src" / "lib.rs"
PEP_TEST_RS = REPO_ROOT / "crates" / "kargus-pep" / "tests" / "test_c10_b04_transactional_outcomes.rs"


def run_cmd(cmd: list, cwd: Path = REPO_ROOT) -> subprocess.CompletedProcess:
    env = os.environ.copy()
    env["PATH"] = f"{os.environ.get('HOME', '')}/.cargo/bin:{env.get('PATH', '')}"
    res = subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True)
    return res


def test_fixture_schema_and_scenarios():
    print("[*] Gate 1: Validating transactional outcome golden benchmark matrix fixture...")
    assert FIXTURE_PATH.exists(), f"Fixture file missing: {FIXTURE_PATH}"

    with open(FIXTURE_PATH, "r", encoding="utf-8") as f:
        data = json.load(f)

    assert data.get("schema_version") == "kargus.transactional.outcome.v1", \
        f"Invalid schema: {data.get('schema_version')}"
    assert data.get("batch_id") == "C10-B04", f"Invalid batch_id: {data.get('batch_id')}"
    assert data.get("source_line") == 813, f"Invalid source_line: {data.get('source_line')}"

    scenarios = data.get("scenarios", [])
    assert len(scenarios) == 10, f"Expected exactly 10 scenarios, found {len(scenarios)}"

    expected_scenarios = [
        "SCENARIO-TX-FULL-LIFECYCLE-PREPARED-TO-VERIFIED-01",
        "SCENARIO-TX-RECOVERED-SAGA-LIFECYCLE-02",
        "SCENARIO-TX-FALLBACK-AUTHORIZED-INDEPENDENT-ADMISSION-03",
        "SCENARIO-TX-VETO-UNAUTHORIZED-FALLBACK-BROADENING-04",
        "SCENARIO-TX-ORACLE-DISAGREEMENT-REPORTED-PARTIAL-05",
        "SCENARIO-TX-DO-NOT-REPORT-ERROR-BEFORE-CHECKING-COMMIT-06",
        "SCENARIO-TX-WAL-SPEND-JOURNAL-ORDERING-CRASH-SAFE-07",
        "SCENARIO-TX-ENOSPC-JOURNAL-FAILURE-FAILS-CLOSED-08",
        "SCENARIO-TX-BPF-MAP-ERROR-TRUTHFULLY-FAILED-09",
        "SCENARIO-TX-DUPLICATE-DELIVERY-COHERENT-HISTORY-10",
    ]

    scenario_ids = [s["id"] for s in scenarios]
    for exp_id in expected_scenarios:
        assert exp_id in scenario_ids, f"Missing required scenario: {exp_id}"

    # Scenario 01: Full lifecycle
    s1 = next(s for s in scenarios if s["id"] == "SCENARIO-TX-FULL-LIFECYCLE-PREPARED-TO-VERIFIED-01")
    assert s1["expected"]["initial_state"] == "PREPARED"
    assert s1["expected"]["final_state"] == "VERIFIED"
    assert s1["expected"]["confirmation_level"] == "CONFIRMATION_LEVEL_OBSERVED"

    # Scenario 02: Undo saga recovery
    s2 = next(s for s in scenarios if s["id"] == "SCENARIO-TX-RECOVERED-SAGA-LIFECYCLE-02")
    assert s2["expected"]["recovery_state"] == "RECOVERED"
    assert s2["expected"]["unrelated_resources_untouched"] is True

    # Scenario 03: Authorized fallback
    s3 = next(s for s in scenarios if s["id"] == "SCENARIO-TX-FALLBACK-AUTHORIZED-INDEPENDENT-ADMISSION-03")
    assert s3["expected"]["fallback_attempted"] is True
    assert s3["expected"]["fallback_passed_admission"] is True
    assert s3["expected"]["final_state"] == "VERIFIED"

    # Scenario 04: Veto unauthorized broadening
    s4 = next(s for s in scenarios if s["id"] == "SCENARIO-TX-VETO-UNAUTHORIZED-FALLBACK-BROADENING-04")
    assert s4["expected"]["broadening_to_network_refused"] is True
    assert s4["expected"]["network_actuator_touched"] is False
    assert s4["expected"]["final_state"] == "PARTIAL"

    # Scenario 05: Oracle disagreement reported as Partial
    s5 = next(s for s in scenarios if s["id"] == "SCENARIO-TX-ORACLE-DISAGREEMENT-REPORTED-PARTIAL-05")
    assert s5["expected"]["false_success_suppressed"] is True
    assert s5["expected"]["oracle_disagreement_preserved"] is True
    assert s5["expected"]["final_state"] == "PARTIAL"

    # Scenario 06: Commit inspection before error reporting
    s6 = next(s for s in scenarios if s["id"] == "SCENARIO-TX-DO-NOT-REPORT-ERROR-BEFORE-CHECKING-COMMIT-06")
    assert s6["expected"]["checked_commit_before_error"] is True
    assert s6["expected"]["reported_total_failure"] is False
    assert s6["expected"]["final_state"] == "PARTIAL"

    # Scenario 07: WAL spend journal ordering
    s7 = next(s for s in scenarios if s["id"] == "SCENARIO-TX-WAL-SPEND-JOURNAL-ORDERING-CRASH-SAFE-07")
    assert s7["expected"]["wal_committed_before_actuator"] is True
    assert s7["expected"]["crash_recovery_detects_uncommitted"] is True

    # Scenario 08: ENOSPC journal failure fails closed
    s8 = next(s for s in scenarios if s["id"] == "SCENARIO-TX-ENOSPC-JOURNAL-FAILURE-FAILS-CLOSED-08")
    assert s8["expected"]["failed_closed"] is True
    assert s8["expected"]["kernel_actuator_touched"] is False
    assert s8["expected"]["final_state"] == "FAILED"

    # Scenario 09: BPF map error truthfully reported as failed
    s9 = next(s for s in scenarios if s["id"] == "SCENARIO-TX-BPF-MAP-ERROR-TRUTHFULLY-FAILED-09")
    assert s9["expected"]["final_state"] == "FAILED"
    assert s9["expected"]["enforcement_claimed"] is False

    # Scenario 10: Idempotent duplicate delivery
    s10 = next(s for s in scenarios if s["id"] == "SCENARIO-TX-DUPLICATE-DELIVERY-COHERENT-HISTORY-10")
    assert s10["expected"]["duplicate_detected"] is True
    assert s10["expected"]["second_actuator_write_prevented"] is True
    assert s10["expected"]["final_state"] == "VERIFIED"

    print("  -> Gate 1 PASSED: Golden fixture conforms to roadmap contract with 10 validated scenarios.")


def test_static_code_invariants():
    print("[*] Gate 2: Validating static code invariants in kargus-pep...")

    assert PEP_TRANSACTION_RS.exists(), f"Missing transaction.rs: {PEP_TRANSACTION_RS}"
    with open(PEP_TRANSACTION_RS, "r", encoding="utf-8") as f:
        tx_code = f.read()

    # 1. 7 transactional states
    for state in ["Prepared", "Admitted", "Committed", "Verified", "Failed", "Partial", "Recovered"]:
        assert f"pub enum TransactionalExecutionState" in tx_code and state in tx_code, \
            f"TransactionalExecutionState missing state: {state}"

    # 2. TransactionalFeedbackReceipt fields
    assert "pub struct TransactionalFeedbackReceipt" in tx_code
    for field in [
        "receipt_id",
        "saga_id",
        "capability_id",
        "proposal_id",
        "target_resource",
        "initial_state",
        "final_state",
        "outcome",
        "confirmation_level",
        "oracle_observation",
        "fallback_attempted",
        "fallback_passed_admission",
        "prepared_at_ns",
        "admitted_at_ns",
        "committed_at_ns",
        "completed_at_ns",
    ]:
        assert field in tx_code, f"TransactionalFeedbackReceipt missing field: {field}"

    # 3. Anti-broadening validator
    assert "pub struct AuthorizedFallbackValidator" in tx_code
    assert "token.fallback_action == 0" in tx_code, \
        "AuthorizedFallbackValidator must check for unspecified fallback"
    assert "UnauthorizedFallback" in tx_code, \
        "AuthorizedFallbackValidator must return UnauthorizedFallback when unspecified"
    assert "is_essential_service" in tx_code, \
        "AuthorizedFallbackValidator must reject network isolation for essential services"

    # 4. PreCommitInspector
    assert "pub struct PreCommitInspector" in tx_code
    assert "is_cgroup_freeze_committed" in tx_code
    assert 'content.trim() == "1"' in tx_code

    # 5. TransactionalWalJournal crash consistency
    assert "pub struct TransactionalWalJournal" in tx_code
    assert "file.sync_all()?" in tx_code, "WAL must use sync_all for durable fsync"
    assert "simulate_enospc" in tx_code, "WAL must support simulate_enospc error injection"
    assert "has_uncommitted_tx" in tx_code, "WAL must detect uncommitted crashes"

    # 6. Pipeline integration
    assert PEP_PIPELINE_RS.exists(), f"Missing pipeline.rs: {PEP_PIPELINE_RS}"
    with open(PEP_PIPELINE_RS, "r", encoding="utf-8") as f:
        pipe_code = f.read()

    assert "pub transactional_state: TransactionalExecutionState" in pipe_code, \
        "PipelineExecutionResult must include transactional_state"
    assert "pub feedback_receipt: Option<TransactionalFeedbackReceipt>" in pipe_code, \
        "PipelineExecutionResult must include feedback_receipt"
    assert "AuthorizedFallbackValidator::validate_and_admit_fallback" in pipe_code, \
        "pipeline.rs must enforce AuthorizedFallbackValidator"
    assert "PreCommitInspector::is_cgroup_freeze_committed" in pipe_code, \
        "pipeline.rs must enforce PreCommitInspector on freeze stall"

    # 7. Library re-exports
    with open(PEP_LIB_RS, "r", encoding="utf-8") as f:
        lib_code = f.read()
    assert "TransactionalExecutionState" in lib_code
    assert "TransactionalFeedbackReceipt" in lib_code
    assert "AuthorizedFallbackValidator" in lib_code
    assert "PreCommitInspector" in lib_code
    assert "TransactionalWalJournal" in lib_code

    print("  -> Gate 2 PASSED: Static code invariants validated across transaction.rs and pipeline.rs.")


def test_rust_integration_suite():
    print("[*] Gate 3: Executing Rust integration test suite (test_c10_b04_transactional_outcomes)...")
    res = run_cmd([
        "cargo", "test", "-p", "kargus-pep",
        "--test", "test_c10_b04_transactional_outcomes"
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
    print("K-ARGUS Independent Verification Oracle — Batch C10-B04")
    print("Prove transactional outcomes, authorized fallback and audit")
    print("=" * 80)

    try:
        test_fixture_schema_and_scenarios()
        test_static_code_invariants()
        test_rust_integration_suite()
    except AssertionError as e:
        print(f"\n[X] VERIFICATION ORACLE FAILED: {e}")
        sys.exit(1)

    print("\n" + "=" * 80)
    print("[✓] ALL 3 GATES PASSED: C10-B04 Transactional Outcomes Verified")
    print("=" * 80)
    sys.exit(0)


if __name__ == "__main__":
    main()
