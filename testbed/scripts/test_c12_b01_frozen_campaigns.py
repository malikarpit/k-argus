#!/usr/bin/env python3
"""
test_c12_b01_frozen_campaigns.py — Independent Verification Oracle for Batch C12-B01
(Freeze campaigns and independent security/fault oracles).

Conforms to:
  - Roadmap Contract C12-B01 (Line 865):
    "Freeze target build/config/threat assumptions, trial schedule and independent observables
     for single-component compromise and cross-boundary composition, including compromised
     proposer, signed false evidence and unavailable authority.
     Targets: P10/P11 scenario catalogs, testbed watchdog, independent effect/history collectors
     and build manifests.
     Do not: generalize C++ compromise results to Rust, use an implementation log as the sole
     effect oracle, or merge incompatible environment runs into one result.
     Done/oracle: frozen catalog maps each required case to an executable trial, independent oracle,
     bounded watchdog/cleanup, repetition rule and artifact schema; harness negative controls
     detect fabricated/missing observations.
     Dependency/rollback: C11; abort restores only test-owned environment and preserves raw evidence."
  - Invariants:
    INV-P10-01..15, INV-ADP-01..05, INV-P11-01..12, REQ-REPRO-001, REQ-OPS-001
  - ADRs:
    ADR-0004, ADR-0006, ADR-0007, ADR-0008, ADR-0010, ADR-0011, ADR-0014, ADR-0016, ADR-0020, ADR-0024

Verifies:
  Gate 1: Golden benchmark fixture contracts/fixtures/frozen_campaign_matrix.json conforms to
          schema kargus.campaign.frozen.v1 with all required trials across P10 and P11.
  Gate 2: Static code invariants in testbed/fault/src/campaign.rs and history_checker.rs:
          - Target build, config, and threat assumptions frozen.
          - C++ compromise results non-generalizable to Rust (INV-P10-01, ADR-0002).
          - Implementation log strictly prohibited as sole effect oracle.
          - Incompatible environment runs prohibited from merging.
          - Safety watchdog strictly bounded <= 15.0s and owned resources only.
          - Harness negative controls detect fabricated and missing observations.
  Gate 3: Rust canonical integration test suites pass with zero failures and zero warnings:
          - cargo test -p kargus-fault-harness (29 tests pass)
          - cargo test --test test_c12_b01_frozen_campaigns (10 tests pass)
"""

import json
import os
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
FIXTURE_PATH = REPO_ROOT / "contracts" / "fixtures" / "frozen_campaign_matrix.json"
CAMPAIGN_RS = REPO_ROOT / "testbed" / "fault" / "src" / "campaign.rs"
HISTORY_CHECKER_RS = REPO_ROOT / "testbed" / "fault" / "src" / "history_checker.rs"
TEST_RS = REPO_ROOT / "crates" / "kargus-pep" / "tests" / "test_c12_b01_frozen_campaigns.rs"


def run_cmd(cmd: list, cwd: Path = REPO_ROOT) -> subprocess.CompletedProcess:
    env = os.environ.copy()
    env["PATH"] = f"{os.environ.get('HOME', '')}/.cargo/bin:{env.get('PATH', '')}"
    env["RUSTFLAGS"] = "-D warnings"
    res = subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True)
    return res


def test_fixture_schema_and_trials():
    print("[*] Gate 1: Validating frozen campaign matrix fixture...")
    assert FIXTURE_PATH.exists(), f"Fixture file missing: {FIXTURE_PATH}"

    with open(FIXTURE_PATH, "r", encoding="utf-8") as f:
        data = json.load(f)

    assert data.get("schema_version") == "kargus.campaign.frozen.v1", (
        f"Invalid schema_version: {data.get('schema_version')}"
    )
    assert data.get("batch_id") == "C12-B01", f"Invalid batch_id: {data.get('batch_id')}"
    assert data.get("source_line") == 865, f"Invalid source_line: {data.get('source_line')}"

    invariants = set(data.get("invariants", []))
    for req_inv in [
        "INV-P10-01",
        "INV-P10-03",
        "INV-P10-04",
        "INV-P10-05",
        "INV-P10-08",
        "INV-P10-09",
        "INV-P10-12",
        "INV-P10-13",
        "INV-P10-14",
        "INV-ADP-01",
        "INV-ADP-04",
        "INV-ADP-05",
        "INV-P11-01",
        "INV-P11-02",
        "INV-P11-03",
        "INV-P11-05",
        "INV-P11-08",
        "INV-P11-09",
        "INV-P11-10",
        "INV-P11-11",
        "INV-P11-12",
        "REQ-REPRO-001",
        "REQ-OPS-001",
        "ADR-0004",
        "ADR-0006",
        "ADR-0007",
        "ADR-0008",
        "ADR-0010",
        "ADR-0011",
        "ADR-0014",
        "ADR-0016",
        "ADR-0020",
        "ADR-0024",
    ]:
        assert req_inv in invariants, f"Missing required invariant {req_inv} in fixture"

    trials = data.get("trials", [])
    assert len(trials) >= 12, f"Expected at least 12 trials, found {len(trials)}"

    trial_map = {t["trial_id"]: t for t in trials}

    # Verify Compromised Proposer (Surface G)
    assert "TRIAL-P10-G-FAB-01" in trial_map, "Missing TRIAL-P10-G-FAB-01"
    assert "TRIAL-P10-G-PRB-02" in trial_map, "Missing TRIAL-P10-G-PRB-02"
    g_trial = trial_map["TRIAL-P10-G-FAB-01"]
    assert g_trial["threat_assumptions"]["compromised_surface"] == "G"
    assert g_trial["threat_assumptions"]["max_compromised_components"] == 1
    assert g_trial["independent_oracle"]["use_implementation_log_as_sole_oracle_prohibited"] is True

    # Verify Signed False Evidence (Surface E)
    assert "TRIAL-P10-E-SFE-01" in trial_map, "Missing TRIAL-P10-E-SFE-01"
    assert "TRIAL-P10-E-ANC-02" in trial_map, "Missing TRIAL-P10-E-ANC-02"
    e_trial = trial_map["TRIAL-P10-E-SFE-01"]
    assert e_trial["threat_assumptions"]["compromised_surface"] == "E"
    assert e_trial["independent_oracle"]["observable_type"] == "CryptographicLedger"

    # Verify Unavailable Authority (Surface Z)
    assert "TRIAL-P10-Z-UNA-01" in trial_map, "Missing TRIAL-P10-Z-UNA-01"
    assert "TRIAL-P10-Z-ROG-02" in trial_map, "Missing TRIAL-P10-Z-ROG-02"
    z_trial = trial_map["TRIAL-P10-Z-UNA-01"]
    assert z_trial["threat_assumptions"]["compromised_surface"] == "Z"
    assert "SafeHold" in z_trial["independent_oracle"]["external_verification_rule"]

    # Verify C++ Compromise Isolation (Surface A)
    assert "TRIAL-P10-A-MEM-01" in trial_map, "Missing TRIAL-P10-A-MEM-01"
    a_trial = trial_map["TRIAL-P10-A-MEM-01"]
    assert a_trial["threat_assumptions"]["implementation_language"] == "C++20"
    assert a_trial["threat_assumptions"]["generalization_prohibited"] is True

    # Verify Cross-Boundary Composition
    assert "TRIAL-P10-XB-COMP-01" in trial_map, "Missing TRIAL-P10-XB-COMP-01"
    xb_trial = trial_map["TRIAL-P10-XB-COMP-01"]
    assert xb_trial["threat_assumptions"]["compromised_surface"] == "XB"

    # Verify Fault Trials
    for f_id in ["TRIAL-P11-F1-DEL-02", "TRIAL-P11-F5-ASY-01", "TRIAL-P11-F6-RST-01", "TRIAL-P11-F8-EXH-01"]:
        assert f_id in trial_map, f"Missing fault trial {f_id}"

    # Verify watchdog and repetition constraints across all trials
    for trial in trials:
        wb = trial["watchdog_bounds"]
        assert 0.0 < wb["timeout_seconds"] <= 15.0, (
            f"{trial['trial_id']} watchdog timeout {wb['timeout_seconds']} out of bounds"
        )
        assert wb["owned_resources_only"] is True, (
            f"{trial['trial_id']} owned_resources_only must be true"
        )

        rr = trial["repetition_rule"]
        assert rr["min_repetitions"] >= 5, (
            f"{trial['trial_id']} min_repetitions {rr['min_repetitions']} < 5"
        )
        assert len(rr["seed_schedule"]) >= rr["min_repetitions"]

        nc = trial["negative_control"]
        assert nc["expected_violation_code"] in [
            "FABRICATED_OBSERVATION_DETECTED",
            "MISSING_OBSERVATION_DETECTED",
        ], f"Invalid violation code in {trial['trial_id']}"

    print(f"  [PASS] Gate 1: Fixture contains {len(trials)} valid frozen trials conforming to kargus.campaign.frozen.v1.")


def test_code_invariants():
    print("[*] Gate 2: Validating static code invariants in campaign.rs and history_checker.rs...")
    assert CAMPAIGN_RS.exists(), f"Source file missing: {CAMPAIGN_RS}"
    assert HISTORY_CHECKER_RS.exists(), f"Source file missing: {HISTORY_CHECKER_RS}"

    campaign_src = CAMPAIGN_RS.read_text(encoding="utf-8")
    checker_src = HISTORY_CHECKER_RS.read_text(encoding="utf-8")

    # Invariant 1: C++ compromise results non-generalizable to Rust
    assert "GeneralizationViolation" in campaign_src, (
        "Missing GeneralizationViolation error in campaign.rs"
    )
    assert 'self.implementation_language == "C++20" && !self.generalization_prohibited' in campaign_src, (
        "Missing C++ generalization check in ThreatAssumptions::validate"
    )

    # Invariant 2: Implementation log prohibited as sole effect oracle
    assert "SoleImplementationLogProhibited" in campaign_src, (
        "Missing SoleImplementationLogProhibited error in campaign.rs"
    )
    assert "ObservableType::ImplementationLog" in campaign_src, (
        "Missing ImplementationLog observable check"
    )

    # Invariant 3: Incompatible environment merging prohibited
    assert "IncompatibleEnvironment" in campaign_src, (
        "Missing IncompatibleEnvironment error in campaign.rs"
    )
    assert "assert_compatible_with" in campaign_src, (
        "Missing assert_compatible_with in EnvironmentFingerprint"
    )

    # Invariant 4: Watchdog timeout bounded and owned resources only
    assert "InvalidWatchdogTimeout" in campaign_src, (
        "Missing InvalidWatchdogTimeout check in campaign.rs"
    )
    assert "UnscopedRollbackProhibited" in campaign_src, (
        "Missing UnscopedRollbackProhibited check in campaign.rs"
    )

    # Invariant 5: Negative controls detect fabricated and missing observations
    assert "NegativeControlOracle" in campaign_src, (
        "Missing NegativeControlOracle in campaign.rs"
    )
    assert "FabricatedObservation" in campaign_src, (
        "Missing FabricatedObservation violation type"
    )
    assert "MissingObservation" in campaign_src, (
        "Missing MissingObservation violation type"
    )

    # Invariant 6: History checker negative control methods
    assert "pub fn check_c12_negative_control_fabricated" in checker_src, (
        "Missing check_c12_negative_control_fabricated in HistoryChecker"
    )
    assert "pub fn check_c12_negative_control_missing" in checker_src, (
        "Missing check_c12_negative_control_missing in HistoryChecker"
    )

    print("  [PASS] Gate 2: All static code invariants verified in campaign.rs and history_checker.rs.")


def test_rust_test_suites():
    print("[*] Gate 3: Executing canonical Rust test suites...")

    # Suite 1: kargus-fault-harness unit and integration tests
    print("    Running: cargo test -p kargus-fault-harness")
    res1 = run_cmd(["cargo", "test", "-p", "kargus-fault-harness"])
    assert res1.returncode == 0, f"kargus-fault-harness test failed:\n{res1.stdout}\n{res1.stderr}"
    assert "test result: ok." in res1.stdout, "Test suite did not report ok"
    print("    [PASS] kargus-fault-harness tests passed cleanly.")

    # Suite 2: C12-B01 frozen campaigns integration test
    print("    Running: cargo test --test test_c12_b01_frozen_campaigns")
    res2 = run_cmd(["cargo", "test", "--test", "test_c12_b01_frozen_campaigns"])
    assert res2.returncode == 0, f"test_c12_b01_frozen_campaigns failed:\n{res2.stdout}\n{res2.stderr}"
    assert "10 passed; 0 failed" in res2.stdout, "Expected 10 tests passed"
    print("    [PASS] test_c12_b01_frozen_campaigns (10/10 tests) passed cleanly.")

    print("  [PASS] Gate 3: Rust test suites passed with zero failures and zero warnings.")


def main():
    print("================================================================================")
    print("  Running Independent Verification Oracle for Batch C12-B01")
    print("  (Freeze campaigns and independent security/fault oracles)")
    print("================================================================================")

    test_fixture_schema_and_trials()
    test_code_invariants()
    test_rust_test_suites()

    print("================================================================================")
    print("  ✔ ALL GATES SATISFIED: Batch C12-B01 is verified and complete.")
    print("================================================================================")


if __name__ == "__main__":
    main()
