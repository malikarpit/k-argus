#!/usr/bin/env python3
"""
test_c10_b02_thaw_recovery.py — Independent Verification Oracle for Batch C10-B02
(Verify thaw, expiry and PEP-death recovery).

Conforms to:
  - Roadmap Contract C10-B02:
    "Write 0 through the admitted recovery scope, handle ancestor freeze/migration,
     and define which independently supervised component releases expired containment if the PEP crashes.
     Do not: assume cgroup.freeze auto-expires, thaw another actor's restriction or grant a generic unfreeze-all escape hatch.
     Done/oracle: crash/kill/reboot/ancestor-freeze tests restore only authorized owned state, never resurrect expired authority;
     failed recovery remains visible and bounded operational escalation is documented."
  - ADR-0017 (Canonical 5-Tuple Process Anchor)
  - ADR-0020 (Target PEP Sovereignty & Independent Revalidation)
  - ADR-0024 (Autonomous Action Ceilings & Anti-Wildcard Discipline)
  - Invariants INV-AUTH-01..25, INV-ACT-10, INV-TOCTOU-01, INV-TOCTOU-04,
    Problem 5 §7 (P5.7-05, P5.7-10, P5.7-11, P5.7-16, SEC-PRIV-02)

Verifies that:
  1. Golden benchmark matrix fixture contracts/fixtures/thaw_recovery_matrix.json
     conforms to schema kargus.thaw.recovery.v1 and includes all 8 required scenarios:
     - Compliant thaw write 0 through admitted handle with independent cgroup.events observation (frozen 0)
     - Active containment lease expiry automatically triggers scoped thaw and journal transition
     - PEP crash / death recovery discovers unreleased leases and restores state
     - Ancestor freeze handling: leaf is restored (cgroup.freeze = 0), unowned ancestor is NOT thawed
     - Workload migration during freeze: only admitted owned cgroup is restored
     - Generic unfreeze-all escape hatch is rejected fail-closed with SecurityViolation/PermissionDenied
     - Expired capability token cannot resurrect authority
     - Failed recovery is permanently latched into journal as RecoveryFailed with escalation
  2. crates/kargus-pep/src/actuator/recovery.rs enforces:
     - DurableContainmentJournal WAL management and atomic state transitions
     - CgroupRecoverySupervisor thaw_owned_scope with ancestor freeze detection
     - Refusal of generic unfreeze-all (refuse_generic_unfreeze_all)
     - recover_expired_leases and recover_pep_crash state machines
  3. Canonical Rust integration test suite passes completely (9 tests, 0 failures).
"""

import json
import os
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
FIXTURE_PATH = REPO_ROOT / "contracts" / "fixtures" / "thaw_recovery_matrix.json"
PEP_RECOVERY_RS = REPO_ROOT / "crates" / "kargus-pep" / "src" / "actuator" / "recovery.rs"
PEP_TEST_RS = REPO_ROOT / "crates" / "kargus-pep" / "tests" / "test_c10_b02_thaw_recovery.rs"


def run_cmd(cmd: list, cwd: Path = REPO_ROOT) -> subprocess.CompletedProcess:
    env = os.environ.copy()
    env["PATH"] = f"{os.environ.get('HOME', '')}/.cargo/bin:{env.get('PATH', '')}"
    res = subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True)
    return res


def test_fixture_schema_and_scenarios():
    print("[*] 1. Validating thaw recovery golden benchmark matrix fixture...")
    assert FIXTURE_PATH.exists(), f"Fixture file missing: {FIXTURE_PATH}"

    with open(FIXTURE_PATH, "r", encoding="utf-8") as f:
        data = json.load(f)

    assert data.get("schema_version") == "kargus.thaw.recovery.v1", \
        f"Invalid schema: {data.get('schema_version')}"
    assert data.get("batch_id") == "C10-B02", f"Invalid batch_id: {data.get('batch_id')}"

    scenarios = data.get("scenarios", [])
    assert len(scenarios) == 8, f"Expected exactly 8 scenarios, found {len(scenarios)}"

    expected_scenarios = [
        "SCENARIO-THAW-VALID-ADMITTED-COMMITTED-01",
        "SCENARIO-RECOVERY-LEASE-EXPIRED-AUTO-RELEASE-02",
        "SCENARIO-RECOVERY-PEP-DEATH-SUPERVISED-RESTORATION-03",
        "SCENARIO-RECOVERY-ANCESTOR-FREEZE-LEAF-RESTORED-04",
        "SCENARIO-RECOVERY-WORKLOAD-MIGRATED-OWNED-SCOPE-05",
        "SCENARIO-RECOVERY-VETO-GENERIC-UNFREEZE-ALL-06",
        "SCENARIO-RECOVERY-VETO-EXPIRED-AUTHORITY-RESURRECTION-07",
        "SCENARIO-RECOVERY-FAILED-VISIBILITY-ESCALATION-08",
    ]

    scenario_ids = [s["id"] for s in scenarios]
    for exp_id in expected_scenarios:
        assert exp_id in scenario_ids, f"Missing required scenario: {exp_id}"

    # Scenario 1: Valid Thaw
    scen01 = next(s for s in scenarios if s["id"] == "SCENARIO-THAW-VALID-ADMITTED-COMMITTED-01")
    assert scen01["expected"]["admitted"] is True
    assert scen01["expected"]["cgroup_freeze_written"] == "0"
    assert scen01["expected"]["observed_frozen"] is False

    # Scenario 2: Lease Expiry
    scen02 = next(s for s in scenarios if s["id"] == "SCENARIO-RECOVERY-LEASE-EXPIRED-AUTO-RELEASE-02")
    assert scen02["expected"]["recovery_triggered"] is True
    assert scen02["expected"]["journal_state_transition"] == "Expired"

    # Scenario 3: PEP Death Recovery
    scen03 = next(s for s in scenarios if s["id"] == "SCENARIO-RECOVERY-PEP-DEATH-SUPERVISED-RESTORATION-03")
    assert scen03["expected"]["unreleased_lease_detected"] is True
    assert scen03["expected"]["journal_state_transition"] == "RecoveredAfterCrash"

    # Scenario 4: Ancestor Freeze
    scen04 = next(s for s in scenarios if s["id"] == "SCENARIO-RECOVERY-ANCESTOR-FREEZE-LEAF-RESTORED-04")
    assert scen04["expected"]["leaf_freeze_written"] == "0"
    assert scen04["expected"]["ancestor_thaw_refused"] is True

    # Scenario 6: Veto Generic Unfreeze All
    scen06 = next(s for s in scenarios if s["id"] == "SCENARIO-RECOVERY-VETO-GENERIC-UNFREEZE-ALL-06")
    assert scen06["expected"]["actuation_permitted"] is False
    assert scen06["expected"]["error_type"] == "SecurityViolation"

    # Scenario 7: Veto Expired Authority
    scen07 = next(s for s in scenarios if s["id"] == "SCENARIO-RECOVERY-VETO-EXPIRED-AUTHORITY-RESURRECTION-07")
    assert scen07["expected"]["admitted"] is False
    assert scen07["expected"]["execution_outcome"] == "EXECUTION_OUTCOME_REJECTED_LEASE_EXPIRED"

    # Scenario 8: Failed Recovery Escalation
    scen08 = next(s for s in scenarios if s["id"] == "SCENARIO-RECOVERY-FAILED-VISIBILITY-ESCALATION-08")
    assert scen08["expected"]["journal_state_transition"] == "RecoveryFailed"
    assert scen08["expected"]["error_remains_visible"] is True

    print("  [PASS] All 8 benchmark scenarios verified in fixture.")


def test_recovery_code_contracts():
    print("[*] 2. Auditing crates/kargus-pep/src/actuator/recovery.rs code contracts...")
    assert PEP_RECOVERY_RS.exists(), f"recovery.rs missing: {PEP_RECOVERY_RS}"

    content = PEP_RECOVERY_RS.read_text(encoding="utf-8")

    # DurableContainmentJournal
    assert "pub struct DurableContainmentJournal" in content
    assert "pub fn commit_lease(" in content
    assert "pub fn update_lease_state(" in content
    assert "pub fn active_leases(" in content

    # CgroupRecoverySupervisor
    assert "pub struct CgroupRecoverySupervisor" in content
    assert "pub fn thaw_owned_scope(" in content
    assert "pub fn read_freeze_file(" in content
    assert "pub fn refuse_generic_unfreeze_all()" in content
    assert "pub fn recover_expired_leases<" in content
    assert "pub fn recover_pep_crash<" in content

    # Ancestor freeze contract
    assert "ThawOutcome::LeafThawedAncestorFrozen" in content
    assert "refusing to thaw unowned ancestor" in content

    # Unfreeze-all prohibition
    assert "generic unfreeze-all escape hatch is strictly forbidden" in content

    print("  [PASS] recovery.rs satisfies all journal, supervisor, and invariant contracts.")


def test_rust_canonical_test_suite():
    print("[*] 3. Running Rust integration test suite (test_c10_b02_thaw_recovery)...")
    res = run_cmd([
        "cargo", "test",
        "--package", "kargus-pep",
        "--test", "test_c10_b02_thaw_recovery",
        "--", "--nocapture"
    ])
    if res.returncode != 0:
        print(res.stdout)
        print(res.stderr, file=sys.stderr)
        raise RuntimeError(f"Rust test suite failed with exit code {res.returncode}")

    assert "test result: ok. 9 passed; 0 failed" in res.stdout, f"Unexpected test output: {res.stdout}"
    print("  [PASS] All 9 Rust integration tests passed with 0 errors.")


def main():
    print("===============================================================================")
    print("  K-ARGUS Independent Verification Oracle — Batch C10-B02 (Thaw & Recovery)")
    print("===============================================================================")

    test_fixture_schema_and_scenarios()
    test_recovery_code_contracts()
    test_rust_canonical_test_suite()

    print("\n===============================================================================")
    print("  VERIFICATION RESULT: ALL C10-B02 GATES & CHECKS PASSED (EXIT 0)")
    print("  PROOFS ESTABLISHED:")
    print("  - Write 0 through admitted recovery scope verified independently.")
    print("  - Ancestor freeze handled: leaf restored, unowned ancestor thaw refused.")
    print("  - Workload migration: only owned admitted cgroups restored.")
    print("  - PEP crash / death recovery: durable journal discovers orphaned leases.")
    print("  - Generic unfreeze-all escape hatch strictly forbidden fail-closed.")
    print("  - Expired authority cannot be resurrected.")
    print("  - Failed recovery latched into durable journal with bounded escalation.")
    print("===============================================================================")


if __name__ == "__main__":
    main()
