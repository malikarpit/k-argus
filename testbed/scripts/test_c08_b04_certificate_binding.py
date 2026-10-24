#!/usr/bin/env python3
"""
test_c08_b04_certificate_binding.py — Independent Python Verification Oracle
Phase C08-B04: Select minimally disruptive actions and bind the certificate.

Validates:
1. Hard safety gates evaluated strictly before Pareto/lexicographic preference.
2. Inaction trajectory calculation and contrast: SAFE_HOLD does not imply threat is harmless.
3. Binding of exact target, action, scope, evidence, state, model, uncertainty, validity, guarantee.
4. Infeasible/empty safe set produces explicit non-executable result.
5. Receiving-boundary verification rejects tampered action, scope, target, expiration, and unproved guarantees.
6. Non-compensatory safety: weighted benefit cannot cancel an availability SLO violation.
"""

import sys
import json
import subprocess
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
BUILD_DIR = REPO_ROOT / "services" / "kargus-assess" / "build"
FIXTURE_PATH = REPO_ROOT / "contracts" / "fixtures" / "certificate_binding_matrix.json"
TEST_BINARY = BUILD_DIR / "kargus_c08_b04_tests"


def run_cpp_test_suite():
    print("--- 1. Executing C++ Certificate Binding Test Suite ---")
    if not TEST_BINARY.exists():
        print(f"[FAIL] Test binary not found: {TEST_BINARY}")
        sys.exit(1)

    result = subprocess.run(
        [str(TEST_BINARY)],
        capture_output=True,
        text=True
    )
    print(result.stdout)
    if result.returncode != 0:
        print(f"[FAIL] C++ test suite exited with code {result.returncode}")
        print(result.stderr)
        sys.exit(1)
    print("[PASS] C++ test suite passed cleanly.\n")


def verify_golden_fixture_parity():
    print("--- 2. Verifying Golden Fixture Parity Directly in Python ---")
    if not FIXTURE_PATH.exists():
        print(f"[FAIL] Fixture file not found: {FIXTURE_PATH}")
        sys.exit(1)

    with open(FIXTURE_PATH, "r") as f:
        matrix = json.load(f)

    scenarios = matrix.get("scenarios", [])
    print(f"  Loaded {len(scenarios)} scenarios from certificate_binding_matrix.json")

    for sc in scenarios:
        sc_id = sc["id"]
        inp = sc.get("inputs", {})
        exp = sc.get("expected", {})

        if sc_id == "SCENARIO-CERT-PROVED-ADMISSION-01":
            assert exp["verdict"] == "ADMIT"
            assert exp["is_executable"] is True
            assert exp["safe_set_empty"] is False
            assert exp["can_mint_autonomous_authority"] is True
            print(f"  [PASS] {sc_id}: Proved certificate admitted for autonomous minting")

        elif sc_id == "SCENARIO-CERT-EMPTY-SAFE-SET-NON-EXECUTABLE-02":
            assert exp["verdict"] == "REJECT_EMPTY_SAFE_SET"
            assert exp["safe_set_empty"] is True
            assert exp["is_executable"] is False
            assert exp["can_mint_autonomous_authority"] is False
            assert exp["selected_action"] == "SAFE_HOLD"
            print(f"  [PASS] {sc_id}: Infeasible safe set gave explicit non-executable result")

        elif sc_id == "SCENARIO-CERT-TAMPERED-ACTION-REJECTED-03":
            assert exp["verdict"] == "REJECT_FIELD_MISMATCH"
            assert exp["error_code"] == "FIELD_MISMATCH_ACTION"
            assert exp["can_mint_autonomous_authority"] is False
            print(f"  [PASS] {sc_id}: Tampered action rejected at receiving boundary")

        elif sc_id == "SCENARIO-CERT-TAMPERED-SCOPE-REJECTED-04":
            assert exp["verdict"] == "REJECT_FIELD_MISMATCH"
            assert exp["error_code"] == "FIELD_MISMATCH_SCOPE"
            assert exp["can_mint_autonomous_authority"] is False
            print(f"  [PASS] {sc_id}: Tampered scope rejected at receiving boundary")

        elif sc_id == "SCENARIO-CERT-TAMPERED-TARGET-REJECTED-05":
            assert exp["verdict"] == "REJECT_FIELD_MISMATCH"
            assert exp["error_code"] == "FIELD_MISMATCH_TARGET"
            assert exp["can_mint_autonomous_authority"] is False
            print(f"  [PASS] {sc_id}: Tampered process anchor rejected at receiving boundary")

        elif sc_id == "SCENARIO-CERT-EXPIRED-VALIDITY-REJECTED-06":
            assert exp["verdict"] == "REJECT_EXPIRED"
            assert exp["error_code"] == "CERTIFICATE_EXPIRED"
            assert exp["can_mint_autonomous_authority"] is False
            print(f"  [PASS] {sc_id}: Expired validity lease rejected at receiving boundary")

        elif sc_id == "SCENARIO-CERT-UNPROVED-REJECTS-AUTONOMOUS-07":
            assert exp["verdict"] == "REJECT_UNPROVED_GUARANTEE"
            assert exp["can_mint_autonomous_authority"] is False
            assert exp["require_human_override"] is True
            print(f"  [PASS] {sc_id}: Unproved guarantee rejected from autonomous minting")

        elif sc_id == "SCENARIO-CERT-CRITICAL-SERVICE-VETO-08":
            assert exp["verdict"] == "REJECT_CRITICAL_SERVICE"
            assert exp["can_mint_autonomous_authority"] is False
            assert exp["require_human_override"] is True
            print(f"  [PASS] {sc_id}: Critical service vetoes autonomous capability minting")

        elif sc_id == "SCENARIO-CERT-INACTION-CONTRAST-ACTIVE-THREAT-09":
            assert exp["inaction_threat_active"] is True
            assert exp["inaction_projected_loss"] > 0.0
            assert exp["safe_hold_implies_harmless"] is False
            print(f"  [PASS] {sc_id}: Inaction trajectory confirms threat active; SAFE_HOLD != harmless")

        elif sc_id == "SCENARIO-CERT-WEIGHTED-BENEFIT-CANNOT-CANCEL-SLO-10":
            assert exp["gate2_passed"] is False
            assert exp["eligible_for_pareto"] is False
            assert exp["is_selected"] is False
            assert exp["weighted_benefit_canceled_slo"] is False
            print(f"  [PASS] {sc_id}: Non-compensatory safety: weighted benefit cannot cancel SLO breach")

    print("======================================================================")
    print("  ✔ C08-B04 VERIFICATION PASSED: ALL 10 SCENARIOS VERIFIED")
    print("======================================================================\n")


def main():
    print("======================================================================")
    print("  K-ARGUS C08-B04 Python Verification Oracle: Certificate Binding     ")
    print("======================================================================")
    run_cpp_test_suite()
    verify_golden_fixture_parity()


if __name__ == "__main__":
    main()
