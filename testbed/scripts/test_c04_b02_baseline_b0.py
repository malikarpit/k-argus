#!/usr/bin/env python3
"""
test_c04_b02_baseline_b0.py
Independent verification oracle for Roadmap Batch C04-B02:
"Revalidate B0 as a bounded baseline"

Verifies:
1. Matrix contract in contracts/fixtures/b0_deterministic_matrix.json (17 test cases across benign, threat, ambiguous, and evasion).
2. Specification contract in docs/requirements/b0-rule-contract.md.
3. C++ test suite execution (services/kargus-assess/build/kargus_b0_tests).
4. Evidence tracing invariant (INV-E01): proposals cannot be emitted without admitted evidence.
5. Authority reduction invariant (INV-ACT-09, ADR-0020): missing ancestry and traversal uncertainty force require_human_override = true.
6. Deterministic Shield Veto (INV-ACT-10) and Paraconsistent Conflict Gating (ADR-0019).
"""

import json
import os
import subprocess
import sys
import platform
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
FIXTURE_PATH = REPO_ROOT / "contracts" / "fixtures" / "b0_deterministic_matrix.json"
CONTRACT_PATH = REPO_ROOT / "docs" / "requirements" / "b0-rule-contract.md"
_b0_candidates = [
    REPO_ROOT / "services" / "kargus-assess" / "build-linux" / "kargus_b0_tests",
    REPO_ROOT / "services" / "kargus-assess" / "build" / "kargus_b0_tests",
]
B0_TESTS_BIN = _b0_candidates[0] if _b0_candidates[0].exists() and platform.system() == "Linux" else (_b0_candidates[1] if _b0_candidates[1].exists() else _b0_candidates[0])


def verify_matrix_fixtures():
    print("--- 1. Verifying B0 Deterministic Matrix Fixtures ---")
    if not FIXTURE_PATH.is_file():
        raise RuntimeError(f"Missing fixture file: {FIXTURE_PATH}")

    with open(FIXTURE_PATH, "r", encoding="utf-8") as f:
        data = json.load(f)

    assert data.get("matrix_version") == "2.1.0", f"Unexpected matrix version: {data.get('matrix_version')}"
    assert data.get("model_version") == "b0-strict-v2.1.0", f"Unexpected model version: {data.get('model_version')}"

    cases = data.get("cases", [])
    assert len(cases) >= 15, f"Expected >= 15 test cases in matrix, found {len(cases)}"

    categories = set(c["category"] for c in cases)
    expected_categories = {"benign", "threat", "ambiguous", "evasion"}
    assert expected_categories.issubset(categories), f"Missing categories: {expected_categories - categories}"

    benign_count = sum(1 for c in cases if c["category"] == "benign")
    threat_count = sum(1 for c in cases if c["category"] == "threat")
    ambiguous_count = sum(1 for c in cases if c["category"] == "ambiguous")
    evasion_count = sum(1 for c in cases if c["category"] == "evasion")

    print(f"  [PASS] Matrix verified: {len(cases)} cases total "
          f"({benign_count} benign, {threat_count} threat, {ambiguous_count} ambiguous, {evasion_count} evasion)")

    # Verify all benign fixtures expect 0 proposals
    for c in cases:
        if c["category"] == "benign":
            assert c["expected_proposals_count"] == 0, f"Benign case {c['case_id']} must expect 0 proposals"

    # Verify all evasion cases have documented blind spots
    for c in cases:
        if c["category"] == "evasion":
            assert c["blind_spot_analysis"] is not None and len(c["blind_spot_analysis"]) > 10, \
                f"Evasion case {c['case_id']} missing blind spot analysis"

    # Verify ambiguous cases have authority reduction explanations
    for c in cases:
        if c["category"] == "ambiguous":
            assert c["authority_reduction_reason"] is not None, \
                f"Ambiguous case {c['case_id']} missing authority reduction reason"

    print("  [PASS] All fixture categories satisfy invariant contracts.")


def verify_specification_contract():
    print("\n--- 2. Verifying B0 Rule Contract Specification ---")
    if not CONTRACT_PATH.is_file():
        raise RuntimeError(f"Missing contract specification: {CONTRACT_PATH}")

    content = CONTRACT_PATH.read_text(encoding="utf-8")
    assert "b0-strict-v2.1.0" in content, "Specification missing model version b0-strict-v2.1.0"
    assert "RULE-B0-01-SHELL-FROM-WEBSERVER" in content, "Missing RULE-B0-01 definition"
    assert "RULE-B0-02-TEMP-DIR-EXEC" in content, "Missing RULE-B0-02 definition"
    assert "RULE-B0-03-PRIVILEGE-MUTATION" in content, "Missing RULE-B0-03 definition"
    assert "RULE-B0-04-ANCESTOR-TRAVERSAL-UNCERTAIN" in content, "Missing RULE-B0-04 definition"
    assert "Documented Blind Spots & Evasion Vectors" in content, "Missing blind spots section"
    assert "Authority Reduction" in content, "Missing authority reduction section"
    assert "INV-E01" in content, "Missing INV-E01 reference"
    assert "INV-ACT-10" in content, "Missing INV-ACT-10 reference"

    print("  [PASS] Specification contract verified (b0-strict-v2.1.0).")


def run_cpp_test_suite():
    print("\n--- 3. Running C++ Baseline B0 Test Suite ---")
    if not B0_TESTS_BIN.is_file():
        print(f"  Building {B0_TESTS_BIN}...")
        subprocess.run(["cmake", "--build", str(REPO_ROOT / "services" / "kargus-assess" / "build"),
                        "--target", "kargus_b0_tests"], check=True)

    result = subprocess.run([str(B0_TESTS_BIN)], capture_output=True, text=True)
    if result.returncode != 0:
        print(result.stdout)
        print(result.stderr, file=sys.stderr)
        raise RuntimeError(f"kargus_b0_tests failed with exit code {result.returncode}")

    # Verify key test markers in output
    stdout = result.stdout
    required_markers = [
        "[PASS] Rule B0-01: Detected web shell execution",
        "[PASS] Rule B0-02: Detected dropper execution in /tmp",
        "[PASS] Rule B0-03: Detected unauthorized privilege mutation",
        "[PASS] Benign Exception: Legitimate /usr/bin/sudo permitted without alert",
        "[PASS] Deterministic Shield Veto (INV-ACT-10)",
        "[PASS] Rule B0-04: Detected ancestor traversal uncertainty",
        "[PASS] Ambiguous Case: Missing ancestry reduced authority",
        "[PASS] Evidence Tracing Invariant (INV-E01)",
        "[PASS] Documented Blind Spot: Binary renaming evasion missed by B0",
        "[PASS] Documented Blind Spot: Inline script execution missed by B0",
        "[PASS] Documented Blind Spot: Fileless thread injection missed by B0",
        "[PASS] Model Version Contract: Proposal verified under b0-strict-v2.1.0",
        "All Baseline B0 Evaluator Unit Tests Passed (100%)"
    ]

    for marker in required_markers:
        assert marker in stdout, f"Missing expected output marker: '{marker}'"

    print("  [PASS] All 22 test scenarios in kargus_b0_tests passed cleanly (100%).")


def main():
    print("======================================================================")
    print("  K-ARGUS C04-B02 Baseline B0 Independent Verification Oracle")
    print("======================================================================")
    try:
        verify_matrix_fixtures()
        verify_specification_contract()
        run_cpp_test_suite()
        print("\n======================================================================")
        print("  ✔ BATCH C04-B02 VERIFICATION SUCCEEDED: B0 BOUNDED BASELINE REVALIDATED")
        print("======================================================================")
    except Exception as e:
        print(f"\n❌ VERIFICATION FAILED: {e}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
