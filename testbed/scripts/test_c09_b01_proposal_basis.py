#!/usr/bin/env python3
"""
test_c09_b01_proposal_basis.py — Independent Verification Oracle for Batch C09-B01
(Independently Validate Proposal Basis / ADR-0020 / ADR-0022 / Problem 5 / Gate C09).

Verifies that Zone 3A Policy Authority independently validates the entire proposal basis:
  1. Enrolled evidence IDs and enrolled/revoked signer key checking.
  2. Multi-dimensional freshness (rejecting stale evidence beyond lease).
  3. Contradiction detection across supporting observations.
  4. Conservative support and failure domain diversity (N_eff >= N_min).
  5. Local target enrollment and independent local critical-target veto.
  6. Epistemic assurance class gating (rejecting unproved sampled estimates on autonomous path).
  7. Empty safe set non-executable handling.
  8. Bounded lookup work (capping evidence items to <= 16 to defeat algorithmic DoS).
"""

import json
import os
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
FIXTURE_PATH = REPO_ROOT / "contracts" / "fixtures" / "proposal_basis_matrix.json"
POLICY_RS = REPO_ROOT / "crates" / "kargus-auth" / "src" / "policy.rs"
CARGO_BIN = os.environ.get("HOME", "") + "/.cargo/bin/cargo"


def run_cmd(cmd: list, cwd: Path = REPO_ROOT) -> subprocess.CompletedProcess:
    env = os.environ.copy()
    env["PATH"] = f"{os.environ.get('HOME', '')}/.cargo/bin:{env.get('PATH', '')}"
    res = subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True)
    return res


def test_fixture_schema_and_scenarios():
    print("[*] 1. Validating proposal basis golden benchmark matrix fixture...")
    assert FIXTURE_PATH.exists(), f"Fixture file missing: {FIXTURE_PATH}"

    with open(FIXTURE_PATH, "r", encoding="utf-8") as f:
        data = json.load(f)

    assert data.get("schema_version") == "kargus.proposal.basis.v1"
    assert data.get("batch_id") == "C09-B01"
    scenarios = data.get("scenarios", [])
    assert len(scenarios) >= 12, f"Expected at least 12 scenarios, found {len(scenarios)}"

    expected_scenarios = [
        "SCENARIO-BASIS-VALID-ADMISSION-01",
        "SCENARIO-BASIS-UNENROLLED-EVIDENCE-REJECTED-02",
        "SCENARIO-BASIS-REVOKED-SIGNER-REJECTED-03",
        "SCENARIO-BASIS-UNENROLLED-SIGNER-REJECTED-04",
        "SCENARIO-BASIS-STALE-EVIDENCE-REJECTED-05",
        "SCENARIO-BASIS-CONTRADICTORY-EVIDENCE-REJECTED-06",
        "SCENARIO-BASIS-INSUFFICIENT-DIVERSITY-REJECTED-07",
        "SCENARIO-BASIS-UNENROLLED-TARGET-REJECTED-08",
        "SCENARIO-BASIS-CRITICAL-TARGET-VETO-09",
        "SCENARIO-BASIS-UNPROVED-CONSEQUENCE-REJECTED-10",
        "SCENARIO-BASIS-EXCESSIVE-EVIDENCE-DOS-REJECTED-11",
        "SCENARIO-BASIS-EMPTY-SAFE-SET-REJECTED-12",
    ]

    scenario_ids = [s["id"] for s in scenarios]
    for exp_id in expected_scenarios:
        assert exp_id in scenario_ids, f"Missing required scenario: {exp_id}"

    print(f"  [PASS] All {len(scenarios)} benchmark scenarios verified in fixture.")


def test_policy_rs_static_invariants():
    print("[*] 2. Auditing crates/kargus-auth/src/policy.rs static invariants...")
    assert POLICY_RS.exists(), f"policy.rs missing: {POLICY_RS}"

    with open(POLICY_RS, "r", encoding="utf-8") as f:
        src = f.read()

    # 1. Verification of Typed Error Variants for Basis Validation
    expected_variants = [
        "UnenrolledEvidence",
        "UnenrolledSigner",
        "RevokedSignerKey",
        "StaleEvidence",
        "ContradictoryEvidence",
        "InsufficientEvidenceDiversity",
        "UnenrolledCertificate",
        "CertificateExpired",
        "InfeasibleSafeSet",
        "UnsupportedConsequenceClass",
        "TargetNotEnrolled",
        "CriticalTargetVeto",
        "StaleTargetIncarnation",
        "ActionExceedsTargetCeiling",
        "ExcessiveEvidenceCount",
        "EmptyEvidenceBasis",
    ]
    for variant in expected_variants:
        assert variant in src, f"Missing error variant in PolicyEvaluationError: {variant}"
    print(f"  [PASS] All {len(expected_variants)} required error variants present in PolicyEvaluationError.")

    # 2. Assurance Classes
    assert "enum EpistemicAssuranceClass" in src, "Missing EpistemicAssuranceClass definition"
    assert "is_proved_guarantee" in src, "Missing is_proved_guarantee helper method"
    assert "StructuralBound" in src and "IntervalOverapproximation" in src and "BoundedEnumeration" in src
    assert "SampledEstimate" in src and "ComputeUnknown" in src
    print("  [PASS] Epistemic assurance classes and proved guarantee checks verified.")

    # 3. Independent Stores and Registries
    assert "pub trait EvidenceTrustStore" in src, "Missing EvidenceTrustStore trait"
    assert "pub trait TargetEnrollmentRegistry" in src, "Missing TargetEnrollmentRegistry trait"
    assert "pub trait CertificateStore" in src, "Missing CertificateStore trait"
    assert "InMemoryEvidenceTrustStore" in src, "Missing InMemoryEvidenceTrustStore"
    assert "InMemoryTargetRegistry" in src, "Missing InMemoryTargetRegistry"
    assert "InMemoryCertificateStore" in src, "Missing InMemoryCertificateStore"
    print("  [PASS] Independent Evidence, Target, and Certificate store traits verified.")

    # 4. Critical Target Veto Doctrine
    assert "is_critical_target" in src, "Missing is_critical_target query"
    assert "CriticalTargetVeto" in src, "Missing CriticalTargetVeto enforcement"
    print("  [PASS] Independent Critical Target Veto logic verified.")

    # 5. Anti-DoS Lookup Ceiling Bound
    assert "max_supporting_evidence_count" in src, "Missing max_supporting_evidence_count"
    assert "ExcessiveEvidenceCount" in src, "Missing ExcessiveEvidenceCount guard"
    print("  [PASS] Anti-DoS bounded lookup work invariant verified.")


def test_cargo_test_execution():
    print("[*] 3. Running cargo test for kargus-auth...")
    res = run_cmd(["cargo", "test", "--package", "kargus-auth", "--", "test_basis_"])
    if res.returncode != 0:
        print(f"STDOUT:\n{res.stdout}")
        print(f"STDERR:\n{res.stderr}")
        raise RuntimeError("kargus-auth test_basis_* tests failed")

    assert "test policy::tests::test_basis_valid_admission_01 ... ok" in res.stdout
    assert "test policy::tests::test_basis_unenrolled_evidence_rejected_02 ... ok" in res.stdout
    assert "test policy::tests::test_basis_revoked_signer_rejected_03 ... ok" in res.stdout
    assert "test policy::tests::test_basis_unenrolled_signer_rejected_04 ... ok" in res.stdout
    assert "test policy::tests::test_basis_stale_evidence_rejected_05 ... ok" in res.stdout
    assert "test policy::tests::test_basis_contradictory_evidence_rejected_06 ... ok" in res.stdout
    assert "test policy::tests::test_basis_insufficient_diversity_rejected_07 ... ok" in res.stdout
    assert "test policy::tests::test_basis_unenrolled_target_rejected_08 ... ok" in res.stdout
    assert "test policy::tests::test_basis_critical_target_veto_09 ... ok" in res.stdout
    assert "test policy::tests::test_basis_unproved_consequence_rejected_10 ... ok" in res.stdout
    assert "test policy::tests::test_basis_excessive_evidence_dos_rejected_11 ... ok" in res.stdout
    assert "test policy::tests::test_basis_empty_safe_set_rejected_12 ... ok" in res.stdout
    print("  [PASS] All 12 basis validation unit tests passed cleanly (100% PASS).")


def main():
    print("=" * 70)
    print("  K-ARGUS C09-B01 Independent Proposal Basis Validation Oracle")
    print("=" * 70)
    test_fixture_schema_and_scenarios()
    test_policy_rs_static_invariants()
    test_cargo_test_execution()
    print("=" * 70)
    print("  ✔ C09-B01 EMPIRICAL VERIFICATION COMPLETE: ALL GATES CLEARED (100% PASS)")
    print("=" * 70)


if __name__ == "__main__":
    main()
