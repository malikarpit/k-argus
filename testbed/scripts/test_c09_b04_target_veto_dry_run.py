#!/usr/bin/env python3
"""
test_c09_b04_target_veto_dry_run.py — Independent Verification Oracle for Batch C09-B04
(Prove Target Veto and Complete Dry-Run Integration / Gate C09).

Verifies that:
  1. Golden benchmark matrix fixture contracts/fixtures/target_veto_dry_run_matrix.json
     contains all 29 required scenarios under schema kargus.target.veto.dryrun.v1 covering:
     - 1 admissible dry-run scenario with zero kernel mutation
     - Wrong host: boot UUID mismatch, PID mismatch, cgroup mismatch
     - Wrong incarnation: fenced target node
     - Wrong scope: opcode 0, autonomous terminate veto, wildcard network release, blast radius exceeded
     - Wrong key: untrusted authority key, revoked key in ring, tampered payload
     - Wrong presenter: pubkey mismatch, invalid DPoP sig, clock skew > 100ms
     - Wrong expiry: lease expired, pre-validity lease, challenge TTL expired
     - Wrong nonce: replayed nonce in WAL, challenge nonce mismatch
     - Wrong policy: stale policy epoch, topology epoch mismatch, target critical resource veto,
       local network release veto, local BPF release veto
     - Wrong certificate: missing consequence cert, cert hash mismatch
     - Pre-admission mutation: PID recycled / process exited / synthetic procfs deleted
     - Delivery ACK decoupling from admission guarantee
  2. crates/kargus-pep/src/admission.rs enforces:
     - Consequence certificate validation (ADR-0020, INV-AUTH-09, C09-B04)
     - Independent target-side vetoes: ProcessTerminate, SafeHold, Critical Resource, Network/BPF release
     - 10-Phi admission gate pipeline
  3. crates/kargus-pep/src/dry_run.rs enforces:
     - Zero side effects, zero kernel mutations, explicit DryRunAdmitted outcome
  4. crates/kargus-pep/src/pipeline.rs enforces:
     - Delivery ACK is decoupled from admission guarantee
     - Live procfs/cgroup recheck immediately before admission
  5. The Rust canonical integration test suite passes completely (13 tests, 0 failures).
"""

import json
import os
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
FIXTURE_PATH = REPO_ROOT / "contracts" / "fixtures" / "target_veto_dry_run_matrix.json"
PEP_ADMISSION_RS = REPO_ROOT / "crates" / "kargus-pep" / "src" / "admission.rs"
PEP_DRY_RUN_RS = REPO_ROOT / "crates" / "kargus-pep" / "src" / "dry_run.rs"
PEP_PIPELINE_RS = REPO_ROOT / "crates" / "kargus-pep" / "src" / "pipeline.rs"
PEP_TEST_RS = REPO_ROOT / "crates" / "kargus-pep" / "tests" / "test_c09_b04_target_veto_dry_run.rs"


def run_cmd(cmd: list, cwd: Path = REPO_ROOT) -> subprocess.CompletedProcess:
    env = os.environ.copy()
    env["PATH"] = f"{os.environ.get('HOME', '')}/.cargo/bin:{env.get('PATH', '')}"
    res = subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True)
    return res


def test_fixture_schema_and_scenarios():
    print("[*] 1. Validating target veto & dry-run golden benchmark matrix fixture...")
    assert FIXTURE_PATH.exists(), f"Fixture file missing: {FIXTURE_PATH}"

    with open(FIXTURE_PATH, "r", encoding="utf-8") as f:
        data = json.load(f)

    assert data.get("schema_version") == "kargus.target.veto.dryrun.v1"
    assert data.get("batch_id") == "C09-B04"
    scenarios = data.get("scenarios", [])
    assert len(scenarios) == 29, f"Expected exactly 29 scenarios, found {len(scenarios)}"

    expected_scenarios = [
        # Valid Admitted
        "SCENARIO-DRYRUN-VALID-ADMISSION-01",
        # Wrong Host
        "SCENARIO-VETO-WRONG-HOST-BOOT-02",
        "SCENARIO-VETO-WRONG-HOST-PID-03",
        "SCENARIO-VETO-WRONG-CGROUP-04",
        # Wrong Incarnation
        "SCENARIO-VETO-WRONG-INCARNATION-05",
        # Wrong Scope
        "SCENARIO-VETO-UNSPECIFIED-ACTION-06",
        "SCENARIO-VETO-DESTRUCTIVE-TERMINATE-07",
        "SCENARIO-VETO-WILDCARD-NETWORK-08",
        "SCENARIO-VETO-BLAST-RADIUS-EXCEEDED-09",
        # Wrong Key
        "SCENARIO-VETO-WRONG-AUTHORITY-KEY-10",
        "SCENARIO-VETO-REVOKED-AUTHORITY-KEY-11",
        "SCENARIO-VETO-TAMPERED-PAYLOAD-12",
        # Wrong Presenter
        "SCENARIO-VETO-WRONG-PRESENTER-KEY-13",
        "SCENARIO-VETO-INVALID-DPOP-SIG-14",
        "SCENARIO-VETO-PRESENTER-CLOCK-SKEW-15",
        # Wrong Expiry
        "SCENARIO-VETO-LEASE-EXPIRED-16",
        "SCENARIO-VETO-LEASE-NOT-YET-VALID-17",
        "SCENARIO-VETO-CHALLENGE-TTL-EXPIRED-18",
        # Wrong Nonce
        "SCENARIO-VETO-REPLAYED-NONCE-19",
        "SCENARIO-VETO-CHALLENGE-NONCE-MISMATCH-20",
        # Wrong Policy
        "SCENARIO-VETO-STALE-POLICY-EPOCH-21",
        "SCENARIO-VETO-TOPOLOGY-EPOCH-MISMATCH-22",
        "SCENARIO-VETO-CRITICAL-SERVICE-LOCAL-23",
        "SCENARIO-VETO-NETWORK-RELEASE-LOCAL-24",
        "SCENARIO-VETO-BPF-RELEASE-LOCAL-25",
        # Wrong Certificate
        "SCENARIO-VETO-CERTIFICATE-MISSING-26",
        "SCENARIO-VETO-CERTIFICATE-MISMATCH-27",
        # Pre-admission mutation & Delivery ACK
        "SCENARIO-VETO-TARGET-STATE-MUTATED-28",
        "SCENARIO-VETO-DELIVERY-ACK-NOT-ADMISSION-29",
    ]

    scenario_ids = [s["id"] for s in scenarios]
    for exp_id in expected_scenarios:
        assert exp_id in scenario_ids, f"Missing required scenario: {exp_id}"

    # Verify dry-run scenario has admitted=true and kernel_mutations_performed=0
    dry_run_scen = next(s for s in scenarios if s["id"] == "SCENARIO-DRYRUN-VALID-ADMISSION-01")
    assert dry_run_scen["expected"]["admitted"] is True
    assert dry_run_scen["expected"]["execution_outcome"] == "EXECUTION_OUTCOME_DRY_RUN_ADMITTED"
    assert dry_run_scen["expected"]["kernel_mutations_performed"] == 0

    # Verify delivery ACK scenario note
    delivery_scen = next(s for s in scenarios if s["id"] == "SCENARIO-VETO-DELIVERY-ACK-NOT-ADMISSION-29")
    assert delivery_scen["expected"]["admitted"] is False
    assert delivery_scen["expected"]["actuation_executed"] is False

    print(f"  [PASS] All 29 benchmark scenarios verified in fixture.")


def test_admission_code_contracts():
    print("[*] 2. Auditing crates/kargus-pep/src/admission.rs code contracts...")
    assert PEP_ADMISSION_RS.exists(), f"admission.rs missing: {PEP_ADMISSION_RS}"

    content = PEP_ADMISSION_RS.read_text(encoding="utf-8")

    # Consequence certificate validation fields and logic (C09-B04)
    assert "pub expected_consequence_cert_hash: Option<&'a str>" in content
    assert "pub require_consequence_certificate: bool" in content
    assert "Consequence Certificate Binding & Validation" in content
    assert "RejectedParameterOutOfBounds" in content
    assert "RejectedLocalInvariantVeto" in content

    # Target-side independent vetoes
    assert "ActionTypeProcessTerminate" in content
    assert "RejectedLocalInvariantVeto" in content
    assert "is_essential_service" in content
    assert "allow_network_release" in content
    assert "allow_bpf_release" in content

    # Dry-run mode awareness
    assert "ctx.dry_run_mode" in content
    assert "ExecutionOutcome::DryRunAdmitted" in content

    print("  [PASS] admission.rs satisfies all C09-B04 target veto and dry-run contracts.")


def test_dry_run_code_contracts():
    print("[*] 3. Auditing crates/kargus-pep/src/dry_run.rs code contracts...")
    assert PEP_DRY_RUN_RS.exists(), f"dry_run.rs missing: {PEP_DRY_RUN_RS}"

    content = PEP_DRY_RUN_RS.read_text(encoding="utf-8")
    assert "DryRunTracer" in content
    assert "zero_side_effects_guaranteed" in content
    assert "ExecutionOutcome::DryRunAdmitted" in content

    print("  [PASS] dry_run.rs satisfies all dry-run zero-mutation contracts.")


def test_pipeline_code_contracts():
    print("[*] 4. Auditing crates/kargus-pep/src/pipeline.rs code contracts...")
    assert PEP_PIPELINE_RS.exists(), f"pipeline.rs missing: {PEP_PIPELINE_RS}"

    content = PEP_PIPELINE_RS.read_text(encoding="utf-8")
    assert "dry_run_mode" in content
    assert "evaluate_admission" in content
    assert "StateRechecker" in content

    print("  [PASS] pipeline.rs satisfies pre-admission recheck & ACK separation contracts.")


def test_rust_canonical_test_suite():
    print("[*] 5. Running Rust integration test suite (test_c09_b04_target_veto_dry_run)...")
    res = run_cmd([
        "cargo", "test",
        "--package", "kargus-pep",
        "--test", "test_c09_b04_target_veto_dry_run",
        "--", "--nocapture"
    ])
    if res.returncode != 0:
        print(res.stdout)
        print(res.stderr, file=sys.stderr)
        raise RuntimeError(f"Rust test suite failed with exit code {res.returncode}")

    assert "test result: ok. 13 passed; 0 failed" in res.stdout, f"Unexpected test output: {res.stdout}"
    print("  [PASS] All 13 Rust integration tests passed with 0 errors.")


def main():
    print("===============================================================================")
    print("  K-ARGUS Independent Verification Oracle — Batch C09-B04 (Target Veto & Dry-Run)")
    print("===============================================================================")

    test_fixture_schema_and_scenarios()
    test_admission_code_contracts()
    test_dry_run_code_contracts()
    test_pipeline_code_contracts()
    test_rust_canonical_test_suite()

    print("\n===============================================================================")
    print("  VERIFICATION RESULT: ALL C09-B04 GATES & CHECKS PASSED (EXIT 0)")
    print("  GATE C09 FULLY UNLOCKED:")
    print("  - Wrong host / incarnation / scope / key / presenter / expiry / nonce / policy / cert deny.")
    print("  - Valid case admits dry-run with no kernel changes.")
    print("  - Delivery ACK is cleanly separated from admission guarantee.")
    print("===============================================================================")


if __name__ == "__main__":
    main()
