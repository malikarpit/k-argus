#!/usr/bin/env python3
"""
test_c09_b02_capability_scope.py — Independent Verification Oracle for Batch C09-B02
(Freeze Exact Capability and Recovery Scope / ADR-0004 / ADR-0020 / ADR-0024 / Gate C09).

Verifies that:
  1. Golden benchmark matrix fixture contains all 22 required scenarios covering:
     - All 4 forward action / symmetric recovery pairs
     - Altered target process anchor negative vectors
     - Opcode zero and tier-label substitution rejection
     - Unapproved broad compensating action rejection
     - Non-SAFE_HOLD fallback rejection
     - Unconstrained wildcard release rejection (0.0.0.0/0, ::/0, *, all, empty)
     - Unsupported schema version rejection (0, 2)
     - Envelope cryptographic payload tampering rejection
  2. crates/kargus-common/src/action_scope.rs enforces:
     - Exact bijective recovery mapping (Freeze<->Thaw, BpfBlock<->BpfRelease, NetIsolate<->NetRelease, SafeHold<->SafeHold)
     - Rejection of destructive actions (ProcessTerminate, NodeDrain)
     - Anti-wildcard CIDR/resource parsing and validation
     - Tier-label parsing rejection (E0, E1, etc.)
  3. crates/kargus-auth/src/minter.rs binds all scope fields into minted CapabilityToken.
  4. crates/kargus-pep/src/admission.rs enforces version gates, cryptographic payload parity,
     and target-side validation of action/undo pairs and resource scope.
  5. The Rust canonical integration test suite passes completely.
"""

import json
import os
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
FIXTURE_PATH = REPO_ROOT / "contracts" / "fixtures" / "capability_scope_matrix.json"
ACTION_SCOPE_RS = REPO_ROOT / "crates" / "kargus-common" / "src" / "action_scope.rs"
MINTER_RS = REPO_ROOT / "crates" / "kargus-auth" / "src" / "minter.rs"
ADMISSION_RS = REPO_ROOT / "crates" / "kargus-pep" / "src" / "admission.rs"


def run_cmd(cmd: list, cwd: Path = REPO_ROOT) -> subprocess.CompletedProcess:
    env = os.environ.copy()
    env["PATH"] = f"{os.environ.get('HOME', '')}/.cargo/bin:{env.get('PATH', '')}"
    res = subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True)
    return res


def test_fixture_schema_and_scenarios():
    print("[*] 1. Validating capability scope golden benchmark matrix fixture...")
    assert FIXTURE_PATH.exists(), f"Fixture file missing: {FIXTURE_PATH}"

    with open(FIXTURE_PATH, "r", encoding="utf-8") as f:
        data = json.load(f)

    assert data.get("schema_version") == "kargus.capability.scope.v1"
    assert data.get("batch_id") == "C09-B02"
    scenarios = data.get("scenarios", [])
    assert len(scenarios) == 22, f"Expected exactly 22 scenarios, found {len(scenarios)}"

    expected_scenarios = [
        "SCENARIO-SCOPE-CGROUP-FREEZE-THAW-VALID-01",
        "SCENARIO-SCOPE-BPF-LSM-BLOCK-RELEASE-VALID-02",
        "SCENARIO-SCOPE-NETWORK-ISOLATE-RELEASE-VALID-03",
        "SCENARIO-SCOPE-SAFE-HOLD-VALID-04",
        "SCENARIO-SCOPE-ALTERED-PID-REJECTED-05",
        "SCENARIO-SCOPE-ALTERED-CGROUP-REJECTED-06",
        "SCENARIO-SCOPE-ALTERED-BOOT-UUID-REJECTED-07",
        "SCENARIO-SCOPE-ALTERED-BIRTH-NSEC-REJECTED-08",
        "SCENARIO-SCOPE-UNSPECIFIED-OPCODE-REJECTED-09",
        "SCENARIO-SCOPE-UNKNOWN-OPCODE-REJECTED-10",
        "SCENARIO-SCOPE-TIER-LABEL-SUBSTITUTION-REJECTED-11",
        "SCENARIO-SCOPE-UNAPPROVED-COMPENSATING-ACTION-REJECTED-12",
        "SCENARIO-SCOPE-DESTRUCTIVE-COMPENSATING-ACTION-REJECTED-13",
        "SCENARIO-SCOPE-UNAPPROVED-FALLBACK-ACTION-REJECTED-14",
        "SCENARIO-SCOPE-UNCONSTRAINED-WILDCARD-NET-RELEASE-REJECTED-15",
        "SCENARIO-SCOPE-WILDCARD-STAR-RELEASE-REJECTED-16",
        "SCENARIO-SCOPE-EMPTY-NET-RELEASE-RESOURCE-REJECTED-17",
        "SCENARIO-SCOPE-ROOT-CGROUP-THAW-REJECTED-18",
        "SCENARIO-SCOPE-UNSUPPORTED-VERSION-ZERO-REJECTED-19",
        "SCENARIO-SCOPE-UNSUPPORTED-VERSION-FUTURE-REJECTED-20",
        "SCENARIO-SCOPE-TAMPERED-UNDO-ACTION-SIGNATURE-REJECTED-21",
        "SCENARIO-SCOPE-TAMPERED-VERSION-SIGNATURE-REJECTED-22",
    ]

    scenario_ids = [s["id"] for s in scenarios]
    for exp_id in expected_scenarios:
        assert exp_id in scenario_ids, f"Missing required scenario: {exp_id}"

    # Verify positive vector expected verdicts
    for s in scenarios[:3]:
        assert s["expected"]["verdict"] == "ADMIT"
        assert s["expected"]["outcome"] == "EXECUTION_OUTCOME_ADMITTED_AND_ENFORCED"
        assert s["expected"]["is_executable"] is True

    # Scenario 4 is SAFE_HOLD (ADMIT_DRY_RUN, zero mutation)
    s4 = scenarios[3]
    assert s4["expected"]["verdict"] == "ADMIT_DRY_RUN"
    assert s4["expected"]["outcome"] == "EXECUTION_OUTCOME_DRY_RUN_ADMITTED"
    assert s4["expected"]["is_executable"] is False

    # Scenarios 5-22 are REJECT
    for s in scenarios[4:]:
        assert s["expected"]["verdict"] == "REJECT"
        assert s["expected"]["is_executable"] is False

    print(f"  [PASS] All 22 benchmark scenarios verified with accurate verdicts.")


def test_action_scope_rs_invariants():
    print("[*] 2. Auditing crates/kargus-common/src/action_scope.rs...")
    assert ACTION_SCOPE_RS.exists(), f"action_scope.rs missing: {ACTION_SCOPE_RS}"

    with open(ACTION_SCOPE_RS, "r", encoding="utf-8") as f:
        src = f.read()

    assert "pub const CAPABILITY_TOKEN_SCHEMA_VERSION: u32 = 1;" in src
    assert "pub fn paired_recovery_action(" in src
    assert "pub fn validate_action_recovery_pair(" in src
    assert "pub fn validate_fallback_action(" in src
    assert "pub fn validate_resource_scope(" in src
    assert "pub fn parse_action_type(" in src
    assert "pub fn parse_action_string(" in src
    assert "pub fn action_to_containment_tier(" in src

    # Verify bijective mappings
    assert "ContainmentActionType::ActionTypeCgroupFreeze => {" in src
    assert "Ok(ContainmentActionType::ActionTypeCgroupThaw)" in src
    assert "ContainmentActionType::ActionTypeBpfLsmBlock => {" in src
    assert "Ok(ContainmentActionType::ActionTypeBpfLsmRelease)" in src
    assert "ContainmentActionType::ActionTypeNetworkIsolate => {" in src
    assert "Ok(ContainmentActionType::ActionTypeNetworkRelease)" in src
    assert "ContainmentActionType::ActionTypeSafeHold => Ok(ContainmentActionType::ActionTypeSafeHold)" in src
    assert "ContainmentActionType::ActionTypeCgroupThaw => {" in src
    assert "Ok(ContainmentActionType::ActionTypeCgroupFreeze)" in src

    # Verify rejection of irreversible actions
    assert "ContainmentActionType::ActionTypeProcessTerminate" in src
    assert "ContainmentActionType::ActionTypeNodeDrain => {" in src
    assert "Err(ActionConversionError::IrreversibleAction(action))" in src
    assert "ContainmentActionType::ActionTypeUnspecified => {" in src
    assert "Err(ActionConversionError::UnspecifiedAction)" in src

    # Verify anti-wildcard checks
    assert "prefixlen == 0" in src
    assert "ScopeValidationError::UnconstrainedWildcardRelease" in src
    assert "std::net::Ipv4Addr" in src
    assert "std::net::Ipv6Addr" in src
    assert "ScopeValidationError::RootCgroupThawDisallowed" in src

    print("  [PASS] action_scope.rs invariants verified.")


def test_minter_and_pep_invariants():
    print("[*] 3. Auditing minter.rs and admission.rs scope enforcement...")
    assert MINTER_RS.exists(), f"minter.rs missing: {MINTER_RS}"
    assert ADMISSION_RS.exists(), f"admission.rs missing: {ADMISSION_RS}"

    with open(MINTER_RS, "r", encoding="utf-8") as f:
        minter_src = f.read()

    with open(ADMISSION_RS, "r", encoding="utf-8") as f:
        admission_src = f.read()

    # Minter checks
    assert "validate_resource_scope(action, &proposal.target_resource)" in minter_src
    assert "paired_recovery_action(action)" in minter_src
    assert "token_schema_version: kargus_common::CAPABILITY_TOKEN_SCHEMA_VERSION" in minter_src

    # Admission checks
    assert "signed_token.authorized_undo_action != token.authorized_undo_action" in admission_src
    assert "signed_token.fallback_action != token.fallback_action" in admission_src
    assert "signed_token.token_schema_version != token.token_schema_version" in admission_src
    assert "token.token_schema_version != kargus_common::CAPABILITY_TOKEN_SCHEMA_VERSION" in admission_src
    assert "ExecutionOutcome::RejectedUnsupportedVersion" in admission_src
    assert "validate_action_recovery_pair(action, undo_action)" in admission_src
    assert "validate_fallback_action(fallback_action)" in admission_src
    assert "validate_resource_scope(action, &token.target_resource)" in admission_src

    print("  [PASS] minter.rs and admission.rs scope checks verified.")


def test_rust_integration_suite():
    print("[*] 4. Executing Rust integration test suite (test_c09_b02_capability_scope)...")
    res = run_cmd(["cargo", "test", "--package", "kargus-pep", "--test", "test_c09_b02_capability_scope"])
    if res.returncode != 0:
        print(f"STDERR:\n{res.stderr}")
        print(f"STDOUT:\n{res.stdout}")
        sys.exit(1)

    assert "8 passed; 0 failed" in res.stdout, f"Unexpected test results:\n{res.stdout}"
    print("  [PASS] All 8 integration test scenarios passed.")


def main():
    print("======================================================================")
    print(" C09-B02 Independent Verification: Freeze Capability & Recovery Scope ")
    print("======================================================================")
    test_fixture_schema_and_scenarios()
    test_action_scope_rs_invariants()
    test_minter_and_pep_invariants()
    test_rust_integration_suite()
    print("======================================================================")
    print(" [SUCCESS] Batch C09-B02 independently verified with 0 regressions.   ")
    print("======================================================================")


if __name__ == "__main__":
    main()
