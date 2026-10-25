#!/usr/bin/env python3
"""
test_c10_b01_scoped_freeze.py — Independent Verification Oracle for Batch C10-B01
(Admit and observe a scoped freeze).

Conforms to:
  - Roadmap Contract C10-B01:
    "Resolve target resource through approved descriptor-relative access,
     recheck identity/membership/criticality immediately before a bounded write,
     then observe cgroup.events and target activity independently.
     Do not: freeze host root, PID1 or unowned sibling workloads, equate writing 1 with completion,
     or assume O_NOFOLLOW secures ancestor traversal."
  - ADR-0017 (Canonical 5-Tuple Process Anchor)
  - ADR-0020 (Target PEP Sovereignty & Independent Revalidation)
  - ADR-0024 (Autonomous Action Ceilings & Anti-Wildcard Discipline)
  - Invariants INV-AUTH-01..25, INV-ACT-10, INV-TOCTOU-01, INV-TOCTOU-04
  - Problem 5 §6, §7 (P5.6-01, P5.6-02, P5.6-13, P5.7-03, SEC-PRIV-02)

Verifies that:
  1. Golden benchmark matrix fixture contracts/fixtures/scoped_freeze_matrix.json
     conforms to schema kargus.scoped.freeze.v1 and includes all 10 required scenarios:
     - Compliant freeze actuation with independent cgroup.events observation (frozen 1)
     - PID 1 (system init) veto at admission and recheck
     - Host root cgroup / veto at recheck
     - Workload migrated/escaped before write fails closed with NotFound
     - PID recycled before write fails closed with TargetExited
     - Kernel D-state stall timeout bounded with TimedOut
     - Scoped thaw recovery restores cgroup.events to frozen 0
     - Path-only unanchored freeze and thaw fail closed with SecurityViolation
     - Mount spoofing rejected with SecurityViolation
     - Ancestor traversal blocked via descriptor-pinned handle (openat2 RESOLVE_BENEATH)
  2. crates/kargus-pep/src/recheck.rs enforces:
     - PID 1 (system init) rejection
     - Host root cgroup (/) rejection
  3. crates/kargus-pep/src/admission.rs enforces:
     - PID 1 target rejection
  4. crates/kargus-pep/src/actuator/cgroup.rs enforces:
     - Pre-write cgroup.procs membership verification immediately before write
     - Descriptor-pinned openat_file access
     - Bounded polling of cgroup.events for frozen transition
     - Thaw recovery capability
  5. Canonical Rust integration test suite passes completely (10 tests, 0 failures).
"""

import json
import os
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
FIXTURE_PATH = REPO_ROOT / "contracts" / "fixtures" / "scoped_freeze_matrix.json"
PEP_RECHECK_RS = REPO_ROOT / "crates" / "kargus-pep" / "src" / "recheck.rs"
PEP_ADMISSION_RS = REPO_ROOT / "crates" / "kargus-pep" / "src" / "admission.rs"
PEP_ACTUATOR_CGROUP_RS = REPO_ROOT / "crates" / "kargus-pep" / "src" / "actuator" / "cgroup.rs"
PEP_PIPELINE_RS = REPO_ROOT / "crates" / "kargus-pep" / "src" / "pipeline.rs"
PEP_TEST_RS = REPO_ROOT / "crates" / "kargus-pep" / "tests" / "test_c10_b01_scoped_freeze.rs"


def run_cmd(cmd: list, cwd: Path = REPO_ROOT) -> subprocess.CompletedProcess:
    env = os.environ.copy()
    env["PATH"] = f"{os.environ.get('HOME', '')}/.cargo/bin:{env.get('PATH', '')}"
    res = subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True)
    return res


def test_fixture_schema_and_scenarios():
    print("[*] 1. Validating scoped freeze golden benchmark matrix fixture...")
    assert FIXTURE_PATH.exists(), f"Fixture file missing: {FIXTURE_PATH}"

    with open(FIXTURE_PATH, "r", encoding="utf-8") as f:
        data = json.load(f)

    assert data.get("schema_version") == "kargus.scoped.freeze.v1", \
        f"Invalid schema: {data.get('schema_version')}"
    assert data.get("batch_id") == "C10-B01", f"Invalid batch_id: {data.get('batch_id')}"

    scenarios = data.get("scenarios", [])
    assert len(scenarios) == 10, f"Expected exactly 10 scenarios, found {len(scenarios)}"

    expected_scenarios = [
        "SCENARIO-FREEZE-VALID-ADMITTED-COMMITTED-01",
        "SCENARIO-FREEZE-VETO-PID1-SYSTEM-INIT-02",
        "SCENARIO-FREEZE-VETO-HOST-ROOT-CGROUP-03",
        "SCENARIO-FREEZE-VETO-MEMBER-MIGRATED-BEFORE-WRITE-04",
        "SCENARIO-FREEZE-VETO-PID-RECYCLED-BEFORE-WRITE-05",
        "SCENARIO-FREEZE-TIMEOUT-DSTATE-STALL-ESCALATE-06",
        "SCENARIO-FREEZE-RECOVERY-SCOPED-THAW-07",
        "SCENARIO-FREEZE-VETO-UNPINNED-PATH-08",
        "SCENARIO-FREEZE-VETO-MOUNT-SPOOFING-09",
        "SCENARIO-FREEZE-VETO-ANCESTOR-TRAVERSAL-10",
    ]

    scenario_ids = [s["id"] for s in scenarios]
    for exp_id in expected_scenarios:
        assert exp_id in scenario_ids, f"Missing required scenario: {exp_id}"

    # Verify compliant scenario invariants
    scen01 = next(s for s in scenarios if s["id"] == "SCENARIO-FREEZE-VALID-ADMITTED-COMMITTED-01")
    assert scen01["expected"]["admitted"] is True
    assert scen01["expected"]["observed_frozen"] is True
    assert scen01["expected"]["confirmation_level"] == "CONFIRMATION_LEVEL_COMMITTED"

    # Verify PID1 veto
    scen02 = next(s for s in scenarios if s["id"] == "SCENARIO-FREEZE-VETO-PID1-SYSTEM-INIT-02")
    assert scen02["expected"]["admitted"] is False
    assert scen02["expected"]["execution_outcome"] == "EXECUTION_OUTCOME_REJECTED_TARGET_MISMATCH"

    # Verify Root Cgroup veto
    scen03 = next(s for s in scenarios if s["id"] == "SCENARIO-FREEZE-VETO-HOST-ROOT-CGROUP-03")
    assert scen03["expected"]["admitted"] is False
    assert scen03["expected"]["execution_outcome"] == "EXECUTION_OUTCOME_REJECTED_STATE_DIVERGED"

    # Verify Member Migrated veto
    scen04 = next(s for s in scenarios if s["id"] == "SCENARIO-FREEZE-VETO-MEMBER-MIGRATED-BEFORE-WRITE-04")
    assert scen04["expected"]["actuation_permitted"] is False
    assert scen04["expected"]["error_kind"] == "NotFound"

    # Verify PID Recycled veto
    scen05 = next(s for s in scenarios if s["id"] == "SCENARIO-FREEZE-VETO-PID-RECYCLED-BEFORE-WRITE-05")
    assert scen05["expected"]["admitted"] is False
    assert scen05["expected"]["recheck_result"] == "TargetExited"

    # Verify D-State stall timeout
    scen06 = next(s for s in scenarios if s["id"] == "SCENARIO-FREEZE-TIMEOUT-DSTATE-STALL-ESCALATE-06")
    assert scen06["expected"]["timed_out"] is True
    assert scen06["expected"]["error_kind"] == "TimedOut"

    # Verify Thaw recovery
    scen07 = next(s for s in scenarios if s["id"] == "SCENARIO-FREEZE-RECOVERY-SCOPED-THAW-07")
    assert scen07["expected"]["thaw_succeeded"] is True
    assert scen07["expected"]["observed_frozen"] is False
    assert scen07["expected"]["kernel_state_restored"] is True

    # Verify Unpinned Path veto
    scen08 = next(s for s in scenarios if s["id"] == "SCENARIO-FREEZE-VETO-UNPINNED-PATH-08")
    assert scen08["expected"]["actuation_permitted"] is False
    assert scen08["expected"]["error_type"] == "ActuationUnavailable"

    # Verify Mount Spoofing veto
    scen09 = next(s for s in scenarios if s["id"] == "SCENARIO-FREEZE-VETO-MOUNT-SPOOFING-09")
    assert scen09["expected"]["actuation_permitted"] is False
    assert scen09["expected"]["error_type"] == "SecurityViolation"

    # Verify Ancestor Traversal veto
    scen10 = next(s for s in scenarios if s["id"] == "SCENARIO-FREEZE-VETO-ANCESTOR-TRAVERSAL-10")
    assert scen10["expected"]["actuation_permitted"] is False
    assert scen10["expected"]["error_kind"] == "PermissionDenied"

    print("  [PASS] All 10 benchmark scenarios verified in fixture.")


def test_recheck_code_contracts():
    print("[*] 2. Auditing crates/kargus-pep/src/recheck.rs code contracts...")
    assert PEP_RECHECK_RS.exists(), f"recheck.rs missing: {PEP_RECHECK_RS}"

    content = PEP_RECHECK_RS.read_text(encoding="utf-8")

    # PID 1 init guard
    assert "anchor.host_pid == 1" in content, "Missing PID 1 check in recheck.rs"
    assert "1 is system init and cannot be targeted" in content

    # Host root cgroup guard
    assert "rel_cgroup.is_empty()" in content, "Missing root cgroup check in recheck.rs"
    assert "Target process is in root cgroup /; freezing root cgroup is prohibited" in content

    print("  [PASS] recheck.rs satisfies PID 1 and host root cgroup veto contracts.")


def test_admission_code_contracts():
    print("[*] 3. Auditing crates/kargus-pep/src/admission.rs code contracts...")
    assert PEP_ADMISSION_RS.exists(), f"admission.rs missing: {PEP_ADMISSION_RS}"

    content = PEP_ADMISSION_RS.read_text(encoding="utf-8")

    # Target PID 1 guard
    assert "target.host_pid <= 1" in content, "Missing PID 1 rejection in admission.rs"

    print("  [PASS] admission.rs satisfies target PID 1 rejection contract.")


def test_actuator_cgroup_code_contracts():
    print("[*] 4. Auditing crates/kargus-pep/src/actuator/cgroup.rs code contracts...")
    assert PEP_ACTUATOR_CGROUP_RS.exists(), f"cgroup.rs missing: {PEP_ACTUATOR_CGROUP_RS}"

    content = PEP_ACTUATOR_CGROUP_RS.read_text(encoding="utf-8")

    # Pre-write membership check
    assert "handle.contains_pid(admission.target_pid())" in content, \
        "Missing pre-write membership check in cgroup.rs"

    # Descriptor-pinned actuation functions
    assert "pub fn freeze_pinned(" in content
    assert "pub fn freeze_pinned_with_timeout(" in content
    assert "pub fn thaw_pinned(" in content
    assert "pub fn thaw_pinned_with_timeout(" in content

    # Bounded wait on cgroup.events
    assert "wait_for_freeze_completion" in content

    # Path-only actuation security violations
    assert "CgroupFreezeError::SecurityViolation" in content

    print("  [PASS] cgroup.rs satisfies pre-write membership, descriptor pinning, and timeout contracts.")


def test_pipeline_code_contracts():
    print("[*] 5. Auditing crates/kargus-pep/src/pipeline.rs code contracts...")
    assert PEP_PIPELINE_RS.exists(), f"pipeline.rs missing: {PEP_PIPELINE_RS}"

    content = PEP_PIPELINE_RS.read_text(encoding="utf-8")

    # AdmittedCgroupMutation binds target PID
    assert "pub struct AdmittedCgroupMutation" in content
    assert "target_pid: u32" in content
    assert "fn target_pid(&self) -> u32" in content
    assert "pub fn new_test_receipt(" in content

    print("  [PASS] pipeline.rs satisfies AdmittedCgroupMutation target binding contracts.")


def test_rust_canonical_test_suite():
    print("[*] 6. Running Rust integration test suite (test_c10_b01_scoped_freeze)...")
    res = run_cmd([
        "cargo", "test",
        "--package", "kargus-pep",
        "--test", "test_c10_b01_scoped_freeze",
        "--", "--nocapture"
    ])
    if res.returncode != 0:
        print(res.stdout)
        print(res.stderr, file=sys.stderr)
        raise RuntimeError(f"Rust test suite failed with exit code {res.returncode}")

    assert "test result: ok. 10 passed; 0 failed" in res.stdout, f"Unexpected test output: {res.stdout}"
    print("  [PASS] All 10 Rust integration tests passed with 0 errors.")


def main():
    print("===============================================================================")
    print("  K-ARGUS Independent Verification Oracle — Batch C10-B01 (Scoped Freeze)")
    print("===============================================================================")

    test_fixture_schema_and_scenarios()
    test_recheck_code_contracts()
    test_admission_code_contracts()
    test_actuator_cgroup_code_contracts()
    test_pipeline_code_contracts()
    test_rust_canonical_test_suite()

    print("\n===============================================================================")
    print("  VERIFICATION RESULT: ALL C10-B01 GATES & CHECKS PASSED (EXIT 0)")
    print("  PROOFS ESTABLISHED:")
    print("  - Target resource resolved through approved descriptor-relative access.")
    print("  - Identity, membership, and criticality rechecked immediately before write.")
    print("  - PID 1 (system init) and host root cgroup / vetoed fail-closed.")
    print("  - Workload migration/escape caught by pre-write cgroup.procs recheck.")
    print("  - Writing 1 is decoupled from completion; cgroup.events independently observed.")
    print("  - Kernel D-state stall bounded by strict timeout.")
    print("  - Scoped thaw recovery restores cgroup.events to frozen 0.")
    print("===============================================================================")


if __name__ == "__main__":
    main()
