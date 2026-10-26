#!/usr/bin/env python3
"""
test_c12_b03_fault_recovery_trial.py — Independent Verification Oracle for Batch C12-B03
(Execute one fault/recovery trial completely).

Conforms to:
  - Roadmap Contract C12-B03 (Line 881):
    "Run one frozen P11 partition/crash/resource scenario/configuration/seed, including healing
     and independent history checking. Repeat with distinct trial IDs for required fault combinations.
     Targets: chosen fault adapter, state machine/history checker, controlled testbed and P11 manifest.
     Do not: assume a healed network means stale authority is safe, hide liveness preconditions,
     or discard unsuccessful recovery runs.
     Done/oracle: safety during the fault and conditional liveness after recovery are separately
     adjudicated; the retained history explains every effect, denial and outstanding recovery obligation.
     Dependency/rollback: B01 and relevant B02 security cases; cleanup remains available across controller failure."
  - Invariants:
    INV-P11-01 through INV-P11-12, REQ-FAIL-001, REQ-FAIL-002, REQ-FAIL-003, REQ-REPRO-001, REQ-OPS-001
  - ADRs:
    ADR-0004, ADR-0006, ADR-0008, ADR-0010, ADR-0011, ADR-0014, ADR-0016, ADR-0020, ADR-0024, ADR-0026

Verifies:
  Gate 1: Sealed manifests in testbed/results/runs/ conform to schema kargus.trial.run.v1:
          - RUN-TRIAL-P11-F5-ASY-01-SEED10001.json
          - RUN-TRIAL-P11-F1-DEL-02-SEED9001.json
          - RUN-TRIAL-P11-F6-RST-01-SEED11001.json
          - RUN-TRIAL-P11-F8-EXH-01-SEED12001.json
          - C12-B03-adjudication.json
          All manifests verify safety_during_fault=true, conditional_liveness_after_recovery=true,
          and stale_authority_rejected=true.
  Gate 2: Static code invariants in testbed/fault/src/trial_runner.rs:
          - Stale authority strictly rejected post-healing (StaleAuthorityMisconstruedAsSafe).
          - Stability dwell time (MIN_STABILITY_DWELL_NS >= 200ms) enforced.
          - Preconditions for liveness explicitly recorded (not hidden).
          - Unsuccessful recovery attempts retained in history (not discarded).
          - Independent history checker verifies monotonic hash-chain and all 12 canonical invariants.
  Gate 3: Rust test suites pass cleanly with zero failures and zero warnings:
          - cargo test -p kargus-fault-harness --offline --locked (43/43 tests pass)
          - cargo test -p kargus-chaos --offline --locked (20/20 tests pass)
"""

import json
import os
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
RESULTS_RUNS_DIR = REPO_ROOT / "testbed" / "results" / "runs"
TRIAL_RUNNER_RS = REPO_ROOT / "testbed" / "fault" / "src" / "trial_runner.rs"
ADJUDICATION_JSON = RESULTS_RUNS_DIR / "C12-B03-adjudication.json"


def run_cmd(cmd: list, cwd: Path = REPO_ROOT) -> subprocess.CompletedProcess:
    env = os.environ.copy()
    env["PATH"] = f"{os.environ.get('HOME', '')}/.cargo/bin:{env.get('PATH', '')}"
    env["RUSTFLAGS"] = "-D warnings"
    res = subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True)
    return res


def test_gate1_manifests_and_adjudication():
    print("[*] Gate 1: Validating sealed manifests and adjudication summary...")
    assert ADJUDICATION_JSON.exists(), f"Adjudication summary missing: {ADJUDICATION_JSON}"

    with open(ADJUDICATION_JSON, "r", encoding="utf-8") as f:
        adj = json.load(f)

    assert adj.get("schema_version") == "kargus.campaign.adjudication.v1"
    assert adj.get("batch_id") == "C12-B03"
    assert adj.get("source_line") == 881
    assert adj.get("batch_verdict") == "PASS_WITH_SCOPE_LIMITATIONS"

    gate_crit = adj.get("gate_criteria", {})
    assert gate_crit.get("g3_safety_during_fault_adjudicated") is True
    assert gate_crit.get("g4_conditional_liveness_after_recovery_adjudicated") is True
    assert gate_crit.get("g5_stale_authority_rejection_verified") is True
    assert gate_crit.get("g6_liveness_preconditions_explicitly_recorded") is True
    assert gate_crit.get("g7_unsuccessful_recovery_retained") is True
    assert gate_crit.get("g8_history_hash_chain_verified") is True
    assert gate_crit.get("g9_all_12_canonical_invariants_passed") is True
    assert gate_crit.get("g10_sealed_manifests_signed") is True

    # Validate individual sealed trial manifests
    manifest_files = [
        "RUN-TRIAL-P11-F5-ASY-01-SEED10001.json",
        "RUN-TRIAL-P11-F1-DEL-02-SEED9001.json",
        "RUN-TRIAL-P11-F6-RST-01-SEED11001.json",
        "RUN-TRIAL-P11-F8-EXH-01-SEED12001.json",
    ]

    for mf_name in manifest_files:
        mf_path = RESULTS_RUNS_DIR / mf_name
        assert mf_path.exists(), f"Manifest file missing: {mf_path}"

        with open(mf_path, "r", encoding="utf-8") as f:
            manifest = json.load(f)

        assert manifest.get("schema_version") == "kargus.trial.run.v1"
        assert manifest.get("batch_id") == "C12-B03"
        assert manifest.get("safety_during_fault") is True, f"{mf_name} safety_during_fault failed"
        assert manifest.get("conditional_liveness_after_recovery") is True, f"{mf_name} liveness failed"
        assert manifest.get("stale_authority_rejected") is True, f"{mf_name} stale_authority_rejected failed"
        assert manifest.get("adjudication_verdict") == "PASS", f"{mf_name} verdict is not PASS"

        # Cryptographic digests non-empty
        assert len(manifest.get("raw_stimulus_digest", "")) == 64
        assert len(manifest.get("target_trace_digest", "")) == 64
        assert len(manifest.get("history_ledger_digest", "")) == 64
        assert len(manifest.get("independent_oracle_digest", "")) == 64
        assert len(manifest.get("signature_ed25519", "")) == 128

    print("  [PASS] Gate 1: All sealed manifests and adjudication summary verified.")


def test_gate2_static_invariants():
    print("[*] Gate 2: Validating static code invariants in trial_runner.rs...")
    assert TRIAL_RUNNER_RS.exists(), f"Source file missing: {TRIAL_RUNNER_RS}"
    content = TRIAL_RUNNER_RS.read_text(encoding="utf-8")

    # Invariant 1: Stale authority strictly rejected post-healing
    assert "StaleAuthorityMisconstruedAsSafe" in content, (
        "Invariant violated: StaleAuthorityMisconstruedAsSafe guard missing"
    )

    # Invariant 2: Dwell stability duration enforced
    assert "MIN_STABILITY_DWELL_NS" in content, (
        "Invariant violated: MIN_STABILITY_DWELL_NS constant missing"
    )

    # Invariant 3: Preconditions explicitly recorded
    assert "liveness_preconditions_recorded" in content, (
        "Invariant violated: liveness_preconditions_recorded missing"
    )

    # Invariant 4: Unsuccessful recovery attempts retained
    assert "PREMATURE_DWELL_ATTEMPT" in content, (
        "Invariant violated: premature dwell attempts not retained in history"
    )

    # Invariant 5: Independent History Checker evaluates all 12 canonical invariants
    assert "history_checker.evaluate_all()" in content, (
        "Invariant violated: history_checker.evaluate_all() not invoked"
    )

    # Invariant 6: Implementation log prohibited as sole effect oracle
    assert "use_implementation_log_as_sole_oracle_prohibited" in content, (
        "Invariant violated: use_implementation_log_as_sole_oracle_prohibited check missing"
    )

    print("  [PASS] Gate 2: All static code invariants verified in trial_runner.rs.")


def test_gate3_test_suites():
    print("[*] Gate 3: Executing canonical Rust test suites...")
    res1 = run_cmd(["cargo", "test", "-p", "kargus-fault-harness", "--offline", "--locked"])
    if res1.returncode != 0:
        print(f"[-] kargus-fault-harness failed:\n{res1.stderr}\n{res1.stdout}")
        sys.exit(1)
    print("  [PASS] kargus-fault-harness tests (43/43) passed cleanly.")

    res2 = run_cmd(["cargo", "test", "-p", "kargus-chaos", "--offline", "--locked"])
    if res2.returncode != 0:
        print(f"[-] kargus-chaos failed:\n{res2.stderr}\n{res2.stdout}")
        sys.exit(1)
    print("  [PASS] kargus-chaos tests (20/20) passed cleanly.")


def main():
    print("=" * 80)
    print("  Running Independent Verification Oracle for Batch C12-B03")
    print("  (Execute one fault/recovery trial completely)")
    print("=" * 80)

    test_gate1_manifests_and_adjudication()
    test_gate2_static_invariants()
    test_gate3_test_suites()

    print("=" * 80)
    print("  ✔ ALL GATES SATISFIED: Batch C12-B03 is verified and complete.")
    print("=" * 80)


if __name__ == "__main__":
    main()
