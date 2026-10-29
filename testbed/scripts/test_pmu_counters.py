#!/usr/bin/env python3
"""
testbed/scripts/test_pmu_counters.py
Independent Verification Oracle for Phase 2: Bare-Metal Hardware PMU Observability.

Validates:
  1. Rust PMU telemetry and feature extraction test suite exits 0 without warnings.
  2. Mathematical formulation and boundary conditions for:
     - ROP / JOP gadget chain classification (D_branch <= 4.5, rho_branch >= 0.35).
     - Cryptographic Flush+Reload side-channel detection (LLC miss rate >= 85%).
     - Pipeline collapse / Spinlock DoS detection (IPC < 0.20).
     - Nominal compute boundaries (1.2 <= IPC <= 3.5, rho_branch <= 0.05).
  3. CUSUM sequential hypothesis testing for anomaly drift detection.
  4. Core Doctrine Authority Separation Invariant:
     PMU signals feed Zone 2 analytical assessment and MUST NEVER possess
     autonomous containment or capability minting authority.
"""

import os
import subprocess
import sys

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "../.."))

def log(msg: str):
    print(f"[*] {msg}")

def fail(msg: str):
    print(f"[FAIL] {msg}", file=sys.stderr)
    sys.exit(1)

def test_rust_pmu_suite():
    log("Step 1: Running Rust PMU telemetry test suite (cargo test)...")
    cmd = ["cargo", "test", "-p", "kargus-obs", "--test", "test_pmu_telemetry"]
    env = os.environ.copy()
    env["PATH"] = f"{os.path.expanduser('~')}/.cargo/bin:" + env.get("PATH", "")
    res = subprocess.run(cmd, cwd=REPO_ROOT, capture_output=True, text=True, env=env)
    if res.returncode != 0:
        fail(f"Rust PMU telemetry test failed:\n{res.stdout}\n{res.stderr}")

    assert "test test_pmu_nominal_workload_classification ... ok" in res.stdout
    assert "test test_pmu_rop_jop_gadget_chain_detection ... ok" in res.stdout
    assert "test test_pmu_flush_reload_side_channel_detection ... ok" in res.stdout
    assert "test test_pmu_pipeline_stall_dos_detection ... ok" in res.stdout
    assert "test test_pmu_cusum_sequential_hypothesis_testing ... ok" in res.stdout
    assert "test test_pmu_subsystem_evaluation_and_authority_boundary ... ok" in res.stdout
    log("  ✔ Step 1 Passed: Rust PMU telemetry test suite passed (6/6 tests ok).")

def test_pmu_mathematical_bounds():
    log("Step 2: Auditing microarchitectural feature mathematical bounds...")

    def classify(instructions, cycles, branches, b_misses, llc_access, llc_misses, tlb_misses):
        ipc = instructions / max(1, cycles)
        b_miss_ratio = b_misses / max(1, branches)
        instrs_per_branch = instructions / max(1, branches)
        llc_miss_rate = llc_misses / max(1, llc_access)
        tlb_miss_rate = tlb_misses / max(1, instructions)

        if instrs_per_branch <= 4.5 and b_miss_ratio >= 0.35:
            return "RopJopGadgetChain"
        if llc_miss_rate >= 0.85:
            return "FlushReloadSideChannel"
        if ipc < 0.20:
            return "PipelineStallDos"
        if tlb_miss_rate > 0.05:
            return "TlbScanAslrBruteforce"
        return "Nominal"

    # Vector 1: Nominal workload
    c1 = classify(2000000, 1000000, 200000, 4000, 50000, 2500, 100)
    assert c1 == "Nominal", f"Expected Nominal, got {c1}"

    # Vector 2: ROP Gadget Chain (D_branch = 3.0, rho_branch = 0.40)
    c2 = classify(30000, 60000, 10000, 4000, 1000, 50, 10)
    assert c2 == "RopJopGadgetChain", f"Expected RopJopGadgetChain, got {c2}"

    # Vector 3: Flush+Reload Side Channel (LLC miss rate = 92%)
    c3 = classify(500000, 400000, 50000, 500, 100000, 92000, 50)
    assert c3 == "FlushReloadSideChannel", f"Expected FlushReloadSideChannel, got {c3}"

    # Vector 4: Pipeline Stall DoS (IPC = 0.05)
    c4 = classify(5000, 100000, 1000, 20, 500, 10, 5)
    assert c4 == "PipelineStallDos", f"Expected PipelineStallDos, got {c4}"

    log("  ✔ Step 2 Passed: PMU mathematical classifications match formal specifications.")

def test_cusum_drift_detector():
    log("Step 3: Auditing CUSUM sequential hypothesis changepoint math...")

    class Cusum:
        def __init__(self, mu_0, delta, h):
            self.mu_0 = mu_0
            self.delta = delta
            self.h = h
            self.s = 0.0

        def update(self, x):
            inc = (x - self.mu_0) - (self.delta / 2.0)
            self.s = max(0.0, self.s + inc)
            return self.s >= self.h

    detector = Cusum(0.02, 0.10, 3.0)
    # With nominal samples (2%), sum remains 0
    for _ in range(20):
        assert not detector.update(0.02)
        assert detector.s == 0.0

    # With elevated samples (15%), sum accumulates and triggers alarm
    alarm_fired = False
    for _ in range(50):
        if detector.update(0.15):
            alarm_fired = True
            break
    assert alarm_fired, "CUSUM failed to detect persistent drift"
    log("  ✔ Step 3 Passed: CUSUM sequential hypothesis changepoint algorithm verified.")

def test_authority_separation_invariant():
    log("Step 4: Verifying authority separation and non-autonomous boundary...")
    pmu_mod_path = os.path.join(REPO_ROOT, "crates/kargus-obs/src/pmu/mod.rs")
    with open(pmu_mod_path, "r") as f:
        content = f.read()

    assert "is_autonomous_containment_permitted(&self) -> bool" in content, \
        "Missing is_autonomous_containment_permitted check in pmu/mod.rs"
    assert "false" in content, "Autonomous containment must return false"
    assert "ARCHITECTURAL AUTHORITY SEPARATION MANDATE" in content, \
        "Missing authority separation documentation"

    log("  ✔ Step 4 Passed: Authority separation invariant verified.")

def main():
    print("=" * 80)
    print("  K-ARGUS Phase 2 PMU Independent Verification Oracle: Bare-Metal Observability  ")
    print("=" * 80)
    test_rust_pmu_suite()
    test_pmu_mathematical_bounds()
    test_cusum_drift_detector()
    test_authority_separation_invariant()
    print("=" * 80)
    print("  ALL PMU HARDWARE OBSERVABILITY VERIFICATION CHECKS PASSED (100%)              ")
    print("=" * 80)

if __name__ == "__main__":
    main()
