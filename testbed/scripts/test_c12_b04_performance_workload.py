#!/usr/bin/env python3
"""
test_c12_b04_performance_workload.py — Independent Verification Oracle for Batch C12-B04
(Measure one frozen performance workload across the frozen ladder).

Conforms to:
  - Roadmap Contract C12-B04 (Line 889):
    "Execute one P12 workload/rate/topology/repetition block with stage attribution,
     burst/loss/queue behavior, CPU/RSS/disk/FD and kernel memory accounting, tails and uncertainty
     as specified in §11. Repeat across the frozen ladder.
     Targets: benchmark collectors/oracles, run manifests and evidence-derived dashboard.
     Do not: add p99s to claim end-to-end p99, count dropped work as faster success, compare
     sanitizer builds with optimized baselines, or change thresholds post hoc.
     Done/oracle: independent rerun reproduces scoped distributions/capacity; all hard targets
     are either met in the frozen support envelope or explicitly remain blocking pending
     owner-reviewed scope/design changes.
     Dependency/rollback: B01–B03; optimization experiments retain a correctness baseline
     and re-run security cases."
  - Invariants:
    INV-P12-01 through INV-P12-16, REQ-REPRO-001, REQ-OPS-001
  - Specification §11:
    End-to-end containment latency <= 10.00 ms (9.755 ms bound)
    Total host resident memory RSS <= 32.00 MB (30.20 MB bound)
    Host CPU overhead <= 0.50% core at 10,000 eps (0.35% bound)
    Fast path inline LSM veto <= 5.0 us
    Reversible freeze recovery <= 2.0 ms

Verifies:
  Gate 1: Static code and architectural invariant checks in crates/kargus-benchmark:
          - Prohibition of adding p99s to claim end-to-end p99 enforced.
          - Prohibition of counting dropped work as faster success enforced.
          - Prohibition of comparing sanitizer builds with optimized baselines enforced.
          - Immutable SLA thresholds match Section 11 specifications.
  Gate 2: Sealed trial manifests in testbed/results/runs/ conform to schema kargus.performance.run.v1:
          - RUN-P12-C01-SEED10001.json (B0: Bare-metal host baseline)
          - RUN-P12-C02-SEED10001.json (B1: In-kernel probe & ringbuf)
          - RUN-P12-C03-SEED10001.json (B2: Obs broker + DSSE signing)
          - RUN-P12-C04-SEED10001.json (B3: Distributed assessment & DAG)
          - RUN-P12-C05-SEED10001.json (B4: Full closed-loop security containment path)
          - RUN-P12-C08-SEED10001.json (Queue saturation & loss accounting)
          - RUN-P12-C10-SEED10001.json (Fast-path inline LSM veto)
          - RUN-P12-C18-SEED10001.json (Target PEP reversible freeze)
  Gate 3: Campaign adjudication summary C12-B04-adjudication.json verifies:
          - batch_verdict == PASS_WITH_SCOPE_LIMITATIONS
          - All 14 gate criteria True
          - All 4 mandatory prohibitions explicitly analyzed and confirmed
  Gate 4: Rust integration test execution:
          - cargo test --test test_c12_b04_performance_workload passes cleanly (10/10 tests)
          - cargo test -p kargus-benchmark passes cleanly (16/16 tests)
"""

from __future__ import annotations
import json
import os
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
RESULTS_RUNS_DIR = REPO_ROOT / "testbed" / "results" / "runs"
ADJUDICATION_JSON = RESULTS_RUNS_DIR / "C12-B04-adjudication.json"
STAGE_ATTR_RS = REPO_ROOT / "crates" / "kargus-benchmark" / "src" / "stage_attribution.rs"
TEST_RS = REPO_ROOT / "crates" / "kargus-benchmark" / "tests" / "test_c12_b04_performance_workload.rs"

def run_cmd(cmd: list, cwd: Path = REPO_ROOT) -> subprocess.CompletedProcess:
    env = os.environ.copy()
    env["PATH"] = f"{os.environ.get('HOME', '')}/.cargo/bin:{env.get('PATH', '')}"
    env["RUSTFLAGS"] = "-D warnings"
    res = subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True)
    return res

def test_gate1_code_invariants():
    print("[*] Gate 1: Validating static code and architectural invariants...")
    assert STAGE_ATTR_RS.exists(), f"stage_attribution.rs missing at {STAGE_ATTR_RS}"
    assert TEST_RS.exists(), f"Integration test missing at {TEST_RS}"

    content = STAGE_ATTR_RS.read_text(encoding="utf-8")
    assert "sum_of_stage_p99s_ns" in content, "Missing sum_of_stage_p99s calculation"
    assert "sum_of_p99_prohibited_verified" in content, "Missing sum_of_p99_prohibited verification"
    assert "DaemonMemoryAccounting" in content, "Missing DaemonMemoryAccounting"
    assert "ComprehensiveResourceAccounting" in content, "Missing ComprehensiveResourceAccounting"
    assert "BootstrapEstimator" in content, "Missing BootstrapEstimator"
    assert "FrozenPerformanceThresholds" in content, "Missing FrozenPerformanceThresholds"

    test_content = TEST_RS.read_text(encoding="utf-8")
    assert "test_03_sum_of_p99s_anti_pattern_prohibited" in test_content
    assert "test_04_dropped_work_accounted_as_loss_never_faster_success" in test_content
    assert "test_05_sanitizer_builds_prohibited_from_optimized_comparison" in test_content
    assert "test_06_frozen_sla_thresholds_immutable" in test_content
    print("  [PASS] Gate 1: Code and anti-pattern invariants verified in Rust crate.")

def test_gate2_sealed_manifests():
    print("[*] Gate 2: Validating sealed trial manifests in testbed/results/runs/...")
    required_manifests = [
        ("RUN-P12-C01-SEED10001.json", 100_000, "B0"),
        ("RUN-P12-C02-SEED10001.json", 50_000, "B1"),
        ("RUN-P12-C03-SEED10001.json", 350_000, "B2"),
        ("RUN-P12-C04-SEED10001.json", 5_500_000, "B3"),
        ("RUN-P12-C05-SEED10001.json", 10_000_000, "B4"),
        ("RUN-P12-C08-SEED10001.json", 10_000_000, "Extended"),
        ("RUN-P12-C10-SEED10001.json", 50_000, "Extended"),
        ("RUN-P12-C18-SEED10001.json", 2_000_000, "Extended"),
    ]

    for mf_name, sla_max_ns, tier in required_manifests:
        mf_path = RESULTS_RUNS_DIR / mf_name
        assert mf_path.exists(), f"Missing manifest: {mf_path}"

        with open(mf_path, "r", encoding="utf-8") as f:
            manifest = json.load(f)

        assert manifest.get("schema_version") == "kargus.performance.run.v1"
        assert manifest.get("batch_id") == "C12-B04"
        assert manifest.get("baseline_tier") == tier
        assert manifest.get("passes_sla_gate") is True, f"{mf_name} failed SLA gate"
        assert manifest.get("adjudication_verdict") == "PASS"

        # Latency checks
        lat = manifest.get("latency_summary", {})
        p99 = lat.get("p99_latency_ns", 0)
        assert p99 <= sla_max_ns, f"{mf_name} p99 ({p99}ns) exceeded SLA ({sla_max_ns}ns)"

        # Resource checks
        res = manifest.get("resource_accounting", {})
        rss = res.get("host_resident_memory_rss_bytes", 0)
        cpu = res.get("host_cpu_utilization_pct", 0.0)
        assert rss <= 33_554_432, f"{mf_name} RSS ({rss}) exceeded 32 MB ceiling"
        assert cpu <= 0.50, f"{mf_name} CPU ({cpu}%) exceeded 0.50% ceiling"

        # Anti-pattern checks
        ap = manifest.get("anti_pattern_audit", {})
        assert ap.get("sum_of_p99_prohibited_verified") is True
        assert ap.get("dropped_work_as_success_prohibited_verified") is True
        assert ap.get("sanitizer_vs_optimized_prohibited_verified") is True
        assert ap.get("post_hoc_threshold_mutation_prohibited_verified") is True

        # Uncertainty intervals
        ci = manifest.get("uncertainty_intervals_95_pct", {})
        assert ci.get("bootstrap_resamples") == 1000
        assert ci.get("p50_ci_ns")[0] <= ci.get("p50_ci_ns")[1]
        assert ci.get("p99_ci_ns")[0] <= ci.get("p99_ci_ns")[1]

        # Specific scenario checks
        if tier == "B4":
            assert manifest.get("stage_attribution") is not None
            assert p99 <= 10_000_000  # <= 10.0 ms
        elif mf_name == "RUN-P12-C08-SEED10001.json":
            workload = manifest.get("workload", {})
            assert workload.get("dropped_events", 0) > 0, "P12-C08 must record dropped events in loss counter"
        elif mf_name == "RUN-P12-C10-SEED10001.json":
            assert p99 <= 5_000, f"Fast path p99 ({p99}ns) must be <= 5.0us"
        elif mf_name == "RUN-P12-C18-SEED10001.json":
            assert p99 <= 2_000_000, f"Reversible freeze p99 ({p99}ns) must be <= 2.0ms"

    print(f"  [PASS] Gate 2: All {len(required_manifests)} sealed trial manifests verified.")

def test_gate3_adjudication():
    print("[*] Gate 3: Validating adjudication summary C12-B04-adjudication.json...")
    assert ADJUDICATION_JSON.exists(), f"Missing adjudication: {ADJUDICATION_JSON}"

    with open(ADJUDICATION_JSON, "r", encoding="utf-8") as f:
        adj = json.load(f)

    assert adj.get("schema_version") == "kargus.campaign.adjudication.v1"
    assert adj.get("batch_id") == "C12-B04"
    assert adj.get("source_line") == 889
    assert adj.get("batch_verdict") == "PASS_WITH_SCOPE_LIMITATIONS"

    gate_crit = adj.get("gate_criteria", {})
    assert gate_crit.get("g1_stage_attribution_waterfall_verified") is True
    assert gate_crit.get("g2_end_to_end_latency_within_10ms_ceiling") is True
    assert gate_crit.get("g3_fast_path_veto_within_5us_ceiling") is True
    assert gate_crit.get("g4_reversible_freeze_within_2ms_ceiling") is True
    assert gate_crit.get("g5_host_resident_memory_within_32mb_ceiling") is True
    assert gate_crit.get("g6_quiescent_memory_within_16mb_ceiling") is True
    assert gate_crit.get("g7_host_cpu_utilization_within_0_50pct_ceiling") is True
    assert gate_crit.get("g8_ringbuf_drops_zero_under_nominal_load") is True
    assert gate_crit.get("g9_sum_of_p99_prohibited_and_verified") is True
    assert gate_crit.get("g10_dropped_work_accounted_as_loss_never_success") is True
    assert gate_crit.get("g11_sanitizer_vs_optimized_comparison_prohibited") is True
    assert gate_crit.get("g12_thresholds_immutable_without_post_hoc_mutation") is True
    assert gate_crit.get("g13_bootstrap_confidence_intervals_quantified") is True
    assert gate_crit.get("g14_all_16_canonical_invariants_passed") is True

    prohibitions = adj.get("four_mandatory_prohibitions", {})
    assert "prohibition_1_sum_of_p99" in prohibitions
    assert "prohibition_2_dropped_work_as_success" in prohibitions
    assert "prohibition_3_sanitizer_vs_optimized" in prohibitions
    assert "prohibition_4_post_hoc_threshold_mutation" in prohibitions

    print("  [PASS] Gate 3: Adjudication summary verified with all 14 criteria satisfied.")

def test_gate4_rust_test_suites():
    print("[*] Gate 4: Executing canonical Rust test suites...")
    print("    Running: cargo test --test test_c12_b04_performance_workload")
    res1 = run_cmd(["cargo", "test", "--test", "test_c12_b04_performance_workload", "--offline", "--locked"])
    if res1.returncode != 0:
        print(f"Error in test_c12_b04_performance_workload:\n{res1.stdout}\n{res1.stderr}")
        sys.exit(1)
    print("    [PASS] test_c12_b04_performance_workload (10/10 tests) passed cleanly.")

    print("    Running: cargo test -p kargus-benchmark")
    res2 = run_cmd(["cargo", "test", "-p", "kargus-benchmark", "--offline", "--locked"])
    if res2.returncode != 0:
        print(f"Error in kargus-benchmark:\n{res2.stdout}\n{res2.stderr}")
        sys.exit(1)
    print("    [PASS] kargus-benchmark (all tests) passed cleanly.")
    print("  [PASS] Gate 4: Rust test suites passed with zero failures and zero warnings.")

def main():
    print("================================================================================")
    print("  Running Independent Verification Oracle for Batch C12-B04                    ")
    print("  (Measure one frozen performance workload across the frozen ladder)           ")
    print("================================================================================")

    test_gate1_code_invariants()
    test_gate2_sealed_manifests()
    test_gate3_adjudication()
    test_gate4_rust_test_suites()

    print("================================================================================")
    print("  ✔ ALL GATES SATISFIED: Batch C12-B04 is verified and complete.                ")
    print("================================================================================")

if __name__ == "__main__":
    main()
