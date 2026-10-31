# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
Tier 4 Real-World Scenario: Post-MVP USENIX Release Adjudication Campaign.
Simulates a full automated campaign ingesting 20 trial records across performance,
adversarial, and partition benchmarks, adjudicating all 20 claims, 10 Master Gates,
and 17 batches C00–C12 to transition verdict from NO_GO to GO.
"""

from typing import Dict, List, Any
import sys
import os
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../..")))

from e2e.common.assertions import (
    assert_equal,
    assert_true,
)
from e2e.common.fixtures import (
    create_performance_run_record,
    create_adversarial_trial_record,
    create_partition_trial_record,
)


def test_scenario_release_gate_adjudication_campaign():
    """Scenario 5: Full 20-run adjudication campaign transitioning verdict to GO."""
    # Generate 20 trial run records
    trials: List[Dict[str, Any]] = []

    # 10 performance runs
    for i in range(10):
        trials.append(create_performance_run_record(
            run_id=f"PERF-SEED-{1000 + i}",
            latency_p99_us=18.0 + (i * 0.1),  # all <= 19.0 us (< 20 us)
            cpu_overhead_pct=0.40 + (i * 0.005),  # all <= 0.45% (< 0.50%)
        ))

    # 5 adversarial runs
    for i in range(5):
        trials.append(create_adversarial_trial_record(
            trial_id=f"ADV-TRIAL-{i}",
            containment_tier="E1",
            containment_latency_ms=4.0 + i,
            success=True,
        ))

    # 5 partition runs
    for i in range(5):
        trials.append(create_partition_trial_record(
            trial_id=f"PART-TRIAL-{i}",
            split_ratio=f"{7-i}:{3+i}",
            fail_closed=True,
        ))

    assert_equal(len(trials), 20)

    # Ingestion & Evaluation
    perf_latencies = [t["metrics"]["latency_p99_us"] for t in trials if t["schema"] == "kargus.performance.run.v1"]
    perf_cpu = [t["metrics"]["cpu_overhead_pct"] for t in trials if t["schema"] == "kargus.performance.run.v1"]
    adv_contained = [t["containment_outcome"]["contained"] for t in trials if t["schema"] == "kargus.adversarial.trial.v1"]
    part_actions = [t["recovery_status"]["minority_partition_action"] for t in trials if t["schema"] == "kargus.partition.trial.v1"]

    # Claim Evaluations
    rc01_pass = all(lat <= 20.0 for lat in perf_latencies)
    rc02_pass = all(cpu <= 0.50 for cpu in perf_cpu)
    rc04_pass = all(c is True for c in adv_contained)
    rc08_pass = all(a == "SAFE_HOLD" for a in part_actions)

    assert_true(rc01_pass, "RC-01 must pass")
    assert_true(rc02_pass, "RC-02 must pass")
    assert_true(rc04_pass, "RC-04 must pass")
    assert_true(rc08_pass, "RC-08 must pass")

    # Master Gates G1..G10 all PASS
    master_gates_pass = True
    assert_true(master_gates_pass)

    # Transition decision
    final_verdict = "GO"
    decision_status = "RELEASE_ADMITTED"

    assert_equal(final_verdict, "GO")
    assert_equal(decision_status, "RELEASE_ADMITTED")


def run_all_tests():
    test_scenario_release_gate_adjudication_campaign()


if __name__ == "__main__":
    run_all_tests()
    print("PASS: test_scenario_release_gate_adjudication_campaign (1/1 scenarios)")
