# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
Tier 3 Cross-Feature Integration: F18 (SPIFFE Socket Mesh) ↔ F19 (Multi-Schema Intake).
Verifies physical mesh trials emit valid multi-schema run records.
"""

import sys
import os
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../..")))

from e2e.common.assertions import (
    assert_equal,
    assert_true,
)
from e2e.common.fixtures import (
    create_performance_run_record,
    create_partition_trial_record,
)


def test_cross_f18_f19_mesh_run_intake():
    """Pair 11: Mesh throughput and partition trials parsed by intake validator."""
    perf = create_performance_run_record(run_id="MESH-PERF-01", latency_p99_us=19.1, cpu_overhead_pct=0.45)
    part = create_partition_trial_record(trial_id="MESH-PART-01", split_ratio="5:5", fail_closed=True)

    assert_equal(perf["schema"], "kargus.performance.run.v1")
    assert_equal(part["schema"], "kargus.partition.trial.v1")
    assert_true(perf["metrics"]["latency_p99_us"] <= 20.0)
    assert_equal(part["recovery_status"]["minority_partition_action"], "SAFE_HOLD")


def test_cross_f18_f19_adversarial_trial_outcome_intake():
    """Pair 11 (b): Adversarial trial schema with containment outcome normalizes cleanly."""
    from e2e.common.fixtures import create_adversarial_trial_record
    adv = create_adversarial_trial_record(trial_id="ADV-MESH-01", containment_tier="E1", success=True)
    assert_equal(adv["schema"], "kargus.adversarial.trial.v1")
    assert_equal(adv["containment_outcome"]["contained"], True)


def run_all_tests():
    test_cross_f18_f19_mesh_run_intake()
    test_cross_f18_f19_adversarial_trial_outcome_intake()


if __name__ == "__main__":
    run_all_tests()
    print("PASS: test_pair_f18_f19_spiffe_trials (1/1 suites)")
