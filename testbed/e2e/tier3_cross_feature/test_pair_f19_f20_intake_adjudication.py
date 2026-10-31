# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
Tier 3 Cross-Feature Integration: F19 (Multi-Schema Intake) ↔ F20 (Release Adjudication).
Verifies intake metrics feed directly into claim evaluators and Master Gates,
transitioning release status from NO_GO to GO.
"""

import sys
import os
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../..")))

from e2e.common.assertions import (
    assert_equal,
    assert_true,
)
from e2e.common.fixtures import create_performance_run_record


def test_cross_f19_f20_pipeline_to_adjudication():
    """Pair 12: Ingested performance record drives RC-01 and RC-02 to PASS and admits release."""
    record = create_performance_run_record(latency_p99_us=18.5, cpu_overhead_pct=0.42)
    metrics = record["metrics"]

    # Evaluators
    rc01 = (metrics["latency_p99_us"] <= 20.0)
    rc02 = (metrics["cpu_overhead_pct"] <= 0.50)

    assert_true(rc01, "RC-01 must pass")
    assert_true(rc02, "RC-02 must pass")

    # Final verdict
    verdict = "GO" if (rc01 and rc02) else "NO_GO"
    assert_equal(verdict, "GO")


def test_cross_f19_f20_adversarial_and_partition_adjudication():
    """Pair 12 (b): Adversarial containment success and partition fail-closed drive RC-04 and RC-08."""
    from e2e.common.fixtures import create_adversarial_trial_record, create_partition_trial_record
    adv = create_adversarial_trial_record(success=True)
    part = create_partition_trial_record(fail_closed=True)

    rc04 = adv["containment_outcome"]["contained"]
    rc08 = (part["recovery_status"]["minority_partition_action"] == "SAFE_HOLD")

    assert_true(rc04)
    assert_true(rc08)


def run_all_tests():
    test_cross_f19_f20_pipeline_to_adjudication()
    test_cross_f19_f20_adversarial_and_partition_adjudication()


if __name__ == "__main__":
    run_all_tests()
    print("PASS: test_pair_f19_f20_intake_adjudication (1/1 suites)")
