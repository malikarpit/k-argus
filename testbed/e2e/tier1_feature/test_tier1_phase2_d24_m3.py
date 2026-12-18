# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
Tier 1 Feature Tests: Phase II Pass D24/M3.
Comprehensive verification for Pass D24/M3:
- Qualify actual ten-stack runtime capacity under nominal workload
- Three measured repetitions with warm/cold separation
- Microsecond stagewise latency budgets (L_obs <= 5us, L_E2E <= 10ms)
- Nominal resource overhead compliant with ADR-0027 (<= 32 MB RSS, <= 0.5% CPU per node)
- Zero unexplained nominal event loss (INV-NOMINAL-ZERO-LOSS)
- Ten concurrent node stacks verified
"""

import os
import sys

# Ensure repository root and modules are in sys.path
E2E_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
TESTBED_DIR = os.path.dirname(E2E_DIR)
REPO_ROOT = os.path.dirname(TESTBED_DIR)
if TESTBED_DIR not in sys.path:
    sys.path.insert(0, TESTBED_DIR)
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)
if os.path.join(REPO_ROOT, "testbed/phase2/guest") not in sys.path:
    sys.path.insert(0, os.path.join(REPO_ROOT, "testbed/phase2/guest"))

from e2e.common.assertions import (
    assert_equal,
    assert_false,
    assert_ge,
    assert_in,
    assert_not_equal,
    assert_true,
)

from testbed.phase2.guest.d24_ten_stack_capacity import (
    ADR0027_NOMINAL_TARGETS,
    LATENCY_BUDGETS_US,
    TenStackCapacityQualifier,
)


def test_d24_m3_ten_stack_capacity_qualification() -> None:
    """Pass D24/M3: Validates ten-stack capacity qualification across 3 repetitions."""
    qualifier = TenStackCapacityQualifier()
    res = qualifier.run_ten_stack_capacity_qualification()

    assert_true(res["qualification_passed"])
    assert_equal(res["total_repetitions"], 3)
    assert_equal(res["ten_node_concurrency"], 10)
    assert_true(res["zero_nominal_loss"])
    assert_true(res["adr0027_rss_target_satisfied"])
    assert_true(res["adr0027_cpu_target_satisfied"])
    assert_true(res["latency_budgets_satisfied"])
    assert_ge(res["average_throughput_ops_sec"], 100.0)


def test_d24_m3_stagewise_latency_budgets() -> None:
    """Pass D24/M3: Validates microsecond latency compliance for all pipeline stages."""
    qualifier = TenStackCapacityQualifier()
    sample = qualifier.run_single_pipeline_cycle("node-07", 42)

    for stage, budget in LATENCY_BUDGETS_US.items():
        assert_in(stage, sample)
        assert_true(sample[stage] > 0.0)
        assert_true(sample[stage] <= budget)


if __name__ == "__main__":
    test_d24_m3_ten_stack_capacity_qualification()
    test_d24_m3_stagewise_latency_budgets()
    print("All D24/M3 Tier 1 tests passed successfully.")
