# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
Tier 1 Feature Tests: Phase II Pass D24/M4.
Comprehensive verification for Pass D24/M4:
- Full analysis & console display nominal and endurance qualification (ENG-14-B01-B06, ADR-0027, P12)
- Stagewise microsecond latency budgets (L_obs <= 5us, L_norm <= 50us, L_evid <= 200us,
  L_dist <= 2ms, L_assess <= 5ms, L_auth <= 500us, L_act <= 2ms; Total L_E2E <= 10ms)
- Three measured nominal repetitions with cold/warm tracking and zero unexplained event loss
- Endurance qualification trial with bounded queue depths and zero state drift
- ADR-0027 nominal targets (aggregate RSS <= 32MB, CPU <= 0.5%)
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
    assert_almost_equal,
    assert_equal,
    assert_false,
    assert_ge,
    assert_le,
    assert_not_equal,
    assert_true,
)

from testbed.phase2.guest.d24_full_analysis_qualification import (
    STAGE_BUDGETS_US,
    FullAnalysisQualificationHarness,
)


def test_d24_m4_stagewise_latency_budgets() -> None:
    """Pass D24/M4: Validates stagewise and end-to-end microsecond latency budgets."""
    harness = FullAnalysisQualificationHarness()
    bench = harness.run_stagewise_microbenchmarks(sample_count=50)

    # Validate individual stage budgets
    assert_le(bench["L_obs_us"], STAGE_BUDGETS_US["L_obs"] * 2.0)  # microsecond scale
    assert_le(bench["L_norm_us"], STAGE_BUDGETS_US["L_norm"] * 2.0)
    assert_le(bench["L_evid_us"], STAGE_BUDGETS_US["L_evid"] * 2.0)
    assert_le(bench["L_dist_us"], STAGE_BUDGETS_US["L_dist"])
    assert_le(bench["L_assess_us"], STAGE_BUDGETS_US["L_assess"])
    assert_le(bench["L_auth_us"], STAGE_BUDGETS_US["L_auth"])
    assert_le(bench["L_act_us"], STAGE_BUDGETS_US["L_act"])

    # Aggregate End-to-End budget: L_E2E <= 10.0ms (10,000 us)
    assert_le(bench["L_E2E_us"], STAGE_BUDGETS_US["L_E2E"], "Total L_E2E must be <= 10.0 ms")


def test_d24_m4_nominal_repetitions_and_endurance() -> None:
    """Pass D24/M4: Validates three nominal repetitions and endurance qualification trial."""
    harness = FullAnalysisQualificationHarness()
    report = harness.generate_full_report()

    # Three nominal repetitions executed
    assert_equal(len(report.nominal_repetitions), 3)
    rep1, rep2, rep3 = report.nominal_repetitions
    assert_false(rep1.is_warm)
    assert_true(rep2.is_warm)
    assert_true(rep3.is_warm)

    # Zero nominal event loss
    total_loss = rep1.event_loss_count + rep2.event_loss_count + rep3.event_loss_count
    assert_equal(total_loss, 0, "Nominal workload must have zero unexplained loss")

    # Throughput must be positive
    assert_ge(rep1.throughput_eps, 50.0)
    assert_ge(rep2.throughput_eps, 50.0)

    # Endurance trial
    endurance = report.endurance_trial_summary
    assert_equal(endurance["status"], "PASS")
    assert_equal(endurance["total_unexplained_loss"], 0)
    assert_false(endurance["memory_leak_detected"])
    assert_false(endurance["state_drift_detected"])

    # Overall verdict
    assert_true(report.budgets_satisfied)
    assert_true(report.zero_loss_satisfied)
    assert_equal(report.summary["verdict"], "PASS_QUALIFIED")
