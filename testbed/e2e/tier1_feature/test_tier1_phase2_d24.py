# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""D24/M1 host fixture measurements and canonical milestone readback."""

import json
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

from e2e.common.assertions import assert_equal, assert_true

from testbed.phase2.guest.d24_timing_baseline import (
    StageLatencyBenchmarker,
    ResourceFootprintTracker,
    MilestoneM1ExitCertifier,
    LATENCY_BUDGETS_US,
    ADR0027_NOMINAL_TARGETS
)


def test_d24_stagewise_latency_and_resource_targets() -> None:
    """Host samples retain their fixture scope and nominal reference values."""
    timing = StageLatencyBenchmarker(repetitions=20).benchmark_stages()
    assert_equal(timing["scope"], "PYTHON_FIXTURE")
    assert_equal(timing["native_timing_status"], "NOT_RUN")
    for stage_name, budget in LATENCY_BUDGETS_US.items():
        assert_equal(timing["stages"][stage_name]["budget_us"], budget)

    footprint = ResourceFootprintTracker.measure_footprint()
    assert_equal(footprint["scope"], "PYTHON_FIXTURE_PROCESS")
    assert_equal(footprint["target_rss_mb"], ADR0027_NOMINAL_TARGETS["max_rss_mb"])
    assert_equal(footprint["adr0027_compliant"], None)


def test_d24_m1_exit_gate_certification() -> None:
    """The report preserves genuinely incomplete prerequisites in the real state."""
    with open(os.path.join(REPO_ROOT, ".agents/plans/phase-2-demo-state.json")) as stream:
        state = json.load(stream)
    order = state["milestones"]["M1"]["pass_order"]
    cert = MilestoneM1ExitCertifier.audit_m1_exit()
    assert_equal(cert["total_passes_audited"], len(order))
    for pass_id in order:
        card, stage = pass_id.split("/")
        entry = state["cards"][card]["passes"][stage]
        if entry["status"] != "PASS":
            assert_equal(cert["pass_status_map"][pass_id], entry["status"])
    if state["milestones"]["M1"]["status"] != "COMPLETE":
        assert_equal(cert["exit_gate"], "NOT_CERTIFIED")
        assert_true(cert["exit_criteria_attestation"] == [])
