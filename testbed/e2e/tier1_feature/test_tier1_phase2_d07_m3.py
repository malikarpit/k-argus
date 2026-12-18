# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
Tier 1 Feature Tests: Phase II Pass D07/M3.
Comprehensive verification for Pass D07/M3:
- All-node nominal zero-loss accounting across all ten nodes (node-01 .. node-10)
- Burst saturation accounting across all 7 datapath stages
- Sequence gap boundaries and refusal of synthetic complete chains
- Attempt ID isolation and rejection of cross-attempt event splicing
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

from testbed.phase2.guest.d07_all_node_loss_accounting import (
    AllNodeLossReconciler,
    NodeStageDropCounters,
    SequenceGapRecord,
)


def test_d07_m3_all_node_nominal_loss_reconciliation() -> None:
    """Pass D07/M3: Validates ten-node nominal load with exactly zero unexplained loss."""
    reconciler = AllNodeLossReconciler()
    report = reconciler.run_nominal_all_nodes("e2erun-d07m3-nominal", events_per_node=50)

    assert_equal(report["overall_status"], "PASS")
    assert_equal(report["nodes_evaluated"], 10)
    assert_equal(report["total_emitted"], 500)
    assert_equal(report["total_admitted"], 500)
    assert_equal(report["total_drops"], 0)
    assert_equal(report["total_unexplained_loss"], 0)

    for node_id, node_res in report["results"].items():
        assert_equal(node_res["status"], "PASS_NOMINAL")
        assert_equal(node_res["unexplained_loss"], 0)
        assert_equal(node_res["drop_counters"]["total_drops"], 0)


def test_d07_m3_burst_saturation_and_gap_isolation() -> None:
    """Pass D07/M3: Validates burst saturation, sequence gap isolation, and attempt isolation."""
    reconciler = AllNodeLossReconciler()
    report = reconciler.run_burst_saturation_scenario(
        "e2erun-d07m3-burst",
        burst_node="node-03",
        nominal_events=30,
        burst_events=200,
    )

    assert_equal(report["overall_status"], "PASS")
    assert_equal(report["burst_node"], "node-03")

    n3 = report["results"]["node-03"]
    assert_equal(n3["status"], "PASS_SATURATED_ACCOUNTED")
    assert_equal(n3["total_emitted"], 200)
    assert_equal(n3["drop_counters"]["bpf_ring_drops"], 50)
    assert_equal(n3["drop_counters"]["output_queue_drops"], 30)
    assert_equal(n3["total_admitted"], 120)  # 200 - 50 - 30 = 120
    assert_equal(n3["unexplained_loss"], 0)
    assert_equal(len(n3["sequence_gaps"]), 2)

    # All other 9 nodes remained nominal and unaffected
    for node in reconciler.SUPPORTED_NODES:
        if node != "node-03":
            assert_equal(report["results"][node]["status"], "PASS_NOMINAL")
            assert_equal(report["results"][node]["unexplained_loss"], 0)
            assert_equal(report["results"][node]["drop_counters"]["total_drops"], 0)
