# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
Tier 1 Feature Tests: Phase II Pass D27/M4.
Comprehensive verification for Pass D27/M4:
- Final read-only visual audience workbench (ENG-01-B05/B06, ARCH-DISPLAY-013/014/015)
- Neutral enterprise light-mode-first interface
- Zero mutation barrier: zero write routes, actuator handles, or secret leaks
- Full 10-node presentation, 5-way baseline comparisons, consequence queue amplification, and adaptation history
- High-frequency display flood resilience without datapath or recovery degradation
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
    assert_in,
    assert_not_equal,
    assert_true,
)

from testbed.phase2.guest.d27_audience_workbench import AudienceWorkbenchEngine


def test_d27_m4_workbench_render_and_zero_mutation_barrier() -> None:
    """Pass D27/M4: Validates neutral light-mode workbench render and zero mutation barrier."""
    engine = AudienceWorkbenchEngine()
    data = engine.build_workbench_data(
        cluster_status="READY",
        adaptation_profile="BASELINE_STABLE",
        active_epoch=4,
    )

    # Validate 10 nodes
    assert_equal(len(data["nodes"]), 10)
    assert_equal(data["nodes"][0]["node_id"], "node-01")
    assert_equal(data["nodes"][9]["node_id"], "node-10")

    # Validate 5-way baseline comparisons
    assert_equal(len(data["baselines"]), 5)
    t1_comparator = next(b for b in data["baselines"] if b["comparator_id"] == "T1")
    assert_true(t1_comparator["is_kargus"])
    assert_ge(t1_comparator["n_eff"], 2.5)

    # Validate consequence queue amplification Ar = 1 / (1 - r)
    assert_almost_equal(data["consequence"]["retry_amplification"], 1.25, delta=0.01)

    # Render HTML and verify zero mutation barrier
    html_out = engine.render_html_workbench(data)
    ok, violations = engine.verify_zero_mutation_barrier(html_out)
    assert_true(ok, f"Zero mutation barrier violated: {violations}")
    assert_equal(len(violations), 0)

    # Verify key sections in HTML
    assert_in("K-ARGUS Security Workbench (Read-Only)", html_out)
    assert_in("Ten-Node Distributed Cluster Matrix", html_out)
    assert_in("Same-Snapshot 5-Way Baseline Comparison", html_out)
    assert_in("Queue Retry Amplification", html_out)


def test_d27_m4_workbench_flood_resilience_and_graceful_degradation() -> None:
    """Pass D27/M4: Validates display flood resilience and disconnected node handling."""
    engine = AudienceWorkbenchEngine()

    # 1. Flood resilience
    flood_res = engine.simulate_display_flood_resilience(request_count=250)
    assert_equal(flood_res["requests_serviced"], 250)
    assert_false(flood_res["datapath_affected"])
    assert_true(flood_res["security_invariants_preserved"])
    assert_equal(flood_res["recovery_deadline_impact_ms"], 0.0)

    # 2. Disconnected node handling
    data_disc = engine.build_workbench_data(is_disconnected_simulated=True)
    html_disc = engine.render_html_workbench(data_disc)
    assert_in("DISCONNECTED", html_disc)
    assert_in("node-09", html_disc)
