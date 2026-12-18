# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
Tier 1 Feature Tests: Phase II Pass D06/M3.
Comprehensive verification for Pass D06/M3:
- Complete supported observation modalities sweep across all ten nodes
- Full reconciliation of process lifecycle, exec, file, and connect telemetry
- 5-point temporal coordinates and 5-part workload identity preservation
- Clear attempt vs effect phase distinction for file and network events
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

from testbed.phase2.guest.d06_all_node_modality_sweep import (
    AllNodeModalitySweepHarness,
    MODALITIES,
    NODE_COUNT,
    UNAVAILABLE_ABI_FIELDS,
)


def test_d06_m3_all_node_modality_sweep_reconciliation() -> None:
    """Pass D06/M3: Validates ten-node modality sweep with zero reconciliation loss."""
    harness = AllNodeModalitySweepHarness("e2erun-d06m3-sweep-01")
    report = harness.execute_all_node_sweep()

    assert_equal(report["total_nodes"], 10)
    assert_equal(report["reconciled_nodes"], 10)
    assert_true(report["all_reconciled"])
    assert_equal(report["total_events_observed"], 70)
    assert_equal(set(report["modalities_verified"]), set(MODALITIES))

    # Assert all 10 nodes reconciled with 0 missing
    for nr in report["node_results"]:
        assert_equal(nr["status"], "RECONCILED")
        assert_equal(nr["events_expected"], 7)
        assert_equal(nr["events_observed"], 7)
        assert_equal(nr["matched_events"], 7)
        assert_equal(nr["missing_events"], 0)


def test_d06_m3_temporal_and_attempt_effect_invariants() -> None:
    """Pass D06/M3: Validates attempt vs effect distinctions and 5-point temporal monotonicity."""
    harness = AllNodeModalitySweepHarness("e2erun-d06m3-sweep-02")
    stream = harness.generate_simulated_modality_stream("node-07")

    file_phases = set(e.phase for e in stream if e.modality == "FILE")
    conn_phases = set(e.phase for e in stream if e.modality == "CONNECT")

    assert_in("ATTEMPT", file_phases)
    assert_in("EFFECT", file_phases)
    assert_in("ATTEMPT", conn_phases)
    assert_in("EFFECT", conn_phases)

    for ev in stream:
        assert_true(ev.temporal.validate_monotonicity())
        assert_equal(ev.identity.node_id, "node-07")
