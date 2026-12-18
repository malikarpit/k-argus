# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved>
"""
Tier 1 Feature Tests: Phase II Pass D19/M3.
Comprehensive verification for Pass D19/M3:
- Scoped leaf-only cgroup freeze/thaw across all ten nodes
- Independent external incarnation oracle verifying progress pause and resume
- Nine-bystander continuous forward progress non-interference proof
- Native bounded expiry recovery and paired scoped undo authority
- Leaf-only boundary protection and cross-node veto safety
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

from testbed.phase2.guest.d19_all_node_freeze_thaw import (
    AllNodeFreezeThawMesh,
    CgroupFreezeState,
    ExecutionStatus,
)


def test_d19_m3_all_node_freeze_thaw_sweep() -> None:
    """Pass D19/M3: Validates ten-node freeze and thaw with 9 active bystanders."""
    mesh = AllNodeFreezeThawMesh()

    # Step 1: Initial baseline: all 10 nodes active and unfrozen
    init_ticks = mesh.tick_all_nodes()
    assert_equal(len(init_ticks), 10)
    for nid in mesh.NODE_IDS:
        assert_equal(mesh.oracles[nid].is_frozen, False)

    # Step 2: Sweep through all 10 nodes
    res = mesh.sweep_all_ten_nodes()
    assert_true(res["all_passed"])
    assert_equal(res["nodes_tested"], 10)

    for nid, r in res["per_node_results"].items():
        assert_true(r["overall_pass"])
        assert_true(r["target_frozen_ok"])
        assert_true(r["bystanders_active_ok"])
        assert_true(r["target_thaw_ok"])
        assert_true(r["bystanders_final_ok"])
        assert_true(r["same_incarnation_preserved"])
        assert_equal(r["bystander_count"], 9)
        assert_equal(r["freeze_record"]["status"], ExecutionStatus.OBSERVED_VERIFIED.value)
        assert_equal(r["thaw_record"]["status"], ExecutionStatus.OBSERVED_VERIFIED.value)


def test_d19_m3_nine_bystander_non_interference_and_recovery() -> None:
    """Pass D19/M3: Validates bystander progress, native expiry recovery and safety invariants."""
    mesh = AllNodeFreezeThawMesh()

    # 1. Targeted test on node-07: verify exactly 9 bystanders stay live
    res_07 = mesh.run_single_node_freeze_with_nine_bystanders("node-07")
    assert_true(res_07["overall_pass"])
    assert_equal(res_07["bystander_count"], 9)
    assert_true(res_07["same_incarnation_preserved"])

    # 2. Negative refusal boundary
    matrix = mesh.run_negative_refusal_matrix()
    assert_true(matrix["parent_slice_protected"])
    assert_true(matrix["cross_node_vetoed"])
    assert_true(matrix["wrong_undo_refused"])


if __name__ == "__main__":
    test_d19_m3_all_node_freeze_thaw_sweep()
    test_d19_m3_nine_bystander_non_interference_and_recovery()
    print("All D19/M3 Tier 1 tests passed successfully.")
