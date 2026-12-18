# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
Tier 1 Feature Tests: Phase II Pass D21/M3.
Comprehensive verification for Pass D21/M3:
- Cgroup-scoped new-connect isolation backend against controlled per-node network sinks
- Management, mesh, and recovery services protected strictly by cgroup ownership
- Successful new connect before isolation, denied new connect during isolation, success after exact release
- Established TCP flows remain connected (explicitly outside new-connect hook promise)
- UDP datagram flows remain deliverable (explicit UDP limitation visible)
- Explicit label: CGROUP_SCOPED_NEW_CONNECT_FILTER (NOT ALL-PACKET XDP)
- Ten-node non-interference: target isolated, 9 bystanders completely unaffected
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

from testbed.phase2.guest.d21_cgroup_new_connect_isolation import (
    CgroupNewConnectIsolationEngine,
    ConnectionState,
    TransportProtocol,
)


def test_d21_m3_cgroup_new_connect_isolation_lifecycle() -> None:
    """Pass D21/M3: Validates new-connect isolation, established flow preservation, and exact release."""
    engine = CgroupNewConnectIsolationEngine()
    res = engine.run_single_node_isolation_lifecycle("node-05")

    assert_true(res["overall_pass"])
    assert_equal(res["target_node"], "node-05")
    assert_equal(res["bystander_count"], 9)
    assert_true(res["new_connect_denied"])
    assert_true(res["established_flow_maintained"])
    assert_true(res["udp_limitation_visible"])
    assert_true(res["control_plane_protected"])
    assert_true(res["bystanders_active"])
    assert_true(res["retry_success"])
    assert_in("NOT ALL-PACKET XDP", res["isolation_technology_label"])


def test_d21_m3_all_ten_nodes_isolation_sweep_and_safety_matrix() -> None:
    """Pass D21/M3: Validates ten-node isolation sweep and negative refusal matrix."""
    engine = CgroupNewConnectIsolationEngine()

    sweep = engine.sweep_all_ten_nodes()
    assert_true(sweep["all_passed"])
    assert_equal(sweep["nodes_tested"], 10)

    for nid, r in sweep["per_node_results"].items():
        assert_true(r["overall_pass"])
        assert_true(r["new_connect_denied"])
        assert_true(r["control_plane_protected"])
        assert_true(r["bystanders_active"])
        assert_true(r["retry_success"])

    # Negative bounds
    mat = engine.run_negative_refusal_matrix()
    assert_true(mat["protected_cgroup_refused"])
    assert_true(mat["cross_node_refused"])
    assert_true(mat["wrong_undo_refused"])


if __name__ == "__main__":
    test_d21_m3_cgroup_new_connect_isolation_lifecycle()
    test_d21_m3_all_ten_nodes_isolation_sweep_and_safety_matrix()
    print("All D21/M3 Tier 1 tests passed successfully.")
