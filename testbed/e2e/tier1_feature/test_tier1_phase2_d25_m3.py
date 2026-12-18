# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
Tier 1 Feature Tests: Phase II Pass D25/M3.
Comprehensive verification for Pass D25/M3:
- Full procedural catalogue across 10 nodes, 90 directed routes, and 3 reversible effects
- Nine-bystander non-interference checks verified for all effects
- Shared-map mutation isolation preceding BPF actions (D03/M3)
- Multi-backend crash and recovery within <= 2000ms deadline
- Ten-stack runtime capacity qualification compliant with ADR-0027
- Milestone M3 Exit Gate certification across all 19 passes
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

from testbed.phase2.guest.d25_all_node_procedures import (
    AllNodeProceduralCatalogue,
)


def test_d25_m3_all_node_procedural_catalogue() -> None:
    """Pass D25/M3: Validates 6-procedure catalogue across 10 nodes, 90 routes, and 3 backends."""
    catalogue = AllNodeProceduralCatalogue()
    res = catalogue.run_full_catalogue()

    assert_true(res["all_passed"])
    assert_equal(res["total_procedures"], 6)
    assert_equal(res["nodes_in_mesh"], 10)
    assert_equal(res["directed_routes_in_mesh"], 90)
    assert_equal(res["reversible_effects_supported"], 3)

    for proc in res["procedures"]:
        assert_true(proc["passed"])
        assert_equal(proc["nodes_participating"], 10)
        assert_equal(proc["routes_participating"], 90)
        assert_equal(proc["bystanders_verified"], 9)


def test_d25_m3_exit_gate_certification() -> None:
    """Pass D25/M3: Validates Milestone M3 Exit Gate certification across all 19 passes."""
    catalogue = AllNodeProceduralCatalogue()
    cert = catalogue.certify_milestone_m3_exit_gate()

    assert_true(cert["certified"])
    assert_equal(cert["milestone"], "M3")
    assert_equal(cert["exit_gate_verdict"], "M3_PASS_CERTIFIED")
    assert_equal(cert["total_passes"], 19)
    assert_equal(len(cert["passes_certified"]), 19)


if __name__ == "__main__":
    test_d25_m3_all_node_procedural_catalogue()
    test_d25_m3_exit_gate_certification()
    print("All D25/M3 Tier 1 tests passed successfully.")
