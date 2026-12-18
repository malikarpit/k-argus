# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
Tier 1 Feature Tests: Phase II Pass D04/M3.
Comprehensive verification for Pass D04/M3:
- Concurrent deployment of ten complete zone-isolated node stacks (60 daemons total)
- 10-of-10 readiness matrix with signed readiness markers per row
- Fault containment: killing node 7's assessor makes only that stage unready
- False 10-of-10 badge rejection under single daemon failure
- Non-degrading recovery of faulted daemon back to full 10-of-10 status
"""

import os
import shutil
import sys
import tempfile
from pathlib import Path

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
    assert_not_in,
    assert_true,
)

from testbed.phase2.guest.d04_ten_stack_ramp import (
    TenNodeStackManager,
    NODE_COUNT,
)


def test_d04_m3_ten_stack_deployment_and_readiness_matrix() -> None:
    """Pass D04/M3: Validates ten complete node stacks and 10/10 readiness matrix."""
    tmp = Path(tempfile.mkdtemp(prefix="kargus-d04m3-e2e-"))
    try:
        mgr = TenNodeStackManager("e2erun-d04m3-ramp-01", base_dir=tmp)
        mgr.start_all_stacks()

        matrix = mgr.sample_readiness_matrix()
        assert_equal(matrix.total_nodes, 10)
        assert_equal(matrix.ready_nodes, 10)
        assert_true(matrix.all_ready)
        assert_equal(matrix.badge, "10/10_NODES_READY")

        # Verify all 10 rows have 6 ready daemons and distinct signed markers
        seen_markers = set()
        for row in matrix.rows:
            assert_true(row.node_ready)
            assert_equal(len(row.daemons), 6)
            for dname, state in row.daemons.items():
                assert_equal(state, "READY")
            assert_not_in(row.signed_marker, seen_markers)
            seen_markers.add(row.signed_marker)

        mgr.stop_all_stacks()
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_d04_m3_node_7_assessor_kill_containment() -> None:
    """Pass D04/M3: Verifies killing node 7's assessor makes only that stage unready and rejects false badges."""
    tmp = Path(tempfile.mkdtemp(prefix="kargus-d04m3-kill7-"))
    try:
        mgr = TenNodeStackManager("e2erun-d04m3-ramp-02", base_dir=tmp)
        mgr.start_all_stacks()

        # Pre-fault check
        m1 = mgr.sample_readiness_matrix()
        assert_equal(m1.badge, "10/10_NODES_READY")

        # Kill node-07's assessor
        mgr.kill_daemon("node-07", "assessor")

        # Sample matrix during fault
        m_fault = mgr.sample_readiness_matrix()
        assert_equal(m_fault.ready_nodes, 9)
        assert_false(m_fault.all_ready)
        assert_equal(m_fault.badge, "9/10_NODES_READY")  # False 10/10 badge strictly rejected!

        # Verify only node-07 is degraded
        rows_by_id = {r.node_id: r for r in m_fault.rows}
        assert_false(rows_by_id["node-07"].node_ready)
        assert_equal(rows_by_id["node-07"].daemons["assessor"], "DEGRADED")
        assert_equal(rows_by_id["node-07"].signed_marker, "NOT_READY")

        # Verify all other 9 nodes remain healthy
        for i in range(1, 11):
            nid = f"node-{i:02d}"
            if nid != "node-07":
                assert_true(rows_by_id[nid].node_ready)
                assert_not_equal(rows_by_id[nid].signed_marker, "NOT_READY")

        # Recover node-07's assessor
        mgr.recover_daemon("node-07", "assessor")
        m_rec = mgr.sample_readiness_matrix()
        assert_equal(m_rec.ready_nodes, 10)
        assert_true(m_rec.all_ready)
        assert_equal(m_rec.badge, "10/10_NODES_READY")

        mgr.stop_all_stacks()
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
