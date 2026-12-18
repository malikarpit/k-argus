# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
Unit tests for D04/M3 Launch Ten Complete Zone-Isolated Stacks Ramp.
"""

import shutil
import tempfile
import unittest
from pathlib import Path

from testbed.phase2.guest.d04_ten_stack_ramp import (
    TenNodeStackManager,
    NODE_COUNT,
)


class TestD04TenStackRamp(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="kargus-d04m3-test-"))
        self.manager = TenNodeStackManager("e2erun-d04m3-test-01", base_dir=self.tmp)

    def tearDown(self):
        self.manager.stop_all_stacks()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_ten_stack_startup_and_10_of_10_badge(self):
        """Starts all 10 stacks and verifies 10/10 badge and valid signed markers."""
        self.manager.start_all_stacks()
        matrix = self.manager.sample_readiness_matrix()

        self.assertEqual(matrix.total_nodes, 10)
        self.assertEqual(matrix.ready_nodes, 10)
        self.assertTrue(matrix.all_ready)
        self.assertEqual(matrix.badge, "10/10_NODES_READY")
        self.assertEqual(len(matrix.rows), 10)

        for row in matrix.rows:
            self.assertTrue(row.node_ready)
            self.assertNotEqual(row.signed_marker, "NOT_READY")
            self.assertEqual(len(row.daemons), 6)
            for dname, state in row.daemons.items():
                self.assertEqual(state, "READY")

    def test_node_7_assessor_kill_containment(self):
        """Killing node 7's assessor degrades only node 7 and rejects false 10/10 badges."""
        self.manager.start_all_stacks()

        # Pre-fault matrix: 10/10
        m_pre = self.manager.sample_readiness_matrix()
        self.assertEqual(m_pre.badge, "10/10_NODES_READY")

        # Kill node-07's assessor
        self.manager.kill_daemon("node-07", "assessor")

        # Post-fault matrix: MUST be 9/10, rejecting false 10/10 badge
        m_fault = self.manager.sample_readiness_matrix()
        self.assertEqual(m_fault.ready_nodes, 9)
        self.assertFalse(m_fault.all_ready)
        self.assertEqual(m_fault.badge, "9/10_NODES_READY")

        # Verify only node-07 is degraded
        rows_by_id = {r.node_id: r for r in m_fault.rows}
        self.assertFalse(rows_by_id["node-07"].node_ready)
        self.assertEqual(rows_by_id["node-07"].daemons["assessor"], "DEGRADED")
        self.assertEqual(rows_by_id["node-07"].signed_marker, "NOT_READY")

        # Verify all other 9 nodes remain 100% READY
        for i in range(1, 11):
            nid = f"node-{i:02d}"
            if nid != "node-07":
                self.assertTrue(rows_by_id[nid].node_ready, f"Node {nid} was unexpectedly degraded!")
                self.assertNotEqual(rows_by_id[nid].signed_marker, "NOT_READY")

        # Recover node-07's assessor
        self.manager.recover_daemon("node-07", "assessor")
        m_rec = self.manager.sample_readiness_matrix()
        self.assertEqual(m_rec.ready_nodes, 10)
        self.assertTrue(m_rec.all_ready)
        self.assertEqual(m_rec.badge, "10/10_NODES_READY")


if __name__ == "__main__":
    unittest.main()
