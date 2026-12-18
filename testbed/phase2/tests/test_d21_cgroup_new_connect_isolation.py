# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
Unit tests for Cgroup-Scoped New-Connect Network Isolation for Pass D21/M3.
"""

from __future__ import annotations

import unittest

from testbed.phase2.guest.d21_cgroup_new_connect_isolation import (
    CgroupNewConnectIsolationEngine,
    ConnectionState,
    TransportProtocol,
)


class TestD21CgroupNewConnectIsolation(unittest.TestCase):

    def setUp(self) -> None:
        self.engine = CgroupNewConnectIsolationEngine()

    def test_single_node_isolation_lifecycle(self) -> None:
        """
        Pass D21/M3: Proves pre-isolation connect, new-connect denial during isolation,
        established flow preservation, UDP datagram limitation visibility,
        management/mesh cgroup reachability, 9 bystander non-interference,
        and immediate post-release retry success.
        """
        res = self.engine.run_single_node_isolation_lifecycle("node-03")
        self.assertTrue(res["overall_pass"])
        self.assertEqual(res["target_node"], "node-03")
        self.assertEqual(res["bystander_count"], 9)
        self.assertTrue(res["new_connect_denied"])
        self.assertTrue(res["established_flow_maintained"])
        self.assertTrue(res["udp_limitation_visible"])
        self.assertTrue(res["control_plane_protected"])
        self.assertTrue(res["bystanders_active"])
        self.assertTrue(res["retry_success"])
        self.assertIn("NOT ALL-PACKET XDP", res["isolation_technology_label"])

    def test_sweep_all_ten_nodes(self) -> None:
        """Sweeps through all 10 nodes, proving per-node isolation and 9-bystander non-interference."""
        sweep = self.engine.sweep_all_ten_nodes()
        self.assertTrue(sweep["all_passed"])
        self.assertEqual(sweep["nodes_tested"], 10)
        for nid, r in sweep["per_node_results"].items():
            self.assertTrue(r["overall_pass"], f"Node {nid} isolation lifecycle failed")

    def test_negative_refusal_matrix(self) -> None:
        """Verifies protected cgroup, cross-node, and wrong undo token refusals."""
        mat = self.engine.run_negative_refusal_matrix()
        self.assertTrue(mat["protected_cgroup_refused"])
        self.assertTrue(mat["cross_node_refused"])
        self.assertTrue(mat["wrong_undo_refused"])


if __name__ == "__main__":
    unittest.main()
