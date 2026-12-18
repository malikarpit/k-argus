# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
Unit tests for D27/M4 Final Read-Only Visual Workbench.
"""

import os
import sys
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../guest")))

from d27_audience_workbench import AudienceWorkbenchEngine


class TestD27AudienceWorkbench(unittest.TestCase):
    def setUp(self) -> None:
        self.engine = AudienceWorkbenchEngine()

    def test_build_workbench_data(self) -> None:
        data = self.engine.build_workbench_data()
        self.assertEqual(len(data["nodes"]), 10)
        self.assertEqual(data["nodes"][0]["node_id"], "node-01")
        self.assertEqual(data["nodes"][9]["node_id"], "node-10")

        # 5 baselines
        self.assertEqual(len(data["baselines"]), 5)
        comparator_ids = [b["comparator_id"] for b in data["baselines"]]
        self.assertEqual(comparator_ids, ["B0", "B1", "B2", "B3", "T1"])

        # Adaptation
        self.assertEqual(data["adaptation"]["active_profile"], "BASELINE_STABLE")
        self.assertEqual(data["adaptation"]["active_epoch"], 4)

        # Consequence
        self.assertAlmostEqual(data["consequence"]["retry_amplification"], 1.25)
        self.assertEqual(data["consequence"]["action"], "FREEZE")

        # Token audit
        self.assertEqual(len(data["token_audit"]["token_id_hash"]), 64)

    def test_zero_mutation_barrier(self) -> None:
        html = self.engine.render_html_workbench()
        ok, violations = self.engine.verify_zero_mutation_barrier(html)
        self.assertTrue(ok, f"Zero mutation barrier violated: {violations}")
        self.assertEqual(len(violations), 0)

        # Confirm essential sections are rendered
        self.assertIn("K-ARGUS Security Workbench (Read-Only)", html)
        self.assertIn("Ten-Node Distributed Cluster Matrix", html)
        self.assertIn("Same-Snapshot 5-Way Baseline Comparison", html)
        self.assertIn("Cryptographic Admission & Token Verification Ledger", html)

    def test_disconnected_and_stale_node_handling(self) -> None:
        data = self.engine.build_workbench_data(is_disconnected_simulated=True)
        # Node 9 is disconnected
        node9 = next(n for n in data["nodes"] if n["node_id"] == "node-09")
        self.assertEqual(node9["status"], "DISCONNECTED")

        html = self.engine.render_html_workbench(data)
        self.assertIn("DISCONNECTED", html)

    def test_display_flood_resilience(self) -> None:
        res = self.engine.simulate_display_flood_resilience(request_count=200)
        self.assertEqual(res["requests_serviced"], 200)
        self.assertFalse(res["datapath_affected"])
        self.assertTrue(res["security_invariants_preserved"])
        self.assertEqual(res["recovery_deadline_impact_ms"], 0.0)


if __name__ == "__main__":
    unittest.main()
