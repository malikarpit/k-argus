# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
Unit tests for D06/M3 Complete Supported Observation Modalities Sweep.
"""

import unittest

from testbed.phase2.guest.d06_all_node_modality_sweep import (
    AllNodeModalitySweepHarness,
    MODALITIES,
    NODE_COUNT,
    UNAVAILABLE_ABI_FIELDS,
)


class TestD06AllNodeModalitySweep(unittest.TestCase):
    def setUp(self):
        self.harness = AllNodeModalitySweepHarness("e2erun-d06m3-test-01")

    def test_all_ten_nodes_modality_sweep_reconciled(self):
        """Executes sweep across all 10 nodes and verifies complete event reconciliation."""
        report = self.harness.execute_all_node_sweep()
        self.assertEqual(report["total_nodes"], 10)
        self.assertEqual(report["reconciled_nodes"], 10)
        self.assertTrue(report["all_reconciled"])
        self.assertEqual(report["total_events_observed"], 70)  # 7 events * 10 nodes
        self.assertEqual(set(report["modalities_verified"]), set(MODALITIES))

        for nr in report["node_results"]:
            self.assertEqual(nr["status"], "RECONCILED")
            self.assertEqual(nr["events_expected"], 7)
            self.assertEqual(nr["events_observed"], 7)
            self.assertEqual(nr["matched_events"], 7)
            self.assertEqual(nr["missing_events"], 0)

    def test_attempt_vs_effect_distinction(self):
        """Verifies clear distinction between ATTEMPT and EFFECT phases in FILE and CONNECT."""
        stream = self.harness.generate_simulated_modality_stream("node-03")
        phases_by_modality = {}
        for ev in stream:
            phases_by_modality.setdefault(ev.modality, set()).add(ev.phase)

        self.assertIn("ATTEMPT", phases_by_modality["FILE"])
        self.assertIn("EFFECT", phases_by_modality["FILE"])
        self.assertIn("ATTEMPT", phases_by_modality["CONNECT"])
        self.assertIn("EFFECT", phases_by_modality["CONNECT"])

    def test_temporal_monotonicity_and_identity(self):
        """Verifies 5-point temporal coordinate monotonicity and 5-part identity."""
        stream = self.harness.generate_simulated_modality_stream("node-05")
        for ev in stream:
            self.assertTrue(ev.temporal.validate_monotonicity())
            self.assertEqual(ev.identity.node_id, "node-05")
            self.assertTrue(ev.identity.spiffe_id.startswith("spiffe://kargus.mesh/node/node-05"))
            self.assertGreater(ev.identity.pid, 0)
            self.assertGreater(ev.identity.ppid, 0)

    def test_unavailable_abi_fields_listing(self):
        """Explicitly listed unavailable ABI fields."""
        report = self.harness.execute_all_node_sweep()
        self.assertEqual(report["unavailable_abi_fields"], UNAVAILABLE_ABI_FIELDS)
        self.assertIn("selinux_sid_context", report["unavailable_abi_fields"])


if __name__ == "__main__":
    unittest.main()
