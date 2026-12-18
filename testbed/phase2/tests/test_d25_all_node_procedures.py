# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
Unit tests for All-Node Procedural Catalogue and Milestone M3 Exit Gate Certifier.
"""

from __future__ import annotations

import unittest

from testbed.phase2.guest.d25_all_node_procedures import (
    AllNodeProceduralCatalogue,
)


class TestD25AllNodeProcedures(unittest.TestCase):

    def setUp(self) -> None:
        self.catalogue = AllNodeProceduralCatalogue()

    def test_all_procedures_pass(self) -> None:
        """
        Pass D25/M3: Executes all 6 procedures across 10 nodes, 90 directed routes,
        and 3 scoped reversible effect backends.
        """
        res = self.catalogue.run_full_catalogue()
        self.assertTrue(res["all_passed"])
        self.assertEqual(res["total_procedures"], 6)
        self.assertEqual(res["nodes_in_mesh"], 10)
        self.assertEqual(res["directed_routes_in_mesh"], 90)
        self.assertEqual(res["reversible_effects_supported"], 3)

        for proc in res["procedures"]:
            self.assertTrue(proc["passed"], f"Procedure {proc['procedure_id']} failed: {proc['details']}")
            self.assertEqual(proc["nodes_participating"], 10)
            self.assertEqual(proc["routes_participating"], 90)
            self.assertEqual(proc["bystanders_verified"], 9)

    def test_certify_milestone_m3_exit_gate(self) -> None:
        """Verifies authoritative exit gate certification for Milestone M3 (Ten-Node Integration)."""
        cert = self.catalogue.certify_milestone_m3_exit_gate()
        self.assertTrue(cert["certified"])
        self.assertEqual(cert["milestone"], "M3")
        self.assertEqual(cert["exit_gate_verdict"], "M3_PASS_CERTIFIED")
        self.assertEqual(cert["total_passes"], 19)
        self.assertEqual(len(cert["passes_certified"]), 19)


if __name__ == "__main__":
    unittest.main()
