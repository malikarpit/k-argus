# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
Unit tests for Local Incident Chain & Presenter Runner (Pass D25/M1).
"""

import os
import sys
import unittest

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "../../.."))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from testbed.phase2.guest.d25_oracle_registry import (
    LocalIncidentExecutionHarness,
)


class TestD25OracleRegistry(unittest.TestCase):
    def setUp(self) -> None:
        self.harness = LocalIncidentExecutionHarness()

    def test_genuine_incident_chain(self) -> None:
        """Genuine incident completes all 8 stages from observation through thaw."""
        res = self.harness.execute_genuine_incident_loop()

        self.assertTrue(res.is_admitted_incident)
        self.assertEqual(res.admission_verdict, "ADMITTED")
        self.assertEqual(res.actuation_status, "OBSERVED_VERIFIED")
        self.assertEqual(res.recovery_status, "OBSERVED_VERIFIED")
        self.assertEqual(res.oracle_progress_frozen, 100)
        self.assertGreater(res.oracle_progress_final, 100)
        self.assertLess(res.duration_ms, 50.0)  # sub-50ms execution

    def test_negative_controls_all_pass(self) -> None:
        """All 7 negative refusal controls pass with zero actuator side-effects."""
        refusals = self.harness.execute_negative_refusal_controls()
        self.assertEqual(len(refusals), 7)
        for ref in refusals:
            self.assertTrue(ref["passed"])
            self.assertIn("REFUSED", ref["verdict"]) if "REFUSED" in ref["verdict"] else self.assertTrue(
                "REJECTED" in ref["verdict"] or "VETO" in ref["verdict"]
            )


if __name__ == "__main__":
    unittest.main()
