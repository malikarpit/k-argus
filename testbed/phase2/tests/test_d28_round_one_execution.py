# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
Unit tests for Pass D28/M5 Final Test Round 1 Execution & Defect Closure.
"""

import os
import sys
import unittest

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "../../.."))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from testbed.phase2.guest.d28_round_one_execution import (
    DefectCategory,
    DefectStatus,
    RoundOneExecutionEngine,
)


class TestD28RoundOneExecution(unittest.TestCase):
    def setUp(self) -> None:
        self.engine = RoundOneExecutionEngine()

    def test_01_defect_ledger_closure(self) -> None:
        """Verify that all historical defect triage entries are 100% closed."""
        self.assertGreater(len(self.engine.defect_ledger), 0)
        open_defects = [d for d in self.engine.defect_ledger if d.status == DefectStatus.OPEN]
        self.assertEqual(len(open_defects), 0, f"Found open defects: {open_defects}")

        # Check defect fields
        for d in self.engine.defect_ledger:
            self.assertTrue(len(d.defect_id) > 0)
            self.assertTrue(len(d.root_cause) > 0)
            self.assertTrue(len(d.resolution) > 0)
            self.assertTrue(len(d.regression_test) > 0)

    def test_02_round_one_campaign_execution(self) -> None:
        """Verify planned rows remain unexecuted."""
        summary = self.engine.execute_round_one_campaign()
        self.assertEqual(summary.total_cases_planned, 238)
        self.assertEqual(summary.total_cases_executed, 0)
        self.assertEqual(summary.total_passed, 0)
        self.assertEqual(summary.total_failed, 0)
        self.assertEqual(summary.total_skipped, 0)
        self.assertEqual(summary.total_blocked, summary.total_cases_planned)
        self.assertEqual(summary.unresolved_defects, None)
        self.assertEqual(summary.to_dict()["status"], "NOT_RUN")

    def test_03_candidate_freeze_hash(self) -> None:
        """Verify a planning-only run leaves the candidate hash empty."""
        summary = self.engine.execute_round_one_campaign()
        self.assertEqual(summary.candidate_freeze_hash, "")


if __name__ == "__main__":
    unittest.main()
