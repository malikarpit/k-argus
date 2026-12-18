# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
Unit tests for D24/M4 Full Analysis & Console Display Nominal and Endurance Qualification.
"""

import os
import sys
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../guest")))

from d24_full_analysis_qualification import (
    STAGE_BUDGETS_US,
    FullAnalysisQualificationHarness,
)


class TestD24FullAnalysisQualification(unittest.TestCase):
    def setUp(self) -> None:
        self.harness = FullAnalysisQualificationHarness()

    def test_stagewise_microbenchmarks(self) -> None:
        bench = self.harness.run_stagewise_microbenchmarks(sample_count=50)
        self.assertIn("L_obs_us", bench)
        self.assertIn("L_norm_us", bench)
        self.assertIn("L_evid_us", bench)
        self.assertIn("L_dist_us", bench)
        self.assertIn("L_assess_us", bench)
        self.assertIn("L_auth_us", bench)
        self.assertIn("L_act_us", bench)
        self.assertIn("L_E2E_us", bench)

        # L_E2E must satisfy <= 10000 us (10 ms)
        self.assertLessEqual(bench["L_E2E_us"], STAGE_BUDGETS_US["L_E2E"])

    def test_nominal_repetitions_cold_warm(self) -> None:
        rep1 = self.harness.execute_nominal_repetition("Rep-1-Cold", is_warm=False, event_count=100)
        rep2 = self.harness.execute_nominal_repetition("Rep-2-Warm", is_warm=True, event_count=100)
        rep3 = self.harness.execute_nominal_repetition("Rep-3-Warm", is_warm=True, event_count=100)

        self.assertEqual(rep1.events_processed, 100)
        self.assertEqual(rep2.events_processed, 100)
        self.assertEqual(rep3.events_processed, 100)

        # Zero nominal loss
        self.assertEqual(rep1.event_loss_count, 0)
        self.assertEqual(rep2.event_loss_count, 0)
        self.assertEqual(rep3.event_loss_count, 0)

        self.assertGreater(rep1.throughput_eps, 0.0)

    def test_endurance_qualification_trial(self) -> None:
        endurance = self.harness.execute_endurance_qualification(cycle_count=200)
        self.assertEqual(endurance["status"], "PASS")
        self.assertEqual(endurance["total_unexplained_loss"], 0)
        self.assertLessEqual(endurance["max_queue_depth_observed"], 16)
        self.assertFalse(endurance["memory_leak_detected"])

    def test_full_qualification_report_generation(self) -> None:
        report = self.harness.generate_full_report()
        self.assertTrue(report.budgets_satisfied)
        self.assertTrue(report.zero_loss_satisfied)
        self.assertEqual(len(report.nominal_repetitions), 3)

        d = report.to_dict()
        self.assertEqual(d["summary"]["verdict"], "PASS_QUALIFIED")
        self.assertEqual(d["summary"]["rep_count"], 3)


if __name__ == "__main__":
    unittest.main()
