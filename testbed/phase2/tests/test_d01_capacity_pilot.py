# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
Unit tests for D01/M3 Bounded Ten-Component Non-Actuating Capacity Pilot.
"""

import shutil
import tempfile
import unittest
from pathlib import Path

from testbed.phase2.guest.d01_capacity_pilot import (
    CapacityPilotRefusal,
    TenComponentCapacityPilot,
)


class TestD01CapacityPilot(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="kargus-d01m3-test-"))
        self.pilot = TenComponentCapacityPilot("e2erun-d01m3-test-01", base_dir=self.tmp)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_capacity_pilot_execution_and_scaling(self):
        report = self.pilot.execute_pilot()
        self.assertEqual(len(report.stages), 4)

        counts = [s.component_count for s in report.stages]
        self.assertEqual(counts, [1, 2, 5, 10])

        # Verify aggregate RSS scaling within nominal target (<= 32 MB)
        final_stage = report.stages[-1]
        self.assertEqual(final_stage.component_count, 10)
        self.assertLessEqual(final_stage.aggregate_rss_bytes, 32 * 1024 * 1024)
        self.assertLessEqual(final_stage.cpu_percent_estimate, 0.5)

        # Verify build limit and decision
        self.assertEqual(report.build_job_limit, 2)
        self.assertEqual(report.provisional_allocation_decision, "SUPPORTED")
        self.assertGreaterEqual(len(report.limitations), 2)

    def test_zero_actuation_invariance(self):
        """Verifies strictly non-actuating pilot execution."""
        report = self.pilot.execute_pilot()
        for stage in report.stages:
            self.assertEqual(stage.actuations_attempted, 0, "Non-actuating pilot attempted actuation!")

    def test_pressure_threshold_refusal(self):
        """Artificially small ceiling triggers pressure stop threshold."""
        self.pilot.max_aggregate_rss_ceiling_bytes = 1000  # Impossibly small
        with self.assertRaises(CapacityPilotRefusal) as ctx:
            self.pilot.execute_pilot()
        self.assertEqual(ctx.exception.code, "PRESSURE_STOP_THRESHOLD_EXCEEDED")


if __name__ == "__main__":
    unittest.main()
