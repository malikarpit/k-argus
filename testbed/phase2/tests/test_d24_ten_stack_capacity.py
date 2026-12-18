# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
Unit tests for Ten-Stack Runtime Capacity & Workload Qualification for Pass D24/M3.
"""

from __future__ import annotations

import unittest

from testbed.phase2.guest.d24_ten_stack_capacity import (
    ADR0027_NOMINAL_TARGETS,
    LATENCY_BUDGETS_US,
    TenStackCapacityQualifier,
)


class TestD24TenStackCapacity(unittest.TestCase):

    def setUp(self) -> None:
        self.qualifier = TenStackCapacityQualifier()

    def test_single_pipeline_cycle(self) -> None:
        """Verifies stagewise microsecond latencies for a single pipeline execution."""
        sample = self.qualifier.run_single_pipeline_cycle("node-02", 1)
        for stage in LATENCY_BUDGETS_US:
            self.assertIn(stage, sample)
            self.assertGreater(sample[stage], 0.0)
        self.assertLessEqual(sample["L_E2E"], LATENCY_BUDGETS_US["L_E2E"])

    def test_ten_stack_capacity_qualification(self) -> None:
        """
        Pass D24/M3: Evaluates 3 measured repetitions across all 10 nodes,
        confirming zero nominal loss, ADR-0027 nominal targets (<=32 MB RSS, <=0.5% CPU),
        and stagewise latency budgets.
        """
        res = self.qualifier.run_ten_stack_capacity_qualification()
        self.assertTrue(res["qualification_passed"])
        self.assertEqual(res["total_repetitions"], 3)
        self.assertEqual(res["ten_node_concurrency"], 10)
        self.assertTrue(res["zero_nominal_loss"])
        self.assertTrue(res["adr0027_rss_target_satisfied"])
        self.assertTrue(res["adr0027_cpu_target_satisfied"])
        self.assertTrue(res["latency_budgets_satisfied"])
        self.assertGreater(res["average_throughput_ops_sec"], 100.0)

    def test_repetition_metrics_structure(self) -> None:
        """Verifies statistical distributions (min, p50, p95, p99, max) are present."""
        rep = self.qualifier.measure_repetition(1, events_per_node=10, is_warm=True)
        self.assertEqual(rep.events_processed, 100)
        self.assertEqual(rep.nominal_drop_count, 0)
        self.assertLessEqual(rep.per_node_rss_mb, ADR0027_NOMINAL_TARGETS["per_node_max_rss_mb"])
        for stage, stats in rep.stage_latencies_us.items():
            self.assertIn("min", stats)
            self.assertIn("p50", stats)
            self.assertIn("p95", stats)
            self.assertIn("p99", stats)
            self.assertIn("max", stats)
            self.assertLessEqual(stats["min"], stats["p50"])
            self.assertLessEqual(stats["p50"], stats["p95"])
            self.assertLessEqual(stats["p95"], stats["max"])


if __name__ == "__main__":
    unittest.main()
