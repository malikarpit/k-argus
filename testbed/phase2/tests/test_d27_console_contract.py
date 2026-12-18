# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
Unit tests for Read-Only Console Contract & Schema Smoke (Pass D27/M1).
"""

import os
import sys
import unittest

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "../../.."))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from testbed.phase2.guest.d27_console_contract import (
    CONSOLE_CONTRACT_SCHEMA_VERSION,
    ReadOnlyConsoleConsumer,
)


class TestD27ConsoleContract(unittest.TestCase):
    def setUp(self) -> None:
        self.consumer = ReadOnlyConsoleConsumer()

    def test_zero_mutation_barrier(self) -> None:
        """Display plane possesses zero mutation methods or actuator handles."""
        is_safe, violations = self.consumer.verify_zero_mutation_barrier()
        self.assertTrue(is_safe, f"Mutation violations detected: {violations}")
        self.assertEqual(len(violations), 0)

    def test_schema_compliance_and_ten_node_matrix(self) -> None:
        """Emitted console snapshot conforms to contract schema and represents all 10 nodes."""
        snapshot = self.consumer.build_console_snapshot()

        self.assertEqual(snapshot.schema_version, CONSOLE_CONTRACT_SCHEMA_VERSION)
        self.assertEqual(snapshot.cluster_readiness, "READY")
        self.assertEqual(len(snapshot.node_matrix), 10)

        # Check nodes N01 through N10 are all present
        node_ids = {n.node_id for n in snapshot.node_matrix}
        expected_ids = {f"N{i:02d}" for i in range(1, 11)}
        self.assertEqual(node_ids, expected_ids)

        # Check system metrics present
        self.assertIn("resident_memory_mb", snapshot.system_metrics)
        self.assertIn("host_cpu_percent", snapshot.system_metrics)

    def test_polling_flood_resilience(self) -> None:
        """Display polling flood services requests rapidly without degrading backend."""
        res = self.consumer.simulate_polling_flood_resilience(request_count=100)
        self.assertEqual(res["requests_serviced"], 100)
        self.assertFalse(res["backend_degraded"])
        self.assertGreater(res["throughput_req_per_sec"], 500.0)


if __name__ == "__main__":
    unittest.main()
