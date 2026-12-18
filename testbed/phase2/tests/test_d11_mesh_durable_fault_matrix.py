# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""Unit tests for Pass D11/M3 All-Node Durable Queue, Recipient Fairness, and Fault Matrix."""

import unittest

from testbed.phase2.guest.d11_mesh_durable_fault_matrix import (
    SpoolError,
    TenNodeDurableMeshEngine,
)


class TestD11MeshDurableFaultMatrix(unittest.TestCase):
    def setUp(self):
        self.engine = TenNodeDurableMeshEngine()

    def test_recipient_fairness_unresponsive_peer_isolation(self):
        """Unresponsive peer (node-03) does not block deliveries to healthy siblings (node-02, node-04)."""
        src = "node-01"
        now_ns = 1_700_000_000_000_000_000

        # Enqueue for node-02, node-03, node-04
        self.engine.enqueue(src, "node-02", b"msg_to_n02", now_ns)
        self.engine.enqueue(src, "node-03", b"msg_to_n03", now_ns)
        self.engine.enqueue(src, "node-04", b"msg_to_n04", now_ns)

        # Partition node-03
        self.engine.partitioned_nodes.add("node-03")

        # Deliver
        counts = self.engine.deliver_round_robin(src, now_ns + 1_000_000)

        # node-02 and node-04 delivered; node-03 stayed pending
        self.assertEqual(counts["node-02"], 1)
        self.assertEqual(counts["node-04"], 1)
        self.assertEqual(counts["node-03"], 0)

        self.assertEqual(self.engine.accounting[src]["node-02"].delivered, 1)
        self.assertEqual(self.engine.accounting[src]["node-04"].delivered, 1)
        self.assertEqual(self.engine.accounting[src]["node-03"].pending, 1)
        self.assertTrue(self.engine.verify_all_reconciled())

    def test_crash_cut_points(self):
        """Tests Cut 2 (death before commit) and Cut 4 (lost ACK deduplication)."""
        src = "node-02"
        dst = "node-05"
        now_ns = 1_700_000_000_000_000_000

        # Cut 2: Death before commit
        rec_none = self.engine.enqueue(src, dst, b"phantom", now_ns, simulate_crash_before_commit=True)
        self.assertIsNone(rec_none)
        self.assertEqual(self.engine.accounting[src][dst].enqueued, 0)

        # Cut 4: Lost ACK deduplication
        rec = self.engine.enqueue(src, dst, b"idempotent_data", now_ns)
        self.assertIsNotNone(rec)

        # Delivery 1
        self.engine.deliver_round_robin(src, now_ns + 1_000_000)
        self.assertEqual(self.engine.accounting[src][dst].delivered, 1)

        # Simulate redelivery (as if ACK was lost)
        rec.state = "PENDING"
        self.engine.accounting[src][dst].pending += 1
        self.engine.accounting[src][dst].delivered -= 1

        self.engine.deliver_round_robin(src, now_ns + 2_000_000)
        self.assertEqual(self.engine.accounting[src][dst].delivered, 1)
        self.assertEqual(self.engine.accounting[src][dst].duplicates_ignored, 1)
        self.assertTrue(self.engine.verify_all_reconciled())

    def test_retention_and_atomic_compaction(self):
        """Tests Cut 8 (60s retention expiration) and Cut 9 (atomic spool compaction)."""
        src = "node-06"
        dst = "node-07"
        now_ns = 1_700_000_000_000_000_000

        # Enqueue item with 60s TTL
        self.engine.enqueue(src, dst, b"retained_item", now_ns, ttl_ns=60_000_000_000)

        # Advance past 60s
        self.engine.deliver_round_robin(src, now_ns + 65_000_000_000)
        acct = self.engine.accounting[src][dst]
        self.assertEqual(acct.expired_dropped, 1)
        self.assertEqual(acct.pending, 0)

        # Cut 9: Compact spool
        reclaimed = self.engine.compact_spool(src, dst)
        self.assertGreater(reclaimed, 0)
        self.assertEqual(acct.reclaimed_bytes, reclaimed)
        self.assertTrue(self.engine.verify_all_reconciled())

    def test_spool_quota_full_refusal(self):
        """Cut 6: Quota exhaustion fails closed with ERR_SPOOL_FULL without data corruption."""
        engine = TenNodeDurableMeshEngine(max_spool_bytes=200)  # Very small quota
        src = "node-08"
        dst = "node-09"
        now_ns = 1_700_000_000_000_000_000

        # Fill quota
        engine.enqueue(src, dst, b"A" * 100, now_ns)

        # Exceed quota
        with self.assertRaises(SpoolError) as ctx:
            engine.enqueue(src, dst, b"B" * 150, now_ns)
        self.assertEqual(ctx.exception.code, "ERR_SPOOL_FULL")


if __name__ == "__main__":
    unittest.main()
