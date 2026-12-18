# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
Unit Tests for D11/M2 Durable Queue, Fault Cut Points, and Metric Reconciliation.
"""

import os
import sys
import unittest
import tempfile
from pathlib import Path

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "../../.."))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from testbed.phase2.guest.d11_durable_queue_accounting import (
    DurableQueueManager,
    SpoolRecord,
    CompactionSummary,
    SpoolError,
)


class TestDurableQueueAccounting(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.spool_dir = Path(self.temp_dir.name)
        self.mgr = DurableQueueManager(node_id="node-01", spool_dir=self.spool_dir)

    def tearDown(self):
        self.mgr.cleanup()
        self.temp_dir.cleanup()

    def test_enqueue_and_delivery_positive(self):
        """Test normal enqueue, disk persistence, and peer delivery."""
        t0 = 1_700_000_000_000_000_000
        rec = self.mgr.enqueue("node-02", b"INCIDENT_SAMPLE_01", enqueued_utc_ns=t0)
        self.assertEqual(rec.state, "PENDING")
        self.assertEqual(self.mgr.metrics.records_enqueued, 1)
        self.assertEqual(self.mgr.metrics.records_pending, 1)

        # Deliver to peer
        delivered, expired = self.mgr.deliver_to_peer("node-02", current_time_ns=t0 + 1_000_000)
        self.assertEqual(delivered, 1)
        self.assertEqual(expired, 0)
        self.assertEqual(self.mgr.metrics.records_delivered, 1)
        self.assertEqual(self.mgr.metrics.records_pending, 0)
        self.assertTrue(self.mgr.metrics.verify_reconciliation())

    def test_cut1_unavailable_peer(self):
        """Cut 1: Unavailable peer holds pending items safely in queue without drop."""
        t0 = 1_700_000_000_000_000_000
        rec = self.mgr.enqueue("node-02", b"PENDING_ACROSS_OUTAGE", enqueued_utc_ns=t0)
        delivered, expired = self.mgr.deliver_to_peer(
            "node-02", current_time_ns=t0 + 5_000_000, simulate_peer_offline=True
        )
        self.assertEqual(delivered, 0)
        self.assertEqual(expired, 0)
        self.assertEqual(self.mgr.metrics.records_pending, 1)
        self.assertTrue(self.mgr.metrics.verify_reconciliation())

        # When peer comes back online
        delivered2, _ = self.mgr.deliver_to_peer("node-02", current_time_ns=t0 + 10_000_000)
        self.assertEqual(delivered2, 1)
        self.assertEqual(self.mgr.metrics.records_pending, 0)
        self.assertTrue(self.mgr.metrics.verify_reconciliation())

    def test_cut4_lost_ack_and_duplicate_idempotence(self):
        """Cut 4: Lost ACK triggers retry; receiver deduplicates without double actuation."""
        t0 = 1_700_000_000_000_000_000
        rec = self.mgr.enqueue("node-02", b"LOST_ACK_MESSAGE", enqueued_utc_ns=t0)

        # Attempt 1: Delivery succeeds, but ACK is lost in transit
        self.mgr.deliver_to_peer("node-02", current_time_ns=t0 + 1_000_000, simulate_lost_ack=True)
        self.assertEqual(rec.retry_count, 1)
        self.assertEqual(rec.state, "PENDING")  # Sender still treats as pending

        # Attempt 2: Sender retries; receiver recognizes duplicate in WAL
        delivered, _ = self.mgr.deliver_to_peer("node-02", current_time_ns=t0 + 2_000_000)
        self.assertEqual(delivered, 1)
        self.assertEqual(self.mgr.metrics.records_duplicate_ignored, 1)
        self.assertEqual(rec.state, "DELIVERED")
        self.assertTrue(rec.acked)
        self.assertTrue(self.mgr.metrics.verify_reconciliation())

    def test_cut6_spool_quota_exhaustion_refusal(self):
        """Cut 6: Quota exhaustion refuses new admissions without spool corruption."""
        tiny_mgr = DurableQueueManager(node_id="tiny", spool_dir=self.spool_dir, max_spool_bytes=200)
        t0 = 1_700_000_000_000_000_000
        # Enqueue 1: fits within 200 bytes
        tiny_mgr.enqueue("node-02", b"SMALL_PAYLOAD", enqueued_utc_ns=t0)

        # Enqueue 2: exceeds 200 bytes
        with self.assertRaises(SpoolError) as ctx:
            tiny_mgr.enqueue("node-02", b"X" * 300, enqueued_utc_ns=t0)
        self.assertEqual(ctx.exception.code, "ERR_SPOOL_FULL")

    def test_cut7_expiration_and_atomic_compaction(self):
        """Cut 7: Expired records dropped; compaction reclaims space atomically."""
        t0 = 1_700_000_000_000_000_000
        # 1. Enqueue message with 1s validity window
        self.mgr.enqueue("node-02", b"SHORT_LIVED", enqueued_utc_ns=t0, validity_window_ns=1_000_000_000)
        # 2. Enqueue message with 100s validity window
        self.mgr.enqueue("node-02", b"LONG_LIVED", enqueued_utc_ns=t0, validity_window_ns=100_000_000_000)

        # Current time at 5s (first message has expired!)
        t_after = t0 + 5_000_000_000
        delivered, expired = self.mgr.deliver_to_peer("node-02", current_time_ns=t_after)
        self.assertEqual(delivered, 1)  # Long lived delivered
        self.assertEqual(expired, 1)  # Short lived expired
        self.assertTrue(self.mgr.metrics.verify_reconciliation())

        # Perform compaction
        summary = self.mgr.compact_spool("node-02", current_time_ns=t_after)
        self.assertGreater(summary.initial_bytes, 0)
        self.assertGreater(summary.reclaimed_bytes, 0)
        self.assertEqual(summary.expired_dropped_records, 1)

    def test_per_recipient_fairness(self):
        """Failed/offline recipient (node-03) does not block healthy recipient (node-02)."""
        t0 = 1_700_000_000_000_000_000
        self.mgr.enqueue("node-03", b"OFFLINE_PEER_MSG", enqueued_utc_ns=t0)
        self.mgr.enqueue("node-02", b"HEALTHY_PEER_MSG", enqueued_utc_ns=t0)

        # Deliver to offline peer (0 delivered)
        d_offline, _ = self.mgr.deliver_to_peer("node-03", current_time_ns=t0 + 1_000_000, simulate_peer_offline=True)
        self.assertEqual(d_offline, 0)

        # Deliver to healthy peer (1 delivered!)
        d_healthy, _ = self.mgr.deliver_to_peer("node-02", current_time_ns=t0 + 1_000_000)
        self.assertEqual(d_healthy, 1)
        self.assertEqual(self.mgr.metrics.records_delivered, 1)
        self.assertEqual(self.mgr.metrics.records_pending, 1)  # Only node-03 remains pending
        self.assertTrue(self.mgr.metrics.verify_reconciliation())


if __name__ == "__main__":
    unittest.main()
