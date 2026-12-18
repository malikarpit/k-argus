# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
Unit tests for Pass D07/M1 Multi-Stage Loss Reconciler.
"""

import unittest
try:
    from testbed.phase2.guest.d07_loss_reconciler import (
        StageDropCounters,
        reconcile_stage_loss,
        parse_kargus_drops_dump,
    )
except ModuleNotFoundError:
    from d07_loss_reconciler import (
        StageDropCounters,
        reconcile_stage_loss,
        parse_kargus_drops_dump,
    )


class TestD07LossReconciler(unittest.TestCase):
    def test_nominal_zero_loss(self):
        attempt_id = "ATTEMPT_001"
        emitted = [
            {"event_id": f"EV_{i}", "attempt_id": attempt_id}
            for i in range(100)
        ]
        admitted = {f"EV_{i}" for i in range(100)}
        drops = StageDropCounters(kernel_drops=0, broker_queue_drops=0, receiver_drops=0)

        res = reconcile_stage_loss(attempt_id, emitted, admitted, drops)
        self.assertEqual(res.status, "PASS_NOMINAL")
        self.assertEqual(res.unexplained_loss, 0)
        self.assertEqual(res.total_emitted, 100)
        self.assertEqual(res.total_admitted, 100)
        self.assertFalse(res.cross_attempt_spliced)

    def test_saturated_accounted_loss(self):
        attempt_id = "ATTEMPT_BURST"
        emitted = [
            {"event_id": f"EV_{i}", "attempt_id": attempt_id}
            for i in range(1000)
        ]
        # 800 admitted, 150 dropped in kernel ring buffer, 50 dropped in broker queue
        admitted = {f"EV_{i}" for i in range(800)}
        drops = StageDropCounters(kernel_drops=150, broker_queue_drops=50, receiver_drops=0)

        res = reconcile_stage_loss(attempt_id, emitted, admitted, drops)
        self.assertEqual(res.status, "PASS_SATURATED_ACCOUNTED")
        self.assertEqual(res.unexplained_loss, 0)
        self.assertEqual(res.total_emitted, 1000)
        self.assertEqual(res.total_admitted, 800)
        self.assertEqual(res.drop_counters.total_drops, 200)

    def test_unexplained_loss_fails(self):
        attempt_id = "ATTEMPT_LEAK"
        emitted = [
            {"event_id": f"EV_{i}", "attempt_id": attempt_id}
            for i in range(100)
        ]
        # 80 admitted, but only 10 accounted drops => 10 unexplained drops
        admitted = {f"EV_{i}" for i in range(80)}
        drops = StageDropCounters(kernel_drops=10, broker_queue_drops=0, receiver_drops=0)

        res = reconcile_stage_loss(attempt_id, emitted, admitted, drops)
        self.assertEqual(res.status, "FAIL_UNEXPLAINED_LOSS")
        self.assertEqual(res.unexplained_loss, 10)

    def test_cross_attempt_splicing_fails(self):
        attempt_id = "ATTEMPT_CURRENT"
        emitted = [
            {"event_id": "EV_01", "attempt_id": "ATTEMPT_CURRENT"},
            {"event_id": "EV_02", "attempt_id": "ATTEMPT_OLD_RETRY"},  # Spliced old event
        ]
        admitted = {"EV_01", "EV_02"}
        drops = StageDropCounters(0, 0, 0)

        res = reconcile_stage_loss(attempt_id, emitted, admitted, drops, disallow_other_attempts=True)
        self.assertEqual(res.status, "FAIL_SPLICING")
        self.assertTrue(res.cross_attempt_spliced)

    def test_parse_kargus_drops_dump(self):
        dump = [
            {"key": ["0x00", "0x00", "0x00", "0x00"], "value": ["0x10", "0x00", "0x00", "0x00"]}
        ]
        self.assertEqual(parse_kargus_drops_dump(dump), 16)


if __name__ == "__main__":
    unittest.main()
