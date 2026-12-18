"""
Unit tests for D03/M2 Exclusive Kernel Collector and Multi-Kernel Ring Buffer Ownership.
"""

import shutil
import tempfile
import unittest
from pathlib import Path

from testbed.phase2.guest.d03_exclusive_collector import (
    KernelRingBuffer,
    ExclusiveKernelCollector,
    DualKernelCollectorHarness,
    CollectorRefusal
)


class TestD03ExclusiveCollector(unittest.TestCase):
    def setUp(self):
        self.tmp_dir = Path(tempfile.mkdtemp(prefix="kargus-d03m2-test-"))

    def tearDown(self):
        shutil.rmtree(self.tmp_dir, ignore_errors=True)

    def test_exclusive_collector_lifecycle(self):
        ring = KernelRingBuffer("primary")
        collector = ExclusiveKernelCollector("primary", "boot-k1-uuid", ring, base_dir=self.tmp_dir)

        collector.start()
        self.assertTrue(collector.is_active)
        self.assertTrue(ring.consumer_locked)
        self.assertEqual(ring.consumer_id, collector.collector_id)

        # Push kernel event
        ring.push_kernel_event({
            "event_id": "evt-01",
            "kernel_id": "primary",
            "target_id": "svc:n01_auth"
        })

        samples = collector.process_samples()
        self.assertEqual(len(samples), 1)
        self.assertEqual(samples[0]["kernel_id"], "primary")
        self.assertIn("temporal_coordinate", samples[0])
        self.assertIn("signature_envelope", samples[0])

        collector.stop()
        self.assertFalse(collector.is_active)
        self.assertFalse(ring.consumer_locked)

    def test_duplicate_collector_collision_refusal(self):
        ring = KernelRingBuffer("primary")
        c1 = ExclusiveKernelCollector("primary", "boot-k1-uuid", ring, base_dir=self.tmp_dir)
        c1.start()

        c2 = ExclusiveKernelCollector("primary", "boot-k1-uuid", ring, base_dir=self.tmp_dir)
        with self.assertRaises(CollectorRefusal) as ctx:
            c2.start()
        self.assertEqual(ctx.exception.code, "REFUSED_DUPLICATE_COLLECTOR")

        c1.stop()

        # After stop, c2 can acquire cleanly
        c2.start()
        self.assertTrue(c2.is_active)
        c2.stop()

    def test_dual_kernel_collector_harness_and_routing(self):
        harness = DualKernelCollectorHarness(base_dir=self.tmp_dir)
        harness.start_both()

        # Check exclusivity
        ex_res = harness.verify_exclusive_ownership()
        self.assertTrue(ex_res["duplicate_collectors_refused"])

        # Check cross-kernel routing and spoof rejection
        routing_res = harness.verify_cross_kernel_routing_isolation()
        self.assertTrue(routing_res["cross_kernel_spoofing_rejected"])
        self.assertEqual(routing_res["k1_samples_collected"], 1)
        self.assertEqual(routing_res["k2_samples_collected"], 1)

        harness.stop_both()


if __name__ == "__main__":
    unittest.main()
