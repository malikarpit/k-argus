# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""Unit tests for Pass D09/M3 All-Node Origin-Clock Freshness, Durable Leases, and Fault Expansion."""

import unittest

from testbed.phase2.guest.d09_all_node_freshness_mesh import (
    AllNodeFreshnessMeshManager,
    MAX_SYNCHRONIZED_UNCERTAINTY_NS,
)


class TestD09AllNodeFreshnessMesh(unittest.TestCase):
    def setUp(self):
        self.mgr = AllNodeFreshnessMeshManager()

    def test_90_route_sweep(self):
        """All 90 directed routes across 10 nodes achieve fresh admission with valid deadlines."""
        res = self.mgr.run_90_route_sweep()
        self.assertEqual(res["routes_evaluated"], 90)
        self.assertTrue(res["all_passed"])

    def test_partition_and_retry_immutable_expiry(self):
        """Partition causes retry; expired lease is refused without renewal and held in custody."""
        src, dst = "node-01", "node-02"
        self.mgr.set_partition(src, dst, True)
        self.assertTrue(self.mgr.is_partitioned(src, dst))

        # Create work with 50ms TTL
        work = self.mgr.create_outbound_work(src, dst, b"retry_data", ttl_ns=50_000_000)
        original_expiry = work.timing.valid_until_utc_ns

        # Attempt 1: retry within partition
        work.retry_count += 1
        self.assertEqual(work.timing.valid_until_utc_ns, original_expiry)

        # Advance time by 60ms (past TTL)
        self.mgr.advance_time(60_000_000)

        # Resolve partition
        self.mgr.set_partition(src, dst, False)

        # Evaluation at receiver
        adm = self.mgr.evaluate_receiver_admission(dst, work)
        self.assertFalse(adm.admitted)
        self.assertFalse(adm.actuation_permitted)
        self.assertEqual(adm.status, "FAIL_EXPIRED")
        self.assertTrue(adm.stale_custody)

        # Verify custody logging
        self.assertTrue(any(c["work_id"] == work.work_id and c["stale_retained"] for c in self.mgr.custody_logs))

    def test_suspend_resume_expiration(self):
        """Node suspend across expiry duration refuses revival upon resume."""
        src, dst = "node-03", "node-04"
        work = self.mgr.create_outbound_work(src, dst, b"suspend_data", ttl_ns=40_000_000)

        # Suspend node-04 for 50ms (longer than TTL)
        self.mgr.suspend_node(dst, suspend_duration_ns=50_000_000)

        adm = self.mgr.evaluate_receiver_admission(dst, work)
        self.assertFalse(adm.admitted)
        self.assertFalse(adm.actuation_permitted)
        self.assertEqual(adm.status, "FAIL_EXPIRED")

    def test_origin_reboot_boot_mismatch(self):
        """Rebooting origin node changes boot ID and prevents stale cross-boot execution."""
        src, dst = "node-05", "node-06"
        work = self.mgr.create_outbound_work(src, dst, b"pre_reboot_data", ttl_ns=100_000_000)

        # Reboot src
        self.mgr.reboot_node(src)

        adm = self.mgr.evaluate_receiver_admission(dst, work)
        self.assertFalse(adm.admitted)
        self.assertFalse(adm.actuation_permitted)
        self.assertEqual(adm.status, "FAIL_ORIGIN_BOOT_MISMATCH")
        self.assertTrue(adm.stale_custody)

    def test_clock_rollback_rejection(self):
        """Receiver clock rollback is detected and refused fail-closed."""
        src, dst = "node-07", "node-08"
        work = self.mgr.create_outbound_work(src, dst, b"first_data", ttl_ns=100_000_000)

        adm1 = self.mgr.evaluate_receiver_admission(dst, work)
        self.assertTrue(adm1.admitted)

        # Step receiver UTC clock backward
        self.mgr.nodes[dst].current_utc_ns -= 10_000_000_000  # 10s backward
        work2 = self.mgr.create_outbound_work(src, dst, b"second_data", ttl_ns=100_000_000)
        adm2 = self.mgr.evaluate_receiver_admission(dst, work2)
        self.assertFalse(adm2.admitted)
        self.assertEqual(adm2.status, "FAIL_CLOCK_ROLLBACK")

    def test_excessive_uncertainty_rejection(self):
        """Origin uncertainty exceeding 50ms is refused."""
        src, dst = "node-09", "node-10"
        self.mgr.nodes[src].clock_uncertainty_ns = MAX_SYNCHRONIZED_UNCERTAINTY_NS + 1_000_000

        work = self.mgr.create_outbound_work(src, dst, b"uncertain_data", ttl_ns=100_000_000)
        adm = self.mgr.evaluate_receiver_admission(dst, work)
        self.assertFalse(adm.admitted)
        self.assertEqual(adm.status, "FAIL_EXCESSIVE_UNCERTAINTY")


if __name__ == "__main__":
    unittest.main()
