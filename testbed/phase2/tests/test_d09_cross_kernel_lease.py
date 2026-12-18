# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
Unit Tests for D09/M2 Cross-Kernel Origin-Clock Durable Lease Engine.
"""

import os
import sys
import unittest
import tempfile
from pathlib import Path

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "../../.."))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from testbed.phase2.guest.d09_cross_kernel_lease import (
    CrossKernelLeaseManager,
    CrossKernelRelayBus,
    CrossKernelTimingCoord,
    OutboundWorkItem,
    InboundAdmissionResult,
)


class TestCrossKernelLease(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.work_dir = Path(self.temp_dir.name)
        self.sender_boot = b"\x01" * 16
        self.receiver_boot = b"\x02" * 16

        self.mgr = CrossKernelLeaseManager(
            sender_node_id="node-01",
            sender_kernel_id="kernel-1",
            sender_boot_id=self.sender_boot,
            receiver_node_id="node-02",
            receiver_kernel_id="kernel-2",
            receiver_boot_id=self.receiver_boot,
            work_dir=self.work_dir,
        )
        self.bus = CrossKernelRelayBus()

    def tearDown(self):
        self.mgr.cleanup()
        self.temp_dir.cleanup()

    def test_fresh_cross_kernel_admission(self):
        """Test legitimate fresh cross-kernel event admission."""
        payload = b"CRITICAL_ALERT:EXEC_VIOLATION_CONTAINMENT"
        origin_sample_ns = 100_000_000
        origin_utc_ns = 1_700_000_000_000_000_000

        # Generate outbound work with 100ms validity window and 5ms uncertainty
        work_item = self.mgr.generate_outbound_work(
            work_id="work-001",
            payload=payload,
            sample_origin_boottime_ns=origin_sample_ns,
            sample_utc_ns=origin_utc_ns,
            validity_window_ns=100_000_000,  # 100ms
            origin_uncertainty_ns=5_000_000,  # 5ms
        )

        # Transmit across relay bus (2ms delay)
        arrival_utc = self.bus.transmit("kernel-1", "kernel-2", work_item, origin_utc_ns)
        self.assertIsNotNone(arrival_utc)
        self.assertEqual(arrival_utc, origin_utc_ns + 2_000_000)

        # Receiver evaluates at arrival
        receiver_boottime = 50_000_000
        res = self.mgr.admit_inbound_work(
            work_item=work_item,
            receiver_boottime_ns=receiver_boottime,
            receiver_utc_ns=arrival_utc,
            receiver_bound_ns=5_000_000,
        )

        self.assertEqual(res.status, "PASS_ADMITTED")
        self.assertTrue(res.admitted)
        self.assertTrue(res.actuation_permitted)
        self.assertFalse(res.stale_custody)
        # raw budget = 100ms - 2ms = 98ms; conservative = 98ms - 10ms = 88ms
        self.assertEqual(res.conservative_budget_ns, 88_000_000)
        self.assertEqual(res.receiver_deadline_boottime_ns, receiver_boottime + 88_000_000)
        self.assertIsNotNone(res.lease_checkpoint_raw)

    def test_stale_cross_kernel_refusal(self):
        """Test that transit delay beyond expiry results in fail-closed refusal."""
        payload = b"STALE_ALERT:DROPPED_EVENT"
        origin_utc_ns = 1_700_000_000_000_000_000

        work_item = self.mgr.generate_outbound_work(
            work_id="work-002",
            payload=payload,
            sample_origin_boottime_ns=100_000_000,
            sample_utc_ns=origin_utc_ns,
            validity_window_ns=20_000_000,  # 20ms validity window
            origin_uncertainty_ns=5_000_000,  # 5ms bound
        )

        # Receiver receives event after 30ms (exceeding 20ms validity)
        arrival_utc = origin_utc_ns + 30_000_000
        res = self.mgr.admit_inbound_work(
            work_item=work_item,
            receiver_boottime_ns=50_000_000,
            receiver_utc_ns=arrival_utc,
            receiver_bound_ns=5_000_000,
        )

        self.assertEqual(res.status, "FAIL_EXPIRED")
        self.assertFalse(res.admitted)
        self.assertFalse(res.actuation_permitted)
        self.assertTrue(res.stale_custody)
        self.assertIn("Evidence expired in transit", res.rejection_reason)

    def test_origin_boot_session_mismatch_refusal(self):
        """Test that retried messages from a prior sender boot session are rejected."""
        payload = b"CROSS_BOOT_REPLAY_ATTACK"
        old_boot_id = b"\xaa" * 16
        origin_utc_ns = 1_700_000_000_000_000_000

        # Temporarily configure sender boot as old_boot_id
        self.mgr.sender_boot_id = old_boot_id
        work_item = self.mgr.generate_outbound_work(
            work_id="work-003",
            payload=payload,
            sample_origin_boottime_ns=100_000_000,
            sample_utc_ns=origin_utc_ns,
            validity_window_ns=100_000_000,
            origin_uncertainty_ns=5_000_000,
        )

        # Sender reboots! Boot ID changes to new ID
        new_sender_boot_id = b"\xbb" * 16
        self.mgr.sender_boot_id = new_sender_boot_id

        # Receiver receives retry of work_item from old boot
        res = self.mgr.admit_inbound_work(
            work_item=work_item,
            receiver_boottime_ns=50_000_000,
            receiver_utc_ns=origin_utc_ns + 5_000_000,
            receiver_bound_ns=5_000_000,
        )

        self.assertEqual(res.status, "FAIL_ORIGIN_BOOT_MISMATCH")
        self.assertFalse(res.admitted)
        self.assertFalse(res.actuation_permitted)
        self.assertTrue(res.stale_custody)
        self.assertIn("Origin boot session mismatch", res.rejection_reason)

    def test_clock_rollback_refusal(self):
        """Test detection of clock rollbacks on receiver."""
        payload = b"CLOCK_ATTACK_ROLLBACK"
        origin_utc_ns = 1_700_000_000_000_000_000

        work1 = self.mgr.generate_outbound_work(
            work_id="work-004-a",
            payload=payload,
            sample_origin_boottime_ns=100_000_000,
            sample_utc_ns=origin_utc_ns,
            validity_window_ns=100_000_000,
            origin_uncertainty_ns=5_000_000,
        )
        res1 = self.mgr.admit_inbound_work(
            work_item=work1,
            receiver_boottime_ns=100_000_000,
            receiver_utc_ns=origin_utc_ns + 5_000_000,
            receiver_bound_ns=5_000_000,
        )
        self.assertTrue(res1.admitted)

        # Now simulate NTP rollback: receiver UTC goes backwards
        work2 = self.mgr.generate_outbound_work(
            work_id="work-004-b",
            payload=b"SUBSEQUENT_MSG",
            sample_origin_boottime_ns=110_000_000,
            sample_utc_ns=origin_utc_ns + 10_000_000,
            validity_window_ns=100_000_000,
            origin_uncertainty_ns=5_000_000,
        )
        res2 = self.mgr.admit_inbound_work(
            work_item=work2,
            receiver_boottime_ns=110_000_000,
            receiver_utc_ns=origin_utc_ns + 1_000_000,  # Stepped backwards!
            receiver_bound_ns=5_000_000,
        )
        self.assertEqual(res2.status, "FAIL_CLOCK_ROLLBACK")
        self.assertFalse(res2.admitted)
        self.assertIn("Receiver UTC rollback detected", res2.rejection_reason)

    def test_partition_and_retry_recovery(self):
        """Test network partition dropping transmission, followed by heal and retry."""
        payload = b"PARTITION_RECOVERY_TEST"
        origin_utc_ns = 1_700_000_000_000_000_000

        work = self.mgr.generate_outbound_work(
            work_id="work-005",
            payload=payload,
            sample_origin_boottime_ns=100_000_000,
            sample_utc_ns=origin_utc_ns,
            validity_window_ns=100_000_000,
            origin_uncertainty_ns=5_000_000,
        )

        # Cut partition between kernel-1 and kernel-2
        self.bus.set_partition("kernel-1", "kernel-2", True)
        arrival = self.bus.transmit("kernel-1", "kernel-2", work, origin_utc_ns)
        self.assertIsNone(arrival, "Transmission must fail under partition")

        # Partition heals, sender retries work item
        self.bus.set_partition("kernel-1", "kernel-2", False)
        retried_work = self.mgr.retry_outbound_work("work-005")
        self.assertEqual(retried_work.retry_count, 1)
        # CRITICAL: Expiration timestamp must remain immutable
        self.assertEqual(retried_work.timing.valid_until_utc_ns, origin_utc_ns + 100_000_000)

        # Arrives 10ms after initial sample
        arrival_heal = self.bus.transmit("kernel-1", "kernel-2", retried_work, origin_utc_ns + 10_000_000)
        self.assertIsNotNone(arrival_heal)

        res = self.mgr.admit_inbound_work(
            work_item=retried_work,
            receiver_boottime_ns=60_000_000,
            receiver_utc_ns=arrival_heal,
            receiver_bound_ns=5_000_000,
        )
        self.assertEqual(res.status, "PASS_ADMITTED")
        self.assertTrue(res.admitted)

    def test_receiver_reboot_checkpoint_recovery(self):
        """Test receiver crash and reboot recovery with checkpoint deadline recalculation."""
        payload = b"CRASH_REBOOT_RECOVERY"
        origin_utc_ns = 1_700_000_000_000_000_000

        work = self.mgr.generate_outbound_work(
            work_id="work-006",
            payload=payload,
            sample_origin_boottime_ns=100_000_000,
            sample_utc_ns=origin_utc_ns,
            validity_window_ns=100_000_000,
            origin_uncertainty_ns=5_000_000,
        )
        res1 = self.mgr.admit_inbound_work(
            work_item=work,
            receiver_boottime_ns=50_000_000,
            receiver_utc_ns=origin_utc_ns + 5_000_000,
            receiver_bound_ns=5_000_000,
        )
        self.assertTrue(res1.admitted)

        # Receiver reboots: new boot ID, boottime resets to 10ms
        new_receiver_boot = b"\x03" * 16
        # Case 1: Recovery occurs while still within validity (e.g. at 20ms)
        rec_res = self.mgr.recover_receiver_after_reboot(
            new_receiver_boot_id=new_receiver_boot,
            evidence_digest=work.evidence_digest,
            current_receiver_boottime_ns=10_000_000,
            current_receiver_utc_ns=origin_utc_ns + 20_000_000,
            current_receiver_bound_ns=5_000_000,
        )
        self.assertEqual(rec_res.status, "PASS_ADMITTED")
        self.assertTrue(rec_res.admitted)
        # remaining budget: (100ms - 20ms) - (5ms + 5ms) = 70ms
        self.assertEqual(rec_res.conservative_budget_ns, 70_000_000)
        self.assertEqual(rec_res.receiver_deadline_boottime_ns, 10_000_000 + 70_000_000)

        # Case 2: Recovery occurs after validity passed (e.g. reboot took 120ms)
        new_receiver_boot_2 = b"\x04" * 16
        rec_res_expired = self.mgr.recover_receiver_after_reboot(
            new_receiver_boot_id=new_receiver_boot_2,
            evidence_digest=work.evidence_digest,
            current_receiver_boottime_ns=10_000_000,
            current_receiver_utc_ns=origin_utc_ns + 120_000_000,
            current_receiver_bound_ns=5_000_000,
        )
        self.assertEqual(rec_res_expired.status, "FAIL_EXPIRED")
        self.assertFalse(rec_res_expired.admitted)
        self.assertTrue(rec_res_expired.stale_custody)


if __name__ == "__main__":
    unittest.main()
