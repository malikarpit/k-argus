# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
Unit tests for Pass D09/M1 Origin Clock Freshness, Monotonic Deadlines, and Durable Leases.
"""

import hashlib
import os
import unittest

try:
    from testbed.phase2.guest.d09_freshness_reconciler import (
        D09FreshnessReconciler,
        FreshnessDecision,
        FreshnessLease,
        LeaseCheckpoint,
        OriginTimingBinding,
        ReceiverSample,
        CHECKPOINT_MAGIC,
        CHECKPOINT_SIZE,
        CHECKPOINT_VERSION,
        CLOCK_QUALITY_SYNCHRONIZED,
        MAX_SYNCHRONIZED_UNCERTAINTY_NS,
        ORIGIN_CLOCK_BOOTTIME,
        ORIGIN_CLOCK_MONOTONIC,
    )
except ModuleNotFoundError:
    from d09_freshness_reconciler import (
        D09FreshnessReconciler,
        FreshnessDecision,
        FreshnessLease,
        LeaseCheckpoint,
        OriginTimingBinding,
        ReceiverSample,
        CHECKPOINT_MAGIC,
        CHECKPOINT_SIZE,
        CHECKPOINT_VERSION,
        CLOCK_QUALITY_SYNCHRONIZED,
        MAX_SYNCHRONIZED_UNCERTAINTY_NS,
        ORIGIN_CLOCK_BOOTTIME,
        ORIGIN_CLOCK_MONOTONIC,
    )


class TestD09FreshnessReconciler(unittest.TestCase):
    def setUp(self):
        self.origin_boot_id = os.urandom(16)
        self.receiver_boot_id = os.urandom(16)
        self.evidence_digest = hashlib.sha256(b"kargus-evidence-payload-01").digest()
        self.reconciler = D09FreshnessReconciler(
            enrolled_origin_boot_id=self.origin_boot_id
        )

        # Base nominal timeline:
        # Origin sample at UTC 1,000,000,000 ns with 5ms uncertainty.
        # Valid until UTC 1,100,000,000 ns (100ms window).
        # Receiver at UTC 1,010,000,000 ns (10ms transit delay) with 5ms uncertainty.
        # Monotonic boottime at 50,000,000 ns.
        self.origin_sample = OriginTimingBinding(
            origin_boot_id=self.origin_boot_id,
            origin_clock_domain=ORIGIN_CLOCK_MONOTONIC,
            sample_origin_ns=100_000_000,
            sample_utc_ns=1_000_000_000,
            clock_uncertainty_ns=5_000_000,  # 5ms
            valid_until_utc_ns=1_100_000_000,  # 100ms after origin sample
            clock_quality=CLOCK_QUALITY_SYNCHRONIZED,
        )

        self.receiver_sample = ReceiverSample(
            receiver_boot_id=self.receiver_boot_id,
            boottime_ns=50_000_000,
            utc_ns=1_010_000_000,  # +10ms
            bound_ns=5_000_000,  # 5ms
        )

    def test_admit_valid_evidence_positive_budget(self):
        """Valid timing binding with positive conservative budget is admitted."""
        decision = self.reconciler.admit_evidence(
            origin=self.origin_sample,
            receiver=self.receiver_sample,
            evidence_digest=self.evidence_digest,
        )
        self.assertTrue(decision.admitted)
        self.assertEqual(decision.status, "PASS_ADMITTED")
        self.assertTrue(decision.actuation_permitted)
        self.assertFalse(decision.stale_custody)
        self.assertIsNotNone(decision.lease)

        # Budget: (1,100,000,000 - 1,010,000,000) - (5,000,000 + 5,000,000) = 90ms - 10ms = 80ms (80,000,000 ns)
        expected_deadline = 50_000_000 + 80_000_000  # 130,000,000 ns
        self.assertEqual(decision.lease.deadline_boottime_ns, expected_deadline)
        self.assertEqual(decision.lease.expiry_utc_ns, 1_100_000_000)

    def test_refuse_exceeded_origin_uncertainty(self):
        """Origin uncertainty > 50ms causes refusal with FAIL_CLOCK_QUALITY."""
        bad_origin = OriginTimingBinding(
            origin_boot_id=self.origin_boot_id,
            origin_clock_domain=ORIGIN_CLOCK_MONOTONIC,
            sample_origin_ns=100_000_000,
            sample_utc_ns=1_000_000_000,
            clock_uncertainty_ns=50_000_001,  # Exceeds 50ms
            valid_until_utc_ns=1_100_000_000,
            clock_quality=CLOCK_QUALITY_SYNCHRONIZED,
        )
        decision = self.reconciler.admit_evidence(
            origin=bad_origin,
            receiver=self.receiver_sample,
            evidence_digest=self.evidence_digest,
        )
        self.assertFalse(decision.admitted)
        self.assertEqual(decision.status, "FAIL_CLOCK_QUALITY")
        self.assertIn("exceeds 50ms", decision.rejection_reason or "")

    def test_refuse_unsynchronized_origin_clock(self):
        """Origin clock quality not synchronized causes refusal."""
        bad_origin = OriginTimingBinding(
            origin_boot_id=self.origin_boot_id,
            origin_clock_domain=ORIGIN_CLOCK_MONOTONIC,
            sample_origin_ns=100_000_000,
            sample_utc_ns=1_000_000_000,
            clock_uncertainty_ns=5_000_000,
            valid_until_utc_ns=1_100_000_000,
            clock_quality=0,  # Unsynchronized
        )
        decision = self.reconciler.admit_evidence(
            origin=bad_origin,
            receiver=self.receiver_sample,
            evidence_digest=self.evidence_digest,
        )
        self.assertFalse(decision.admitted)
        self.assertEqual(decision.status, "FAIL_CLOCK_QUALITY")

    def test_refuse_exceeded_receiver_uncertainty(self):
        """Receiver uncertainty > 50ms causes refusal with FAIL_CLOCK_QUALITY."""
        bad_receiver = ReceiverSample(
            receiver_boot_id=self.receiver_boot_id,
            boottime_ns=50_000_000,
            utc_ns=1_010_000_000,
            bound_ns=55_000_000,  # Exceeds 50ms
        )
        decision = self.reconciler.admit_evidence(
            origin=self.origin_sample,
            receiver=bad_receiver,
            evidence_digest=self.evidence_digest,
        )
        self.assertFalse(decision.admitted)
        self.assertEqual(decision.status, "FAIL_CLOCK_QUALITY")
        self.assertIn("Receiver clock uncertainty", decision.rejection_reason or "")

    def test_refuse_expired_evidence_negative_budget(self):
        """Expired evidence (or non-positive conservative budget) is refused for actuation."""
        # Receiver arrives after valid_until_utc
        expired_receiver = ReceiverSample(
            receiver_boot_id=self.receiver_boot_id,
            boottime_ns=200_000_000,
            utc_ns=1_100_000_000,  # Exactly at validity expiration; subtracting uncertainty yields <= 0
            bound_ns=5_000_000,
        )
        decision = self.reconciler.admit_evidence(
            origin=self.origin_sample,
            receiver=expired_receiver,
            evidence_digest=self.evidence_digest,
        )
        self.assertFalse(decision.admitted)
        self.assertEqual(decision.status, "FAIL_EXPIRED")
        self.assertFalse(decision.actuation_permitted)
        self.assertTrue(decision.stale_custody)  # Retained in custody for audit

    def test_refuse_origin_boot_session_mismatch(self):
        """Different origin boot UUID causes FAIL_ORIGIN_BOOT_MISMATCH."""
        alien_origin_boot = os.urandom(16)
        mismatched_origin = OriginTimingBinding(
            origin_boot_id=alien_origin_boot,
            origin_clock_domain=ORIGIN_CLOCK_MONOTONIC,
            sample_origin_ns=100_000_000,
            sample_utc_ns=1_000_000_000,
            clock_uncertainty_ns=5_000_000,
            valid_until_utc_ns=1_100_000_000,
            clock_quality=CLOCK_QUALITY_SYNCHRONIZED,
        )
        decision = self.reconciler.admit_evidence(
            origin=mismatched_origin,
            receiver=self.receiver_sample,
            evidence_digest=self.evidence_digest,
        )
        self.assertFalse(decision.admitted)
        self.assertEqual(decision.status, "FAIL_ORIGIN_BOOT_MISMATCH")

    def test_refuse_origin_clock_domain_mismatch(self):
        """Clock domain mismatch causes refusal."""
        mismatched_origin = OriginTimingBinding(
            origin_boot_id=self.origin_boot_id,
            origin_clock_domain=ORIGIN_CLOCK_BOOTTIME,  # Expected MONOTONIC
            sample_origin_ns=100_000_000,
            sample_utc_ns=1_000_000_000,
            clock_uncertainty_ns=5_000_000,
            valid_until_utc_ns=1_100_000_000,
            clock_quality=CLOCK_QUALITY_SYNCHRONIZED,
        )
        decision = self.reconciler.admit_evidence(
            origin=mismatched_origin,
            receiver=self.receiver_sample,
            evidence_digest=self.evidence_digest,
            expected_domain=ORIGIN_CLOCK_MONOTONIC,
        )
        self.assertFalse(decision.admitted)
        self.assertEqual(decision.status, "FAIL_INVALID_TIMING")

    def test_refuse_receiver_boottime_rollback(self):
        """Monotonic boottime stepping backward triggers FAIL_CLOCK_ROLLBACK."""
        # First sample admits cleanly
        dec1 = self.reconciler.admit_evidence(
            origin=self.origin_sample,
            receiver=self.receiver_sample,
            evidence_digest=self.evidence_digest,
        )
        self.assertTrue(dec1.admitted)

        # Second sample has boottime step backward from 50ms to 40ms
        rolled_back_receiver = ReceiverSample(
            receiver_boot_id=self.receiver_boot_id,
            boottime_ns=40_000_000,  # Rollback!
            utc_ns=1_020_000_000,
            bound_ns=5_000_000,
        )
        dec2 = self.reconciler.admit_evidence(
            origin=self.origin_sample,
            receiver=rolled_back_receiver,
            evidence_digest=self.evidence_digest,
        )
        self.assertFalse(dec2.admitted)
        self.assertEqual(dec2.status, "FAIL_CLOCK_ROLLBACK")
        self.assertTrue(dec2.stale_custody)

    def test_refuse_receiver_utc_rollback(self):
        """Receiver UTC clock stepping backward triggers FAIL_CLOCK_ROLLBACK."""
        dec1 = self.reconciler.admit_evidence(
            origin=self.origin_sample,
            receiver=self.receiver_sample,
            evidence_digest=self.evidence_digest,
        )
        self.assertTrue(dec1.admitted)

        # Second sample has UTC step backward from 1,010,000,000 to 1,005,000,000
        rolled_back_receiver = ReceiverSample(
            receiver_boot_id=self.receiver_boot_id,
            boottime_ns=60_000_000,
            utc_ns=1_005_000_000,  # Rollback!
            bound_ns=5_000_000,
        )
        dec2 = self.reconciler.admit_evidence(
            origin=self.origin_sample,
            receiver=rolled_back_receiver,
            evidence_digest=self.evidence_digest,
        )
        self.assertFalse(dec2.admitted)
        self.assertEqual(dec2.status, "FAIL_CLOCK_ROLLBACK")
        self.assertTrue(dec2.stale_custody)

    def test_checkpoint_encode_decode_roundtrip(self):
        """Checkpoint encodes to exactly 160 bytes and decodes with full fidelity."""
        lease = FreshnessLease(
            evidence_digest=self.evidence_digest,
            receiver_boot_id=self.receiver_boot_id,
            expiry_utc_ns=1_100_000_000,
            origin_bound_ns=5_000_000,
            max_receiver_bound_ns=5_000_000,
            deadline_boottime_ns=130_000_000,
            last_boottime_ns=50_000_000,
            utc_floor_ns=1_010_000_000,
            invalidated=False,
        )
        cp = LeaseCheckpoint(lease)
        raw = cp.encode()
        self.assertEqual(len(raw), CHECKPOINT_SIZE)
        self.assertEqual(raw[0:8], CHECKPOINT_MAGIC)

        decoded_lease, err = LeaseCheckpoint.decode(raw)
        self.assertIsNone(err)
        self.assertIsNotNone(decoded_lease)
        self.assertEqual(decoded_lease.evidence_digest, lease.evidence_digest)
        self.assertEqual(decoded_lease.receiver_boot_id, lease.receiver_boot_id)
        self.assertEqual(decoded_lease.expiry_utc_ns, lease.expiry_utc_ns)
        self.assertEqual(decoded_lease.deadline_boottime_ns, lease.deadline_boottime_ns)
        self.assertEqual(decoded_lease.last_boottime_ns, lease.last_boottime_ns)
        self.assertEqual(decoded_lease.utc_floor_ns, lease.utc_floor_ns)
        self.assertEqual(decoded_lease.invalidated, lease.invalidated)

    def test_checkpoint_tamper_detection(self):
        """Altering any byte of checkpoint causes decode failure."""
        lease = FreshnessLease(
            evidence_digest=self.evidence_digest,
            receiver_boot_id=self.receiver_boot_id,
            expiry_utc_ns=1_100_000_000,
            origin_bound_ns=5_000_000,
            max_receiver_bound_ns=5_000_000,
            deadline_boottime_ns=130_000_000,
            last_boottime_ns=50_000_000,
            utc_floor_ns=1_010_000_000,
        )
        raw = bytearray(LeaseCheckpoint(lease).encode())
        # Tamper byte in payload
        raw[20] ^= 0xFF
        decoded_lease, err = LeaseCheckpoint.decode(bytes(raw))
        self.assertIsNone(decoded_lease)
        self.assertIn("mismatch", err or "")

    def test_resume_from_checkpoint_same_boot(self):
        """Resuming checkpoint within same boot honors immutable monotonic deadline."""
        lease = FreshnessLease(
            evidence_digest=self.evidence_digest,
            receiver_boot_id=self.receiver_boot_id,
            expiry_utc_ns=1_100_000_000,
            origin_bound_ns=5_000_000,
            max_receiver_bound_ns=5_000_000,
            deadline_boottime_ns=130_000_000,
            last_boottime_ns=50_000_000,
            utc_floor_ns=1_010_000_000,
        )
        raw = LeaseCheckpoint(lease).encode()

        # Resume before deadline
        active_receiver = ReceiverSample(
            receiver_boot_id=self.receiver_boot_id,
            boottime_ns=100_000_000,  # < 130_000_000
            utc_ns=1_060_000_000,
            bound_ns=5_000_000,
        )
        res = self.reconciler.resume_from_checkpoint(
            checkpoint_bytes=raw,
            receiver=active_receiver,
            expected_digest=self.evidence_digest,
        )
        self.assertTrue(res.admitted)
        self.assertTrue(res.actuation_permitted)
        self.assertEqual(res.lease.deadline_boottime_ns, 130_000_000)

        # Resume past deadline
        expired_receiver = ReceiverSample(
            receiver_boot_id=self.receiver_boot_id,
            boottime_ns=135_000_000,  # >= 130_000_000
            utc_ns=1_090_000_000,
            bound_ns=5_000_000,
        )
        res_exp = self.reconciler.resume_from_checkpoint(
            checkpoint_bytes=raw,
            receiver=expired_receiver,
            expected_digest=self.evidence_digest,
        )
        self.assertFalse(res_exp.admitted)
        self.assertEqual(res_exp.status, "FAIL_EXPIRED")
        self.assertTrue(res_exp.stale_custody)

    def test_resume_from_checkpoint_receiver_reboot(self):
        """Receiver reboot re-evaluates boottime deadline without extending UTC validity."""
        lease = FreshnessLease(
            evidence_digest=self.evidence_digest,
            receiver_boot_id=self.receiver_boot_id,
            expiry_utc_ns=1_100_000_000,
            origin_bound_ns=5_000_000,
            max_receiver_bound_ns=5_000_000,
            deadline_boottime_ns=130_000_000,
            last_boottime_ns=50_000_000,
            utc_floor_ns=1_010_000_000,
        )
        raw = LeaseCheckpoint(lease).encode()

        new_boot_id = os.urandom(16)
        # Receiver reboots, boottime resets to 10,000,000 ns, UTC is 1,050,000,000 ns
        reboot_receiver = ReceiverSample(
            receiver_boot_id=new_boot_id,
            boottime_ns=10_000_000,
            utc_ns=1_050_000_000,
            bound_ns=5_000_000,
        )
        res = self.reconciler.resume_from_checkpoint(
            checkpoint_bytes=raw,
            receiver=reboot_receiver,
            expected_digest=self.evidence_digest,
        )
        self.assertTrue(res.admitted)
        self.assertTrue(res.actuation_permitted)
        # Remaining budget: (1,100,000,000 - 1,050,000,000) - (5ms + 5ms) = 50ms - 10ms = 40ms (40,000,000 ns)
        # New deadline = 10,000,000 + 40,000,000 = 50,000,000 ns
        self.assertEqual(res.lease.deadline_boottime_ns, 50_000_000)
        self.assertEqual(res.lease.expiry_utc_ns, 1_100_000_000)

    def test_immutable_deadline_across_retries_and_partitions(self):
        """Simulated retries and delivery delays preserve the original deadline."""
        decision = self.reconciler.admit_evidence(
            origin=self.origin_sample,
            receiver=self.receiver_sample,
            evidence_digest=self.evidence_digest,
        )
        lease = decision.lease

        # Simulated partition: time elapses on receiver past deadline (50ms + 80ms budget = 130ms)
        after_partition_receiver = ReceiverSample(
            receiver_boot_id=self.receiver_boot_id,
            boottime_ns=135_000_000,  # 135ms > 130ms deadline
            utc_ns=1_095_000_000,
            bound_ns=5_000_000,
        )
        act_res = self.reconciler.check_actuation_freshness(lease, after_partition_receiver)
        self.assertFalse(act_res.actuation_permitted)
        self.assertEqual(act_res.status, "FAIL_EXPIRED")
        self.assertTrue(act_res.stale_custody)

    def test_separation_of_custody_vs_actuation(self):
        """Expired evidence records are preserved in custody with 0 actuation authority."""
        expired_receiver = ReceiverSample(
            receiver_boot_id=self.receiver_boot_id,
            boottime_ns=500_000_000,
            utc_ns=1_200_000_000,  # Way past validity
            bound_ns=5_000_000,
        )
        decision = self.reconciler.admit_evidence(
            origin=self.origin_sample,
            receiver=expired_receiver,
            evidence_digest=self.evidence_digest,
        )
        self.assertFalse(decision.admitted)
        self.assertFalse(decision.actuation_permitted)
        self.assertTrue(decision.stale_custody)


if __name__ == "__main__":
    unittest.main()
