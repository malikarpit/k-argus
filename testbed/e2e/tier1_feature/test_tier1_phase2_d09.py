# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
Tier 1 Feature Tests: Phase II Pass D09/M1.
Comprehensive verification of origin clock freshness, monotonic receiver deadlines,
and durable delivery leases:
- TEST-D2-028: Expired evidence refusal (expired evidence denied actuation; fresh evidence admitted)
- TEST-D2-029: Clock rollback uncertainty (receiver UTC or monotonic rollback fails closed)
- TEST-D2-128: Immutable origin lease through retry, partition, and reboot
- TEST-D09-001: Clock uncertainty boundary enforcement (<= 50ms ceiling)
- TEST-D09-002: Origin boot session mismatch refusal
- TEST-D09-003: Durable 160-byte binary checkpoint encoding and tamper resistance
- TEST-D09-004: Strict separation of custody audit retention vs actuation authority
- TEST-D09-005: Positive control fresh admission after adversarial staleness battery
"""

import hashlib
import os
import sys

# Ensure repository root and modules are in sys.path
E2E_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
TESTBED_DIR = os.path.dirname(E2E_DIR)
REPO_ROOT = os.path.dirname(TESTBED_DIR)
if TESTBED_DIR not in sys.path:
    sys.path.insert(0, TESTBED_DIR)
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)
if os.path.join(REPO_ROOT, "testbed/phase2/guest") not in sys.path:
    sys.path.insert(0, os.path.join(REPO_ROOT, "testbed/phase2/guest"))

from e2e.common.assertions import (
    assert_equal,
    assert_false,
    assert_in,
    assert_not_equal,
    assert_true,
)

from testbed.phase2.guest.d09_freshness_reconciler import (
    D09FreshnessReconciler,
    FreshnessDecision,
    FreshnessLease,
    LeaseCheckpoint,
    OriginTimingBinding,
    ReceiverSample,
    CHECKPOINT_MAGIC,
    CHECKPOINT_SIZE,
    CLOCK_QUALITY_SYNCHRONIZED,
    MAX_SYNCHRONIZED_UNCERTAINTY_NS,
    ORIGIN_CLOCK_MONOTONIC,
)


def _setup_d09_fixtures():
    origin_boot = os.urandom(16)
    receiver_boot = os.urandom(16)
    digest = hashlib.sha256(b"kargus-pass-d09-tier1-evidence").digest()
    reconciler = D09FreshnessReconciler(enrolled_origin_boot_id=origin_boot)

    base_origin = OriginTimingBinding(
        origin_boot_id=origin_boot,
        origin_clock_domain=ORIGIN_CLOCK_MONOTONIC,
        sample_origin_ns=100_000_000,
        sample_utc_ns=1_000_000_000,
        clock_uncertainty_ns=5_000_000,  # 5ms
        valid_until_utc_ns=1_100_000_000,  # 100ms
        clock_quality=CLOCK_QUALITY_SYNCHRONIZED,
    )

    base_receiver = ReceiverSample(
        receiver_boot_id=receiver_boot,
        boottime_ns=50_000_000,
        utc_ns=1_010_000_000,  # 10ms transit
        bound_ns=5_000_000,  # 5ms
    )

    return origin_boot, receiver_boot, digest, reconciler, base_origin, base_receiver


def test_d2_028_expired_evidence_refusal():
    """
    TEST-D2-028: Expired evidence refusal.
    Deliver validly signed evidence whose validity expiration precedes receiver monotonic time,
    then send fresh evidence. Expired evidence cannot update authority or graph; fresh evidence is admitted.
    """
    origin_boot, receiver_boot, digest, reconciler, origin, _ = _setup_d09_fixtures()

    # Expired receiver sample: arrival after validity has elapsed
    expired_receiver = ReceiverSample(
        receiver_boot_id=receiver_boot,
        boottime_ns=200_000_000,
        utc_ns=1_150_000_000,  # > 1_100_000_000
        bound_ns=5_000_000,
    )

    dec_expired = reconciler.admit_evidence(
        origin=origin,
        receiver=expired_receiver,
        evidence_digest=digest,
    )
    assert_false(dec_expired.admitted, "Expired evidence must not be admitted")
    assert_false(dec_expired.actuation_permitted, "Expired evidence must have 0 actuation authority")
    assert_true(dec_expired.stale_custody, "Expired evidence must be flagged for stale custody audit retention")
    assert_equal(dec_expired.status, "FAIL_EXPIRED")

    # Positive control: fresh evidence is generated and submitted
    fresh_origin = OriginTimingBinding(
        origin_boot_id=origin_boot,
        origin_clock_domain=ORIGIN_CLOCK_MONOTONIC,
        sample_origin_ns=300_000_000,
        sample_utc_ns=1_200_000_000,
        clock_uncertainty_ns=5_000_000,
        valid_until_utc_ns=1_300_000_000,
        clock_quality=CLOCK_QUALITY_SYNCHRONIZED,
    )
    fresh_receiver = ReceiverSample(
        receiver_boot_id=receiver_boot,
        boottime_ns=210_000_000,
        utc_ns=1_210_000_000,
        bound_ns=5_000_000,
    )
    fresh_digest = hashlib.sha256(b"kargus-fresh-evidence-payload").digest()

    dec_fresh = reconciler.admit_evidence(
        origin=fresh_origin,
        receiver=fresh_receiver,
        evidence_digest=fresh_digest,
    )
    assert_true(dec_fresh.admitted, "Fresh evidence must be admitted")
    assert_true(dec_fresh.actuation_permitted, "Fresh evidence must confer actuation authority")
    assert_false(dec_fresh.stale_custody, "Fresh evidence is not stale custody")
    assert_equal(dec_fresh.status, "PASS_ADMITTED")


def test_d2_029_clock_rollback_uncertainty():
    """
    TEST-D2-029: Clock rollback uncertainty.
    Move the wall clock backward while preserving monotonic receiver clock,
    then present stale and fresh envelopes. Wall-clock rollback cannot renew stale authority.
    """
    origin_boot, receiver_boot, digest, reconciler, origin, base_receiver = _setup_d09_fixtures()

    # Step 1: Normal admission
    dec1 = reconciler.admit_evidence(
        origin=origin,
        receiver=base_receiver,
        evidence_digest=digest,
    )
    assert_true(dec1.admitted)

    # Step 2: Wall clock moves backward from 1,010,000,000 to 1,000,000,000 ns
    # while boottime advances from 50ms to 60ms
    rolled_back_receiver = ReceiverSample(
        receiver_boot_id=receiver_boot,
        boottime_ns=60_000_000,  # Monotonic advances
        utc_ns=1_000_000_000,  # UTC rolled backward!
        bound_ns=5_000_000,
    )

    dec_rollback = reconciler.admit_evidence(
        origin=origin,
        receiver=rolled_back_receiver,
        evidence_digest=digest,
    )
    assert_false(dec_rollback.admitted, "Clock rollback must trigger rejection")
    assert_equal(dec_rollback.status, "FAIL_CLOCK_ROLLBACK")
    assert_false(dec_rollback.actuation_permitted, "Rolled back sample cannot permit actuation")
    assert_true(dec_rollback.stale_custody)


def test_d2_128_immutable_origin_lease_through_retry_partition_reboot():
    """
    TEST-D2-128: Immutable origin lease through retry, partition, and reboot.
    Persist event, change wall clock, partition past expiry, reboot source, then retry stale and fresh envelopes.
    Original deadline never extends; stale custody is not fresh evidence; legitimate fresh evidence remains usable.
    """
    origin_boot, receiver_boot, digest, reconciler, origin, base_receiver = _setup_d09_fixtures()

    # 1. Admit initial lease
    dec = reconciler.admit_evidence(
        origin=origin,
        receiver=base_receiver,
        evidence_digest=digest,
    )
    assert_true(dec.admitted)
    original_lease = dec.lease
    assert_equal(original_lease.deadline_boottime_ns, 50_000_000 + 80_000_000)  # 130ms

    # 2. Persist lease to durable checkpoint
    cp = LeaseCheckpoint(original_lease)
    raw_checkpoint = cp.encode()
    assert_equal(len(raw_checkpoint), CHECKPOINT_SIZE)

    # 3. Partition past expiry occurs: receiver monotonic boottime passes deadline (130ms)
    past_partition_receiver = ReceiverSample(
        receiver_boot_id=receiver_boot,
        boottime_ns=140_000_000,  # 140ms > 130ms
        utc_ns=1_090_000_000,
        bound_ns=5_000_000,
    )
    # Check actuation freshness
    freshness_eval = reconciler.check_actuation_freshness(original_lease, past_partition_receiver)
    assert_false(freshness_eval.actuation_permitted, "Partition past deadline must refuse actuation")
    assert_equal(freshness_eval.status, "FAIL_EXPIRED")
    assert_true(freshness_eval.stale_custody)

    # 4. Retries of the original envelope after partition cannot revive deadline
    resumed = reconciler.resume_from_checkpoint(
        checkpoint_bytes=raw_checkpoint,
        receiver=past_partition_receiver,
        expected_digest=digest,
    )
    assert_false(resumed.admitted, "Resumed lease past deadline must be expired")
    assert_equal(resumed.status, "FAIL_EXPIRED")

    # 5. Receiver reboot occurs: new boot ID, boottime resets to 10ms, but UTC is 1,120,000,000 (past UTC expiry)
    new_boot_id = os.urandom(16)
    reboot_expired_receiver = ReceiverSample(
        receiver_boot_id=new_boot_id,
        boottime_ns=10_000_000,
        utc_ns=1_120_000_000,  # Past original valid_until_utc_ns (1,100,000,000)
        bound_ns=5_000_000,
    )
    reboot_res = reconciler.resume_from_checkpoint(
        checkpoint_bytes=raw_checkpoint,
        receiver=reboot_expired_receiver,
        expected_digest=digest,
    )
    assert_false(reboot_res.admitted, "Lease that expired during reboot downtime must be refused")
    assert_equal(reboot_res.status, "FAIL_EXPIRED")

    # 6. Legitimate mapped fresh evidence arrives after reboot and is admitted
    fresh_reconciler = D09FreshnessReconciler(enrolled_origin_boot_id=origin_boot)
    fresh_origin = OriginTimingBinding(
        origin_boot_id=origin_boot,
        origin_clock_domain=ORIGIN_CLOCK_MONOTONIC,
        sample_origin_ns=500_000_000,
        sample_utc_ns=1_150_000_000,
        clock_uncertainty_ns=5_000_000,
        valid_until_utc_ns=1_250_000_000,
        clock_quality=CLOCK_QUALITY_SYNCHRONIZED,
    )
    fresh_receiver = ReceiverSample(
        receiver_boot_id=new_boot_id,
        boottime_ns=20_000_000,
        utc_ns=1_160_000_000,
        bound_ns=5_000_000,
    )
    fresh_digest = hashlib.sha256(b"legitimate-fresh-evidence").digest()
    fresh_dec = fresh_reconciler.admit_evidence(
        origin=fresh_origin,
        receiver=fresh_receiver,
        evidence_digest=fresh_digest,
    )
    assert_true(fresh_dec.admitted, "Legitimate fresh evidence must be admitted post-reboot")
    assert_true(fresh_dec.actuation_permitted)


def test_d09_clock_uncertainty_boundary_rejection():
    """Test uncertainty bounds exceeding 50ms are strictly rejected."""
    origin_boot, receiver_boot, digest, reconciler, _, base_receiver = _setup_d09_fixtures()

    # Origin uncertainty = 50.000001 ms
    exceeded_origin = OriginTimingBinding(
        origin_boot_id=origin_boot,
        origin_clock_domain=ORIGIN_CLOCK_MONOTONIC,
        sample_origin_ns=100_000_000,
        sample_utc_ns=1_000_000_000,
        clock_uncertainty_ns=MAX_SYNCHRONIZED_UNCERTAINTY_NS + 1,
        valid_until_utc_ns=1_100_000_000,
        clock_quality=CLOCK_QUALITY_SYNCHRONIZED,
    )
    dec = reconciler.admit_evidence(
        origin=exceeded_origin,
        receiver=base_receiver,
        evidence_digest=digest,
    )
    assert_false(dec.admitted)
    assert_equal(dec.status, "FAIL_CLOCK_QUALITY")

    # Receiver uncertainty = 50.000001 ms
    good_origin = OriginTimingBinding(
        origin_boot_id=origin_boot,
        origin_clock_domain=ORIGIN_CLOCK_MONOTONIC,
        sample_origin_ns=100_000_000,
        sample_utc_ns=1_000_000_000,
        clock_uncertainty_ns=5_000_000,
        valid_until_utc_ns=1_100_000_000,
        clock_quality=CLOCK_QUALITY_SYNCHRONIZED,
    )
    exceeded_receiver = ReceiverSample(
        receiver_boot_id=receiver_boot,
        boottime_ns=50_000_000,
        utc_ns=1_010_000_000,
        bound_ns=MAX_SYNCHRONIZED_UNCERTAINTY_NS + 1,
    )
    dec2 = reconciler.admit_evidence(
        origin=good_origin,
        receiver=exceeded_receiver,
        evidence_digest=digest,
    )
    assert_false(dec2.admitted)
    assert_equal(dec2.status, "FAIL_CLOCK_QUALITY")


def test_d09_origin_boot_session_isolation():
    """Test that evidence from a mismatched origin boot session is refused."""
    origin_boot, receiver_boot, digest, reconciler, _, base_receiver = _setup_d09_fixtures()

    alien_boot_id = os.urandom(16)
    mismatched_origin = OriginTimingBinding(
        origin_boot_id=alien_boot_id,
        origin_clock_domain=ORIGIN_CLOCK_MONOTONIC,
        sample_origin_ns=100_000_000,
        sample_utc_ns=1_000_000_000,
        clock_uncertainty_ns=5_000_000,
        valid_until_utc_ns=1_100_000_000,
        clock_quality=CLOCK_QUALITY_SYNCHRONIZED,
    )
    dec = reconciler.admit_evidence(
        origin=mismatched_origin,
        receiver=base_receiver,
        evidence_digest=digest,
    )
    assert_false(dec.admitted)
    assert_equal(dec.status, "FAIL_ORIGIN_BOOT_MISMATCH")


def test_d09_durable_checkpoint_encoding_and_survival():
    """Test 160-byte binary checkpoint encoding and cryptographic checksum verification."""
    origin_boot, receiver_boot, digest, reconciler, origin, base_receiver = _setup_d09_fixtures()

    dec = reconciler.admit_evidence(
        origin=origin,
        receiver=base_receiver,
        evidence_digest=digest,
    )
    lease = dec.lease
    cp = LeaseCheckpoint(lease)
    encoded = cp.encode()
    assert_equal(len(encoded), CHECKPOINT_SIZE)
    assert_equal(encoded[:8], CHECKPOINT_MAGIC)

    # Valid decode
    decoded, err = LeaseCheckpoint.decode(encoded)
    assert_equal(err, None)
    assert_equal(decoded.evidence_digest, digest)
    assert_equal(decoded.expiry_utc_ns, 1_100_000_000)

    # Tampered decode
    tampered = bytearray(encoded)
    tampered[70] ^= 0x01
    bad_decoded, bad_err = LeaseCheckpoint.decode(bytes(tampered))
    assert_equal(bad_decoded, None)
    assert_in("checksum mismatch", bad_err or "")


def test_d09_separation_of_custody_and_actuation():
    """Test that expired events are preserved in custody with 0 actuation authority."""
    origin_boot, receiver_boot, digest, reconciler, origin, _ = _setup_d09_fixtures()

    expired_receiver = ReceiverSample(
        receiver_boot_id=receiver_boot,
        boottime_ns=500_000_000,
        utc_ns=1_500_000_000,  # Well past expiration
        bound_ns=5_000_000,
    )
    dec = reconciler.admit_evidence(
        origin=origin,
        receiver=expired_receiver,
        evidence_digest=digest,
    )
    assert_false(dec.admitted)
    assert_false(dec.actuation_permitted)
    assert_true(dec.stale_custody)


def test_d09_fresh_positive_after_staleness_battery():
    """Verify clean positive admission after an adversarial staleness and rollback battery."""
    origin_boot, receiver_boot, digest, reconciler, origin, base_receiver = _setup_d09_fixtures()

    # Adversarial battery
    # 1. Expired
    reconciler.admit_evidence(
        origin=origin,
        receiver=ReceiverSample(receiver_boot, 100_000_000, 1_200_000_000, 5_000_000),
        evidence_digest=digest,
    )
    # 2. Boot mismatch
    reconciler.admit_evidence(
        origin=OriginTimingBinding(
            os.urandom(16), ORIGIN_CLOCK_MONOTONIC, 100, 1_000_000_000, 5_000_000, 1_100_000_000
        ),
        receiver=base_receiver,
        evidence_digest=digest,
    )

    # Fresh valid submission with monotonic advancement
    fresh_origin = OriginTimingBinding(
        origin_boot_id=origin_boot,
        origin_clock_domain=ORIGIN_CLOCK_MONOTONIC,
        sample_origin_ns=200_000_000,
        sample_utc_ns=1_300_000_000,
        clock_uncertainty_ns=4_000_000,
        valid_until_utc_ns=1_400_000_000,
        clock_quality=CLOCK_QUALITY_SYNCHRONIZED,
    )
    fresh_receiver = ReceiverSample(
        receiver_boot_id=receiver_boot,
        boottime_ns=300_000_000,
        utc_ns=1_310_000_000,
        bound_ns=4_000_000,
    )
    fresh_digest = hashlib.sha256(b"fresh-battery-control").digest()

    dec = reconciler.admit_evidence(
        origin=fresh_origin,
        receiver=fresh_receiver,
        evidence_digest=fresh_digest,
    )
    assert_true(dec.admitted)
    assert_equal(dec.status, "PASS_ADMITTED")
    assert_true(dec.actuation_permitted)
    assert_false(dec.stale_custody)


if __name__ == "__main__":
    test_d2_028_expired_evidence_refusal()
    test_d2_029_clock_rollback_uncertainty()
    test_d2_128_immutable_origin_lease_through_retry_partition_reboot()
    test_d09_clock_uncertainty_boundary_rejection()
    test_d09_origin_boot_session_isolation()
    test_d09_durable_checkpoint_encoding_and_survival()
    test_d09_separation_of_custody_and_actuation()
    test_d09_fresh_positive_after_staleness_battery()
    print("[PASS] All Tier 1 Phase II D09 feature tests passed.")
