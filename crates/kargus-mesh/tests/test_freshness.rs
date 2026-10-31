// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
// Copyright (c) 2026 Arpit. All rights reserved.

//! T04 deterministic clock-domain oracle; no host clock accuracy is inferred.
use kargus_common::{ClockAssessment, ClockSyncState};
use kargus_mesh::freshness::{FreshnessError, FreshnessLease, OriginTimingBinding, ReceiverSample};

const ORIGIN_BOOT: [u8; 16] = [1; 16];
const RECEIVER_BOOT: [u8; 16] = [2; 16];
const DIGEST: [u8; 32] = [3; 32];
const VALIDITY: u64 = 9_000_000_000;

fn assessment(mono: u64, boot: u64, utc: u64, uncertainty: u64) -> ClockAssessment {
    ClockAssessment {
        wall_unix_ns: utc,
        monotonic_ns: mono,
        boottime_ns: boot,
        uncertainty_ns: uncertainty,
        sync_state: ClockSyncState::Synchronized,
    }
}

fn binding() -> OriginTimingBinding {
    OriginTimingBinding::from_assessment(
        ORIGIN_BOOT,
        &assessment(7_000_000_000, 7_000_000_000, 18_000_000_000, 90_000),
        VALIDITY,
        10_000,
    )
    .unwrap()
}

fn sample(boot_id: [u8; 16], boot: u64, utc: u64, uncertainty: u64) -> ReceiverSample {
    ReceiverSample::from_assessment(boot_id, &assessment(1, boot, utc, uncertainty), 0).unwrap()
}

fn lease() -> FreshnessLease {
    FreshnessLease::admit(
        &binding(),
        ORIGIN_BOOT,
        VALIDITY,
        &sample(RECEIVER_BOOT, 100_400_000_000, 18_400_000_000, 200_000),
        DIGEST,
    )
    .unwrap()
}

#[test]
fn independent_clock_origins_match_the_literal_conservative_interval() {
    let origin = binding();
    assert_eq!(origin.valid_until_utc_ns, 20_000_000_000);
    let mut lease = lease();
    assert_eq!(lease.deadline_boottime_ns(), 101_999_700_000);
    lease
        .check_live(
            &sample(RECEIVER_BOOT, 101_000_000_000, 19_000_000_000, 200_000),
            DIGEST,
        )
        .unwrap();
    assert_eq!(lease.deadline_boottime_ns(), 101_999_700_000);
}

#[test]
fn signing_and_queue_delay_consume_the_first_deadline_and_exact_boundary_expires() {
    let mut lease = lease();
    assert_eq!(
        lease.check_live(
            &sample(RECEIVER_BOOT, 101_999_700_000, 19_999_700_000, 200_000),
            DIGEST
        ),
        Err(FreshnessError::Expired)
    );
    assert_eq!(
        lease.check_live(
            &sample(RECEIVER_BOOT, 100_400_000_000, 18_400_000_000, 200_000),
            DIGEST
        ),
        Err(FreshnessError::Invalidated)
    );
}

#[test]
fn suspend_elapsed_boottime_and_forward_utc_steps_cannot_keep_work_live() {
    let mut suspended = lease();
    assert_eq!(
        suspended.check_live(
            &sample(RECEIVER_BOOT, 103_000_000_000, 18_500_000_000, 200_000),
            DIGEST
        ),
        Err(FreshnessError::Expired)
    );
    let mut stepped = lease();
    assert_eq!(
        stepped.check_live(
            &sample(RECEIVER_BOOT, 100_500_000_000, 20_100_000_000, 200_000),
            DIGEST
        ),
        Err(FreshnessError::Expired)
    );
}

#[test]
fn identity_mismatch_cannot_rebind_the_lease_and_clock_rollback_invalidates_it() {
    let mut lease = lease();
    let good = sample(RECEIVER_BOOT, 100_500_000_000, 18_500_000_000, 200_000);
    assert_eq!(
        lease.check_live(&good, [4; 32]),
        Err(FreshnessError::EvidenceMismatch)
    );
    lease.check_live(&good, DIGEST).unwrap();
    assert_eq!(
        lease.check_live(
            &sample(RECEIVER_BOOT, 100_600_000_000, 18_499_999_999, 200_000),
            DIGEST
        ),
        Err(FreshnessError::ClockRollback)
    );
    assert_eq!(
        lease.check_live(&good, DIGEST),
        Err(FreshnessError::Invalidated)
    );
}

#[test]
fn same_boot_restart_keeps_deadline_and_reboot_maps_only_the_old_expiry() {
    let same = FreshnessLease::resume(
        lease().into_checkpoint(),
        &sample(RECEIVER_BOOT, 101_000_000_000, 19_000_000_000, 100_000),
        DIGEST,
    )
    .unwrap();
    assert_eq!(same.deadline_boottime_ns(), 101_999_700_000);
    let mut rebooted = FreshnessLease::resume(
        same.into_checkpoint(),
        &sample([5; 16], 1_000_000_000, 19_500_000_000, 100_000),
        DIGEST,
    )
    .unwrap();
    // Lower uncertainty cannot reclaim the previously subtracted 200us bound.
    assert_eq!(rebooted.deadline_boottime_ns(), 1_499_700_000);
    assert_eq!(
        rebooted.check_live(
            &sample([5; 16], 1_499_700_000, 19_999_700_000, 100_000),
            DIGEST
        ),
        Err(FreshnessError::Expired)
    );
}

#[test]
fn reboot_unknown_boot_expired_origin_and_changed_binding_refuse() {
    assert!(matches!(
        FreshnessLease::resume(
            lease().into_checkpoint(),
            &sample([5; 16], 1, 18_399_999_999, 100_000),
            DIGEST
        ),
        Err(FreshnessError::ClockRollback)
    ));
    assert!(matches!(
        FreshnessLease::resume(
            lease().into_checkpoint(),
            &sample([5; 16], 1, 21_000_000_000, 100_000),
            DIGEST
        ),
        Err(FreshnessError::Expired)
    ));
    let receiver = sample(RECEIVER_BOOT, 100_400_000_000, 18_400_000_000, 200_000);
    assert!(matches!(
        FreshnessLease::admit(&binding(), [6; 16], VALIDITY, &receiver, DIGEST),
        Err(FreshnessError::OriginBinding)
    ));
    let mut changed = binding();
    changed.valid_until_utc_ns += 1;
    assert!(matches!(
        FreshnessLease::admit(&changed, ORIGIN_BOOT, VALIDITY, &receiver, DIGEST),
        Err(FreshnessError::OriginBinding)
    ));
}

#[test]
fn uncertainty_is_conservative_and_cannot_extend_a_live_deadline() {
    let mut current = lease();
    current
        .check_live(
            &sample(RECEIVER_BOOT, 101_000_000_000, 19_000_000_000, 30_000_000),
            DIGEST,
        )
        .unwrap();
    let resumed = FreshnessLease::resume(
        current.into_checkpoint(),
        &sample([5; 16], 1_000_000_000, 19_500_000_000, 100_000),
        DIGEST,
    )
    .unwrap();
    assert_eq!(resumed.deadline_boottime_ns(), 1_469_900_000);
    let mut near = lease();
    assert_eq!(
        near.check_live(
            &sample(RECEIVER_BOOT, 101_990_000_000, 19_990_000_000, 30_000_000),
            DIGEST
        ),
        Err(FreshnessError::Expired)
    );
}

#[test]
fn missing_unbounded_degraded_and_overflowing_time_facts_are_rejected() {
    let origin = assessment(7_000_000_000, 7_000_000_000, 18_000_000_000, 1);
    assert!(OriginTimingBinding::from_assessment([0; 16], &origin, VALIDITY, 0).is_err());
    assert!(OriginTimingBinding::from_assessment(ORIGIN_BOOT, &origin, 7_000_000_000, 0).is_err());
    let mut unsupported = binding();
    unsupported.origin_clock_domain = 0;
    assert!(FreshnessLease::admit(
        &unsupported,
        ORIGIN_BOOT,
        VALIDITY,
        &sample(RECEIVER_BOOT, 100_400_000_000, 18_400_000_000, 200_000),
        DIGEST
    )
    .is_err());
    for quality in [
        ClockSyncState::Unsynchronized,
        ClockSyncState::Degraded {
            uncertainty_ns: 100_000_000,
        },
    ] {
        let mut bad = origin.clone();
        bad.sync_state = quality;
        assert!(OriginTimingBinding::from_assessment(ORIGIN_BOOT, &bad, VALIDITY, 0).is_err());
        assert!(ReceiverSample::from_assessment(RECEIVER_BOOT, &bad, 0).is_err());
    }
    let mut bad = origin.clone();
    bad.uncertainty_ns = u64::MAX;
    assert!(ReceiverSample::from_assessment(RECEIVER_BOOT, &bad, 0).is_err());
    bad = origin.clone();
    bad.wall_unix_ns = u64::MAX;
    assert!(OriginTimingBinding::from_assessment(ORIGIN_BOOT, &bad, VALIDITY, 0).is_err());
    assert!(
        OriginTimingBinding::from_assessment(ORIGIN_BOOT, &origin, VALIDITY, u64::MAX).is_err()
    );
    assert!(ReceiverSample::from_assessment(RECEIVER_BOOT, &origin, u64::MAX).is_err());
}

#[test]
fn deterministic_interval_grid_matches_an_independent_wide_integer_oracle() {
    // Compute the interval directly in u128, independently of checked-subtraction
    // production code. Vary both origins, both bounds, and bracket durations.
    for source_mono in [10_000_000_000, 900_000_000_000] {
        for receiver_boot in [50_000_000_000, 8_000_000_000_000] {
            for source_bound in [0, 100_000, 50_000_000] {
                for receiver_bound in [0, 200_000, 50_000_000] {
                    for span in [0, 1_000, 2_000_000] {
                        let origin_utc = 1_000_000_000_000u64;
                        let validity = source_mono + 2_000_000_000;
                        let origin = OriginTimingBinding::from_assessment(
                            ORIGIN_BOOT,
                            &assessment(source_mono, source_mono, origin_utc, source_bound),
                            validity,
                            span,
                        )
                        .unwrap();
                        let receiver = ReceiverSample::from_assessment(
                            RECEIVER_BOOT,
                            &assessment(
                                receiver_boot - 1,
                                receiver_boot,
                                origin_utc + 400_000_000,
                                receiver_bound,
                            ),
                            span,
                        )
                        .unwrap();
                        let lease = FreshnessLease::admit(
                            &origin,
                            ORIGIN_BOOT,
                            validity,
                            &receiver,
                            DIGEST,
                        )
                        .unwrap();
                        let expected = u128::from(receiver_boot)
                            + (u128::from(origin_utc) + 2_000_000_000)
                            - (u128::from(origin_utc) + 400_000_000)
                            - u128::from(source_bound)
                            - u128::from(receiver_bound)
                            - 2 * u128::from(span);
                        assert_eq!(u128::from(lease.deadline_boottime_ns()), expected);
                    }
                }
            }
        }
    }
}

#[test]
fn expiry_stays_invalid_after_checkpoint_and_boot_changes_require_recovery() {
    let mut expired = lease();
    assert_eq!(
        expired.check_live(
            &sample(RECEIVER_BOOT, 102_000_000_000, 20_000_000_000, 200_000),
            DIGEST
        ),
        Err(FreshnessError::Expired)
    );
    assert!(matches!(
        FreshnessLease::resume(
            expired.into_checkpoint(),
            &sample([5; 16], 1, 18_500_000_000, 200_000),
            DIGEST
        ),
        Err(FreshnessError::Invalidated)
    ));
    let mut changed_boot = lease();
    assert_eq!(
        changed_boot.check_live(
            &sample([5; 16], 100_400_000_000, 18_400_000_000, 200_000),
            DIGEST
        ),
        Err(FreshnessError::ReceiverBootChanged)
    );
    assert!(matches!(
        FreshnessLease::resume(
            changed_boot.into_checkpoint(),
            &sample([5; 16], 1, 18_500_000_000, 200_000),
            DIGEST
        ),
        Err(FreshnessError::Invalidated)
    ));
    let mut rollback = lease();
    assert_eq!(
        rollback.check_live(
            &sample(RECEIVER_BOOT, 100_399_999_999, 18_500_000_000, 200_000),
            DIGEST
        ),
        Err(FreshnessError::ClockRollback)
    );
}

#[test]
fn boottime_observations_use_the_declared_origin_domain_and_reject_reinterpretation() {
    // Current local-observation v2 explicitly declares BOOTTIME. A suspended
    // origin has different MONOTONIC/BOOTTIME coordinates even on one host.
    let clock = assessment(7_000_000_000, 70_000_000_000, 18_000_000_000, 90_000);
    let origin = OriginTimingBinding::from_assessment_in_domain(
        ORIGIN_BOOT,
        kargus_mesh::freshness::OriginClockDomain::Boottime,
        &clock,
        72_000_000_000,
        10_000,
    )
    .unwrap();
    assert_eq!(origin.valid_until_utc_ns, 20_000_000_000);
    let receiver = sample(RECEIVER_BOOT, 100_400_000_000, 18_400_000_000, 200_000);
    let correct = FreshnessLease::admit_in_domain(
        &origin,
        ORIGIN_BOOT,
        kargus_mesh::freshness::OriginClockDomain::Boottime,
        72_000_000_000,
        &receiver,
        DIGEST,
    )
    .unwrap();
    assert_eq!(correct.deadline_boottime_ns(), 101_999_700_000);
    assert!(matches!(
        FreshnessLease::admit(&origin, ORIGIN_BOOT, 72_000_000_000, &receiver, DIGEST),
        Err(FreshnessError::OriginBinding)
    ));
    let mut legacy = binding();
    legacy.origin_clock_domain = 2;
    assert!(matches!(
        FreshnessLease::admit(&legacy, ORIGIN_BOOT, VALIDITY, &receiver, DIGEST),
        Err(FreshnessError::OriginBinding)
    ));
}

#[test]
fn durable_checkpoint_preserves_exact_deadline_and_refuses_every_damaged_byte() {
    use kargus_mesh::freshness::LeaseCheckpoint;
    let bytes = lease().into_checkpoint().encode();
    assert_eq!(bytes.len(), 160);
    assert_eq!(&bytes[..8], b"KGMFRC01");
    assert_eq!(&bytes[88..96], &101_999_700_000u64.to_le_bytes());
    let recovered = FreshnessLease::resume(
        LeaseCheckpoint::decode(&bytes).unwrap(),
        &sample(RECEIVER_BOOT, 101_000_000_000, 19_000_000_000, 200_000),
        DIGEST,
    )
    .unwrap();
    assert_eq!(recovered.deadline_boottime_ns(), 101_999_700_000);
    for end in 0..bytes.len() {
        assert!(LeaseCheckpoint::decode(&bytes[..end]).is_err());
    }
    for index in 0..bytes.len() {
        let mut damaged = bytes;
        damaged[index] ^= 1;
        assert!(LeaseCheckpoint::decode(&damaged).is_err(), "byte {index}");
    }
    assert!(LeaseCheckpoint::decode(&[bytes.as_slice(), &[0]].concat()).is_err());
}

#[test]
fn journal_reopen_keeps_expired_or_rebooted_lease_bound_to_original_bytes() {
    use kargus_mesh::admission_work::AdmissionJournal;
    use kargus_mesh::freshness::LeaseCheckpoint;
    use std::os::unix::fs::PermissionsExt;
    let directory = tempfile::tempdir().unwrap();
    std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let mut journal = AdmissionJournal::open(directory.path(), [8; 32], 4096).unwrap();
    journal
        .append(
            DIGEST,
            &lease().into_checkpoint().encode(),
            b"exact signed frame",
        )
        .unwrap();
    drop(journal);
    let mut journal = AdmissionJournal::open(directory.path(), [8; 32], 4096).unwrap();
    let mut context = [0; 160];
    let mut frame = [0; 64];
    let read = journal.read_into(DIGEST, &mut context, &mut frame).unwrap();
    assert_eq!(&frame[..read.frame_len], b"exact signed frame");
    assert!(matches!(
        FreshnessLease::resume(
            LeaseCheckpoint::decode(&context).unwrap(),
            &sample(RECEIVER_BOOT, 102_000_000_000, 20_000_000_000, 200_000),
            DIGEST
        ),
        Err(FreshnessError::Expired)
    ));
    let reboot = FreshnessLease::resume(
        LeaseCheckpoint::decode(&context).unwrap(),
        &sample([5; 16], 1_000_000_000, 19_500_000_000, 100_000),
        DIGEST,
    )
    .unwrap();
    assert_eq!(reboot.deadline_boottime_ns(), 1_499_700_000);
    assert!(matches!(
        FreshnessLease::resume(
            LeaseCheckpoint::decode(&context).unwrap(),
            &sample(RECEIVER_BOOT, 101_000_000_000, 19_000_000_000, 200_000),
            [4; 32]
        ),
        Err(FreshnessError::EvidenceMismatch)
    ));
}

#[test]
fn checkpoint_rejects_rechecksummed_invalid_shapes_and_preserves_invalidation() {
    use kargus_mesh::freshness::LeaseCheckpoint;
    let original = lease().into_checkpoint().encode();
    for case in 0..7 {
        let mut bytes = original;
        match case {
            0 => bytes[8..12].copy_from_slice(&2u32.to_le_bytes()),
            1 => bytes[12] = 1,
            2 => bytes[48..64].fill(0),
            3 => bytes[88..96].copy_from_slice(&100_400_000_000u64.to_le_bytes()),
            4 => bytes[104..112].copy_from_slice(&21_000_000_000u64.to_le_bytes()),
            5 => bytes[112] = 2,
            _ => bytes[127] = 1,
        }
        let digest = blake3::hash(&bytes[..128]);
        bytes[128..].copy_from_slice(digest.as_bytes());
        assert!(LeaseCheckpoint::decode(&bytes).is_err(), "case {case}");
    }
    let mut expired = lease();
    assert!(expired
        .check_live(
            &sample(RECEIVER_BOOT, 102_000_000_000, 20_000_000_000, 200_000),
            DIGEST
        )
        .is_err());
    let bytes = expired.into_checkpoint().encode();
    assert_eq!(bytes[112], 1);
    assert!(matches!(
        FreshnessLease::resume(
            LeaseCheckpoint::decode(&bytes).unwrap(),
            &sample([5; 16], 1_000_000_000, 19_500_000_000, 100_000),
            DIGEST
        ),
        Err(FreshnessError::Invalidated)
    ));
}
