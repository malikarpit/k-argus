//! Literal interval + real private-journal recovery, not a physical UTC proof.
use kargus_common::{ClockAssessment, ClockSyncState};
use kargus_mesh::{
    durable_freshness::DurableFreshnessOwner,
    freshness::{OriginClockDomain, OriginTimingBinding, ReceiverSample},
};
use std::{fs, os::unix::fs::PermissionsExt};
fn sample(boot: [u8; 16], elapsed: u64, utc: u64) -> ReceiverSample {
    ReceiverSample::from_assessment(
        boot,
        &ClockAssessment {
            wall_unix_ns: utc,
            monotonic_ns: 1,
            boottime_ns: elapsed,
            uncertainty_ns: 0,
            sync_state: ClockSyncState::Synchronized,
        },
        0,
    )
    .unwrap()
}
fn origin() -> OriginTimingBinding {
    OriginTimingBinding {
        origin_boot_id: [1; 16],
        origin_clock_domain: 2,
        sample_origin_ns: 7,
        sample_utc_ns: 18,
        clock_uncertainty_ns: 0,
        sample_span_ns: 0,
        valid_until_utc_ns: 20,
        clock_quality: 1,
    }
}
#[test]
fn selected_generation_survives_reopen_without_renewing_first_deadline() {
    let root = tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap();
    let mut owner = DurableFreshnessOwner::open(root.path(), [9; 32], 65536).unwrap();
    assert_eq!(
        owner
            .check_authenticated(
                b"exact authenticated DSSE",
                &origin(),
                [1; 16],
                OriginClockDomain::Boottime,
                9,
                &sample([2; 16], 100, 18)
            )
            .unwrap(),
        102
    );
    drop(owner);
    let mut owner = DurableFreshnessOwner::open(root.path(), [9; 32], 65536).unwrap();
    assert_eq!(
        owner
            .check_authenticated(
                b"exact authenticated DSSE",
                &origin(),
                [1; 16],
                OriginClockDomain::Boottime,
                9,
                &sample([2; 16], 101, 19)
            )
            .unwrap(),
        102
    );
    drop(owner);
    let mut owner = DurableFreshnessOwner::open(root.path(), [9; 32], 65536).unwrap();
    assert!(owner
        .check_authenticated(
            b"exact authenticated DSSE",
            &origin(),
            [1; 16],
            OriginClockDomain::Boottime,
            9,
            &sample([2; 16], 102, 20)
        )
        .is_err());
    drop(owner);
    let mut owner = DurableFreshnessOwner::open(root.path(), [9; 32], 65536).unwrap();
    assert!(owner
        .check_authenticated(
            b"exact authenticated DSSE",
            &origin(),
            [1; 16],
            OriginClockDomain::Boottime,
            9,
            &sample([3; 16], 1, 19)
        )
        .is_err());
}

#[test]
fn increased_uncertainty_tightens_the_released_io_deadline() {
    let root = tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap();
    let mut owner = DurableFreshnessOwner::open(root.path(), [9; 32], 65536).unwrap();
    let binding = OriginTimingBinding {
        sample_origin_ns: 7_000_000_000,
        sample_utc_ns: 18_000_000_000,
        valid_until_utc_ns: 20_000_000_000,
        ..origin()
    };
    let raw = b"another authenticated DSSE";
    assert_eq!(
        owner
            .check_authenticated(
                raw,
                &binding,
                [1; 16],
                OriginClockDomain::Boottime,
                9_000_000_000,
                &sample([2; 16], 100_000_000_000, 18_000_000_000)
            )
            .unwrap(),
        102_000_000_000
    );
    let later = ReceiverSample::from_assessment(
        [2; 16],
        &ClockAssessment {
            wall_unix_ns: 19_000_000_000,
            monotonic_ns: 1,
            boottime_ns: 101_000_000_000,
            uncertainty_ns: 50_000_000,
            sync_state: ClockSyncState::Synchronized,
        },
        0,
    )
    .unwrap();
    assert_eq!(
        owner
            .check_authenticated(
                raw,
                &binding,
                [1; 16],
                OriginClockDomain::Boottime,
                9_000_000_000,
                &later
            )
            .unwrap(),
        101_950_000_000
    );
}

#[test]
fn receiver_reboot_remaps_only_unchanged_original_expiry() {
    let root = tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap();
    let mut owner = DurableFreshnessOwner::open(root.path(), [9; 32], 65536).unwrap();
    assert_eq!(
        owner
            .check_authenticated(
                b"DSSE",
                &origin(),
                [1; 16],
                OriginClockDomain::Boottime,
                9,
                &sample([2; 16], 100, 18)
            )
            .unwrap(),
        102
    );
    drop(owner);
    let mut owner = DurableFreshnessOwner::open(root.path(), [9; 32], 65536).unwrap();
    assert_eq!(
        owner
            .check_authenticated(
                b"DSSE",
                &origin(),
                [1; 16],
                OriginClockDomain::Boottime,
                9,
                &sample([3; 16], 5, 19)
            )
            .unwrap(),
        6
    );
    drop(owner);
    let mut owner = DurableFreshnessOwner::open(root.path(), [9; 32], 65536).unwrap();
    assert!(owner
        .check_authenticated(
            b"DSSE",
            &origin(),
            [1; 16],
            OriginClockDomain::Boottime,
            9,
            &sample([4; 16], 1, 20)
        )
        .is_err());
}

#[test]
fn changed_origin_facts_never_replace_the_selected_original_binding() {
    let root = tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap();
    let mut owner = DurableFreshnessOwner::open(root.path(), [9; 32], 65536).unwrap();
    owner
        .check_authenticated(
            b"DSSE",
            &origin(),
            [1; 16],
            OriginClockDomain::Boottime,
            9,
            &sample([2; 16], 100, 18),
        )
        .unwrap();
    let changed = OriginTimingBinding {
        valid_until_utc_ns: 21,
        ..origin()
    };
    assert!(owner
        .check_authenticated(
            b"DSSE",
            &changed,
            [1; 16],
            OriginClockDomain::Boottime,
            10,
            &sample([2; 16], 101, 19)
        )
        .is_err());
    assert_eq!(
        owner
            .check_authenticated(
                b"DSSE",
                &origin(),
                [1; 16],
                OriginClockDomain::Boottime,
                9,
                &sample([2; 16], 101, 19)
            )
            .unwrap(),
        102
    );
}

#[test]
fn selected_head_refuses_old_wal_restoration_without_rewriting_evidence() {
    let root = tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap();
    let mut owner = DurableFreshnessOwner::open(root.path(), [9; 32], 65536).unwrap();
    owner
        .check_authenticated(
            b"DSSE",
            &origin(),
            [1; 16],
            OriginClockDomain::Boottime,
            9,
            &sample([2; 16], 100, 18),
        )
        .unwrap();
    let old = fs::read(root.path().join("admission-work.wal")).unwrap();
    owner
        .check_authenticated(
            b"DSSE",
            &origin(),
            [1; 16],
            OriginClockDomain::Boottime,
            9,
            &sample([2; 16], 101, 19),
        )
        .unwrap();
    drop(owner);
    fs::write(root.path().join("admission-work.wal"), &old).unwrap();
    assert!(DurableFreshnessOwner::open(root.path(), [9; 32], 65536).is_err());
    assert_eq!(
        fs::read(root.path().join("admission-work.wal")).unwrap(),
        old
    );
}

#[test]
fn quota_refusal_never_releases_an_uncommitted_generation_deadline() {
    let root = tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap();
    let mut owner = DurableFreshnessOwner::open(root.path(), [9; 32], 4096).unwrap();
    let mut accepted = 0;
    loop {
        match owner.check_authenticated(
            b"DSSE",
            &origin(),
            [1; 16],
            OriginClockDomain::Boottime,
            9,
            &sample([2; 16], 100, 18),
        ) {
            Ok(deadline) => {
                assert_eq!(deadline, 102);
                accepted += 1;
                assert!(accepted < 100);
            }
            Err(kargus_mesh::durable_freshness::DurableFreshnessError::Storage(error)) => {
                assert_eq!(error.kind(), std::io::ErrorKind::OutOfMemory);
                break;
            }
            Err(error) => panic!("unexpected {error}"),
        }
    }
    assert!(accepted > 0);
    drop(owner);
    let mut owner = DurableFreshnessOwner::open(root.path(), [9; 32], 4096).unwrap();
    assert!(owner
        .check_authenticated(
            b"DSSE",
            &origin(),
            [1; 16],
            OriginClockDomain::Boottime,
            9,
            &sample([2; 16], 100, 18)
        )
        .is_err());
}

#[test]
fn retained_binding_proves_custody_without_issuing_freshness() {
    let root = tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap();
    let mut owner = DurableFreshnessOwner::open(root.path(), [9; 32], 65536).unwrap();
    assert!(!owner.verify_retained_binding(b"DSSE").unwrap());
    owner
        .check_authenticated(
            b"DSSE",
            &origin(),
            [1; 16],
            OriginClockDomain::Boottime,
            9,
            &sample([2; 16], 100, 18),
        )
        .unwrap();
    assert!(owner.verify_retained_binding(b"DSSE").unwrap());
    assert!(!owner.verify_retained_binding(b"changed").unwrap());
}

#[test]
fn empty_and_over_limit_evidence_refuse_without_changing_journal() {
    let root = tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap();
    let mut owner = DurableFreshnessOwner::open(root.path(), [9; 32], 131072).unwrap();
    let before = fs::read(root.path().join("admission-work.wal")).unwrap();
    for raw in [vec![], vec![0; 65537]] {
        assert!(owner.verify_retained_binding(&raw).is_err());
        assert!(owner
            .check_authenticated(
                &raw,
                &origin(),
                [1; 16],
                OriginClockDomain::Boottime,
                9,
                &sample([2; 16], 100, 18)
            )
            .is_err());
        assert_eq!(
            fs::read(root.path().join("admission-work.wal")).unwrap(),
            before
        );
    }
}
