//! ENG-04-B04 / OI-01: public replay-store recovery without a proof-vault dependency.
//! Inputs at this seam are synthetic already-authenticated dots; signature
//! verification is covered separately by test_persistent_receiver_restart.
use kargus_mesh::equivocation::{mesh_replay_digest, EquivocationError};
use kargus_mesh::{AntiEquivocationTracker, MeshEvidenceMessage, MeshHeader};
use std::os::unix::fs::PermissionsExt;

const PEER: &str = "spiffe://kargus.mesh/node/epoch-a";
const OTHER: &str = "spiffe://kargus.mesh/node/epoch-b";

#[expect(
    clippy::result_large_err,
    reason = "Exercise the existing public inline replay error API"
)]
fn observe(
    tracker: &AntiEquivocationTracker,
    peer: &str,
    incarnation: u64,
    slot: u64,
    content: u64,
) -> Result<(), EquivocationError> {
    let mut digest = [0; 32];
    digest[..8].copy_from_slice(&content.to_be_bytes());
    let message = MeshEvidenceMessage {
        header: Some(MeshHeader {
            sender_spiffe_id: peer.into(),
            sender_incarnation: incarnation,
            sequence_dot: slot,
            ..Default::default()
        }),
        ..Default::default()
    };
    tracker.observe_authenticated(
        peer,
        slot,
        digest,
        mesh_replay_digest(&digest),
        &message,
        130,
    )
}

#[test]
fn compaction_preserves_another_peers_epoch_and_cross_epoch_replay_fences() {
    let dir = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap();
    let tracker = AntiEquivocationTracker::open_persistent(dir.path()).unwrap();
    observe(&tracker, PEER, 7, 100, 1).unwrap();
    observe(&tracker, PEER, 8, 1, 2).unwrap();

    // Fill the declared 16 MiB WAL using its fixed 64-byte header/608-byte
    // records. The next genuine accepted dot causes ordinary public-path
    // compaction; no private test hook or modified capacity is involved.
    let wal_records = (16 * 1024 * 1024 - 64) / 608;
    for slot in 1..=wal_records - 2 {
        observe(&tracker, OTHER, 1, slot, slot + 100).unwrap();
    }
    observe(&tracker, OTHER, 1, wal_records - 1, wal_records + 100).unwrap();
    assert!(dir.path().join("mesh-replay.snapshot").is_file());
    assert_eq!(
        std::fs::metadata(dir.path().join("mesh-replay.wal"))
            .unwrap()
            .len(),
        64 + 608
    );
    drop(tracker);

    let tracker = AntiEquivocationTracker::open_persistent(dir.path()).unwrap();
    assert!(matches!(
        observe(&tracker, PEER, 7, 2, 3),
        Err(EquivocationError::InvalidSequence)
    ));
    assert!(matches!(
        observe(&tracker, PEER, 8, 2, 1),
        Err(EquivocationError::ReplayDetected(_))
    ));
    observe(&tracker, PEER, 8, 2, 3).unwrap();
}

#[test]
fn persistent_observe_refuses_repacked_content_before_writing_an_unrecoverable_dot() {
    let dir = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap();
    let tracker = AntiEquivocationTracker::open_persistent(dir.path()).unwrap();
    let mut message = MeshEvidenceMessage {
        header: Some(MeshHeader {
            sender_spiffe_id: PEER.into(),
            sender_incarnation: 8,
            sequence_dot: 1,
            ..Default::default()
        }),
        ..Default::default()
    };
    tracker.observe(PEER, 1, [1; 32], &message, 130).unwrap();
    // An identical dot retains this API's existing idempotent result.
    tracker.observe(PEER, 1, [1; 32], &message, 130).unwrap();
    let before = std::fs::read(dir.path().join("mesh-replay.wal")).unwrap();
    message.header.as_mut().unwrap().sequence_dot = 2;
    assert!(matches!(
        tracker.observe(PEER, 2, [1; 32], &message, 130),
        Err(EquivocationError::ReplayDetected(_))
    ));
    assert_eq!(
        std::fs::read(dir.path().join("mesh-replay.wal")).unwrap(),
        before
    );
    tracker.observe(PEER, 2, [2; 32], &message, 130).unwrap();
    drop(tracker);
    AntiEquivocationTracker::open_persistent(dir.path()).unwrap();
}

#[test]
fn low_level_explicit_zero_epoch_does_not_leak_its_watermark_into_the_next_epoch() {
    let dir = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap();
    let tracker = AntiEquivocationTracker::open_persistent(dir.path()).unwrap();
    // The wire validator rejects zero. The pre-existing low-level tracker API
    // can still receive an explicit zero, which must not act like absent state.
    observe(&tracker, PEER, 0, 100, 1).unwrap();
    observe(&tracker, PEER, 1, 1, 2).unwrap();
    assert!(matches!(
        observe(&tracker, PEER, 1, 1002, 3),
        Err(EquivocationError::ForwardJumpExceeded {
            high_watermark: 1,
            ..
        })
    ));
    drop(tracker);
    let tracker = AntiEquivocationTracker::open_persistent(dir.path()).unwrap();
    assert!(matches!(
        observe(&tracker, PEER, 1, 1002, 3),
        Err(EquivocationError::ForwardJumpExceeded {
            high_watermark: 1,
            ..
        })
    ));
    observe(&tracker, PEER, 1, 2, 3).unwrap();
}

fn literal_one_dot_v2_snapshot(digest: [u8; 32]) -> Vec<u8> {
    // Literal public v2 format fixture: one peer, epoch 8, committed dot 1.
    // Construct bytes independently of the production snapshot writer.
    let mut entry = [0; 600];
    entry[..2].copy_from_slice(&(PEER.len() as u16).to_be_bytes());
    entry[8..8 + PEER.len()].copy_from_slice(PEER.as_bytes());
    for (offset, value) in [
        (520, 8u64),
        (528, 1),
        (536, 1),
        (544, 8),
        (552, 1),
        (560, 1),
    ] {
        entry[offset..offset + 8].copy_from_slice(&value.to_be_bytes());
    }
    entry[568..].copy_from_slice(&digest);
    let mut snapshot = b"KGMSNP02".to_vec();
    snapshot.extend_from_slice(&2u32.to_be_bytes());
    snapshot.extend_from_slice(&1u32.to_be_bytes());
    snapshot.extend_from_slice(&1u64.to_be_bytes());
    snapshot.extend_from_slice(&600u64.to_be_bytes());
    let mut checksum = blake3::Hasher::new();
    checksum.update(&snapshot);
    checksum.update(&entry);
    snapshot.extend_from_slice(checksum.finalize().as_bytes());
    snapshot.extend_from_slice(&entry);
    snapshot
}

#[test]
fn snapshot_generation_corruption_cannot_discard_newer_wal_admissions() {
    let dir = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap();
    let mut snapshot = literal_one_dot_v2_snapshot([1; 32]);
    let mut wal = b"KGMESH01".to_vec();
    wal.extend_from_slice(&1u32.to_be_bytes());
    wal.extend_from_slice(&64u32.to_be_bytes());
    wal.extend_from_slice(&1u64.to_be_bytes());
    let checksum = *blake3::hash(&wal).as_bytes();
    wal.extend_from_slice(&checksum);
    wal.extend_from_slice(&[0; 8]);
    for (name, bytes) in [
        ("mesh-replay.snapshot", &snapshot),
        ("mesh-replay.wal", &wal),
    ] {
        std::fs::write(dir.path().join(name), bytes).unwrap();
        std::fs::set_permissions(
            dir.path().join(name),
            std::fs::Permissions::from_mode(0o600),
        )
        .unwrap();
    }
    let tracker = AntiEquivocationTracker::open_persistent(dir.path()).unwrap();
    observe(&tracker, PEER, 8, 2, 2).unwrap();
    drop(tracker);
    let wal = std::fs::read(dir.path().join("mesh-replay.wal")).unwrap();
    snapshot[16..24].copy_from_slice(&2u64.to_be_bytes());
    std::fs::write(dir.path().join("mesh-replay.snapshot"), &snapshot).unwrap();
    assert!(AntiEquivocationTracker::open_persistent(dir.path()).is_err());
    assert_eq!(
        std::fs::read(dir.path().join("mesh-replay.wal")).unwrap(),
        wal
    );
    assert_eq!(
        std::fs::read(dir.path().join("mesh-replay.snapshot")).unwrap(),
        snapshot
    );
}

#[test]
fn unresolved_legacy_peer_does_not_block_another_peers_full_wal_compaction() {
    let dir = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap();
    let tracker = AntiEquivocationTracker::open_persistent(dir.path()).unwrap();
    observe(&tracker, PEER, 7, 1, 1).unwrap();
    drop(tracker);
    let path = dir.path().join("mesh-replay.wal");
    let mut wal = std::fs::read(&path).unwrap();
    wal[64..72].copy_from_slice(b"KGMRCD01");
    wal[64 + 528..64 + 536].copy_from_slice(&1u64.to_be_bytes());
    let checksum = *blake3::hash(&wal[64..64 + 576]).as_bytes();
    wal[64 + 576..64 + 608].copy_from_slice(&checksum);
    std::fs::remove_dir_all(dir.path().join("proof-vault")).unwrap();

    // Independent fixed-format records fill the actual 16 MiB quota. This
    // exercises public recovery/compaction without 27,000 individual fsyncs.
    let wal_records = (16 * 1024 * 1024 - 64) / 608;
    for slot in 1..wal_records {
        let mut row = [0; 608];
        row[..8].copy_from_slice(b"KGMRCD02");
        row[8..10].copy_from_slice(&(OTHER.len() as u16).to_be_bytes());
        row[16..16 + OTHER.len()].copy_from_slice(OTHER.as_bytes());
        row[528..536].copy_from_slice(&1u64.to_be_bytes());
        row[536..544].copy_from_slice(&(slot as u64).to_be_bytes());
        row[544..552].copy_from_slice(&(slot as u64 + 100).to_be_bytes());
        let checksum = *blake3::hash(&row[..576]).as_bytes();
        row[576..].copy_from_slice(&checksum);
        wal.extend_from_slice(&row);
    }
    std::fs::write(&path, &wal).unwrap();
    let tracker = AntiEquivocationTracker::open_persistent(dir.path()).unwrap();
    assert_eq!(tracker.held_legacy_peer_count(), 1);
    assert!(matches!(
        observe(&tracker, PEER, 7, 2, 2),
        Err(EquivocationError::PersistenceUnavailable)
    ));
    observe(&tracker, OTHER, 1, wal_records as u64, 90_000).unwrap();
    assert!(tracker.durable_backend_ready());
    assert_eq!(std::fs::metadata(&path).unwrap().len(), 64 + 608);
    drop(tracker);
    let tracker = AntiEquivocationTracker::open_persistent(dir.path()).unwrap();
    assert_eq!(tracker.held_legacy_peer_count(), 1);
    assert!(matches!(
        observe(&tracker, PEER, 8, 1, 1),
        Err(EquivocationError::PersistenceUnavailable)
    ));
    assert!(matches!(
        observe(&tracker, OTHER, 1, wal_records as u64, 90_000),
        Err(EquivocationError::ReplayDetected(_))
    ));
    observe(&tracker, OTHER, 1, wal_records as u64 + 1, 90_001).unwrap();
}

#[test]
fn unchecked_legacy_snapshot_generation_cannot_discard_another_peers_wal() {
    let dir = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap();
    let tracker = AntiEquivocationTracker::open_persistent(dir.path()).unwrap();
    observe(&tracker, OTHER, 8, 1, 2).unwrap();
    drop(tracker);
    let wal_path = dir.path().join("mesh-replay.wal");
    let wal = std::fs::read(&wal_path).unwrap();
    // Legacy snapshots checksum only their entry stream. A corrupt or stale
    // generation must not authorize deleting records absent from that stream.
    let mut entry = [0; 568];
    entry[..2].copy_from_slice(&(PEER.len() as u16).to_be_bytes());
    entry[8..8 + PEER.len()].copy_from_slice(PEER.as_bytes());
    entry[520..528].copy_from_slice(&1u64.to_be_bytes());
    entry[528..536].copy_from_slice(&1u64.to_be_bytes());
    entry[536..544].copy_from_slice(&1u64.to_be_bytes());
    let mut snapshot = b"KGMSNP01".to_vec();
    snapshot.extend_from_slice(&1u32.to_be_bytes());
    snapshot.extend_from_slice(&1u32.to_be_bytes());
    snapshot.extend_from_slice(&1u64.to_be_bytes());
    snapshot.extend_from_slice(&568u64.to_be_bytes());
    snapshot.extend_from_slice(blake3::hash(&entry).as_bytes());
    snapshot.extend_from_slice(&entry);
    let snapshot_path = dir.path().join("mesh-replay.snapshot");
    std::fs::write(&snapshot_path, &snapshot).unwrap();
    std::fs::set_permissions(&snapshot_path, std::fs::Permissions::from_mode(0o600)).unwrap();

    let tracker = AntiEquivocationTracker::open_persistent(dir.path()).unwrap();
    assert_eq!(std::fs::read(&wal_path).unwrap(), wal);
    assert_eq!(std::fs::read(&snapshot_path).unwrap(), snapshot);
    assert_eq!(tracker.held_legacy_peer_count(), 2);
    assert!(matches!(
        observe(&tracker, OTHER, 8, 2, 3),
        Err(EquivocationError::PersistenceUnavailable)
    ));
    observe(&tracker, "spiffe://kargus.mesh/node/new", 1, 1, 4).unwrap();
    assert!(std::fs::read(&wal_path).unwrap().starts_with(&wal));
}

#[test]
fn checksum_bound_v2_generation_proves_an_old_wal_is_already_snapshotted() {
    let dir = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap();
    let tracker = AntiEquivocationTracker::open_persistent(dir.path()).unwrap();
    observe(&tracker, PEER, 8, 1, 1).unwrap();
    drop(tracker);
    let wal_path = dir.path().join("mesh-replay.wal");
    let mut wal = std::fs::read(&wal_path).unwrap();
    wal[64..72].copy_from_slice(b"KGMRCD01");
    wal[64 + 528..64 + 536].copy_from_slice(&1u64.to_be_bytes());
    let checksum = *blake3::hash(&wal[64..64 + 576]).as_bytes();
    wal[64 + 576..64 + 608].copy_from_slice(&checksum);
    std::fs::write(&wal_path, &wal).unwrap();
    let mut digest = [0; 32];
    digest[..8].copy_from_slice(&1u64.to_be_bytes());
    let snapshot = literal_one_dot_v2_snapshot(digest);
    let snapshot_path = dir.path().join("mesh-replay.snapshot");
    std::fs::write(&snapshot_path, &snapshot).unwrap();
    std::fs::set_permissions(&snapshot_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    // Crash image: the new snapshot is committed while the previous-generation
    // WAL still contains its original legacy row. The bound v2 generation
    // proves overlap; it must not invent a second owned-admission obligation.
    let tracker = AntiEquivocationTracker::open_persistent(dir.path()).unwrap();
    assert_eq!(tracker.held_legacy_peer_count(), 0);
    assert_eq!(std::fs::metadata(&wal_path).unwrap().len(), 64);
    assert_eq!(std::fs::read(&snapshot_path).unwrap(), snapshot);
    assert!(matches!(
        observe(&tracker, PEER, 8, 2, 1),
        Err(EquivocationError::ReplayDetected(_))
    ));
    observe(&tracker, PEER, 8, 2, 2).unwrap();
}

#[test]
fn malformed_held_source_provenance_refuses_without_rewriting_input() {
    let dir = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap();
    drop(AntiEquivocationTracker::open_persistent(dir.path()).unwrap());
    let wal_path = dir.path().join("mesh-replay.wal");
    let wal = std::fs::read(&wal_path).unwrap();
    let path = dir.path().join("mesh-replay.snapshot");
    let mut valid = literal_one_dot_v2_snapshot([1; 32]);
    valid[16..24].copy_from_slice(&0u64.to_be_bytes());
    let entry = &mut valid[64..];
    entry[2] = 1; // Held, epoch unknown.
    entry[3] = 3; // An original WAL commit, at byte offset 64.
    entry[520..552].fill(0);
    entry[528..536].copy_from_slice(&64u64.to_be_bytes());
    let rechecksum = |bytes: &mut [u8]| {
        let mut hash = blake3::Hasher::new();
        hash.update(&bytes[..32]);
        hash.update(&bytes[64..]);
        bytes[32..64].copy_from_slice(hash.finalize().as_bytes());
    };
    rechecksum(&mut valid);
    std::fs::write(&path, &valid).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    let tracker = AntiEquivocationTracker::open_persistent(dir.path()).unwrap();
    assert_eq!(tracker.held_legacy_peer_count(), 1);
    drop(tracker);
    for (offset, value) in [
        (2, 9),    // Unknown flags.
        (3, 9),    // Unknown provenance kind.
        (4, 1),    // Reserved byte.
        (520, 1),  // Invented current-epoch metadata on a held constraint.
        (535, 65), // Unaligned original WAL offset.
        (544, 1),  // An epoch supplied while its presence flag is absent.
        (567, 2),  // Constraint index omits its first entry.
    ] {
        let mut corrupt = valid.clone();
        corrupt[64 + offset] = value;
        rechecksum(&mut corrupt);
        std::fs::write(&path, &corrupt).unwrap();
        for _ in 0..2 {
            assert!(
                AntiEquivocationTracker::open_persistent(dir.path()).is_err(),
                "offset {offset}"
            );
            assert_eq!(std::fs::read(&path).unwrap(), corrupt);
            assert_eq!(std::fs::read(&wal_path).unwrap(), wal);
        }
    }
}
