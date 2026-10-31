// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
// Copyright (c) 2026 Arpit. All rights reserved.

//! T05 storage seam only: exact committed bytes and terminal receipts.
//! Validation, replay coordination and daemon ACK publication are separate gates.

use kargus_mesh::admission_work::{
    AdmissionJournal, AppendOutcome, Disposition, WorkIdentity, WorkState, HEADER_LEN,
    RECORD_HEADER_LEN,
};
use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;

fn owned() -> tempfile::TempDir {
    tempfile::Builder::new()
        .prefix("kargus-admission-work-")
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap()
}

fn write_private(path: impl AsRef<std::path::Path>, bytes: &[u8]) {
    fs::write(&path, bytes).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
}

#[test]
fn interrupted_metadata_archive_continues_only_matching_prefix_without_overwrite() {
    let source = owned();
    let mut journal = AdmissionJournal::open(source.path(), [9; 32], 4096).unwrap();
    let old = fs::read(source.path().join("admission-work.head")).unwrap();
    journal.append([1; 32], b"context", b"frame").unwrap();
    drop(journal);
    let wal = fs::read(source.path().join("admission-work.wal")).unwrap();
    let head = fs::read(source.path().join("admission-work.head")).unwrap();
    let guard = fs::read(source.path().join("admission-work.head.guard")).unwrap();
    for copied in [0, 1, 31, 63] {
        let case = owned();
        let root = case.path();
        write_private(root.join("admission-work.wal"), &wal);
        write_private(root.join("admission-work.head"), &old);
        write_private(root.join("admission-work.head.guard"), &guard);
        write_private(root.join("admission-work.head.next"), &head[..64]);
        write_private(root.join("admission-work.head.torn"), &head[..copied]);
        assert_eq!(
            AdmissionJournal::open(root, [9; 32], 4096)
                .unwrap()
                .pending_count(),
            1
        );
        assert_eq!(
            fs::read(root.join("admission-work.head.torn")).unwrap(),
            head[..64]
        );
        assert_eq!(fs::read(root.join("admission-work.wal")).unwrap(), wal);
    }
    let case = owned();
    let root = case.path();
    write_private(root.join("admission-work.wal"), &wal);
    write_private(root.join("admission-work.head"), &old);
    write_private(root.join("admission-work.head.guard"), &guard);
    write_private(root.join("admission-work.head.next"), &head[..64]);
    write_private(
        root.join("admission-work.head.torn"),
        b"different retained failure",
    );
    assert!(AdmissionJournal::open(root, [9; 32], 4096).is_err());
    assert_eq!(
        fs::read(root.join("admission-work.head.torn")).unwrap(),
        b"different retained failure"
    );
    assert_eq!(
        fs::read(root.join("admission-work.head.next")).unwrap(),
        head[..64]
    );
    assert_eq!(fs::read(root.join("admission-work.wal")).unwrap(), wal);
}

#[test]
fn head_metadata_privacy_alias_bounds_and_foreign_stage_refuse_without_wal_mutation() {
    use std::os::unix::fs::symlink;
    let case = owned();
    let root = case.path();
    let mut journal = AdmissionJournal::open(root, [9; 32], 4096).unwrap();
    journal.append([1; 32], b"context", b"frame").unwrap();
    drop(journal);
    let wal = fs::read(root.join("admission-work.wal")).unwrap();
    for name in ["admission-work.head", "admission-work.head.guard"] {
        let path = root.join(name);
        let before = fs::read(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(AdmissionJournal::open(root, [9; 32], 4096).is_err());
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        let alias = root.join("metadata.alias");
        fs::hard_link(&path, &alias).unwrap();
        assert!(AdmissionJournal::open(root, [9; 32], 4096).is_err());
        fs::remove_file(&alias).unwrap();
        fs::rename(&path, &alias).unwrap();
        symlink(&alias, &path).unwrap();
        assert!(AdmissionJournal::open(root, [9; 32], 4096).is_err());
        fs::remove_file(&path).unwrap();
        fs::rename(&alias, &path).unwrap();
        let mut excess = before.clone();
        excess.push(0);
        write_private(&path, &excess);
        assert!(AdmissionJournal::open(root, [9; 32], 4096).is_err());
        write_private(&path, &before);
        assert_eq!(fs::read(root.join("admission-work.wal")).unwrap(), wal);
    }
    let next = root.join("admission-work.head.next");
    write_private(&next, &[0xff; 128]);
    assert!(AdmissionJournal::open(root, [9; 32], 4096).is_err());
    assert_eq!(fs::read(&next).unwrap(), [0xff; 128]);
    assert_eq!(fs::read(root.join("admission-work.wal")).unwrap(), wal);
}

#[test]
fn committed_head_literal_binding_and_valid_unacknowledged_tail_roll_forward() {
    let owned = owned();
    let root = owned.path();
    let path = root.join("admission-work.wal");
    let mut journal = AdmissionJournal::open(root, [9; 32], 4096).unwrap();
    let old_head = fs::read(root.join("admission-work.head")).unwrap();
    journal.append([1; 32], b"context", b"frame").unwrap();
    let wal = fs::read(&path).unwrap();
    let head = fs::read(root.join("admission-work.head")).unwrap();
    assert_eq!(head.len(), 128);
    assert_eq!(&head[..8], b"KGMHEAD1");
    assert_eq!(&head[16..48], blake3::hash(&wal[..80]).as_bytes());
    assert_eq!(u64::from_le_bytes(head[48..56].try_into().unwrap()), 1);
    assert_eq!(
        u64::from_le_bytes(head[56..64].try_into().unwrap()),
        wal.len() as u64
    );
    let mut chain = blake3::Hasher::new();
    chain.update(b"kargus admission committed prefix v1\0");
    chain.update(blake3::hash(&wal[..80]).as_bytes());
    chain.update(&wal[80..]);
    assert_eq!(&head[64..96], chain.finalize().as_bytes());
    assert_eq!(&head[96..], blake3::hash(&head[..96]).as_bytes());
    drop(journal);
    // Model durable WAL append with the prior selected head, before publication.
    write_private(root.join("admission-work.head"), &old_head);
    let mut reopened = AdmissionJournal::open(root, [9; 32], 4096).unwrap();
    assert_eq!(reopened.pending_count(), 1);
    let mut context = [0; 32];
    let mut frame = [0; 32];
    let read = reopened
        .read_into([1; 32], &mut context, &mut frame)
        .unwrap();
    assert_eq!(&frame[..read.frame_len], b"frame");
    assert_eq!(fs::read(&path).unwrap(), wal);
    assert_eq!(fs::read(root.join("admission-work.head")).unwrap(), head);
}

#[test]
fn selected_head_damage_missing_head_and_live_downgrade_do_not_rewrite_work() {
    let owned = owned();
    let root = owned.path();
    let path = root.join("admission-work.wal");
    let mut journal = AdmissionJournal::open(root, [9; 32], 4096).unwrap();
    let old = fs::read(root.join("admission-work.head")).unwrap();
    journal.append([1; 32], b"context", b"frame").unwrap();
    let wal = fs::read(&path).unwrap();
    let head = fs::read(root.join("admission-work.head")).unwrap();
    write_private(root.join("admission-work.head"), &old);
    assert!(journal.append([2; 32], b"context", b"frame2").is_err());
    assert_eq!(fs::read(&path).unwrap(), wal);
    drop(journal);
    for index in 0..128 {
        let mut damaged = head.clone();
        damaged[index] ^= 1;
        write_private(root.join("admission-work.head"), &damaged);
        assert!(
            AdmissionJournal::open(root, [9; 32], 4096).is_err(),
            "accepted head mutation {index}"
        );
        assert_eq!(fs::read(root.join("admission-work.head")).unwrap(), damaged);
        assert_eq!(fs::read(&path).unwrap(), wal);
    }
    fs::remove_file(root.join("admission-work.head")).unwrap();
    assert!(AdmissionJournal::open(root, [9; 32], 4096).is_err());
    assert!(!root.join("admission-work.head").exists());
    assert_eq!(fs::read(&path).unwrap(), wal);
}

#[test]
fn every_staged_head_and_initial_guard_prefix_recovers_without_losing_work() {
    let source = owned();
    let mut journal = AdmissionJournal::open(source.path(), [9; 32], 4096).unwrap();
    let old = fs::read(source.path().join("admission-work.head")).unwrap();
    journal.append([1; 32], b"context", b"frame").unwrap();
    drop(journal);
    let wal = fs::read(source.path().join("admission-work.wal")).unwrap();
    let head = fs::read(source.path().join("admission-work.head")).unwrap();
    let guard = fs::read(source.path().join("admission-work.head.guard")).unwrap();
    for cut in 0..=128 {
        let case = owned();
        let root = case.path();
        write_private(root.join("admission-work.wal"), &wal);
        write_private(root.join("admission-work.head"), &old);
        write_private(root.join("admission-work.head.guard"), &guard);
        write_private(root.join("admission-work.head.next"), &head[..cut]);
        assert_eq!(
            AdmissionJournal::open(root, [9; 32], 4096)
                .unwrap()
                .pending_count(),
            1
        );
        assert_eq!(fs::read(root.join("admission-work.wal")).unwrap(), wal);
        assert_eq!(fs::read(root.join("admission-work.head")).unwrap(), head);
        if cut < 128 {
            assert_eq!(
                fs::read(root.join("admission-work.head.torn")).unwrap(),
                head[..cut]
            );
        }
    }
    for cut in 0..80 {
        let case = owned();
        let root = case.path();
        write_private(root.join("admission-work.wal"), &wal);
        write_private(root.join("admission-work.head"), &head);
        write_private(root.join("admission-work.head.guard"), &guard[..cut]);
        assert_eq!(
            AdmissionJournal::open(root, [9; 32], 4096)
                .unwrap()
                .pending_count(),
            1
        );
        assert_eq!(fs::read(root.join("admission-work.wal")).unwrap(), wal);
        assert_eq!(
            fs::read(root.join("admission-work.head.guard")).unwrap(),
            guard
        );
        assert_eq!(
            fs::read(root.join("admission-work.head.guard.torn")).unwrap(),
            guard[..cut]
        );
    }
}

#[test]
fn rechecksummed_changed_committed_record_is_not_accepted_as_original_prefix() {
    let owned = owned();
    let root = owned.path();
    let path = root.join("admission-work.wal");
    let mut journal = AdmissionJournal::open(root, [9; 32], 4096).unwrap();
    journal.append([1; 32], b"context", b"frame").unwrap();
    drop(journal);
    let mut wal = fs::read(&path).unwrap();
    *wal.last_mut().unwrap() ^= 1;
    // Repair the record's own two checksums. Only the selected prefix receipt
    // still distinguishes this storage rewrite from the committed original.
    let mut hash = blake3::Hasher::new();
    hash.update(&wal[80..128]);
    hash.update(&wal[192..]);
    wal[128..160].copy_from_slice(hash.finalize().as_bytes());
    let hash = blake3::hash(&wal[80..160]);
    wal[160..192].copy_from_slice(hash.as_bytes());
    write_private(&path, &wal);
    assert!(AdmissionJournal::open(root, [9; 32], 4096).is_err());
    assert_eq!(fs::read(&path).unwrap(), wal);
    assert!(!root.join("admission-work.torn").exists());
}

#[test]
fn metadata_write_refusal_preserves_unknown_admission_and_terminal_tail_for_recovery() {
    assert_ne!(
        unsafe { libc::geteuid() },
        0,
        "requires non-root metadata refusal"
    );
    for terminal in [false, true] {
        let owned = owned();
        let root = owned.path();
        let mut journal = AdmissionJournal::open(root, [9; 32], 4096).unwrap();
        if terminal {
            journal.append([1; 32], b"context", b"frame").unwrap();
        }
        let head = fs::read(root.join("admission-work.head")).unwrap();
        fs::set_permissions(root, fs::Permissions::from_mode(0o500)).unwrap();
        let result = if terminal {
            journal.retire([1; 32], Disposition::DownstreamOwned)
        } else {
            journal.append([1; 32], b"context", b"frame").map(|_| ())
        };
        fs::set_permissions(root, fs::Permissions::from_mode(0o700)).unwrap();
        assert!(result.is_err());
        let wal = fs::read(root.join("admission-work.wal")).unwrap();
        assert_eq!(fs::read(root.join("admission-work.head")).unwrap(), head);
        assert!(journal.append([2; 32], b"context", b"frame2").is_err());
        drop(journal);
        let mut reopened = AdmissionJournal::open(root, [9; 32], 4096).unwrap();
        assert_eq!(reopened.pending_count(), if terminal { 0 } else { 1 });
        let mut context = [0; 32];
        let mut frame = [0; 32];
        let read = reopened
            .read_into([1; 32], &mut context, &mut frame)
            .unwrap();
        assert_eq!(&frame[..read.frame_len], b"frame");
        assert_eq!(
            read.state,
            if terminal {
                WorkState::Terminal(Disposition::DownstreamOwned)
            } else {
                WorkState::Pending
            }
        );
        assert_eq!(fs::read(root.join("admission-work.wal")).unwrap(), wal);
    }
}

#[test]
fn committed_valid_prefix_rollback_is_refused_without_rewriting_input() {
    let owned = owned();
    let path = owned.path().join("admission-work.wal");
    let mut journal = AdmissionJournal::open(owned.path(), [9; 32], 4096).unwrap();
    journal
        .append([1; 32], b"first context", b"first frame")
        .unwrap();
    let first = fs::read(&path).unwrap();
    journal
        .append([2; 32], b"second context", b"second frame")
        .unwrap();
    drop(journal);
    fs::write(&path, &first).unwrap();
    assert!(
        AdmissionJournal::open(owned.path(), [9; 32], 4096).is_err(),
        "older complete prefix silently discarded committed work"
    );
    assert_eq!(fs::read(&path).unwrap(), first);
    assert!(!owned.path().join("admission-work.torn").exists());
}

#[test]
fn missing_previously_used_journal_is_not_recreated_as_empty() {
    let owned = owned();
    let path = owned.path().join("admission-work.wal");
    let mut journal = AdmissionJournal::open(owned.path(), [9; 32], 4096).unwrap();
    journal.append([1; 32], b"context", b"frame").unwrap();
    drop(journal);
    let retained = owned.path().join("retained-original.wal");
    fs::rename(&path, &retained).unwrap();
    let bytes = fs::read(&retained).unwrap();
    assert!(
        AdmissionJournal::open(owned.path(), [9; 32], 4096).is_err(),
        "missing owned journal was fabricated as new empty state"
    );
    assert!(!path.exists());
    assert_eq!(fs::read(retained).unwrap(), bytes);
}

#[test]
fn absent_identity_is_not_confused_with_a_missing_journal_path() {
    let owned = owned();
    let mut journal = AdmissionJournal::open(owned.path(), [9; 32], 4096).unwrap();
    let mut context = [0; 128];
    let mut frame = [0; 128];
    assert!(journal
        .read_optional_into([1; 32], &mut context, &mut frame)
        .unwrap()
        .is_none());
    let path = owned.path().join("admission-work.wal");
    let before = fs::read(&path).unwrap();
    fs::rename(&path, owned.path().join("retained-original.wal")).unwrap();
    assert!(
        journal
            .read_optional_into([1; 32], &mut context, &mut frame)
            .is_err(),
        "missing store pathname was treated as proven missing ownership"
    );
    assert_eq!(
        fs::read(owned.path().join("retained-original.wal")).unwrap(),
        before
    );
}

#[test]
fn committed_work_and_receipt_survive_reopen_without_reappending() {
    let owned = owned();
    let binding = [9; 32];
    let identity = [1; 32];
    let context = b"authenticated synthetic receiver context";
    let frame = b"exact synthetic signed envelope bytes";
    let mut journal = AdmissionJournal::open(owned.path(), binding, 4096).unwrap();
    assert_eq!(
        journal.append(identity, context, frame).unwrap(),
        AppendOutcome::Committed
    );
    let committed_bytes = fs::read(owned.path().join("admission-work.wal")).unwrap();
    assert_eq!(
        journal.append(identity, context, frame).unwrap(),
        AppendOutcome::AlreadyCommitted
    );
    assert_eq!(
        fs::read(owned.path().join("admission-work.wal")).unwrap(),
        committed_bytes
    );
    drop(journal);

    let mut journal = AdmissionJournal::open(owned.path(), binding, 4096).unwrap();
    let mut context_out = [0; 128];
    let mut frame_out = [0; 128];
    let read = journal
        .read_into(identity, &mut context_out, &mut frame_out)
        .unwrap();
    assert_eq!(read.state, WorkState::Pending);
    assert_eq!(&context_out[..read.context_len], context);
    assert_eq!(&frame_out[..read.frame_len], frame);
    assert_eq!(journal.pending_count(), 1);
    journal
        .retire(identity, Disposition::DownstreamOwned)
        .unwrap();
    drop(journal);

    let mut journal = AdmissionJournal::open(owned.path(), binding, 4096).unwrap();
    let read = journal
        .read_into(identity, &mut context_out, &mut frame_out)
        .unwrap();
    assert_eq!(
        read.state,
        WorkState::Terminal(Disposition::DownstreamOwned)
    );
    assert_eq!(&frame_out[..read.frame_len], frame);
    assert_eq!(journal.pending_count(), 0);
    let receipt_bytes = fs::read(owned.path().join("admission-work.wal")).unwrap();
    journal
        .retire(identity, Disposition::DownstreamOwned)
        .unwrap();
    assert_eq!(
        fs::read(owned.path().join("admission-work.wal")).unwrap(),
        receipt_bytes
    );
}

#[test]
fn corrupted_committed_length_is_not_misclassified_as_a_torn_append() {
    let owned = owned();
    let mut journal = AdmissionJournal::open(owned.path(), [9; 32], 4096).unwrap();
    journal.append([1; 32], b"context", b"exact frame").unwrap();
    drop(journal);
    let path = owned.path().join("admission-work.wal");
    let mut damaged = fs::read(&path).unwrap();
    let length = u32::from_le_bytes(
        damaged[HEADER_LEN + 12..HEADER_LEN + 16]
            .try_into()
            .unwrap(),
    );
    damaged[HEADER_LEN + 12..HEADER_LEN + 16].copy_from_slice(&(length + 1).to_le_bytes());
    fs::write(&path, &damaged).unwrap();
    assert!(AdmissionJournal::open(owned.path(), [9; 32], 4096).is_err());
    assert_eq!(fs::read(&path).unwrap(), damaged);
    assert!(!owned.path().join("admission-work.torn").exists());
}

#[test]
fn quota_refusal_preserves_work_and_reserves_its_terminal_receipt() {
    let owned = owned();
    let quota = HEADER_LEN + 2 * RECORD_HEADER_LEN + 2;
    let mut journal = AdmissionJournal::open(owned.path(), [9; 32], quota).unwrap();
    journal.append([1; 32], b"c", b"f").unwrap();
    let before = fs::read(owned.path().join("admission-work.wal")).unwrap();
    assert_eq!(
        journal.append([2; 32], b"c", b"f").err().unwrap().kind(),
        std::io::ErrorKind::OutOfMemory
    );
    assert_eq!(journal.pending_count(), 1);
    assert_eq!(
        fs::read(owned.path().join("admission-work.wal")).unwrap(),
        before
    );
    journal
        .retire([1; 32], Disposition::DownstreamOwned)
        .unwrap();
    assert_eq!(journal.pending_count(), 0);
    assert_eq!(
        fs::metadata(owned.path().join("admission-work.wal"))
            .unwrap()
            .len(),
        quota as u64
    );
    drop(journal);
    assert_eq!(
        AdmissionJournal::open(owned.path(), [9; 32], quota)
            .unwrap()
            .pending_count(),
        0
    );
}

#[test]
fn changed_identity_bytes_and_conflicting_terminal_reason_do_not_mutate_history() {
    let owned = owned();
    let mut journal = AdmissionJournal::open(owned.path(), [9; 32], 4096).unwrap();
    journal.append([1; 32], b"context", b"frame").unwrap();
    let path = owned.path().join("admission-work.wal");
    let before = fs::read(&path).unwrap();
    assert!(journal.append([1; 32], b"context", b"other").is_err());
    assert!(journal.append([1; 32], b"other", b"frame").is_err());
    assert_eq!(fs::read(&path).unwrap(), before);
    journal.retire([1; 32], Disposition::Expired).unwrap();
    let terminal = fs::read(&path).unwrap();
    assert!(journal
        .retire([1; 32], Disposition::DownstreamOwned)
        .is_err());
    assert_eq!(fs::read(&path).unwrap(), terminal);
}

#[test]
fn read_failure_preserves_caller_output_and_corruption_poisons_the_owner() {
    let owned = owned();
    let mut journal = AdmissionJournal::open(owned.path(), [9; 32], 4096).unwrap();
    journal.append([1; 32], b"context", b"frame").unwrap();
    let mut context = [0xa5; 16];
    let mut too_small = [0xa5; 1];
    assert!(journal
        .read_into([1; 32], &mut context, &mut too_small)
        .is_err());
    assert_eq!(context, [0xa5; 16]);
    assert_eq!(too_small, [0xa5; 1]);
    let path = owned.path().join("admission-work.wal");
    let mut damaged = fs::read(&path).unwrap();
    *damaged.last_mut().unwrap() ^= 1;
    fs::write(&path, &damaged).unwrap();
    let mut frame = [0xa5; 16];
    assert!(journal
        .read_into([1; 32], &mut context, &mut frame)
        .is_err());
    assert_eq!(context, [0xa5; 16]);
    assert_eq!(frame, [0xa5; 16]);
    assert!(journal.append([2; 32], b"context", b"frame").is_err());
    drop(journal);
    assert!(AdmissionJournal::open(owned.path(), [9; 32], 4096).is_err());
    assert_eq!(fs::read(&path).unwrap(), damaged);
}

#[test]
fn wrong_binding_and_unknown_version_are_preserved_without_rewrite() {
    let owned = owned();
    let mut journal = AdmissionJournal::open(owned.path(), [9; 32], 4096).unwrap();
    journal.append([1; 32], b"context", b"frame").unwrap();
    drop(journal);
    let path = owned.path().join("admission-work.wal");
    let before = fs::read(&path).unwrap();
    assert!(AdmissionJournal::open(owned.path(), [8; 32], 4096).is_err());
    assert_eq!(fs::read(&path).unwrap(), before);
    let mut future = before;
    future[8..12].copy_from_slice(&3u32.to_le_bytes());
    let header_hash = blake3::hash(&future[..48]);
    future[48..HEADER_LEN].copy_from_slice(header_hash.as_bytes());
    fs::write(&path, &future).unwrap();
    assert!(AdmissionJournal::open(owned.path(), [9; 32], 4096).is_err());
    assert_eq!(fs::read(&path).unwrap(), future);
}

#[test]
fn known_torn_suffix_is_archived_before_recovery_without_overwriting_old_damage() {
    let owned = owned();
    let mut journal = AdmissionJournal::open(owned.path(), [9; 32], 4096).unwrap();
    journal.append([1; 32], b"context", b"frame").unwrap();
    drop(journal);
    let path = owned.path().join("admission-work.wal");
    let before = fs::read(&path).unwrap();
    fs::OpenOptions::new()
        .append(true)
        .open(&path)
        .unwrap()
        .write_all(b"KGMWR")
        .unwrap();
    let journal = AdmissionJournal::open(owned.path(), [9; 32], 4096).unwrap();
    assert_eq!(journal.pending_count(), 1);
    assert_eq!(fs::read(&path).unwrap(), before);
    assert_eq!(
        fs::read(owned.path().join("admission-work.torn")).unwrap(),
        b"KGMWR"
    );
    drop(journal);
    fs::OpenOptions::new()
        .append(true)
        .open(&path)
        .unwrap()
        .write_all(b"KGMWR")
        .unwrap();
    let second = fs::read(&path).unwrap();
    assert!(AdmissionJournal::open(owned.path(), [9; 32], 4096).is_err());
    assert_eq!(fs::read(&path).unwrap(), second);
    assert_eq!(
        fs::read(owned.path().join("admission-work.torn")).unwrap(),
        b"KGMWR"
    );
}

#[test]
fn exclusive_ownership_private_modes_and_symlinks_are_enforced() {
    let owned = owned();
    let journal = AdmissionJournal::open(owned.path(), [9; 32], 4096).unwrap();
    assert!(AdmissionJournal::open(owned.path(), [9; 32], 4096).is_err());
    drop(journal);
    let path = owned.path().join("admission-work.wal");
    let before = fs::read(&path).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(AdmissionJournal::open(owned.path(), [9; 32], 4096).is_err());
    assert_eq!(fs::read(&path).unwrap(), before);
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    let alias = owned.path().join("alias");
    std::os::unix::fs::symlink(owned.path(), &alias).unwrap();
    assert!(AdmissionJournal::open(&alias, [9; 32], 4096).is_err());
    assert_eq!(fs::read(&path).unwrap(), before);
}

#[test]
fn a_partial_header_with_an_impossible_reason_is_not_a_known_torn_record() {
    let owned = owned();
    let journal = AdmissionJournal::open(owned.path(), [9; 32], 4096).unwrap();
    drop(journal);
    let path = owned.path().join("admission-work.wal");
    fs::OpenOptions::new()
        .append(true)
        .open(&path)
        .unwrap()
        .write_all(b"KGMWREC2\x01\x03")
        .unwrap();
    let before = fs::read(&path).unwrap();
    assert!(AdmissionJournal::open(owned.path(), [9; 32], 4096).is_err());
    assert_eq!(fs::read(&path).unwrap(), before);
    assert!(!owned.path().join("admission-work.torn").exists());
}

#[test]
fn exact_retry_does_not_confirm_corrupted_bytes_from_the_cached_index() {
    let owned = owned();
    let mut journal = AdmissionJournal::open(owned.path(), [9; 32], 4096).unwrap();
    journal.append([1; 32], b"context", b"frame").unwrap();
    let path = owned.path().join("admission-work.wal");
    let mut damaged = fs::read(&path).unwrap();
    *damaged.last_mut().unwrap() ^= 1;
    fs::write(&path, &damaged).unwrap();
    assert!(journal.append([1; 32], b"context", b"frame").is_err());
    assert_eq!(fs::read(&path).unwrap(), damaged);
}

#[test]
fn terminal_receipt_is_revalidated_before_exposing_committed_state() {
    let owned = owned();
    let mut journal = AdmissionJournal::open(owned.path(), [9; 32], 4096).unwrap();
    journal.append([1; 32], b"context", b"frame").unwrap();
    journal
        .retire([1; 32], Disposition::DownstreamOwned)
        .unwrap();
    let path = owned.path().join("admission-work.wal");
    let mut damaged = fs::read(&path).unwrap();
    let receipt_offset = damaged.len() - RECORD_HEADER_LEN;
    damaged[receipt_offset + 9] = Disposition::Expired as u8;
    fs::write(&path, &damaged).unwrap();
    let mut context = [0xa5; 16];
    let mut frame = [0xa5; 16];
    assert!(journal
        .read_into([1; 32], &mut context, &mut frame)
        .is_err());
    assert_eq!(context, [0xa5; 16]);
    assert_eq!(frame, [0xa5; 16]);
    assert_eq!(fs::read(&path).unwrap(), damaged);
}

#[test]
fn changed_journal_binding_is_not_accepted_through_the_cached_index() {
    let owned = owned();
    let mut journal = AdmissionJournal::open(owned.path(), [9; 32], 4096).unwrap();
    journal.append([1; 32], b"context", b"frame").unwrap();
    let path = owned.path().join("admission-work.wal");
    let mut damaged = fs::read(&path).unwrap();
    damaged[16] ^= 1;
    fs::write(&path, &damaged).unwrap();
    assert!(journal.append([1; 32], b"context", b"frame").is_err());
    assert!(journal.append([2; 32], b"context", b"frame").is_err());
    assert_eq!(fs::read(&path).unwrap(), damaged);
}

#[test]
fn every_known_final_write_prefix_preserves_prior_work_on_reopen() {
    let source = owned();
    let path = source.path().join("admission-work.wal");
    let mut journal = AdmissionJournal::open(source.path(), [9; 32], 4096).unwrap();
    journal.append([1; 32], b"prior", b"first frame").unwrap();
    let prior_len = fs::metadata(&path).unwrap().len() as usize;
    journal.append([2; 32], b"next", b"second frame").unwrap();
    let accepted = fs::read(&path).unwrap();
    journal.retire([2; 32], Disposition::Expired).unwrap();
    let terminal = fs::read(&path).unwrap();
    drop(journal);

    // This is a file-format cut oracle, not a physical power-loss simulation.
    for (complete, cut_start, pending) in
        [(&accepted, prior_len, 1), (&terminal, accepted.len(), 2)]
    {
        for cut in cut_start + 1..complete.len() {
            let target = owned();
            let target_path = target.path().join("admission-work.wal");
            fs::write(&target_path, &complete[..cut]).unwrap();
            fs::set_permissions(&target_path, fs::Permissions::from_mode(0o600)).unwrap();
            let mut recovered = AdmissionJournal::open(target.path(), [9; 32], 4096)
                .unwrap_or_else(|error| panic!("cut {cut}/{}, {error}", complete.len()));
            assert_eq!(recovered.pending_count(), pending);
            let mut context = [0; 16];
            let mut frame = [0; 16];
            let read = recovered
                .read_into([1; 32], &mut context, &mut frame)
                .unwrap();
            assert_eq!(read.state, WorkState::Pending);
            assert_eq!(&frame[..read.frame_len], b"first frame");
            assert_eq!(fs::read(&target_path).unwrap(), complete[..cut_start]);
            assert_eq!(
                fs::read(target.path().join("admission-work.torn")).unwrap(),
                complete[cut_start..cut]
            );
        }
    }
}

#[test]
fn cold_inventory_exposes_all_committed_identities_without_partial_output_on_failure() {
    let owned = owned();
    let mut journal = AdmissionJournal::open(owned.path(), [9; 32], 4096).unwrap();
    journal.append([1; 32], b"first", b"first frame").unwrap();
    journal.append([2; 32], b"second", b"second frame").unwrap();
    journal.retire([1; 32], Disposition::Expired).unwrap();
    drop(journal);
    let mut recovered = AdmissionJournal::open(owned.path(), [9; 32], 4096).unwrap();
    let sentinel = WorkIdentity {
        identity: [0xa5; 32],
        state: WorkState::Pending,
    };
    let mut short = [sentinel; 1];
    assert!(recovered.inventory_into(&mut short).is_err());
    assert_eq!(short, [sentinel; 1]);
    let mut output = [sentinel; 3];
    let count = recovered.inventory_into(&mut output).unwrap();
    assert_eq!(count, 2);
    output[..count].sort_unstable_by_key(|entry| entry.identity);
    assert_eq!(
        output[0],
        WorkIdentity {
            identity: [1; 32],
            state: WorkState::Terminal(Disposition::Expired)
        }
    );
    assert_eq!(
        output[1],
        WorkIdentity {
            identity: [2; 32],
            state: WorkState::Pending
        }
    );
    assert_eq!(output[2], sentinel);

    let path = owned.path().join("admission-work.wal");
    let mut damaged = fs::read(&path).unwrap();
    damaged[HEADER_LEN + RECORD_HEADER_LEN] ^= 1;
    fs::write(&path, &damaged).unwrap();
    output.fill(sentinel);
    assert!(recovered.inventory_into(&mut output).is_err());
    assert_eq!(output, [sentinel; 3]);
    assert!(recovered.append([3; 32], b"third", b"third frame").is_err());
    assert_eq!(fs::read(&path).unwrap(), damaged);
}

#[test]
fn replacing_the_lock_name_does_not_create_a_second_live_journal_owner() {
    let owned = owned();
    let mut first = AdmissionJournal::open(owned.path(), [9; 32], 4096).unwrap();
    first.append([1; 32], b"context", b"frame").unwrap();
    let path = owned.path().join("admission-work.wal");
    let before = fs::read(&path).unwrap();
    fs::remove_file(owned.path().join("admission-work.lock")).unwrap();
    assert!(AdmissionJournal::open(owned.path(), [9; 32], 4096).is_err());
    assert!(first.append([2; 32], b"context", b"frame").is_err());
    assert_eq!(fs::read(&path).unwrap(), before);
    drop(first);
    let mut recovered = AdmissionJournal::open(owned.path(), [9; 32], 4096).unwrap();
    assert_eq!(
        recovered.append([1; 32], b"context", b"frame").unwrap(),
        AppendOutcome::AlreadyCommitted
    );
}
