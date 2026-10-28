//! Public restart receiving controls: actual owned bytes, no transport/host effects.
use kargus_mesh::{DurableSpool, SPOOL_HEADER_LEN};
use std::fs;
use std::io::ErrorKind;
use std::os::unix::fs::PermissionsExt;

fn owned_root() -> tempfile::TempDir {
    tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap()
}

#[test]
fn restart_retention_checksum_failure_preserves_later_valid_history() {
    let owned = owned_root();
    let path = owned.path().join("corrupt.spool");
    let mut spool = DurableSpool::open(&path, 4096).unwrap();
    spool.enqueue(b"first").unwrap();
    spool.enqueue(b"second").unwrap();
    spool.enqueue(b"third").unwrap();
    drop(spool);
    let mut original = fs::read(&path).unwrap();
    original[SPOOL_HEADER_LEN + b"first".len() + SPOOL_HEADER_LEN] ^= 1;
    fs::write(&path, &original).unwrap();
    for _ in 0..2 {
        let error = DurableSpool::open(&path, 4096).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidData);
        assert_eq!(fs::read(&path).unwrap(), original);
    }
}

#[test]
fn restart_retention_unsupported_version_preserves_every_byte() {
    for full_record in [false, true] {
        let owned = owned_root();
        let path = owned.path().join("future.spool");
        let mut spool = DurableSpool::open(&path, 4096).unwrap();
        spool.enqueue(b"first").unwrap();
        let prefix_len = SPOOL_HEADER_LEN + b"first".len();
        spool.enqueue(b"second").unwrap();
        drop(spool);
        let mut original = fs::read(&path).unwrap();
        original[prefix_len + 4..prefix_len + 6].copy_from_slice(&99u16.to_be_bytes());
        if !full_record {
            original.truncate(prefix_len + 6);
        }
        fs::write(&path, &original).unwrap();
        for _ in 0..2 {
            let error = DurableSpool::open(&path, 4096).unwrap_err();
            assert_eq!(error.kind(), ErrorKind::InvalidData);
            assert_eq!(fs::read(&path).unwrap(), original);
        }
    }
}

#[test]
fn restart_retention_valid_records_reopen_byte_for_byte() {
    let owned = owned_root();
    let path = owned.path().join("valid.spool");
    let mut spool = DurableSpool::open(&path, 4096).unwrap();
    spool.enqueue(b"first").unwrap();
    spool.enqueue(b"second").unwrap();
    drop(spool);
    let original = fs::read(&path).unwrap();
    let reopened = DurableSpool::open(&path, 4096).unwrap();
    assert_eq!(reopened.pending_bytes().unwrap(), original.len() as u64);
    assert_eq!(fs::read(&path).unwrap(), original);
}

#[test]
fn restart_retention_known_version_torn_header_keeps_compatible_recovery() {
    let owned = owned_root();
    let path = owned.path().join("torn.spool");
    let mut spool = DurableSpool::open(&path, 4096).unwrap();
    spool.enqueue(b"first").unwrap();
    let prefix = fs::read(&path).unwrap();
    spool.enqueue(b"second").unwrap();
    drop(spool);
    let mut damaged = fs::read(&path).unwrap();
    damaged.truncate(prefix.len() + 7);
    fs::write(&path, damaged).unwrap();
    DurableSpool::open(&path, 4096).unwrap();
    assert_eq!(fs::read(&path).unwrap(), prefix);
}

#[test]
fn restart_retention_arbitrary_old_torn_stimulus_is_not_silently_discarded() {
    let owned = owned_root();
    let path = owned.path().join("old-stimulus.spool");
    let mut spool = DurableSpool::open(&path, 4096).unwrap();
    spool.enqueue(b"first").unwrap();
    drop(spool);
    let mut original = fs::read(&path).unwrap();
    original.extend_from_slice(b"KGSP_PARTIAL");
    fs::write(&path, &original).unwrap();
    assert_eq!(
        DurableSpool::open(&path, 4096).unwrap_err().kind(),
        ErrorKind::InvalidData
    );
    assert_eq!(fs::read(&path).unwrap(), original);
}
