//! Receiving resource controls use private regular files; no socket listener,
//! host fault injection, or large unbounded stimulus is required.
use kargus_mesh::{DurableSpool, DEFAULT_MAX_OUTBOX_BYTES, SPOOL_HEADER_LEN};
use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Seek, SeekFrom, Write};
use std::os::unix::fs::PermissionsExt;
use std::sync::atomic::Ordering;

fn owned_root() -> tempfile::TempDir {
    tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap()
}

#[test]
fn oversized_recovery_preserves_unrecognized_bytes() {
    let owned = owned_root();
    let path = owned.path().join("oversized.spool");
    let original = vec![0x5a; 8192];
    fs::write(&path, &original).unwrap();
    let error = DurableSpool::open(&path, 64).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::OutOfMemory);
    assert_eq!(fs::read(path).unwrap(), original);
}

#[test]
fn oversized_recovery_preserves_valid_history_after_quota_reduction() {
    let owned = owned_root();
    let path = owned.path().join("history.spool");
    let mut spool = DurableSpool::open(&path, 1024).unwrap();
    for _ in 0..3 {
        spool.enqueue(b"evidence").unwrap();
    }
    drop(spool);
    let original = fs::read(&path).unwrap();
    assert!(original.len() > 64);
    assert_eq!(
        DurableSpool::open(&path, 64).unwrap_err().kind(),
        ErrorKind::OutOfMemory
    );
    assert_eq!(fs::read(path).unwrap(), original);
}

#[test]
fn zero_configuration_retains_default_quota_on_recovery() {
    let owned = owned_root();
    let path = owned.path().join("sparse.spool");
    let mut file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(&path)
        .unwrap();
    file.write_all(b"SENTINEL").unwrap();
    let length = DEFAULT_MAX_OUTBOX_BYTES as u64 + 1;
    file.set_len(length).unwrap();
    file.seek(SeekFrom::End(-1)).unwrap();
    file.write_all(b"Z").unwrap();
    drop(file);
    assert_eq!(
        DurableSpool::open(&path, 0).unwrap_err().kind(),
        ErrorKind::OutOfMemory
    );
    assert_eq!(fs::metadata(&path).unwrap().len(), length);
    let mut file = std::fs::File::open(path).unwrap();
    let mut marker = [0; 8];
    std::io::Read::read_exact(&mut file, &mut marker).unwrap();
    assert_eq!(&marker, b"SENTINEL");
    file.seek(SeekFrom::End(-1)).unwrap();
    let mut tail = [0];
    std::io::Read::read_exact(&mut file, &mut tail).unwrap();
    assert_eq!(&tail, b"Z");
}

#[test]
fn exact_quota_reopens_and_rejects_append_without_mutation() {
    let owned = owned_root();
    let path = owned.path().join("exact.spool");
    let quota = SPOOL_HEADER_LEN + b"evidence".len();
    let mut spool = DurableSpool::open(&path, quota).unwrap();
    spool.enqueue(b"evidence").unwrap();
    drop(spool);
    let original = fs::read(&path).unwrap();
    let mut spool = DurableSpool::open(&path, quota).unwrap();
    assert_eq!(spool.pending_bytes().unwrap(), quota as u64);
    assert_eq!(
        spool.enqueue(b"x").unwrap_err().kind(),
        ErrorKind::OutOfMemory
    );
    assert_eq!(fs::read(path).unwrap(), original);
}

#[test]
fn bounded_recovery_retains_legacy_prefix_and_reports_torn_tail() {
    let owned = owned_root();
    let path = owned.path().join("legacy.spool");
    let mut prefix = (3u32).to_be_bytes().to_vec();
    prefix.extend_from_slice(b"old");
    let mut damaged = prefix.clone();
    damaged.extend_from_slice(&[0xff; 3]);
    fs::write(&path, damaged).unwrap();
    let spool = DurableSpool::open(&path, 64).unwrap();
    assert_eq!(fs::read(path).unwrap(), prefix);
    assert_eq!(
        spool
            .metrics()
            .records_corrupted_truncated
            .load(Ordering::Relaxed),
        1
    );
}

#[test]
fn forged_payload_length_cannot_discard_a_valid_prefix_or_panic() {
    let owned = owned_root();
    let path = owned.path().join("forged-length.spool");
    let mut prefix = (3u32).to_be_bytes().to_vec();
    prefix.extend_from_slice(b"old");
    let mut bytes = prefix.clone();
    let mut forged = [0; 28];
    forged[..4].copy_from_slice(b"KGSP");
    forged[4..6].copy_from_slice(&1u16.to_be_bytes());
    forged[16..20].copy_from_slice(&u32::MAX.to_be_bytes());
    bytes.extend_from_slice(&forged);
    fs::write(&path, bytes).unwrap();
    let spool = DurableSpool::open(&path, 64).unwrap();
    assert_eq!(fs::read(path).unwrap(), prefix);
    assert_eq!(
        spool
            .metrics()
            .records_corrupted_truncated
            .load(Ordering::Relaxed),
        1
    );
}

#[test]
fn append_after_external_growth_rejects_without_rewriting_input() {
    let owned = owned_root();
    let path = owned.path().join("grown-append.spool");
    let mut spool = DurableSpool::open(&path, 64).unwrap();
    let original = vec![0x5a; 512];
    fs::write(&path, &original).unwrap();
    assert_eq!(
        spool.enqueue(b"new").unwrap_err().kind(),
        ErrorKind::OutOfMemory
    );
    assert_eq!(fs::read(path).unwrap(), original);
}

#[tokio::test]
async fn drain_checks_actual_file_quota_before_trying_socket_delivery() {
    let owned = owned_root();
    let path = owned.path().join("grown.spool");
    let mut spool = DurableSpool::open(&path, 64).unwrap();
    let original = vec![0x5a; 512];
    fs::write(&path, &original).unwrap();
    let absent_socket = owned.path().join("absent.sock");
    let error = spool
        .drain_to_socket_with_time(absent_socket.to_str().unwrap(), 1)
        .await
        .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::OutOfMemory);
    assert_eq!(fs::read(path).unwrap(), original);
    assert_eq!(spool.metrics().records_delivered.load(Ordering::Relaxed), 0);
}
