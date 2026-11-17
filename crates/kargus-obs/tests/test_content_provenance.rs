//! crates/kargus-obs/tests/test_content_provenance.rs
//! Phase C03-B03: Make content measurement provenance defensible.
//! Verifies EV-F10, SEC-KERN-03, SEC-TOCTOU-03, and INV-TOCTOU-03.

use kargus_obs::normalizer::{
    hash_executable_from_pinned_handle, open_executable_file, AsyncHashEnricher, HashJob, HashStore,
};
use sha2::{Digest, Sha256};
use std::fs::{self, OpenOptions};
use std::os::fd::AsRawFd;
use std::sync::mpsc::TrySendError;
use std::sync::Arc;
use std::thread;
use std::time::Duration;

#[test]
fn test_rename_race_pinned_handle_immunity() {
    let dir = std::env::temp_dir();
    let path_orig = dir.join(format!("kargus_test_rename_orig_{}", std::process::id()));
    let path_renamed = dir.join(format!("kargus_test_rename_dest_{}", std::process::id()));

    let original_bytes = vec![0x41u8; 32768]; // 32 KiB of 'A'
    fs::write(&path_orig, &original_bytes).unwrap();

    let mut hasher = Sha256::new();
    hasher.update(&original_bytes);
    let expected_hash = hasher.finalize().to_vec();

    // 1. Create job with synchronously pinned handle
    let job = HashJob::from_exec_event("ev-rename-1", path_orig.to_str().unwrap(), 0, 0);
    assert!(job.pinned_file.is_some(), "Must pin file descriptor");
    let pinned_file = job.pinned_file.unwrap();
    let expected_size = job.expected_size;
    let expected_mtime = job.expected_mtime;
    let expected_inode = job.inode;

    // 2. Adversary renames original binary to destination path
    fs::rename(&path_orig, &path_renamed).unwrap();

    // 3. Adversary places a different/malicious binary at original path
    let malicious_bytes = vec![0x42u8; 32768]; // 32 KiB of 'B'
    fs::write(&path_orig, &malicious_bytes).unwrap();

    // 4. Hash from pinned handle: MUST hash the original binary, NOT the replacement
    let (hash, inode) = hash_executable_from_pinned_handle(
        pinned_file,
        expected_size,
        expected_mtime,
        expected_inode,
    );
    assert_eq!(
        hash, expected_hash,
        "Pinned handle must hash original file content across rename"
    );
    assert_eq!(inode, expected_inode);

    // Clean up
    let _ = fs::remove_file(&path_orig);
    let _ = fs::remove_file(&path_renamed);
}

#[test]
fn test_same_inode_equal_length_overwrite_detected() {
    let temp_bin =
        std::env::temp_dir().join(format!("kargus_test_overwrite_{}", std::process::id()));
    let payload1 = vec![0x11u8; 16384]; // 16 KiB
    fs::write(&temp_bin, &payload1).unwrap();

    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&temp_bin)
        .unwrap();
    let meta = file.metadata().unwrap();
    let expected_size = meta.len();
    let expected_mtime = meta.modified().ok();
    let expected_inode = {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            meta.ino()
        }
        #[cfg(not(unix))]
        {
            0u64
        }
    };

    // Sleep to ensure timestamp resolution changes across writes
    thread::sleep(Duration::from_millis(50));

    // Adversary writes equal-length payload over the same file/inode
    let payload2 = vec![0x22u8; 16384];
    fs::write(&temp_bin, &payload2).unwrap();

    // Hashing must detect mtime change and return empty hash (rejecting mutated file)
    let (hash, _) =
        hash_executable_from_pinned_handle(file, expected_size, expected_mtime, expected_inode);
    assert!(
        hash.is_empty(),
        "Equal-length overwrite with mtime modification must be rejected"
    );

    let _ = fs::remove_file(&temp_bin);
}

#[test]
fn test_truncation_detected_and_rejected() {
    let temp_bin = std::env::temp_dir().join(format!("kargus_test_trunc2_{}", std::process::id()));
    let payload = vec![0x55u8; 32768];
    fs::write(&temp_bin, &payload).unwrap();

    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&temp_bin)
        .unwrap();
    let meta = file.metadata().unwrap();
    let expected_size = meta.len();
    let expected_mtime = meta.modified().ok();
    let expected_inode = {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            meta.ino()
        }
        #[cfg(not(unix))]
        {
            0u64
        }
    };

    // Adversary truncates file
    file.set_len(128).unwrap();

    let (hash, _) =
        hash_executable_from_pinned_handle(file, expected_size, expected_mtime, expected_inode);
    assert!(hash.is_empty(), "Truncation must cause hash rejection");

    let _ = fs::remove_file(&temp_bin);
}

#[test]
fn test_rapid_reexec_process_exit_handling() {
    // Attempting to open procfs exe for a non-existent PID must return error gracefully
    let dead_pid = 99_999_999;
    let res = open_executable_file("", dead_pid, 0);
    assert!(res.is_err(), "Non-existent process PID must return error");

    // Must not panic with empty path and dead pid
    let (hash, inode) = kargus_obs::normalizer::hash_executable_file_with_inode("", dead_pid, 0);
    assert!(hash.is_empty());
    assert_eq!(inode, 0);
}

#[test]
fn test_namespace_mismatch_prevents_wrong_file_open() {
    // Dynamic mount ns id floor is 4026531840. If PID does not match that mount ns, must reject
    let dead_pid = 99_999_999;
    let container_mnt_ns = 4_026_531_845;
    let res = open_executable_file("/bin/busybox", dead_pid, container_mnt_ns);
    assert!(
        res.is_err(),
        "Mismatched or exited mount namespace must reject opening /proc/pid/exe"
    );
}

#[test]
fn test_queue_rejection_no_descriptor_leak() {
    let store = Arc::new(HashStore::new());
    // Create an enricher with capacity 1 and 0 workers so queue stays full
    let enricher = AsyncHashEnricher::with_config_store_callback(1, 0, store, None);

    let temp_bin = std::env::temp_dir().join(format!("kargus_test_fdleak_{}", std::process::id()));
    let distinct_bin = std::env::temp_dir().join(format!(
        "kargus_test_fdleak_distinct_{}",
        std::process::id()
    ));
    fs::write(&temp_bin, b"test payload").unwrap();
    fs::write(&distinct_bin, b"test payload").unwrap();

    let job1 = HashJob::from_exec_event("ev-1", temp_bin.to_str().unwrap(), 0, 0);
    let job2 = HashJob::from_exec_event("ev-2", distinct_bin.to_str().unwrap(), 0, 0);

    // First submission succeeds
    assert!(enricher.try_submit(job1).is_ok());

    // Second submission must fail with Full without leaking job2's pinned FD
    match enricher.try_submit(job2) {
        Err(TrySendError::Full(rejected_job)) => {
            enricher.record_queue_drop();
            assert_eq!(enricher.dropped_jobs(), 1);
            let rejected_fd = rejected_job
                .pinned_file
                .as_ref()
                .expect("rejected pinned job retains its descriptor for the caller")
                .as_raw_fd();
            drop(rejected_job);
            assert_eq!(unsafe { libc::fcntl(rejected_fd, libc::F_GETFD) }, -1);
            assert_eq!(
                std::io::Error::last_os_error().raw_os_error(),
                Some(libc::EBADF)
            );
        }
        other => panic!("Expected TrySendError::Full, got {:?}", other),
    }

    let _ = fs::remove_file(&temp_bin);
    let _ = fs::remove_file(&distinct_bin);
}

#[test]
fn test_enricher_clean_shutdown() {
    let store = Arc::new(HashStore::new());
    let enricher = AsyncHashEnricher::with_config_store_callback(16, 2, store, None);

    let temp_bin =
        std::env::temp_dir().join(format!("kargus_test_shutdown_{}", std::process::id()));
    fs::write(&temp_bin, b"shutdown test").unwrap();

    for i in 0..5 {
        let job =
            HashJob::from_exec_event(format!("ev-sd-{}", i), temp_bin.to_str().unwrap(), 0, 0);
        let _ = enricher.try_submit(job);
    }

    // Dropping enricher must terminate worker threads cleanly without hanging
    drop(enricher);

    let _ = fs::remove_file(&temp_bin);
}
