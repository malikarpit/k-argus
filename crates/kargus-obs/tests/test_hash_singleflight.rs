//! Bounded, content-identity keyed asynchronous executable hashing controls.
use kargus_obs::normalizer::{AsyncHashEnricher, HashEnrichmentCallback, HashJob};
use std::fs::{self, OpenOptions};
use std::os::unix::fs::MetadataExt;
use std::sync::{mpsc, Arc};
use std::time::Duration;

fn pinned_job(event_id: String, path: &std::path::Path, mount: u64) -> HashJob {
    let file = OpenOptions::new().read(true).open(path).unwrap();
    let metadata = file.metadata().unwrap();
    HashJob::new(event_id, path.to_string_lossy().into_owned())
        .with_mnt_ns_id(mount)
        .with_pinned_file(
            file,
            metadata.len(),
            metadata.modified().ok(),
            metadata.ino(),
        )
}

#[test]
fn same_pinned_identity_uses_one_bounded_job_and_bounds_waiters() {
    let path = std::env::temp_dir().join(format!("kargus-singleflight-{}", std::process::id()));
    fs::write(&path, vec![0x5a; 256 * 1024]).unwrap();
    let enricher = AsyncHashEnricher::with_config(1, 0);

    assert!(enricher
        .try_submit(pinned_job("owner".into(), &path, 42))
        .is_ok());
    assert!(enricher
        .try_submit(pinned_job("waiter-0".into(), &path, 42))
        .is_ok());

    let mut full = 0;
    for index in 1..1100 {
        if enricher
            .try_submit(pinned_job(format!("waiter-{index}"), &path, 42))
            .is_err()
        {
            full += 1;
            break;
        }
    }
    assert_eq!(full, 1, "waiter bound must reject additional joins");

    let other =
        std::env::temp_dir().join(format!("kargus-singleflight-other-{}", std::process::id()));
    fs::write(&other, vec![0x5a; 256 * 1024]).unwrap();
    assert!(
        enricher
            .try_submit(pinned_job("different-inode".into(), &other, 42))
            .is_err(),
        "distinct content identity must consume a separate bounded job"
    );

    enricher.shutdown(&kargus_obs::egress::DrainDeadline::new());
    assert!(enricher
        .try_submit(pinned_job("after-stop".into(), &path, 42))
        .is_err());
    let _ = fs::remove_file(path);
    let _ = fs::remove_file(other);
}

#[test]
fn completed_content_validated_hash_fans_out_event_callbacks() {
    let path =
        std::env::temp_dir().join(format!("kargus-singleflight-ready-{}", std::process::id()));
    fs::write(&path, vec![0xa7; 2 * 1024 * 1024]).unwrap();
    let (tx, rx) = mpsc::channel();
    let callback: HashEnrichmentCallback =
        Arc::new(move |event_id: &str, _path: &str, hash: &[u8]| {
            tx.send((event_id.to_owned(), hash.to_vec())).unwrap();
        });
    let enricher = AsyncHashEnricher::with_config_store_callback(
        4,
        1,
        Arc::new(kargus_obs::HashStore::new()),
        Some(callback),
    );
    for id in ["event-1", "event-2", "event-3"] {
        assert!(enricher
            .try_submit(pinned_job(id.to_owned(), &path, 77))
            .is_ok());
    }

    let mut callbacks = Vec::new();
    for _ in 0..3 {
        callbacks.push(rx.recv_timeout(Duration::from_secs(3)).unwrap());
    }
    callbacks.sort_by(|left, right| left.0.cmp(&right.0));
    assert_eq!(
        callbacks
            .iter()
            .map(|item| item.0.as_str())
            .collect::<Vec<_>>(),
        ["event-1", "event-2", "event-3"]
    );
    assert!(callbacks.iter().all(|(_, digest)| digest.len() == 32));
    assert!(callbacks.windows(2).all(|pair| pair[0].1 == pair[1].1));

    enricher.shutdown(&kargus_obs::egress::DrainDeadline::new());
    assert!(enricher
        .try_submit(pinned_job("after-stop".into(), &path, 77))
        .is_err());
    let _ = fs::remove_file(path);
}

#[test]
fn mount_namespace_and_file_identity_keep_same_bytes_distinct() {
    let first = std::env::temp_dir().join(format!("kargus-singleflight-a-{}", std::process::id()));
    let second = std::env::temp_dir().join(format!("kargus-singleflight-b-{}", std::process::id()));
    fs::write(&first, b"same bytes").unwrap();
    fs::write(&second, b"same bytes").unwrap();
    let enricher = AsyncHashEnricher::with_config(2, 0);
    assert!(enricher
        .try_submit(pinned_job("one".into(), &first, 1))
        .is_ok());
    assert!(enricher
        .try_submit(pinned_job("two".into(), &second, 1))
        .is_ok());
    assert!(
        enricher
            .try_submit(pinned_job("same-identity".into(), &first, 1))
            .is_ok(),
        "same device/inode/mount/metadata must coalesce"
    );
    assert!(
        enricher
            .try_submit(pinned_job("three".into(), &first, 2))
            .is_err(),
        "mount namespace must participate in content identity"
    );
    enricher.shutdown(&kargus_obs::egress::DrainDeadline::new());
    let _ = fs::remove_file(first);
    let _ = fs::remove_file(second);
}

#[test]
fn expired_queued_hash_jobs_are_rejected_before_work_starts() {
    let enricher = AsyncHashEnricher::with_config(1, 0);
    let job = HashJob::new("expired", "/unused");
    std::thread::sleep(Duration::from_millis(2100));
    assert!(enricher.try_submit(job).is_err());
    enricher.shutdown(&kargus_obs::egress::DrainDeadline::new());
}

#[test]
fn failed_pinned_identity_cleans_flight_without_path_fallback_cache() {
    let bad_path =
        std::env::temp_dir().join(format!("kargus-singleflight-bad-{}", std::process::id()));
    let good_path =
        std::env::temp_dir().join(format!("kargus-singleflight-good-{}", std::process::id()));
    fs::write(&bad_path, vec![0x31; 256 * 1024]).unwrap();
    fs::write(&good_path, vec![0x42; 256 * 1024]).unwrap();
    let (tx, rx) = mpsc::channel();
    let callback: HashEnrichmentCallback = Arc::new(move |event_id, _path, hash| {
        tx.send((event_id.to_owned(), hash.to_vec())).unwrap();
    });
    let enricher = AsyncHashEnricher::with_config_store_callback(
        1,
        1,
        Arc::new(kargus_obs::HashStore::new()),
        Some(callback),
    );
    let pinned_bad = pinned_job("bad-pinned".into(), &bad_path, 10);
    fs::write(&bad_path, b"changed after pinning").unwrap();
    assert!(enricher.try_submit(pinned_bad).is_ok());

    let mut next = Some(pinned_job("good-pinned".into(), &good_path, 10));
    let mut accepted = false;
    for _ in 0..300 {
        match enricher.try_submit(next.take().unwrap()) {
            Ok(()) => {
                accepted = true;
                break;
            }
            Err(std::sync::mpsc::TrySendError::Full(job)) => {
                next = Some(job);
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(std::sync::mpsc::TrySendError::Disconnected(_)) => break,
        }
    }
    assert!(
        accepted,
        "failed pin verification must release its flight slot"
    );
    let (event_id, digest) = rx.recv_timeout(Duration::from_secs(3)).unwrap();
    assert_eq!(event_id, "good-pinned");
    assert_eq!(digest.len(), 32);
    enricher.shutdown(&kargus_obs::egress::DrainDeadline::new());
    let _ = fs::remove_file(bad_path);
    let _ = fs::remove_file(good_path);
}
