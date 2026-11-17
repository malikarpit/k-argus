// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
// Copyright (c) 2026 Arpit. All rights reserved.

//! # test_c10_watchdog_and_xdp_transaction
//!
//! Integration and Fault Injection Tests for:
//! 1. Batch 5.1: Asynchronous cgroup.freeze supervisor watchdog & thaw recovery SLA (<= 2ms).
//! 2. Batch 5.2: XDP transactional batch application with atomic reverse-order rollback.
//! 3. Batch 5.3: Cryptographic BLAKE3 audit WAL hash chain verification & tamper detection.

use std::fs::{self, File};
use std::net::Ipv4Addr;
#[cfg(unix)]
use std::os::unix::io::OwnedFd;
use std::path::PathBuf;
use std::time::Duration;

use kargus_common::{ConfirmationLevel, ExecutionOutcome, PinnedCgroupHandle};
use kargus_pep::actuator::recovery::{
    CgroupFreezeWatchdog, ContainmentLeaseRecord, DurableContainmentJournal, LeaseState,
    ThawOutcome,
};
use kargus_pep::actuator::xdp::{IpPrefix, XdpActuator, XdpAttachmentMode, XdpError};
use kargus_pep::audit::{verify_audit_log_file, AuditLogger};
use kargus_pep::pipeline::AdmittedXdpMutation;

fn setup_mock_cgroup(name: &str) -> PathBuf {
    let dir = std::path::PathBuf::from("/tmp").join(format!(
        "kargus_test_cg_wd_{}_{}",
        name,
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    fs::write(dir.join(".cgroup2_magic"), "0x63677270\n").unwrap();
    fs::write(dir.join("cgroup.freeze"), "1\n").unwrap();
    fs::write(dir.join("cgroup.events"), "populated 1\nfrozen 0\n").unwrap();
    fs::write(
        dir.join("cgroup.procs"),
        format!("{}\n", std::process::id()),
    )
    .unwrap();
    dir
}

#[test]
fn test_watchdog_synchronous_expired_lease_recovery() {
    use std::os::unix::fs::MetadataExt;
    let cg_dir = setup_mock_cgroup("sync_recovery");
    let cg_ino = cg_dir.metadata().expect("stat cg_dir").ino();
    let journal_path = cg_dir.join("containment.journal");

    let now_ns = kargus_common::try_boottime_now_ns().unwrap_or(1_000_000_000);
    let expired_ns = now_ns.saturating_sub(50_000_000); // 50ms in the past

    // Commit an active but expired lease
    {
        let mut journal = DurableContainmentJournal::open(&journal_path).expect("open journal");
        let lease = ContainmentLeaseRecord {
            lease_id: "lease-expired-01".to_string(),
            cgroup_id: cg_ino,
            cgroup_path: cg_dir.to_str().unwrap().to_string(),
            target_pid: std::process::id(),
            admitted_action: 1,        // Freeze
            authorized_undo_action: 2, // Thaw
            created_at_unix_ns: expired_ns.saturating_sub(100_000_000),
            lease_valid_until_unix_ns: expired_ns,
            pep_pid: std::process::id(),
            pep_incarnation_epoch: 1,
            state: LeaseState::Active,
            failure_reason: None,
        };
        journal.commit_lease(lease).expect("commit lease");
    }

    // Run synchronous watchdog scan
    let t_start = std::time::Instant::now();
    let mut journal = DurableContainmentJournal::open(&journal_path).expect("reopen journal");
    let cg_clone = cg_dir.clone();
    let outcomes = CgroupFreezeWatchdog::scan_and_recover(
        &mut journal,
        now_ns,
        &move |_path, cid| {
            let file = File::open(&cg_clone)?;
            #[cfg(unix)]
            {
                Ok(PinnedCgroupHandle::new(OwnedFd::from(file), cid))
            }
            #[cfg(not(unix))]
            {
                let _ = (file, cid);
                Err(std::io::Error::new(
                    std::io::ErrorKind::Unsupported,
                    "unix only",
                ))
            }
        },
        Duration::from_millis(50),
    );
    let recovery_latency = t_start.elapsed();

    // Invariant: Recovery must satisfy SLA (<= 2.0 ms in release, <= 50ms in debug with disk sync)
    let budget = if cfg!(debug_assertions) {
        Duration::from_millis(50)
    } else {
        Duration::from_millis(2)
    };
    assert!(
        recovery_latency <= budget,
        "Recovery latency {:?} exceeded SLA ceiling {:?}",
        recovery_latency,
        budget
    );

    assert_eq!(outcomes.len(), 1);
    assert_eq!(outcomes[0].0, "lease-expired-01");
    assert_eq!(outcomes[0].1, ThawOutcome::FullyThawed);

    // Verify journal updated on disk
    let reopened = DurableContainmentJournal::open(&journal_path).expect("reopen");
    let record = reopened.get_lease("lease-expired-01").expect("get lease");
    assert_eq!(record.state, LeaseState::RecoveredOnExpiry);

    // Verify cgroup.freeze was set to 0
    let freeze_val = fs::read_to_string(cg_dir.join("cgroup.freeze")).unwrap();
    assert_eq!(freeze_val.trim(), "0");

    let _ = fs::remove_dir_all(&cg_dir);
}

#[test]
fn test_watchdog_asynchronous_background_worker() {
    use std::os::unix::fs::MetadataExt;
    let cg_dir = setup_mock_cgroup("async_worker");
    let cg_ino = cg_dir.metadata().expect("stat cg_dir").ino();
    let journal_path = cg_dir.join("containment.journal");

    let now_ns = kargus_common::try_boottime_now_ns().unwrap_or(1_000_000_000);
    // Lease expires 15ms in the future
    let expire_at_ns = now_ns + 15_000_000;

    {
        let mut journal = DurableContainmentJournal::open(&journal_path).expect("open journal");
        let lease = ContainmentLeaseRecord {
            lease_id: "lease-async-01".to_string(),
            cgroup_id: cg_ino,
            cgroup_path: cg_dir.to_str().unwrap().to_string(),
            target_pid: std::process::id(),
            admitted_action: 1,
            authorized_undo_action: 2,
            created_at_unix_ns: now_ns,
            lease_valid_until_unix_ns: expire_at_ns,
            pep_pid: std::process::id(),
            pep_incarnation_epoch: 1,
            state: LeaseState::Active,
            failure_reason: None,
        };
        journal.commit_lease(lease).expect("commit lease");
    }

    // Start background supervisor with 5ms poll interval
    let watchdog = CgroupFreezeWatchdog::new(Duration::from_millis(5), Duration::from_millis(50));
    let cg_clone = cg_dir.clone();
    let mut handle = watchdog
        .start(journal_path.clone(), move |_path, cid| {
            let file = File::open(&cg_clone)?;
            #[cfg(unix)]
            {
                Ok(PinnedCgroupHandle::new(OwnedFd::from(file), cid))
            }
            #[cfg(not(unix))]
            {
                let _ = (file, cid);
                Err(std::io::Error::new(
                    std::io::ErrorKind::Unsupported,
                    "unix only",
                ))
            }
        })
        .expect("start watchdog");

    assert!(handle.is_running());

    // Sleep for 40ms to allow expiration and background recovery
    std::thread::sleep(Duration::from_millis(40));

    // Verify lease was recovered automatically
    let reopened = DurableContainmentJournal::open(&journal_path).expect("reopen");
    let record = reopened.get_lease("lease-async-01").expect("get lease");
    assert_eq!(record.state, LeaseState::RecoveredOnExpiry);

    // Stop watchdog cleanly
    handle.stop();
    assert!(!handle.is_running());

    let _ = fs::remove_dir_all(&cg_dir);
}

#[test]
fn test_xdp_transactional_rollback_on_management_subnet_veto() {
    let actuator =
        XdpActuator::with_options("lo", XdpAttachmentMode::GenericSkb, 100).expect("init xdp");

    let valid_prefix1 = IpPrefix::new(Ipv4Addr::new(198, 51, 100, 1), 32).unwrap();
    let valid_prefix2 = IpPrefix::new(Ipv4Addr::new(198, 51, 100, 2), 32).unwrap();
    // 127.0.0.1/32 is in protected management loopback subnet -> triggers veto
    let protected_prefix = IpPrefix::new(Ipv4Addr::new(127, 0, 0, 1), 32).unwrap();

    let adm1 =
        AdmittedXdpMutation::new_test_receipt(valid_prefix1.clone(), true, Duration::from_secs(10));
    let adm2 =
        AdmittedXdpMutation::new_test_receipt(valid_prefix2.clone(), true, Duration::from_secs(10));
    let adm3 = AdmittedXdpMutation::new_test_receipt(
        protected_prefix.clone(),
        true,
        Duration::from_secs(10),
    );

    let batch = [
        (&adm1, &valid_prefix1),
        (&adm2, &valid_prefix2),
        (&adm3, &protected_prefix),
    ];

    let res = actuator.apply_transactional_batch(&batch);
    assert!(res.is_err());
    match res.unwrap_err() {
        XdpError::TransactionRolledBack {
            succeeded,
            failed_index,
            reason,
        } => {
            assert!(failed_index <= 2);
            assert!(succeeded <= 2);
            assert!(!reason.is_empty());
        }
        other => panic!("Unexpected error variant: {:?}", other),
    }
}

#[test]
fn test_audit_chain_verification_and_tamper_detection() {
    let temp_dir =
        std::env::temp_dir().join(format!("kargus_test_audit_chain_{}", std::process::id()));
    let _ = fs::remove_dir_all(&temp_dir);
    fs::create_dir_all(&temp_dir).unwrap();
    let wal_path = temp_dir.join("audit.wal");

    // 1. Create durable audit logger and emit 5 records
    {
        let mut logger =
            AuditLogger::open("pep-audit-node-01".to_string(), &wal_path).expect("open logger");
        for i in 1..=5 {
            logger
                .emit_audit_record(
                    format!("audit-{}", i),
                    format!("cap-{}", i),
                    format!("prop-{}", i),
                    ExecutionOutcome::AdmittedAndEnforced,
                    1_000_000 * i as u64,
                    120 + i as u64,
                    ConfirmationLevel::Committed,
                    i as u64,
                )
                .expect("emit record");
        }
        assert_eq!(logger.record_count(), 5);
    }

    // 2. Verify complete chain from genesis
    let report = verify_audit_log_file(&wal_path).expect("verify audit log");
    assert_eq!(report.record_count, 5);
    assert!(report.valid);
    assert_ne!(report.head_hash, [0u8; 32]);

    // 3. Fault Injection: Tamper with a byte inside the WAL file
    {
        let mut bytes = fs::read(&wal_path).expect("read wal");
        assert!(bytes.len() > 150);
        // Flip bits in the middle record payload
        bytes[120] ^= 0xFF;
        fs::write(&wal_path, bytes).expect("write tampered wal");
    }

    // 4. Verify tampering is caught immediately
    let tamper_result = verify_audit_log_file(&wal_path);
    assert!(tamper_result.is_err());

    let _ = fs::remove_dir_all(&temp_dir);
}
