//! Test WAL Crash Truncation Order & Multi-Version Rotation (F02)
//!
//! Validates:
//! 1. Readers-before-writers: memory scan and expected_head validation occur BEFORE file.set_len()
//! 2. Rollback attacks / count deficits are rejected with zero disk truncation (forensic preservation)
//! 3. Torn incomplete tail writes are truncated only after expected_head validation passes
//! 4. Unrecognized WAL magics return InvalidData with zero file modifications
//! 5. Legacy V1 WAL files (KGAUDT01) are atomically rotated to .wal.v1.sealed and .wal.v2,
//!    with V2 genesis chained to V1 terminal hash.

use kargus_common::{ActionAuditRecord, ConfirmationLevel, ExecutionOutcome};
use kargus_pep::audit::{
    compute_audit_record_hash, verify_audit_log_file, AuditLogger, AUDIT_HEADER_LEN,
    AUDIT_HEAD_LEN, AUDIT_HEAD_MAGIC, AUDIT_WAL_MAGIC,
};
use prost::Message;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};

fn temp_wal_path(test_name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "kargus_wal_test_{}_{}",
        test_name,
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create test dir");
    dir.join("audit.wal")
}

#[test]
fn test_readers_before_writers_count_deficit_preserves_disk_without_truncation() {
    let wal_path = temp_wal_path("count_deficit");

    // Step 1: Create WAL with 5 valid records
    {
        let mut logger =
            AuditLogger::open("pep-node-01".to_string(), &wal_path).expect("initial open failed");
        for i in 1..=5 {
            logger
                .emit_audit_record(
                    format!("audit-{}", i),
                    format!("cap-{}", i),
                    format!("prop-{}", i),
                    ExecutionOutcome::AdmittedAndEnforced,
                    1_000_000 * i as u64,
                    100 + i as u64,
                    ConfirmationLevel::Committed,
                    i as u64,
                )
                .expect("emit record failed");
        }
        assert_eq!(logger.record_count(), 5);
    }

    let initial_file_len = fs::metadata(&wal_path).expect("metadata").len();
    assert!(initial_file_len > 0);

    // Step 2: Determine size of first 2 records, and simulate rollback attack by truncating file
    // while keeping anchor head expecting 5 records.
    let two_records_len = {
        let mut f = File::open(&wal_path).expect("open wal");
        let mut offset = 0u64;
        let mut header = [0u8; AUDIT_HEADER_LEN];
        for _ in 0..2 {
            f.seek(SeekFrom::Start(offset)).expect("seek");
            f.read_exact(&mut header).expect("read header");
            let payload_len = u32::from_be_bytes(header[80..84].try_into().unwrap()) as u64;
            offset += AUDIT_HEADER_LEN as u64 + payload_len;
        }
        offset
    };
    assert!(two_records_len < initial_file_len);

    // Truncate to 2 records on disk
    {
        let f = OpenOptions::new()
            .write(true)
            .open(&wal_path)
            .expect("open to truncate");
        f.set_len(two_records_len).expect("set_len");
        f.sync_all().expect("sync");
    }

    let rolled_back_disk_len = fs::metadata(&wal_path).expect("meta").len();
    assert_eq!(rolled_back_disk_len, two_records_len);

    // Step 3: Attempt open with anchor head expecting 5 records.
    // It MUST fail due to count deficit.
    let open_res = AuditLogger::open("pep-node-01".to_string(), &wal_path);
    assert!(
        open_res.is_err(),
        "AuditLogger::open must fail when count deficit is detected"
    );
    let err = open_res.err().unwrap();
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
    assert!(
        err.to_string().contains("deficit") || err.to_string().contains("rollback"),
        "Error message must indicate rollback or deficit: {}",
        err
    );

    // CRITICAL INVARIANT: File length on disk must NOT have been modified or truncated to 0!
    let disk_len_after_reopen = fs::metadata(&wal_path).expect("meta").len();
    assert_eq!(
        disk_len_after_reopen, rolled_back_disk_len,
        "File length on disk must remain untouched on deficit error (readers before writers)"
    );

    let _ = fs::remove_dir_all(wal_path.parent().unwrap());
}

#[test]
fn test_torn_tail_truncated_only_after_head_validation_passes() {
    let wal_path = temp_wal_path("torn_tail");

    // Step 1: Create WAL with 3 valid records
    let valid_len = {
        let mut logger =
            AuditLogger::open("pep-node-02".to_string(), &wal_path).expect("initial open failed");
        for i in 1..=3 {
            logger
                .emit_audit_record(
                    format!("audit-{}", i),
                    format!("cap-{}", i),
                    format!("prop-{}", i),
                    ExecutionOutcome::AdmittedAndEnforced,
                    1_000_000 * i as u64,
                    100 + i as u64,
                    ConfirmationLevel::Committed,
                    i as u64,
                )
                .expect("emit record failed");
        }
        assert_eq!(logger.record_count(), 3);
        fs::metadata(&wal_path).expect("meta").len()
    };

    // Step 2: Append 47 bytes of torn garbage simulating a crash mid-write
    {
        let mut f = OpenOptions::new()
            .append(true)
            .open(&wal_path)
            .expect("open append");
        let garbage = [0xde, 0xad, 0xbe, 0xef, 0xaa, 0xbb, 0xcc, 0xdd];
        for _ in 0..6 {
            f.write_all(&garbage).expect("write garbage");
        }
        f.sync_all().expect("sync");
    }

    let corrupted_file_len = fs::metadata(&wal_path).expect("meta").len();
    assert!(corrupted_file_len > valid_len);

    // Step 3: Reopen WAL. Since all 3 records match anchor head, torn tail must be truncated
    {
        let mut logger = AuditLogger::open("pep-node-02".to_string(), &wal_path)
            .expect("reopen should succeed by truncating torn write");
        assert_eq!(logger.record_count(), 3);

        // Emit 4th record to confirm append path is clean
        let r4 = logger
            .emit_audit_record(
                "audit-4".to_string(),
                "cap-4".to_string(),
                "prop-4".to_string(),
                ExecutionOutcome::AdmittedAndEnforced,
                4_000_000,
                140,
                ConfirmationLevel::Committed,
                4,
            )
            .expect("emit r4 failed");
        assert_eq!(logger.record_count(), 4);
        assert_ne!(r4.current_audit_record_hash, vec![0u8; 32]);
    }

    // Step 4: Verify full log integrity with standalone verifier
    let report = verify_audit_log_file(&wal_path).expect("verify audit log");
    assert_eq!(report.record_count, 4);
    assert!(report.valid);

    let _ = fs::remove_dir_all(wal_path.parent().unwrap());
}

#[test]
fn test_unrecognized_magic_rejected_without_disk_mutation() {
    let wal_path = temp_wal_path("bad_magic");

    // Write file with bad magic
    let bad_bytes = b"BADMAGIC\x00\x01\x02\x03corruptedpayloadtestdata1234567890";
    fs::write(&wal_path, bad_bytes).expect("write bad magic file");
    let original_len = fs::metadata(&wal_path).expect("meta").len();

    let open_res = AuditLogger::open("pep-node-03".to_string(), &wal_path);
    assert!(open_res.is_err(), "Open must reject unrecognized magic");
    let err = open_res.err().unwrap();
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);

    // File length must be untouched
    let len_after = fs::metadata(&wal_path).expect("meta").len();
    assert_eq!(len_after, original_len);

    let _ = fs::remove_dir_all(wal_path.parent().unwrap());
}

#[test]
fn test_v1_to_v2_atomic_rotation_and_genesis_chain_continuity() {
    let wal_path = temp_wal_path("v1_rotate");
    let head_path = wal_path.with_extension("head");
    let sealed_path = std::path::PathBuf::from(format!("{}.v1.sealed", wal_path.display()));
    let v2_path = std::path::PathBuf::from(format!("{}.v2", wal_path.display()));

    // Step 1: Synthesize a legacy V1 WAL file directly on disk with KGAUDT01
    let mut prev_hash = [0u8; 32];
    let mut v1_hashes = Vec::new();

    {
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&wal_path)
            .expect("create v1 wal");

        for i in 1..=2 {
            let audit_id = format!("v1-audit-{}", i);
            let cap_id = format!("v1-cap-{}", i);
            let prop_id = format!("v1-prop-{}", i);
            let curr_hash = compute_audit_record_hash(
                &audit_id,
                &cap_id,
                &prop_id,
                ExecutionOutcome::AdmittedAndEnforced as i32,
                1_000_000 * i as u64,
                100,
                "pep-rotate-node",
                &prev_hash,
                ConfirmationLevel::Committed as i32,
                i as u64,
            );

            let record = ActionAuditRecord {
                audit_id,
                capability_id: cap_id,
                proposal_id: prop_id,
                outcome: ExecutionOutcome::AdmittedAndEnforced as i32,
                admission_time_ns: 1_000_000 * i as u64,
                actuation_latency_ns: 100,
                executing_pep_id: "pep-rotate-node".to_string(),
                prev_audit_record_hash: prev_hash.to_vec(),
                current_audit_record_hash: curr_hash.to_vec(),
                confirmation_level: ConfirmationLevel::Committed as i32,
                fencing_token: i as u64,
            };

            let mut payload = Vec::new();
            record.encode(&mut payload).expect("encode");

            let mut header = [0u8; AUDIT_HEADER_LEN];
            header[0..8].copy_from_slice(AUDIT_WAL_MAGIC); // KGAUDT01
            header[8..40].copy_from_slice(&prev_hash);
            header[40..72].copy_from_slice(&curr_hash);
            header[72..80].copy_from_slice(&(1_000_000 * i as u64).to_be_bytes());
            header[80..84].copy_from_slice(&(payload.len() as u32).to_be_bytes());

            file.write_all(&header).expect("write header");
            file.write_all(&payload).expect("write payload");

            prev_hash = curr_hash;
            v1_hashes.push(curr_hash);
        }
        file.sync_all().expect("sync");

        // Write V1 head file
        let mut head_buf = [0u8; AUDIT_HEAD_LEN];
        head_buf[0..8].copy_from_slice(AUDIT_HEAD_MAGIC);
        head_buf[8..16].copy_from_slice(&2u64.to_be_bytes());
        head_buf[16..48].copy_from_slice(&prev_hash);
        fs::write(&head_path, head_buf).expect("write head");
    }

    let terminal_v1_hash = prev_hash;

    // Step 2: Open with AuditLogger::open.
    // It must detect V1 magic, validate in memory, seal .wal.v1.sealed, and open .wal.v2
    let mut logger = AuditLogger::open("pep-rotate-node".to_string(), &wal_path)
        .expect("open should rotate V1 to V2");

    assert!(
        sealed_path.exists(),
        "audit.wal.v1.sealed must exist after rotation"
    );
    assert!(v2_path.exists(), "audit.wal.v2 must exist after rotation");

    // Verify V2 genesis hash is BLAKE3("KARGUS-AUDIT-V2-GENESIS\0" || H_V1_terminal)
    let expected_v2_genesis =
        *blake3::hash(&[b"KARGUS-AUDIT-V2-GENESIS\0", &terminal_v1_hash[..]].concat()).as_bytes();
    assert_eq!(
        logger.last_hash(),
        expected_v2_genesis,
        "V2 genesis must chain from terminal V1 hash"
    );
    assert_eq!(logger.record_count(), 0);

    // Step 3: Emit V2 record in rotated logger
    let r_v2 = logger
        .emit_audit_record(
            "v2-audit-001".to_string(),
            "v2-cap-001".to_string(),
            "v2-prop-001".to_string(),
            ExecutionOutcome::AdmittedAndEnforced,
            3_000_000,
            120,
            ConfirmationLevel::Committed,
            10,
        )
        .expect("emit v2 record failed");

    assert_eq!(r_v2.prev_audit_record_hash, expected_v2_genesis.to_vec());
    assert_eq!(logger.record_count(), 1);

    drop(logger);

    // Step 4: Standalone verification of both the sealed V1 file and the new V2 file
    let v1_report = verify_audit_log_file(&sealed_path).expect("verify sealed v1");
    assert_eq!(v1_report.record_count, 2);
    assert!(v1_report.valid);
    assert_eq!(v1_report.head_hash, terminal_v1_hash);

    let v2_report = verify_audit_log_file(&v2_path).expect("verify active v2");
    assert_eq!(v2_report.record_count, 1);
    assert!(v2_report.valid);
    assert_eq!(
        v2_report.head_hash,
        r_v2.current_audit_record_hash.as_slice()
    );

    // Step 5: Reopening on the base path should now transparently open .wal.v2
    let reopened =
        AuditLogger::open("pep-rotate-node".to_string(), &wal_path).expect("reopen after rotation");
    assert_eq!(reopened.record_count(), 1);
    assert_eq!(reopened.last_hash(), v2_report.head_hash);

    let _ = fs::remove_dir_all(wal_path.parent().unwrap());
}
