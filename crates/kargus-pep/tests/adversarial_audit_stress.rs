//! Adversarial Stress Testing Harness for SEC-AUDIT-001 (Canonical Framing V2)
//! and Inverted WAL Recovery Truncation Protocol.
//!
//! Empirical Challenger: Tests generators, edge-case fuzzing, collision resistance,
//! boundary shifts, max string overflows, torn writes, rollback attempts, and disk preservation.

use kargus_common::{ActionAuditRecord, ConfirmationLevel, ExecutionOutcome};
use kargus_pep::audit::{
    compute_audit_record_hash, compute_audit_record_hash_v2, verify_audit_log_file, AuditError,
    AuditLogger, AUDIT_HEADER_LEN, AUDIT_HEAD_LEN, AUDIT_HEAD_MAGIC, AUDIT_WAL_MAGIC,
    MAX_AUDIT_STRING_LEN,
};
use prost::Message;
use std::collections::HashSet;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::PathBuf;

fn temp_wal_path(test_name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "kargus_adversarial_{}_{}_{}",
        test_name,
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create test dir");
    dir.join("audit.wal")
}

// ----------------------------------------------------------------------------
// 1. GENERATORS & FUZZING FOR `compute_audit_record_hash_v2`
// ----------------------------------------------------------------------------

#[test]
fn test_adversarial_boundary_shift_3way_partitions_zero_collisions() {
    // Under V1, all partitions of S into 3 concatenated substrings produced the
    // identical BLAKE3 hash because there were no length delimiters.
    // In V2, every single partition MUST yield a strictly unique digest.
    let s = "abcdefghijkl";
    let n = s.len();
    let mut v2_hashes = HashSet::new();
    let mut v1_hashes = HashSet::new();
    let mut total_partitions = 0;

    let default_prev = [0x55u8; 32];

    for i in 0..=n {
        for j in i..=n {
            let part1 = &s[0..i];
            let part2 = &s[i..j];
            let part3 = &s[j..n];
            total_partitions += 1;

            // Legacy V1 computation
            let h_v1 = compute_audit_record_hash(
                part1,
                part2,
                part3,
                1,
                100,
                20,
                "pep-adversary",
                &default_prev,
                2,
                999,
            );
            v1_hashes.insert(h_v1);

            // Canonical V2 computation
            let h_v2 = compute_audit_record_hash_v2(
                part1,
                part2,
                part3,
                1,
                100,
                20,
                "pep-adversary",
                &default_prev,
                2,
                999,
            )
            .expect("v2 hash must succeed for valid partitions");
            v2_hashes.insert(h_v2);
        }
    }

    // Verify the legacy flaw: V1 suffered massive collisions (all partitions collided into 1 hash)
    assert_eq!(
        v1_hashes.len(),
        1,
        "V1 flaw verified: all partitions produced the exact same hash"
    );

    // Verify V2: Every partition MUST produce a unique digest (zero collisions)
    assert_eq!(
        v2_hashes.len(),
        total_partitions,
        "V2 canonical framing must produce zero collisions across all {} partitions",
        total_partitions
    );
}

#[test]
fn test_adversarial_boundary_shift_4way_partitions_zero_collisions() {
    // Partition composite string across 4 fields: audit_id, capability_id, proposal_id, pep_id
    let s = "01234567";
    let n = s.len();
    let mut hashes = HashSet::new();
    let mut count = 0;
    let prev = [0x11u8; 32];

    for i in 0..=n {
        for j in i..=n {
            for k in j..=n {
                let a = &s[0..i];
                let c = &s[i..j];
                let p = &s[j..k];
                let e = &s[k..n];
                count += 1;

                let h = compute_audit_record_hash_v2(a, c, p, 1, 10, 5, e, &prev, 1, 100)
                    .expect("valid v2 hash");
                hashes.insert(h);
            }
        }
    }

    assert_eq!(
        hashes.len(),
        count,
        "All {} 4-way partitions must produce unique V2 hashes",
        count
    );
}

#[test]
fn test_adversarial_exhaustive_empty_string_combinations() {
    // 2^4 = 16 combinations of empty vs non-empty strings
    let sample = "val";
    let prev = [0x22u8; 32];
    let mut hashes = HashSet::new();

    for mask in 0..16 {
        let a = if (mask & 1) != 0 { sample } else { "" };
        let c = if (mask & 2) != 0 { sample } else { "" };
        let p = if (mask & 4) != 0 { sample } else { "" };
        let e = if (mask & 8) != 0 { sample } else { "" };

        let h =
            compute_audit_record_hash_v2(a, c, p, 1, 10, 5, e, &prev, 1, 100).expect("valid hash");
        assert!(
            hashes.insert(h),
            "Collision detected for empty string mask: 0b{:04b}",
            mask
        );
    }

    assert_eq!(hashes.len(), 16);
}

#[test]
fn test_adversarial_single_character_positional_discrimination() {
    // Verify that single character in position 0, 1, 2, or 3 produces distinct hashes
    let prev = [0x33u8; 32];
    let h0 = compute_audit_record_hash_v2("x", "", "", 1, 10, 5, "", &prev, 1, 100).unwrap();
    let h1 = compute_audit_record_hash_v2("", "x", "", 1, 10, 5, "", &prev, 1, 100).unwrap();
    let h2 = compute_audit_record_hash_v2("", "", "x", 1, 10, 5, "", &prev, 1, 100).unwrap();
    let h3 = compute_audit_record_hash_v2("", "", "", 1, 10, 5, "x", &prev, 1, 100).unwrap();

    let mut set = HashSet::new();
    set.insert(h0);
    set.insert(h1);
    set.insert(h2);
    set.insert(h3);
    assert_eq!(set.len(), 4, "Positional single character must not collide");
}

#[test]
fn test_adversarial_max_string_len_boundaries_and_overflows() {
    let prev = [0x44u8; 32];
    let ok_4095 = "A".repeat(MAX_AUDIT_STRING_LEN - 1);
    let ok_4096 = "B".repeat(MAX_AUDIT_STRING_LEN);
    let bad_4097 = "C".repeat(MAX_AUDIT_STRING_LEN + 1);
    let massive = "M".repeat(65536);

    // Boundary 4095: OK
    assert!(compute_audit_record_hash_v2(&ok_4095, "c", "p", 1, 10, 5, "e", &prev, 1, 1).is_ok());
    // Boundary 4096: OK
    assert!(compute_audit_record_hash_v2(&ok_4096, "c", "p", 1, 10, 5, "e", &prev, 1, 1).is_ok());

    // Boundary 4097: Rejected with FieldTooLarge for EACH field individually
    assert_eq!(
        compute_audit_record_hash_v2(&bad_4097, "c", "p", 1, 10, 5, "e", &prev, 1, 1),
        Err(AuditError::FieldTooLarge)
    );
    assert_eq!(
        compute_audit_record_hash_v2("a", &bad_4097, "p", 1, 10, 5, "e", &prev, 1, 1),
        Err(AuditError::FieldTooLarge)
    );
    assert_eq!(
        compute_audit_record_hash_v2("a", "c", &bad_4097, 1, 10, 5, "e", &prev, 1, 1),
        Err(AuditError::FieldTooLarge)
    );
    assert_eq!(
        compute_audit_record_hash_v2("a", "c", "p", 1, 10, 5, &bad_4097, &prev, 1, 1),
        Err(AuditError::FieldTooLarge)
    );

    // Massive 65536 bytes: Rejected
    assert_eq!(
        compute_audit_record_hash_v2(&massive, "c", "p", 1, 10, 5, "e", &prev, 1, 1),
        Err(AuditError::FieldTooLarge)
    );

    // All 4 fields simultaneously at 4096 bytes: OK (total 16,384 bytes)
    assert!(compute_audit_record_hash_v2(
        &ok_4096, &ok_4096, &ok_4096, 1, 10, 5, &ok_4096, &prev, 1, 1
    )
    .is_ok());

    // All 4 fields simultaneously at 4097 bytes: Rejected
    assert_eq!(
        compute_audit_record_hash_v2(
            &bad_4097, &bad_4097, &bad_4097, 1, 10, 5, &bad_4097, &prev, 1, 1
        ),
        Err(AuditError::FieldTooLarge)
    );
}

#[test]
fn test_adversarial_utf8_multibyte_and_null_bytes() {
    let prev = [0x55u8; 32];

    // Embedded null bytes
    let with_nulls = "audit\0id\0with\0nulls";
    let h_null = compute_audit_record_hash_v2(with_nulls, "c", "p", 1, 10, 5, "e", &prev, 1, 1)
        .expect("embedded null bytes must be hashed accurately");
    let without_nulls = "auditidwithnulls";
    let h_no_null =
        compute_audit_record_hash_v2(without_nulls, "c", "p", 1, 10, 5, "e", &prev, 1, 1)
            .expect("without null bytes");
    assert_ne!(h_null, h_no_null);

    // Multi-byte UTF-8: 4-byte emoji 🦀 (F0 9F A6 80)
    // 1024 crabs = exactly 4096 bytes
    let crab = "🦀";
    assert_eq!(crab.len(), 4);
    let crabs_4096 = crab.repeat(1024);
    assert_eq!(crabs_4096.len(), 4096);
    assert!(
        compute_audit_record_hash_v2(&crabs_4096, "c", "p", 1, 10, 5, "e", &prev, 1, 1).is_ok()
    );

    // 1024 crabs + 1 ASCII byte = 4097 bytes -> must be rejected
    let crabs_4097 = format!("{}!", crabs_4096);
    assert_eq!(crabs_4097.len(), 4097);
    assert_eq!(
        compute_audit_record_hash_v2(&crabs_4097, "c", "p", 1, 10, 5, "e", &prev, 1, 1),
        Err(AuditError::FieldTooLarge)
    );

    // 3-byte characters (CJK: 漢字 = 6 bytes)
    let cjk = "漢字";
    assert_eq!(cjk.len(), 6);
    let h_cjk = compute_audit_record_hash_v2(cjk, "c", "p", 1, 10, 5, "e", &prev, 1, 1).unwrap();
    let h_cjk_split =
        compute_audit_record_hash_v2("漢", "字", "p", 1, 10, 5, "e", &prev, 1, 1).unwrap();
    assert_ne!(h_cjk, h_cjk_split);
}

#[test]
fn test_adversarial_length_prefix_mimicry_injection() {
    let prev = [0x66u8; 32];

    // Attacker crafts audit_id with bytes mimicking domain tag or length prefix
    let mimic_domain = "KARGUS-AUDIT-V2\0";
    let mimic_len = "\x00\x00\x00\x04test";

    let h1 =
        compute_audit_record_hash_v2(mimic_domain, "c", "p", 1, 10, 5, "e", &prev, 1, 1).unwrap();
    let h2 = compute_audit_record_hash_v2(mimic_len, "c", "p", 1, 10, 5, "e", &prev, 1, 1).unwrap();
    let h3 = compute_audit_record_hash_v2("natural", "c", "p", 1, 10, 5, "e", &prev, 1, 1).unwrap();

    assert_ne!(h1, h2);
    assert_ne!(h1, h3);
    assert_ne!(h2, h3);
}

#[test]
fn test_adversarial_scalar_bit_flips_produce_unique_hashes() {
    let mut base_prev = [0u8; 32];
    base_prev[0] = 0xAA;

    let base = compute_audit_record_hash_v2(
        "audit", "cap", "prop", 1, 1_000_000, 50, "pep", &base_prev, 2, 100,
    )
    .unwrap();

    // Check outcome variations
    for outcome in [i32::MIN, -1, 0, 2, i32::MAX] {
        let h = compute_audit_record_hash_v2(
            "audit", "cap", "prop", outcome, 1_000_000, 50, "pep", &base_prev, 2, 100,
        )
        .unwrap();
        assert_ne!(base, h);
    }

    // Check admission time variations
    for adm in [0u64, 1, 1_000_001, u64::MAX] {
        let h = compute_audit_record_hash_v2(
            "audit", "cap", "prop", 1, adm, 50, "pep", &base_prev, 2, 100,
        )
        .unwrap();
        assert_ne!(base, h);
    }

    // Check actuation latency variations
    for lat in [0u64, 1, 51, u64::MAX] {
        let h = compute_audit_record_hash_v2(
            "audit", "cap", "prop", 1, 1_000_000, lat, "pep", &base_prev, 2, 100,
        )
        .unwrap();
        assert_ne!(base, h);
    }

    // Check confirmation level variations
    for conf in [i32::MIN, -1, 0, 1, 3, i32::MAX] {
        let h = compute_audit_record_hash_v2(
            "audit", "cap", "prop", 1, 1_000_000, 50, "pep", &base_prev, conf, 100,
        )
        .unwrap();
        assert_ne!(base, h);
    }

    // Check fencing token variations
    for fence in [0u64, 1, 99, 101, u64::MAX] {
        let h = compute_audit_record_hash_v2(
            "audit", "cap", "prop", 1, 1_000_000, 50, "pep", &base_prev, 2, fence,
        )
        .unwrap();
        assert_ne!(base, h);
    }

    // Check prev_record_hash: flip each bit of the 32-byte digest
    for byte_idx in 0..32 {
        for bit in 0..8 {
            let mut flipped_prev = base_prev;
            flipped_prev[byte_idx] ^= 1 << bit;
            let h = compute_audit_record_hash_v2(
                "audit",
                "cap",
                "prop",
                1,
                1_000_000,
                50,
                "pep",
                &flipped_prev,
                2,
                100,
            )
            .unwrap();
            assert_ne!(base, h);
        }
    }
}

// ----------------------------------------------------------------------------
// 2. ADVERSARIAL STRESS TESTING FOR INVERTED WAL RECOVERY & TRUNCATION
// ----------------------------------------------------------------------------

#[test]
fn test_adversarial_wal_count_deficit_preserves_disk_bytes_and_length() {
    let wal_path = temp_wal_path("count_deficit_sweep");

    // Create 10 records
    {
        let mut logger =
            AuditLogger::open("pep-adv-01".to_string(), &wal_path).expect("open logger");
        for i in 1..=10 {
            logger
                .emit_audit_record(
                    format!("audit-{}", i),
                    format!("cap-{}", i),
                    format!("prop-{}", i),
                    ExecutionOutcome::AdmittedAndEnforced,
                    100_000 * i as u64,
                    50,
                    ConfirmationLevel::Committed,
                    i as u64,
                )
                .expect("emit record");
        }
        assert_eq!(logger.record_count(), 10);
    }

    let initial_bytes = fs::read(&wal_path).expect("read wal");
    let initial_file_len = initial_bytes.len() as u64;
    assert!(initial_file_len > 0);

    // Compute boundary end offsets for each of the 10 records
    let mut record_end_offsets = Vec::new();
    {
        let mut offset = 0usize;
        for _ in 0..10 {
            let header = &initial_bytes[offset..offset + AUDIT_HEADER_LEN];
            let payload_len = u32::from_be_bytes(header[80..84].try_into().unwrap()) as usize;
            offset += AUDIT_HEADER_LEN + payload_len;
            record_end_offsets.push(offset as u64);
        }
    }

    // Adversarial simulation: Rollback attack to various counts (1, 3, 5, 9 records)
    for &target_count in &[1, 3, 5, 9] {
        let truncate_len = record_end_offsets[target_count - 1];

        // Restore initial intact file then truncate to target_count records
        fs::write(&wal_path, &initial_bytes).expect("restore initial");
        {
            let f = OpenOptions::new()
                .write(true)
                .open(&wal_path)
                .expect("open to truncate");
            f.set_len(truncate_len).expect("set_len");
            f.sync_all().expect("sync");
        }

        let rolled_back_bytes = fs::read(&wal_path).expect("read file");
        assert_eq!(rolled_back_bytes.len() as u64, truncate_len);

        // Attempt AuditLogger::open(). Head still expects 10 records.
        let res = AuditLogger::open("pep-adv-01".to_string(), &wal_path);
        assert!(res.is_err(), "Must fail when count < expected_count");
        let err = res.err().unwrap();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
        assert!(
            err.to_string().contains("deficit") || err.to_string().contains("rollback"),
            "Error must specify deficit or rollback: {}",
            err
        );

        // CRITICAL CHECK: Disk bytes must be 100% UNTOUCHED
        let bytes_after = fs::read(&wal_path).expect("read file after");
        assert_eq!(
            bytes_after.len() as u64,
            truncate_len,
            "File length must be strictly preserved"
        );
        assert_eq!(
            bytes_after, rolled_back_bytes,
            "Disk content must not be mutated on recovery deficit error"
        );
    }

    let _ = fs::remove_dir_all(wal_path.parent().unwrap());
}

#[test]
fn test_adversarial_wal_zero_byte_file_with_head_preserves_disk() {
    let wal_path = temp_wal_path("zero_byte_deficit");

    // Create 3 records
    {
        let mut logger = AuditLogger::open("pep-adv-02".to_string(), &wal_path).unwrap();
        for i in 1..=3 {
            logger
                .emit_audit_record(
                    format!("a-{}", i),
                    format!("c-{}", i),
                    format!("p-{}", i),
                    ExecutionOutcome::AdmittedAndEnforced,
                    100 * i,
                    10,
                    ConfirmationLevel::Committed,
                    i,
                )
                .unwrap();
        }
    }

    // Truncate to 0 bytes
    {
        let f = OpenOptions::new()
            .write(true)
            .open(&wal_path)
            .expect("open truncate");
        f.set_len(0).unwrap();
        f.sync_all().unwrap();
    }
    assert_eq!(fs::metadata(&wal_path).unwrap().len(), 0);

    // Open must fail because head expects 3 records
    let res = AuditLogger::open("pep-adv-02".to_string(), &wal_path);
    assert!(res.is_err());
    let err = res.err().unwrap();
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);

    // File on disk must remain 0 bytes (not removed, not expanded)
    assert_eq!(fs::metadata(&wal_path).unwrap().len(), 0);

    let _ = fs::remove_dir_all(wal_path.parent().unwrap());
}

#[test]
fn test_adversarial_wal_torn_write_fuzzing_matrix() {
    // Test various torn tail sizes: 1 byte, 7 bytes, 8 bytes, 40 bytes, 83 bytes, 84 bytes, 150 bytes
    let torn_sizes = [1, 7, 8, 40, 83, 84, 150];

    for &torn_size in &torn_sizes {
        let wal_path = temp_wal_path(&format!("torn_{}", torn_size));

        // Create 3 valid records
        let valid_len = {
            let mut logger = AuditLogger::open("pep-torn".to_string(), &wal_path).unwrap();
            for i in 1..=3 {
                logger
                    .emit_audit_record(
                        format!("audit-{}", i),
                        format!("cap-{}", i),
                        format!("prop-{}", i),
                        ExecutionOutcome::AdmittedAndEnforced,
                        100 * i,
                        10,
                        ConfirmationLevel::Committed,
                        i,
                    )
                    .unwrap();
            }
            assert_eq!(logger.record_count(), 3);
            fs::metadata(&wal_path).unwrap().len()
        };

        // Append torn garbage
        {
            let mut f = OpenOptions::new().append(true).open(&wal_path).unwrap();
            let garbage: Vec<u8> = (0..torn_size).map(|b| (b % 255) as u8).collect();
            f.write_all(&garbage).unwrap();
            f.sync_all().unwrap();
        }

        let corrupted_len = fs::metadata(&wal_path).unwrap().len();
        assert_eq!(corrupted_len, valid_len + torn_size as u64);

        // Reopen: Valid records match head (3 records), so torn write MUST be truncated cleanly
        {
            let mut logger = AuditLogger::open("pep-torn".to_string(), &wal_path)
                .expect("reopen should succeed and truncate torn tail");
            assert_eq!(logger.record_count(), 3);

            // Emit 4th record
            logger
                .emit_audit_record(
                    "audit-4".to_string(),
                    "cap-4".to_string(),
                    "prop-4".to_string(),
                    ExecutionOutcome::AdmittedAndEnforced,
                    400,
                    15,
                    ConfirmationLevel::Committed,
                    4,
                )
                .expect("emit record 4 after recovery");
            assert_eq!(logger.record_count(), 4);
        }

        // Verify with standalone verifier
        let report = verify_audit_log_file(&wal_path).expect("verify");
        assert_eq!(report.record_count, 4);
        assert!(report.valid);

        let _ = fs::remove_dir_all(wal_path.parent().unwrap());
    }
}

#[test]
fn test_adversarial_wal_middle_corruption_preserves_disk_bytes() {
    let wal_path = temp_wal_path("mid_corruption");

    // Create 5 valid records
    {
        let mut logger = AuditLogger::open("pep-adv-mid".to_string(), &wal_path).unwrap();
        for i in 1..=5 {
            logger
                .emit_audit_record(
                    format!("audit-{}", i),
                    format!("cap-{}", i),
                    format!("prop-{}", i),
                    ExecutionOutcome::AdmittedAndEnforced,
                    100 * i,
                    10,
                    ConfirmationLevel::Committed,
                    i,
                )
                .unwrap();
        }
        assert_eq!(logger.record_count(), 5);
    }

    let initial_len = fs::metadata(&wal_path).unwrap().len();

    // Flip a bit in record 3's payload
    // Find offset of record 3
    let r3_payload_offset = {
        let mut f = File::open(&wal_path).unwrap();
        let mut offset = 0u64;
        let mut header = [0u8; AUDIT_HEADER_LEN];
        for _ in 0..2 {
            f.seek(SeekFrom::Start(offset)).unwrap();
            f.read_exact(&mut header).unwrap();
            let payload_len = u32::from_be_bytes(header[80..84].try_into().unwrap()) as u64;
            offset += AUDIT_HEADER_LEN as u64 + payload_len;
        }
        // offset is now start of record 3
        offset + AUDIT_HEADER_LEN as u64 + 5 // 5 bytes into payload
    };

    // Corrupt one byte
    {
        let mut f = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&wal_path)
            .unwrap();
        f.seek(SeekFrom::Start(r3_payload_offset)).unwrap();
        let mut b = [0u8; 1];
        f.read_exact(&mut b).unwrap();
        b[0] ^= 0x7F; // flip bits
        f.seek(SeekFrom::Start(r3_payload_offset)).unwrap();
        f.write_all(&b).unwrap();
        f.sync_all().unwrap();
    }

    let corrupted_bytes = fs::read(&wal_path).unwrap();
    assert_eq!(corrupted_bytes.len() as u64, initial_len);

    // Attempt to open:
    // scan_wal_in_memory will stop at record 2 (count=2 < head expected 5).
    // It MUST return deficit error and MUST NOT truncate disk to record 2!
    let res = AuditLogger::open("pep-adv-mid".to_string(), &wal_path);
    assert!(
        res.is_err(),
        "Must fail due to deficit from corrupted record"
    );
    let err = res.err().unwrap();
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);

    // CRITICAL: Disk bytes must be completely preserved for forensics!
    let bytes_after = fs::read(&wal_path).unwrap();
    assert_eq!(
        bytes_after.len() as u64,
        initial_len,
        "File must not be truncated when count < expected"
    );
    assert_eq!(
        bytes_after, corrupted_bytes,
        "Corrupted disk bytes must be preserved intact"
    );

    let _ = fs::remove_dir_all(wal_path.parent().unwrap());
}

#[test]
fn test_adversarial_wal_corrupted_header_hash_preserves_disk() {
    let wal_path = temp_wal_path("header_hash_corrupt");

    // Create 4 records
    {
        let mut logger = AuditLogger::open("pep-adv-hdr".to_string(), &wal_path).unwrap();
        for i in 1..=4 {
            logger
                .emit_audit_record(
                    format!("audit-{}", i),
                    format!("cap-{}", i),
                    format!("prop-{}", i),
                    ExecutionOutcome::AdmittedAndEnforced,
                    100 * i,
                    10,
                    ConfirmationLevel::Committed,
                    i,
                )
                .unwrap();
        }
    }

    let initial_len = fs::metadata(&wal_path).unwrap().len();

    // Flip a byte in record 2's curr_hash (header bytes 40..72 of record 2)
    let r2_hash_offset = {
        let mut f = File::open(&wal_path).unwrap();
        let mut header = [0u8; AUDIT_HEADER_LEN];
        f.read_exact(&mut header).unwrap();
        let p1_len = u32::from_be_bytes(header[80..84].try_into().unwrap()) as u64;
        let r2_start = AUDIT_HEADER_LEN as u64 + p1_len;
        r2_start + 45 // inside header[40..72]
    };

    {
        let mut f = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&wal_path)
            .unwrap();
        f.seek(SeekFrom::Start(r2_hash_offset)).unwrap();
        let mut b = [0u8; 1];
        f.read_exact(&mut b).unwrap();
        b[0] ^= 0x55;
        f.seek(SeekFrom::Start(r2_hash_offset)).unwrap();
        f.write_all(&b).unwrap();
        f.sync_all().unwrap();
    }

    let corrupted_bytes = fs::read(&wal_path).unwrap();

    let res = AuditLogger::open("pep-adv-hdr".to_string(), &wal_path);
    assert!(res.is_err());
    let err = res.err().unwrap();
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);

    // Verify disk preservation
    let bytes_after = fs::read(&wal_path).unwrap();
    assert_eq!(bytes_after.len() as u64, initial_len);
    assert_eq!(bytes_after, corrupted_bytes);

    let _ = fs::remove_dir_all(wal_path.parent().unwrap());
}

#[test]
fn test_adversarial_wal_tampered_anchor_head_preserves_disk() {
    let wal_path = temp_wal_path("tampered_head");
    let head_path = wal_path.with_extension("head");

    // Create 3 valid records
    {
        let mut logger = AuditLogger::open("pep-adv-head".to_string(), &wal_path).unwrap();
        for i in 1..=3 {
            logger
                .emit_audit_record(
                    format!("a-{}", i),
                    format!("c-{}", i),
                    format!("p-{}", i),
                    ExecutionOutcome::AdmittedAndEnforced,
                    100 * i,
                    10,
                    ConfirmationLevel::Committed,
                    i,
                )
                .unwrap();
        }
    }

    let wal_len_before = fs::metadata(&wal_path).unwrap().len();
    let wal_bytes_before = fs::read(&wal_path).unwrap();

    // Tamper with the anchor head: keep count=3, but corrupt the 32-byte hash
    {
        let mut head_buf = [0u8; AUDIT_HEAD_LEN];
        let mut hf = File::open(&head_path).unwrap();
        hf.read_exact(&mut head_buf).unwrap();
        drop(hf);

        // Corrupt hash bytes 16..48
        head_buf[20] ^= 0xFF;
        fs::write(&head_path, head_buf).unwrap();
    }

    // Attempt to open:
    // Count matches (3 == 3), but hash differs!
    let res = AuditLogger::open("pep-adv-head".to_string(), &wal_path);
    assert!(res.is_err(), "Must reject mismatched anchor head hash");
    let err = res.err().unwrap();
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
    assert!(
        err.to_string().contains("mismatch"),
        "Error must specify hash mismatch: {}",
        err
    );

    // CRITICAL: WAL file must NOT be modified or truncated
    let wal_bytes_after = fs::read(&wal_path).unwrap();
    assert_eq!(wal_bytes_after.len() as u64, wal_len_before);
    assert_eq!(wal_bytes_after, wal_bytes_before);

    let _ = fs::remove_dir_all(wal_path.parent().unwrap());
}

#[test]
fn test_adversarial_wal_v1_count_deficit_preserves_v1_disk_and_does_not_rotate() {
    let wal_path = temp_wal_path("v1_deficit");
    let head_path = wal_path.with_extension("head");
    let sealed_path = PathBuf::from(format!("{}.v1.sealed", wal_path.display()));
    let v2_path = PathBuf::from(format!("{}.v2", wal_path.display()));

    // Create a V1 file with 1 record, but head expecting 2 records
    let prev_hash = [0u8; 32];
    {
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&wal_path)
            .unwrap();

        let audit_id = "v1-audit-1".to_string();
        let cap_id = "v1-cap-1".to_string();
        let prop_id = "v1-prop-1".to_string();
        let curr_hash = compute_audit_record_hash(
            &audit_id,
            &cap_id,
            &prop_id,
            ExecutionOutcome::AdmittedAndEnforced as i32,
            1_000_000,
            100,
            "pep-v1-adv",
            &prev_hash,
            ConfirmationLevel::Committed as i32,
            1,
        );

        let record = ActionAuditRecord {
            audit_id,
            capability_id: cap_id,
            proposal_id: prop_id,
            outcome: ExecutionOutcome::AdmittedAndEnforced as i32,
            admission_time_ns: 1_000_000,
            actuation_latency_ns: 100,
            executing_pep_id: "pep-v1-adv".to_string(),
            prev_audit_record_hash: prev_hash.to_vec(),
            current_audit_record_hash: curr_hash.to_vec(),
            confirmation_level: ConfirmationLevel::Committed as i32,
            fencing_token: 1,
        };

        let mut payload = Vec::new();
        record.encode(&mut payload).unwrap();

        let mut header = [0u8; AUDIT_HEADER_LEN];
        header[0..8].copy_from_slice(AUDIT_WAL_MAGIC);
        header[8..40].copy_from_slice(&prev_hash);
        header[40..72].copy_from_slice(&curr_hash);
        header[72..80].copy_from_slice(&1_000_000u64.to_be_bytes());
        header[80..84].copy_from_slice(&(payload.len() as u32).to_be_bytes());

        file.write_all(&header).unwrap();
        file.write_all(&payload).unwrap();
        file.sync_all().unwrap();

        // Write head file claiming 2 records
        let mut head_buf = [0u8; AUDIT_HEAD_LEN];
        head_buf[0..8].copy_from_slice(AUDIT_HEAD_MAGIC);
        head_buf[8..16].copy_from_slice(&2u64.to_be_bytes()); // Expecting 2!
        head_buf[16..48].copy_from_slice(&[0x99u8; 32]);
        fs::write(&head_path, head_buf).unwrap();
    }

    let v1_bytes_before = fs::read(&wal_path).unwrap();

    // Open must fail due to deficit
    let res = AuditLogger::open("pep-v1-adv".to_string(), &wal_path);
    assert!(res.is_err());
    let err = res.err().unwrap();
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);

    // V1 must NOT be rotated, sealed, or truncated
    assert!(!sealed_path.exists(), "Must not seal V1 on deficit");
    assert!(!v2_path.exists(), "Must not create V2 on deficit");
    let v1_bytes_after = fs::read(&wal_path).unwrap();
    assert_eq!(
        v1_bytes_after, v1_bytes_before,
        "V1 WAL file must remain untouched"
    );

    let _ = fs::remove_dir_all(wal_path.parent().unwrap());
}

#[test]
fn test_adversarial_wal_truncated_anchor_head_fails_closed() {
    let wal_path = temp_wal_path("trunc_head");
    let head_path = wal_path.with_extension("head");

    // 1. Create a valid audit log with 2 records
    {
        let mut logger = AuditLogger::open("pep-trunc-head".to_string(), &wal_path).unwrap();
        logger
            .emit_audit_record(
                "audit-1".to_string(),
                "cap-1".to_string(),
                "prop-1".to_string(),
                ExecutionOutcome::AdmittedAndEnforced,
                100,
                10,
                ConfirmationLevel::Committed,
                1,
            )
            .unwrap();
    }

    // 2. Truncate head file to only 10 bytes (less than AUDIT_HEAD_LEN 48 bytes)
    fs::write(&head_path, b"KGAUDH02\x00\x01").unwrap();

    // 3. Opening the WAL MUST fail closed with InvalidData, NEVER treat head as None!
    let res = AuditLogger::open("pep-trunc-head".to_string(), &wal_path);
    assert!(res.is_err(), "Must fail closed when head file is truncated");
    let err = res.err().unwrap();
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);

    // 4. Corrupt magic of head file to invalid bytes
    fs::write(&head_path, vec![0xFF; 48]).unwrap();
    let res2 = AuditLogger::open("pep-trunc-head".to_string(), &wal_path);
    assert!(
        res2.is_err(),
        "Must fail closed when head file magic is corrupted"
    );
    let err2 = res2.err().unwrap();
    assert_eq!(err2.kind(), std::io::ErrorKind::InvalidData);

    let _ = fs::remove_dir_all(wal_path.parent().unwrap());
}
