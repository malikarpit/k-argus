//! crates/kargus-common/tests/abi_layout_golden.rs
//! C02-B01 Raw ABI Golden Tests and Boundary Validation (Phase C02).
//! Verifies exact C/Rust layout alignment, size ceilings, field offsets,
//! and fail-closed parser defenses against malformed or hostile kernel buffers.

use kargus_common::{
    CanonicalProcessAnchor, KargusConnectPayloadRaw, KargusEventRecord, KargusFilePayloadRaw,
    KargusLifecyclePayloadRaw, KargusMmapPayloadRaw, RecordParseError, KARGUS_BPF_ABI_VERSION,
    KARGUS_CONNECT_FLAG_NON_IP, KARGUS_CONNECT_FLAG_TRUNCATED, KARGUS_CONNECT_FLAG_UNSPEC,
    KARGUS_CONNECT_FLAG_ZERO_ENDPOINT, KARGUS_EVENT_CONNECT, KARGUS_EVENT_EXEC, KARGUS_EVENT_FILE,
    KARGUS_EVENT_LIFECYCLE, KARGUS_EVENT_MAGIC, KARGUS_EVENT_MMAP, KARGUS_EVENT_RECORD_SIZE,
    KARGUS_EXEC_FLAG_ANCESTOR_UNCERTAIN, KARGUS_EXEC_FLAG_ATTEMPT, KARGUS_EXEC_FLAG_COMMITTED,
    KARGUS_EXEC_FLAG_FAILED, KARGUS_EXEC_FLAG_FILELESS, KARGUS_EXEC_FLAG_INTERPRETER,
    KARGUS_EXEC_FLAG_NONTERMINATED, KARGUS_EXEC_FLAG_PATH_TRUNCATED, KARGUS_FILE_FLAG_ANONYMOUS,
    KARGUS_FILE_FLAG_DELETED, KARGUS_FILE_FLAG_DIRECTORY, KARGUS_FILE_FLAG_PATH_TRUNCATED,
    KARGUS_FILE_FLAG_WRITE_INTENT, KARGUS_LIFECYCLE_CRED, KARGUS_LIFECYCLE_EXIT,
    KARGUS_LIFECYCLE_FORK, KARGUS_MAX_PATH_LEN, KARGUS_MMAP_FLAG_WX_VIOLATION,
    KARGUS_PROCESS_ANCHOR_SIZE,
};

#[test]
fn test_c_rust_abi_sizes_and_alignments() {
    // Exact struct sizes and natural 8-byte alignment (ADR-0004, ADR-0017)
    assert_eq!(std::mem::size_of::<CanonicalProcessAnchor>(), 56);
    assert_eq!(std::mem::align_of::<CanonicalProcessAnchor>(), 8);
    assert_eq!(KARGUS_PROCESS_ANCHOR_SIZE, 56);

    assert_eq!(std::mem::size_of::<KargusEventRecord>(), 640);
    assert_eq!(std::mem::align_of::<KargusEventRecord>(), 8);
    assert_eq!(KARGUS_EVENT_RECORD_SIZE, 640);
    assert_eq!(KARGUS_MAX_PATH_LEN, 512);
    assert_eq!(KARGUS_BPF_ABI_VERSION, 2);

    // Modality raw payload structures (512 bytes each, 8-byte aligned, Phase C05 & Phase 2)
    assert_eq!(std::mem::size_of::<KargusConnectPayloadRaw>(), 512);
    assert_eq!(std::mem::align_of::<KargusConnectPayloadRaw>(), 8);
    assert_eq!(std::mem::size_of::<KargusFilePayloadRaw>(), 512);
    assert_eq!(std::mem::align_of::<KargusFilePayloadRaw>(), 8);
    assert_eq!(std::mem::size_of::<KargusLifecyclePayloadRaw>(), 512);
    assert_eq!(std::mem::align_of::<KargusLifecyclePayloadRaw>(), 8);
    assert_eq!(std::mem::size_of::<KargusMmapPayloadRaw>(), 512);
    assert_eq!(std::mem::align_of::<KargusMmapPayloadRaw>(), 8);
}

#[test]
fn test_canonical_process_anchor_field_offsets() {
    // Matches test_anchor_layout.c offsetof assertions
    assert_eq!(
        std::mem::offset_of!(CanonicalProcessAnchor, host_boot_uuid),
        0
    );
    assert_eq!(
        std::mem::offset_of!(CanonicalProcessAnchor, cgroup_uuid),
        16
    );
    assert_eq!(
        std::mem::offset_of!(CanonicalProcessAnchor, pidfd_birth_nsec),
        32
    );
    assert_eq!(std::mem::offset_of!(CanonicalProcessAnchor, host_pid), 40);
    assert_eq!(std::mem::offset_of!(CanonicalProcessAnchor, reserved0), 44);
    assert_eq!(std::mem::offset_of!(CanonicalProcessAnchor, mnt_ns_id), 48);
}

#[test]
fn test_kargus_event_record_field_offsets() {
    // Matches test_anchor_layout.c offsetof assertions for struct kargus_event_record
    assert_eq!(std::mem::offset_of!(KargusEventRecord, magic), 0);
    assert_eq!(std::mem::offset_of!(KargusEventRecord, event_type), 4);
    assert_eq!(std::mem::offset_of!(KargusEventRecord, timestamp_ns), 8);
    assert_eq!(std::mem::offset_of!(KargusEventRecord, sequence), 16);
    assert_eq!(std::mem::offset_of!(KargusEventRecord, payload_len), 24);
    assert_eq!(std::mem::offset_of!(KargusEventRecord, dropped_counter), 28);
    assert_eq!(std::mem::offset_of!(KargusEventRecord, ppid), 32);
    assert_eq!(std::mem::offset_of!(KargusEventRecord, uid), 36);
    assert_eq!(std::mem::offset_of!(KargusEventRecord, gid), 40);
    assert_eq!(std::mem::offset_of!(KargusEventRecord, flags), 44);
    assert_eq!(std::mem::offset_of!(KargusEventRecord, comm), 48);
    assert_eq!(std::mem::offset_of!(KargusEventRecord, anchor), 64);
    assert_eq!(
        std::mem::offset_of!(KargusEventRecord, observe_time_ns),
        120
    );
    assert_eq!(std::mem::offset_of!(KargusEventRecord, payload), 128);

    // Cache line boundaries (64-byte aligned offsets)
    assert_eq!(std::mem::offset_of!(KargusEventRecord, anchor) % 64, 0);
    assert_eq!(std::mem::offset_of!(KargusEventRecord, payload) % 64, 0);
}

#[test]
fn test_flag_definitions_and_bitmasks() {
    assert_eq!(KARGUS_EXEC_FLAG_FILELESS, 1 << 0);
    assert_eq!(KARGUS_EXEC_FLAG_PATH_TRUNCATED, 1 << 1);
    assert_eq!(KARGUS_EXEC_FLAG_INTERPRETER, 1 << 2);
    assert_eq!(KARGUS_EXEC_FLAG_ANCESTOR_UNCERTAIN, 1 << 3);
    assert_eq!(KARGUS_EXEC_FLAG_ATTEMPT, 1 << 4);
    assert_eq!(KARGUS_EXEC_FLAG_COMMITTED, 1 << 5);
    assert_eq!(KARGUS_EXEC_FLAG_NONTERMINATED, 1 << 6);
    assert_eq!(KARGUS_EXEC_FLAG_FAILED, 1 << 7);

    assert_eq!(KARGUS_CONNECT_FLAG_TRUNCATED, 1 << 0);
    assert_eq!(KARGUS_CONNECT_FLAG_NON_IP, 1 << 1);
    assert_eq!(KARGUS_CONNECT_FLAG_UNSPEC, 1 << 2);
    assert_eq!(KARGUS_CONNECT_FLAG_ZERO_ENDPOINT, 1 << 3);

    assert_eq!(KARGUS_FILE_FLAG_PATH_TRUNCATED, 1 << 0);
    assert_eq!(KARGUS_FILE_FLAG_DELETED, 1 << 1);
    assert_eq!(KARGUS_FILE_FLAG_ANONYMOUS, 1 << 2);
    assert_eq!(KARGUS_FILE_FLAG_DIRECTORY, 1 << 3);
    assert_eq!(KARGUS_FILE_FLAG_WRITE_INTENT, 1 << 4);

    assert_eq!(KARGUS_LIFECYCLE_FORK, 1);
    assert_eq!(KARGUS_LIFECYCLE_EXIT, 2);
    assert_eq!(KARGUS_LIFECYCLE_CRED, 3);
}

#[test]
fn test_short_buffer_rejection() {
    let aligned_buf = [0u8; 640];
    for short_len in [0, 1, 16, 56, 64, 128, 512, 639] {
        let res = KargusEventRecord::from_bytes(&aligned_buf[..short_len]);
        assert_eq!(res, Err(RecordParseError::BufferTooShort));

        let res_exact = KargusEventRecord::from_exact_bytes(&aligned_buf[..short_len]);
        assert_eq!(res_exact, Err(RecordParseError::BufferTooShort));
    }
}

#[test]
fn test_oversized_buffer_handling() {
    let mut aligned_buf = vec![0u8; 1024];
    // Populate header in aligned buffer
    let record = KargusEventRecord {
        magic: KARGUS_EVENT_MAGIC,
        event_type: KARGUS_EVENT_EXEC,
        payload_len: 10,
        ..Default::default()
    };
    unsafe {
        std::ptr::copy_nonoverlapping(
            &record as *const _ as *const u8,
            aligned_buf.as_mut_ptr(),
            640,
        );
    }

    // from_bytes allows trailing bytes from larger slices
    let res = KargusEventRecord::from_bytes(&aligned_buf);
    assert!(res.is_ok());

    // from_exact_bytes strictly rejects oversized buffers
    let res_exact = KargusEventRecord::from_exact_bytes(&aligned_buf);
    assert_eq!(res_exact, Err(RecordParseError::BufferOversized(1024)));
}

#[test]
fn test_misaligned_pointer_rejection() {
    let unaligned_raw = vec![0u8; 1280];
    for offset in 1..8 {
        let unaligned_slice = &unaligned_raw[offset..offset + 640];
        let ptr = unaligned_slice.as_ptr() as usize;
        if !ptr.is_multiple_of(8) {
            let res = KargusEventRecord::from_bytes(unaligned_slice);
            assert_eq!(res, Err(RecordParseError::MisalignedPointer));
        }
    }
}

#[test]
fn test_invalid_magic_rejection() {
    let record = KargusEventRecord {
        magic: 0xDEADBEEF,
        ..Default::default()
    };

    let bytes = unsafe {
        std::slice::from_raw_parts(
            &record as *const _ as *const u8,
            std::mem::size_of::<KargusEventRecord>(),
        )
    };
    assert_eq!(
        KargusEventRecord::from_bytes(bytes),
        Err(RecordParseError::InvalidMagic(0xDEADBEEF))
    );
}

#[test]
fn test_unsupported_event_type_rejection() {
    let mut record = KargusEventRecord {
        event_type: 0,
        ..Default::default()
    };
    let bytes = unsafe {
        std::slice::from_raw_parts(
            &record as *const _ as *const u8,
            std::mem::size_of::<KargusEventRecord>(),
        )
    };
    assert_eq!(
        KargusEventRecord::from_bytes(bytes),
        Err(RecordParseError::UnsupportedEventType(0))
    );

    record.event_type = 6; // Out of range [1..5]
    let bytes = unsafe {
        std::slice::from_raw_parts(
            &record as *const _ as *const u8,
            std::mem::size_of::<KargusEventRecord>(),
        )
    };
    assert_eq!(
        KargusEventRecord::from_bytes(bytes),
        Err(RecordParseError::UnsupportedEventType(6))
    );

    // Supported event types [1, 2, 3, 4, 5] (Phase C05 & Phase 2)
    for valid_type in [
        KARGUS_EVENT_EXEC,
        KARGUS_EVENT_CONNECT,
        KARGUS_EVENT_FILE,
        KARGUS_EVENT_LIFECYCLE,
        KARGUS_EVENT_MMAP,
    ] {
        record.event_type = valid_type;
        let bytes = unsafe {
            std::slice::from_raw_parts(
                &record as *const _ as *const u8,
                std::mem::size_of::<KargusEventRecord>(),
            )
        };
        assert!(KargusEventRecord::from_bytes(bytes).is_ok());
    }
}

#[test]
fn test_payload_length_limits() {
    let record_invalid = KargusEventRecord {
        payload_len: 513,
        ..Default::default()
    };
    let bytes = unsafe {
        std::slice::from_raw_parts(
            &record_invalid as *const _ as *const u8,
            std::mem::size_of::<KargusEventRecord>(),
        )
    };
    assert_eq!(
        KargusEventRecord::from_bytes(bytes),
        Err(RecordParseError::PayloadLengthExceeded(513))
    );

    let record_valid = KargusEventRecord {
        payload_len: 512,
        ..Default::default()
    };
    let bytes = unsafe {
        std::slice::from_raw_parts(
            &record_valid as *const _ as *const u8,
            std::mem::size_of::<KargusEventRecord>(),
        )
    };
    assert!(KargusEventRecord::from_bytes(bytes).is_ok());
}

#[test]
fn test_nonterminated_and_truncated_path_semantics() {
    let mut record = KargusEventRecord::default();
    // Fill entire payload with non-zero characters
    record.payload.fill(b'a');
    record.payload_len = 512;

    // 1. Without KARGUS_EXEC_FLAG_PATH_TRUNCATED, non-terminated payload must be rejected
    record.flags = 0;
    assert_eq!(
        record.path_str(),
        Err(RecordParseError::NonTerminatedPayload)
    );

    // 2. With KARGUS_EXEC_FLAG_PATH_TRUNCATED, full length is permitted
    record.flags = KARGUS_EXEC_FLAG_PATH_TRUNCATED;
    let path = record
        .path_str()
        .expect("Truncated path allowed to consume full length");
    assert_eq!(path.len(), 512);

    // 3. Normal null-terminated path
    record.flags = 0;
    record.payload[..13].copy_from_slice(b"/bin/busybox\0");
    record.payload_len = 13;
    assert_eq!(record.path_str().unwrap(), "/bin/busybox");

    // 4. Invalid UTF-8 path
    record.payload[..4].copy_from_slice(&[0xFF, 0xFE, 0x00, 0x00]);
    record.payload_len = 4;
    assert_eq!(record.path_str(), Err(RecordParseError::InvalidUtf8));
}

#[test]
fn test_exec_attempt_and_committed_predicates() {
    let mut record = KargusEventRecord {
        event_type: KARGUS_EVENT_EXEC,
        flags: KARGUS_EXEC_FLAG_ATTEMPT,
        ..Default::default()
    };
    assert!(record.is_exec_attempt());
    assert!(!record.is_exec_committed());

    record.flags = KARGUS_EXEC_FLAG_COMMITTED;
    assert!(!record.is_exec_attempt());
    assert!(record.is_exec_committed());

    record.flags = KARGUS_EXEC_FLAG_ATTEMPT | KARGUS_EXEC_FLAG_ANCESTOR_UNCERTAIN;
    assert!(record.is_exec_attempt());

    // Non-exec event types cannot be exec attempt
    record.event_type = KARGUS_EVENT_CONNECT;
    assert!(!record.is_exec_attempt());
}

#[test]
fn test_bitwise_golden_record_serialization() {
    // Construct a record with explicit known fields and verify bitwise roundtrip
    let mut record = KargusEventRecord {
        magic: KARGUS_EVENT_MAGIC,
        event_type: KARGUS_EVENT_EXEC,
        timestamp_ns: 0x0102030405060708,
        sequence: 0x1122334455667788,
        payload_len: 14,
        dropped_counter: 7,
        ppid: 1001,
        uid: 1000,
        gid: 1000,
        flags: KARGUS_EXEC_FLAG_ATTEMPT | KARGUS_EXEC_FLAG_FILELESS,
        comm: [0u8; 16],
        anchor: CanonicalProcessAnchor {
            host_boot_uuid: [
                0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD,
                0xEE, 0xFF,
            ],
            cgroup_uuid: [
                0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E,
                0x0F, 0x10,
            ],
            pidfd_birth_nsec: 0x0A0B0C0D0E0F1011,
            host_pid: 4200,
            reserved0: 0,
            mnt_ns_id: 4026531840,
        },
        observe_time_ns: 0x0102030405060710,
        payload: [0u8; KARGUS_MAX_PATH_LEN],
    };
    record.comm[..4].copy_from_slice(b"bash");
    record.payload[..14].copy_from_slice(b"/usr/bin/bash\0");

    let bytes = unsafe {
        std::slice::from_raw_parts(
            &record as *const _ as *const u8,
            std::mem::size_of::<KargusEventRecord>(),
        )
    };

    let parsed = KargusEventRecord::from_exact_bytes(bytes).expect("exact bytes parse succeeds");
    assert_eq!(parsed.magic, KARGUS_EVENT_MAGIC);
    assert_eq!(parsed.event_type, KARGUS_EVENT_EXEC);
    assert_eq!(parsed.timestamp_ns, 0x0102030405060708);
    assert_eq!(parsed.sequence, 0x1122334455667788);
    assert_eq!(parsed.payload_len, 14);
    assert_eq!(parsed.dropped_counter, 7);
    assert_eq!(parsed.ppid, 1001);
    assert_eq!(parsed.uid, 1000);
    assert_eq!(parsed.gid, 1000);
    assert_eq!(parsed.comm_str(), "bash");
    assert_eq!(parsed.path_str().unwrap(), "/usr/bin/bash");
    assert!(parsed.is_exec_attempt());
    assert_eq!(parsed.anchor.host_pid, 4200);
    assert_eq!(parsed.anchor.mnt_ns_id, 4026531840);
    assert_eq!(parsed.anchor.pidfd_birth_nsec, 0x0A0B0C0D0E0F1011);
    assert_eq!(parsed.observe_time_ns, 0x0102030405060710);
}

#[test]
fn test_connect_payload_parsing_and_zero_endpoint() {
    let mut record = KargusEventRecord {
        magic: KARGUS_EVENT_MAGIC,
        event_type: KARGUS_EVENT_CONNECT,
        ..Default::default()
    };

    let mut connect = KargusConnectPayloadRaw {
        family: 2, // AF_INET
        dport: 8080,
        addrlen: 16,
        connect_flags: 0,
        protocol: 6, // IPPROTO_TCP
        dst_ip: [127, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        unix_path: [0u8; 108],
        _reserved: [0u8; 372],
    };

    unsafe {
        std::ptr::copy_nonoverlapping(
            &connect as *const _ as *const u8,
            record.payload.as_mut_ptr(),
            std::mem::size_of::<KargusConnectPayloadRaw>(),
        );
    }

    let parsed_connect = record
        .connect_payload()
        .expect("connect payload parse succeeds");
    assert_eq!(parsed_connect.family, 2);
    assert_eq!(parsed_connect.dport, 8080);
    assert_eq!(parsed_connect.protocol, 6);
    assert_eq!(parsed_connect.ip_str(), "127.0.0.1");
    assert!(!parsed_connect.is_zero_endpoint());

    // Zero-endpoint detection (blind spot defense)
    connect.dst_ip = [0u8; 16];
    connect.dport = 0;
    connect.connect_flags = KARGUS_CONNECT_FLAG_ZERO_ENDPOINT;
    unsafe {
        std::ptr::copy_nonoverlapping(
            &connect as *const _ as *const u8,
            record.payload.as_mut_ptr(),
            std::mem::size_of::<KargusConnectPayloadRaw>(),
        );
    }
    let zero_connect = record.connect_payload().unwrap();
    assert!(zero_connect.is_zero_endpoint());
}

#[test]
fn test_file_payload_parsing_and_write_intent() {
    let mut record = KargusEventRecord {
        magic: KARGUS_EVENT_MAGIC,
        event_type: KARGUS_EVENT_FILE,
        ..Default::default()
    };

    let mut file = KargusFilePayloadRaw {
        open_flags: 0o1001, // O_WRONLY | O_CREAT
        mode: 0o644,
        file_flags: KARGUS_FILE_FLAG_WRITE_INTENT,
        path_len: 17,
        inode: 1234567,
        dev: 890,
        _reserved: [0u8; 16],
        path: [0u8; 464],
    };
    file.path[..17].copy_from_slice(b"/var/log/app.log\0");

    unsafe {
        std::ptr::copy_nonoverlapping(
            &file as *const _ as *const u8,
            record.payload.as_mut_ptr(),
            std::mem::size_of::<KargusFilePayloadRaw>(),
        );
    }

    let parsed_file = record.file_payload().expect("file payload parse succeeds");
    assert_eq!(parsed_file.open_flags, 0o1001);
    assert_eq!(parsed_file.inode, 1234567);
    assert_eq!(parsed_file.dev, 890);
    assert_eq!(parsed_file.path_str().unwrap(), "/var/log/app.log");
    assert!(parsed_file.is_write_intent());
    assert!(!parsed_file.is_deleted());
}

#[test]
fn test_lifecycle_payload_parsing() {
    let mut record = KargusEventRecord {
        magic: KARGUS_EVENT_MAGIC,
        event_type: KARGUS_EVENT_LIFECYCLE,
        ..Default::default()
    };

    let lifecycle = KargusLifecyclePayloadRaw {
        lifecycle_subtype: KARGUS_LIFECYCLE_FORK,
        child_pid: 9999,
        exit_code: 0,
        new_uid: 0,
        new_gid: 0,
        _pad: 0,
        child_anchor: CanonicalProcessAnchor {
            host_pid: 9999,
            ..CanonicalProcessAnchor::empty()
        },
        _reserved: [0u8; 432],
    };

    unsafe {
        std::ptr::copy_nonoverlapping(
            &lifecycle as *const _ as *const u8,
            record.payload.as_mut_ptr(),
            std::mem::size_of::<KargusLifecyclePayloadRaw>(),
        );
    }

    let parsed_lifecycle = record
        .lifecycle_payload()
        .expect("lifecycle payload parse succeeds");
    assert_eq!(parsed_lifecycle.lifecycle_subtype, KARGUS_LIFECYCLE_FORK);
    assert_eq!(parsed_lifecycle.child_pid, 9999);
    assert_eq!(parsed_lifecycle.child_anchor.host_pid, 9999);
}

#[test]
fn test_payload_mismatched_event_types() {
    let record = KargusEventRecord {
        magic: KARGUS_EVENT_MAGIC,
        event_type: KARGUS_EVENT_EXEC,
        ..Default::default()
    };

    assert_eq!(
        record.connect_payload(),
        Err(RecordParseError::MismatchedEventType {
            expected: KARGUS_EVENT_CONNECT,
            actual: KARGUS_EVENT_EXEC,
        })
    );
    assert_eq!(
        record.file_payload(),
        Err(RecordParseError::MismatchedEventType {
            expected: KARGUS_EVENT_FILE,
            actual: KARGUS_EVENT_EXEC,
        })
    );
    assert_eq!(
        record.lifecycle_payload(),
        Err(RecordParseError::MismatchedEventType {
            expected: KARGUS_EVENT_LIFECYCLE,
            actual: KARGUS_EVENT_EXEC,
        })
    );
    assert_eq!(
        record.mmap_payload(),
        Err(RecordParseError::MismatchedEventType {
            expected: KARGUS_EVENT_MMAP,
            actual: KARGUS_EVENT_EXEC,
        })
    );
}

#[test]
fn test_mmap_payload_parsing() {
    let mut record = KargusEventRecord {
        magic: KARGUS_EVENT_MAGIC,
        event_type: KARGUS_EVENT_MMAP,
        payload_len: std::mem::size_of::<KargusMmapPayloadRaw>() as u32,
        ..Default::default()
    };
    let mmap = KargusMmapPayloadRaw {
        prot: 7, // rwx
        flags: 0x22,
        mmap_flags: KARGUS_MMAP_FLAG_WX_VIOLATION,
        path_len: 0,
        addr: 0x7fff0000,
        len: 4096,
        pgoff: 0,
        _reserved: [0; 8],
        path: [0; 464],
    };
    let bytes = unsafe {
        std::slice::from_raw_parts(
            &mmap as *const _ as *const u8,
            std::mem::size_of::<KargusMmapPayloadRaw>(),
        )
    };
    record.payload.copy_from_slice(bytes);

    let parsed = record.mmap_payload().expect("Failed to parse mmap payload");
    assert_eq!(parsed.addr, 0x7fff0000);
    assert_eq!(parsed.len, 4096);
    assert_eq!(parsed.prot, 7);
    assert_eq!(parsed.mmap_flags, KARGUS_MMAP_FLAG_WX_VIOLATION);
}

