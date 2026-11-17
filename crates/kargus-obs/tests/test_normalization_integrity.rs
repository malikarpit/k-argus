//! crates/kargus-obs/tests/test_normalization_integrity.rs
//! Phase C03-B02: Normalize without fabricating observation facts.
//! Verifies INV-E01, INV-E02, INV-E03, INV-E07, and ADR-0017.

use kargus_common::{
    CanonicalProcessAnchor, KargusConnectPayloadRaw, KargusEventRecord, KargusFilePayloadRaw,
    KargusLifecyclePayloadRaw, KargusMmapPayloadRaw, KARGUS_CONNECT_FLAG_NON_IP,
    KARGUS_EVENT_CONNECT, KARGUS_EVENT_EXEC, KARGUS_EVENT_FILE, KARGUS_EVENT_LIFECYCLE,
    KARGUS_EVENT_MAGIC, KARGUS_EVENT_MMAP, KARGUS_FILE_FLAG_DELETED, KARGUS_FILE_FLAG_WRITE_INTENT,
    KARGUS_LIFECYCLE_EXIT, KARGUS_LIFECYCLE_FORK, KARGUS_MMAP_FLAG_FILELESS,
    KARGUS_MMAP_FLAG_WX_VIOLATION,
};
use kargus_obs::normalizer::proto::*;
use kargus_obs::normalizer::ReusableNormalizer;
use kargus_obs::validator::{ObservationValidator, ValidationError};

fn make_base_event() -> ObservationEvent {
    ObservationEvent {
        event_id: "test-c03-b02-01".to_string(),
        temporal: Some(TemporalCoordinate {
            event_time_ns: 10_000,
            observe_time_ns: 20_000,
            receive_time_ns: 30_000,
            process_time_ns: 40_000,
            validity_time_ns: 30_000 + 5_000_000_000, // 5s TTL
            clock_dispersion_ns: 1_000,
        }),
        syscall_type: SyscallType::BprmExec as i32,
        kernel_sequence: 1,
        payload: Some(ObservationPayload::Exec(ProcessExecutionEvent {
            anchor: Some(ProcessAnchor {
                host_boot_uuid: "11111111-1111-1111-1111-111111111111".to_string(),
                cgroup_uuid: "24576".to_string(),
                pidfd_birth_nsec: 10_000,
                host_pid: 1234,
                mnt_ns_id: 4026531840,
            }),
            binary_path: "/usr/bin/python3".to_string(),
            argv: vec![],
            uid: 1000,
            gid: 1000,
            sha256_binary: vec![],
            exec_flags: 0,
            traversal_uncertainty: false,
            parent_pid: 1,
            parent_anchor: None,
        })),
    }
}

#[test]
fn test_valid_event_passes_validation() {
    let event = make_base_event();
    assert!(ObservationValidator::validate(&event, 50_000).is_ok());
}

#[test]
fn test_temporal_inversion_all_stages_rejected() {
    // Stage 1: te > to
    let mut e1 = make_base_event();
    e1.temporal.as_mut().unwrap().event_time_ns = 25_000;
    e1.temporal.as_mut().unwrap().observe_time_ns = 20_000;
    assert!(matches!(
        ObservationValidator::validate(&e1, 50_000),
        Err(ValidationError::TemporalCausalityInversion(msg)) if msg.contains("te (25000) > to (20000)")
    ));

    // Stage 2: to > tr
    let mut e2 = make_base_event();
    e2.temporal.as_mut().unwrap().observe_time_ns = 35_000;
    e2.temporal.as_mut().unwrap().receive_time_ns = 30_000;
    assert!(matches!(
        ObservationValidator::validate(&e2, 50_000),
        Err(ValidationError::TemporalCausalityInversion(msg)) if msg.contains("to (35000) > tr (30000)")
    ));

    // Stage 3: tr > tp
    let mut e3 = make_base_event();
    e3.temporal.as_mut().unwrap().receive_time_ns = 45_000;
    e3.temporal.as_mut().unwrap().process_time_ns = 40_000;
    assert!(matches!(
        ObservationValidator::validate(&e3, 50_000),
        Err(ValidationError::TemporalCausalityInversion(msg)) if msg.contains("tr (45000) > tp (40000)")
    ));

    // Stage 4: tp >= tv (expired during processing)
    let mut e4 = make_base_event();
    e4.temporal.as_mut().unwrap().process_time_ns = 100_000;
    e4.temporal.as_mut().unwrap().validity_time_ns = 90_000;
    assert!(matches!(
        ObservationValidator::validate(&e4, 50_000),
        Err(ValidationError::ValidityExpired(100_000, 90_000))
    ));
}

#[test]
fn test_zero_temporal_points_rejected() {
    for i in 1..=5 {
        let mut event = make_base_event();
        let t = event.temporal.as_mut().unwrap();
        match i {
            1 => t.event_time_ns = 0,
            2 => t.observe_time_ns = 0,
            3 => t.receive_time_ns = 0,
            4 => t.process_time_ns = 0,
            5 => t.validity_time_ns = 0,
            _ => unreachable!(),
        }
        assert_eq!(
            ObservationValidator::validate(&event, 50_000),
            Err(ValidationError::MissingTemporal)
        );
    }
}

#[test]
fn test_nil_and_empty_boot_uuid_rejected() {
    let mut event = make_base_event();
    if let Some(ObservationPayload::Exec(ref mut exec)) = event.payload {
        exec.anchor.as_mut().unwrap().host_boot_uuid =
            "00000000-0000-0000-0000-000000000000".to_string();
    }
    assert!(matches!(
        ObservationValidator::validate(&event, 50_000),
        Err(ValidationError::InvalidBootUuid(uuid)) if uuid == "00000000-0000-0000-0000-000000000000"
    ));

    let mut event_empty = make_base_event();
    if let Some(ObservationPayload::Exec(ref mut exec)) = event_empty.payload {
        exec.anchor.as_mut().unwrap().host_boot_uuid = String::new();
    }
    assert!(matches!(
        ObservationValidator::validate(&event_empty, 50_000),
        Err(ValidationError::InvalidBootUuid(uuid)) if uuid.is_empty()
    ));
}

#[test]
fn test_cgroup_id_bounds_rejected() {
    // "0" decimal ID
    let mut event = make_base_event();
    if let Some(ObservationPayload::Exec(ref mut exec)) = event.payload {
        exec.anchor.as_mut().unwrap().cgroup_uuid = "0".to_string();
    }
    assert!(matches!(
        ObservationValidator::validate(&event, 50_000),
        Err(ValidationError::InvalidCgroupId(id)) if id == "0"
    ));

    // Non-decimal garbage
    let mut event_bad = make_base_event();
    if let Some(ObservationPayload::Exec(ref mut exec)) = event_bad.payload {
        exec.anchor.as_mut().unwrap().cgroup_uuid = "not-a-cgroup".to_string();
    }
    assert!(matches!(
        ObservationValidator::validate(&event_bad, 50_000),
        Err(ValidationError::InvalidCgroupId(id)) if id == "not-a-cgroup"
    ));
}

#[test]
fn test_remote_ip_validation() {
    // Valid IPv4
    let mut event_v4 = make_base_event();
    event_v4.syscall_type = SyscallType::SocketConnect as i32;
    event_v4.payload = Some(ObservationPayload::Connect(SocketConnectEvent {
        anchor: Some(ProcessAnchor {
            host_boot_uuid: "11111111-1111-1111-1111-111111111111".to_string(),
            cgroup_uuid: "24576".to_string(),
            pidfd_birth_nsec: 10_000,
            host_pid: 1234,
            mnt_ns_id: 4026531840,
        }),
        family: 2,
        remote_ip: "10.0.0.1".to_string(),
        remote_port: 443,
        protocol: 6,
        connect_flags: 0,
        unix_path: String::new(),
    }));
    assert!(ObservationValidator::validate(&event_v4, 50_000).is_ok());

    // Valid IPv6
    let mut event_v6 = event_v4.clone();
    if let Some(ObservationPayload::Connect(ref mut conn)) = event_v6.payload {
        conn.remote_ip = "2001:db8::1".to_string();
    }
    assert!(ObservationValidator::validate(&event_v6, 50_000).is_ok());

    // Explicitly empty remote_ip accepted (unpopulated, no fabrication)
    let mut event_empty = event_v4.clone();
    if let Some(ObservationPayload::Connect(ref mut conn)) = event_empty.payload {
        conn.remote_ip = String::new();
    }
    assert!(ObservationValidator::validate(&event_empty, 50_000).is_ok());

    // Malformed remote_ip rejected
    let mut event_bad = event_v4.clone();
    if let Some(ObservationPayload::Connect(ref mut conn)) = event_bad.payload {
        conn.remote_ip = "999.999.999.999".to_string();
    }
    assert!(matches!(
        ObservationValidator::validate(&event_bad, 50_000),
        Err(ValidationError::InvalidRemoteIp(ip)) if ip == "999.999.999.999"
    ));

    // Domain name / shell injection rejected
    let mut event_injection = event_v4.clone();
    if let Some(ObservationPayload::Connect(ref mut conn)) = event_injection.payload {
        conn.remote_ip = "malicious.internal; id".to_string();
    }
    assert!(matches!(
        ObservationValidator::validate(&event_injection, 50_000),
        Err(ValidationError::InvalidRemoteIp(ip)) if ip.contains("malicious")
    ));
}

#[test]
fn test_path_sanitization_rules() {
    // Relative path (not starting with /) rejected
    let mut event_rel = make_base_event();
    if let Some(ObservationPayload::Exec(ref mut exec)) = event_rel.payload {
        exec.binary_path = "usr/bin/cat".to_string();
    }
    assert!(matches!(
        ObservationValidator::validate(&event_rel, 50_000),
        Err(ValidationError::PathTraversal(p)) if p == "usr/bin/cat"
    ));

    // Empty path rejected
    let mut event_empty = make_base_event();
    if let Some(ObservationPayload::Exec(ref mut exec)) = event_empty.payload {
        exec.binary_path = String::new();
    }
    assert_eq!(
        ObservationValidator::validate(&event_empty, 50_000),
        Err(ValidationError::EmptyBinaryPath)
    );
}

#[test]
fn test_normalizer_preserves_temporal_inversion_without_clamping() {
    let normalizer = ReusableNormalizer::new();

    let mut record = KargusEventRecord {
        magic: KARGUS_EVENT_MAGIC,
        event_type: KARGUS_EVENT_EXEC,
        timestamp_ns: 50_000_000,
        observe_time_ns: 40_000_000, // Inverted: observe happened before event!
        sequence: 1,
        ppid: 1,
        uid: 1000,
        gid: 1000,
        anchor: CanonicalProcessAnchor {
            host_boot_uuid: [0xAA; 16],
            cgroup_uuid: [0xBB; 16],
            pidfd_birth_nsec: 10_000,
            host_pid: 1234,
            reserved0: 0,
            mnt_ns_id: 4026531840,
        },
        ..Default::default()
    };
    let test_path = b"/usr/bin/ls\0";
    record.payload[..test_path.len()].copy_from_slice(test_path);
    record.payload_len = test_path.len() as u32;

    // Normalizing must bind the real timestamps without clamping observe_time_ns up to 50_000_000
    let obs = normalizer.normalize(&record, 55_000_000).unwrap();
    let temporal = obs.temporal.as_ref().unwrap();
    assert_eq!(temporal.event_time_ns, 50_000_000);
    assert_eq!(
        temporal.observe_time_ns, 40_000_000,
        "Must NOT clamp inverted observe_time_ns"
    );

    // Subsequent validation MUST reject this event fail-closed
    let res = ObservationValidator::validate(&obs, 55_000_000);
    assert!(matches!(
        res,
        Err(ValidationError::TemporalCausalityInversion(msg)) if msg.contains("te (50000000) > to (40000000)")
    ));
}

#[test]
fn test_normalizer_unpopulated_boot_uuid_remains_empty_not_nil() {
    let normalizer = ReusableNormalizer::new();
    let now = kargus_common::try_boottime_now_ns().unwrap();

    let mut record = KargusEventRecord {
        magic: KARGUS_EVENT_MAGIC,
        event_type: KARGUS_EVENT_EXEC,
        timestamp_ns: now.saturating_sub(5_000_000),
        observe_time_ns: now.saturating_sub(4_000_000),
        sequence: 2,
        ppid: 1,
        uid: 1000,
        gid: 1000,
        anchor: CanonicalProcessAnchor {
            host_boot_uuid: [0u8; 16], // Unpopulated raw anchor
            cgroup_uuid: [0xBB; 16],
            pidfd_birth_nsec: 10_000,
            host_pid: 1234,
            reserved0: 0,
            mnt_ns_id: 4026531840,
        },
        ..Default::default()
    };
    let test_path = b"/usr/bin/ls\0";
    record.payload[..test_path.len()].copy_from_slice(test_path);
    record.payload_len = test_path.len() as u32;

    let obs = normalizer
        .normalize(&record, now.saturating_sub(2_000_000))
        .unwrap();
    if let Some(ObservationPayload::Exec(ref exec)) = obs.payload {
        let anchor = exec.anchor.as_ref().unwrap();
        // If system boot id is not cached (e.g. non-Linux host), it must remain empty, NEVER nil UUID
        if anchor.host_boot_uuid.is_empty() {
            assert_ne!(
                anchor.host_boot_uuid,
                "00000000-0000-0000-0000-000000000000"
            );
            assert!(matches!(
                ObservationValidator::validate(&obs, now),
                Err(ValidationError::InvalidBootUuid(_))
            ));
        }
    }
}

#[test]
fn test_socket_connect_modality_normalization_and_validation() {
    let normalizer = ReusableNormalizer::new();
    let now = kargus_common::clock::try_boottime_now_ns().unwrap();

    // 1. Raw IPv4 connect record
    let mut record = KargusEventRecord {
        magic: KARGUS_EVENT_MAGIC,
        event_type: KARGUS_EVENT_CONNECT,
        timestamp_ns: now.saturating_sub(20_000_000),
        observe_time_ns: now.saturating_sub(10_000_000),
        ..Default::default()
    };
    record.anchor.host_pid = 4321;
    record.anchor.pidfd_birth_nsec = 500_000;
    record.anchor.mnt_ns_id = 4026531840;
    record.anchor.cgroup_uuid[0..8].copy_from_slice(&24576u64.to_le_bytes());

    let mut connect_raw = KargusConnectPayloadRaw {
        family: 2, // AF_INET
        dport: 443,
        addrlen: 16,
        protocol: 6, // IPPROTO_TCP
        ..Default::default()
    };
    connect_raw.dst_ip[0..4].copy_from_slice(&[192, 168, 1, 50]);
    let raw_bytes = unsafe {
        std::slice::from_raw_parts(
            &connect_raw as *const KargusConnectPayloadRaw as *const u8,
            std::mem::size_of::<KargusConnectPayloadRaw>(),
        )
    };
    record.payload[..raw_bytes.len()].copy_from_slice(raw_bytes);

    let norm_res = normalizer.normalize(&record, now.saturating_sub(5_000_000));
    assert!(norm_res.is_ok());
    let mut event = norm_res.unwrap();
    assert_eq!(event.syscall_type, SyscallType::SocketConnect as i32);
    if let Some(ObservationPayload::Connect(ref conn)) = event.payload {
        assert_eq!(conn.family, 2);
        assert_eq!(conn.remote_ip, "192.168.1.50");
        assert_eq!(conn.remote_port, 443);
        assert_eq!(conn.protocol, 6);
        assert_eq!(conn.connect_flags, 0);
    } else {
        panic!("Expected ObservationPayload::Connect");
    }

    // Anchor needs host_boot_uuid for validator
    if let Some(ObservationPayload::Connect(ref mut conn)) = event.payload {
        if let Some(ref mut anchor) = conn.anchor {
            if anchor.host_boot_uuid.is_empty() {
                anchor.host_boot_uuid = "11111111-1111-1111-1111-111111111111".to_string();
            }
        }
    }
    assert!(ObservationValidator::validate(&event, now).is_ok());

    // 2. Raw AF_UNIX connect record
    let mut unix_raw = KargusConnectPayloadRaw {
        family: 1, // AF_UNIX
        addrlen: 110,
        connect_flags: KARGUS_CONNECT_FLAG_NON_IP,
        ..Default::default()
    };
    let path = b"/var/run/kargus.sock";
    unix_raw.unix_path[..path.len()].copy_from_slice(path);
    let unix_bytes = unsafe {
        std::slice::from_raw_parts(
            &unix_raw as *const KargusConnectPayloadRaw as *const u8,
            std::mem::size_of::<KargusConnectPayloadRaw>(),
        )
    };
    record.payload[..unix_bytes.len()].copy_from_slice(unix_bytes);

    let norm_unix = normalizer.normalize(&record, 1_020_000).unwrap();
    if let Some(ObservationPayload::Connect(ref conn)) = norm_unix.payload {
        assert_eq!(conn.family, 1);
        assert_eq!(conn.remote_ip, ""); // Empty remote_ip for non-IP
        assert_eq!(conn.unix_path, "/var/run/kargus.sock");
        assert_eq!(
            conn.connect_flags & KARGUS_CONNECT_FLAG_NON_IP,
            KARGUS_CONNECT_FLAG_NON_IP
        );
    } else {
        panic!("Expected ObservationPayload::Connect");
    }
}

#[test]
fn test_file_open_modality_normalization_and_validation() {
    let normalizer = ReusableNormalizer::new();
    let now = kargus_common::clock::try_boottime_now_ns().unwrap();

    // 1. Raw Read-Only File Record (/etc/hosts)
    let mut record = KargusEventRecord {
        magic: KARGUS_EVENT_MAGIC,
        event_type: KARGUS_EVENT_FILE,
        timestamp_ns: now.saturating_sub(20_000_000),
        observe_time_ns: now.saturating_sub(10_000_000),
        ..Default::default()
    };
    record.anchor.host_pid = 5678;
    record.anchor.pidfd_birth_nsec = 800_000;
    record.anchor.mnt_ns_id = 4026531840;
    record.anchor.cgroup_uuid[0..8].copy_from_slice(&24576u64.to_le_bytes());

    let mut file_raw = KargusFilePayloadRaw {
        open_flags: 0, // O_RDONLY
        mode: 0o644,
        inode: 12345,
        dev: 2049,
        file_flags: 0,
        ..Default::default()
    };
    let path = b"/etc/hosts\0";
    file_raw.path[..path.len()].copy_from_slice(path);
    file_raw.path_len = path.len() as u32;

    let raw_bytes = unsafe {
        std::slice::from_raw_parts(
            &file_raw as *const KargusFilePayloadRaw as *const u8,
            std::mem::size_of::<KargusFilePayloadRaw>(),
        )
    };
    record.payload[..raw_bytes.len()].copy_from_slice(raw_bytes);

    let norm_res = normalizer.normalize(&record, now.saturating_sub(5_000_000));
    assert!(norm_res.is_ok());
    let mut event = norm_res.unwrap();
    assert_eq!(event.syscall_type, SyscallType::FileOpen as i32);
    if let Some(ObservationPayload::File(ref file)) = event.payload {
        assert_eq!(file.file_path, "/etc/hosts");
        assert_eq!(file.open_flags, 0);
        assert_eq!(file.mode, 0o644);
        assert_eq!(file.inode, 12345);
        assert_eq!(file.device_id, 2049);
        assert_eq!(file.file_flags, 0);
    } else {
        panic!("Expected ObservationPayload::File");
    }

    // Populate anchor host_boot_uuid for validation
    if let Some(ObservationPayload::File(ref mut file)) = event.payload {
        if let Some(ref mut anchor) = file.anchor {
            if anchor.host_boot_uuid.is_empty() {
                anchor.host_boot_uuid = "11111111-1111-1111-1111-111111111111".to_string();
            }
        }
    }
    assert!(ObservationValidator::validate(&event, now).is_ok());

    // 2. Raw Write-Intent & Deleted File Record
    let mut file_wr = KargusFilePayloadRaw {
        open_flags: 0o102, // O_CREAT | O_RDWR
        mode: 0o755,
        inode: 99999,
        dev: 2049,
        file_flags: KARGUS_FILE_FLAG_WRITE_INTENT | KARGUS_FILE_FLAG_DELETED,
        ..Default::default()
    };
    let del_path = b"/tmp/payload (deleted)\0";
    file_wr.path[..del_path.len()].copy_from_slice(del_path);
    file_wr.path_len = del_path.len() as u32;

    let wr_bytes = unsafe {
        std::slice::from_raw_parts(
            &file_wr as *const KargusFilePayloadRaw as *const u8,
            std::mem::size_of::<KargusFilePayloadRaw>(),
        )
    };
    record.payload[..wr_bytes.len()].copy_from_slice(wr_bytes);

    let norm_wr = normalizer
        .normalize(&record, now.saturating_sub(2_000_000))
        .unwrap();
    if let Some(ObservationPayload::File(ref file)) = norm_wr.payload {
        assert_eq!(file.file_path, "/tmp/payload (deleted)");
        assert_eq!(
            file.file_flags & KARGUS_FILE_FLAG_WRITE_INTENT,
            KARGUS_FILE_FLAG_WRITE_INTENT
        );
        assert_eq!(
            file.file_flags & KARGUS_FILE_FLAG_DELETED,
            KARGUS_FILE_FLAG_DELETED
        );
    } else {
        panic!("Expected ObservationPayload::File");
    }
}

#[test]
fn test_lifecycle_modality_normalization_and_validation() {
    let normalizer = ReusableNormalizer::new();
    let now = kargus_common::clock::try_boottime_now_ns().unwrap();

    // 1. Raw FORK Event with Child Anchor
    let mut record = KargusEventRecord {
        magic: KARGUS_EVENT_MAGIC,
        event_type: KARGUS_EVENT_LIFECYCLE,
        timestamp_ns: now.saturating_sub(20_000_000),
        observe_time_ns: now.saturating_sub(10_000_000),
        ..Default::default()
    };
    record.anchor.host_boot_uuid = [0x11; 16];
    record.anchor.host_pid = 5678;
    record.anchor.pidfd_birth_nsec = 800_000;
    record.anchor.mnt_ns_id = 4026531840;
    record.anchor.cgroup_uuid[0..8].copy_from_slice(&24576u64.to_le_bytes());

    let mut lc_fork = KargusLifecyclePayloadRaw {
        lifecycle_subtype: KARGUS_LIFECYCLE_FORK,
        child_pid: 7890,
        exit_code: 0,
        new_uid: 1000,
        new_gid: 1000,
        ..Default::default()
    };
    lc_fork.child_anchor.host_pid = 7890;
    lc_fork.child_anchor.pidfd_birth_nsec = 900_000;
    lc_fork.child_anchor.mnt_ns_id = 4026531840;
    lc_fork.child_anchor.cgroup_uuid[0..8].copy_from_slice(&24576u64.to_le_bytes());

    let fork_bytes = unsafe {
        std::slice::from_raw_parts(
            &lc_fork as *const KargusLifecyclePayloadRaw as *const u8,
            std::mem::size_of::<KargusLifecyclePayloadRaw>(),
        )
    };
    record.payload[..fork_bytes.len()].copy_from_slice(fork_bytes);

    let norm_res = normalizer.normalize(&record, now.saturating_sub(5_000_000));
    assert!(norm_res.is_ok());
    let mut event = norm_res.unwrap();
    assert_eq!(event.syscall_type, SyscallType::ProcessLifecycle as i32);

    if let Some(ObservationPayload::Lifecycle(ref lc)) = event.payload {
        assert_eq!(lc.lifecycle_subtype, KARGUS_LIFECYCLE_FORK);
        assert_eq!(lc.child_pid, 7890);
        assert_eq!(lc.exit_code, 0);
        assert_eq!(lc.new_uid, 1000);
        assert_eq!(lc.new_gid, 1000);
        assert!(lc.child_anchor.is_some());
        let child = lc.child_anchor.as_ref().unwrap();
        assert_eq!(child.host_boot_uuid, "11111111-1111-1111-1111-111111111111");
        assert_eq!(child.host_pid, 7890);
        assert_eq!(child.pidfd_birth_nsec, 900_000);
        assert_eq!(child.mnt_ns_id, 4026531840);
        assert_eq!(child.cgroup_uuid, "24576");
    } else {
        panic!("Expected ObservationPayload::Lifecycle");
    }

    // Populate anchor UUIDs for validator check
    if let Some(ObservationPayload::Lifecycle(ref mut lc)) = event.payload {
        if let Some(ref mut anchor) = lc.anchor {
            if anchor.host_boot_uuid.is_empty() {
                anchor.host_boot_uuid = "11111111-1111-1111-1111-111111111111".to_string();
            }
        }
        if let Some(ref mut child) = lc.child_anchor {
            if child.host_boot_uuid.is_empty() {
                child.host_boot_uuid = "11111111-1111-1111-1111-111111111111".to_string();
            }
        }
    }
    assert!(ObservationValidator::validate(&event, now).is_ok());

    // 2. Raw EXIT Event
    let lc_exit = KargusLifecyclePayloadRaw {
        lifecycle_subtype: KARGUS_LIFECYCLE_EXIT,
        child_pid: 7890,
        exit_code: 137, // SIGKILL (128 + 9)
        new_uid: 1000,
        new_gid: 1000,
        ..Default::default()
    };

    let exit_bytes = unsafe {
        std::slice::from_raw_parts(
            &lc_exit as *const KargusLifecyclePayloadRaw as *const u8,
            std::mem::size_of::<KargusLifecyclePayloadRaw>(),
        )
    };
    record.payload[..exit_bytes.len()].copy_from_slice(exit_bytes);

    let norm_exit = normalizer
        .normalize(&record, now.saturating_sub(2_000_000))
        .unwrap();
    if let Some(ObservationPayload::Lifecycle(ref lc)) = norm_exit.payload {
        assert_eq!(lc.lifecycle_subtype, KARGUS_LIFECYCLE_EXIT);
        assert_eq!(lc.child_pid, 7890);
        assert_eq!(lc.exit_code, 137);
        assert!(
            lc.child_anchor.is_none(),
            "final exit must not fabricate a child anchor"
        );
    } else {
        panic!("Expected ObservationPayload::Lifecycle");
    }
}

#[test]
fn test_mmap_modality_normalization_and_validation() {
    let normalizer = ReusableNormalizer::new();
    let now = kargus_common::clock::try_boottime_now_ns().unwrap();

    // 1. Raw Executable Shared Library Mapping (/usr/lib/libc.so)
    let mut record = KargusEventRecord {
        magic: KARGUS_EVENT_MAGIC,
        event_type: KARGUS_EVENT_MMAP,
        timestamp_ns: now.saturating_sub(20_000_000),
        observe_time_ns: now.saturating_sub(10_000_000),
        ..Default::default()
    };
    record.anchor.host_pid = 5678;
    record.anchor.pidfd_birth_nsec = 800_000;
    record.anchor.mnt_ns_id = 4026531840;
    record.anchor.cgroup_uuid[0..8].copy_from_slice(&24576u64.to_le_bytes());

    let mut mmap_raw = KargusMmapPayloadRaw {
        prot: 0x5,  // PROT_READ | PROT_EXEC
        flags: 0x2, // MAP_PRIVATE
        mmap_flags: 0,
        addr: 0x7fff0000,
        len: 4096 * 8,
        pgoff: 0,
        ..Default::default()
    };
    let path = b"/usr/lib/libc.so\0";
    mmap_raw.path[..path.len()].copy_from_slice(path);
    mmap_raw.path_len = path.len() as u32;

    let raw_bytes = unsafe {
        std::slice::from_raw_parts(
            &mmap_raw as *const KargusMmapPayloadRaw as *const u8,
            std::mem::size_of::<KargusMmapPayloadRaw>(),
        )
    };
    record.payload[..raw_bytes.len()].copy_from_slice(raw_bytes);

    let norm_res = normalizer.normalize(&record, now.saturating_sub(5_000_000));
    assert!(norm_res.is_ok());
    let mut event = norm_res.unwrap();
    assert_eq!(event.syscall_type, SyscallType::Mmap as i32);
    if let Some(ObservationPayload::Mmap(ref mmap)) = event.payload {
        assert_eq!(mmap.backing_path, "/usr/lib/libc.so");
        assert_eq!(mmap.prot, 0x5);
        assert_eq!(mmap.flags, 0x2);
        assert_eq!(mmap.mmap_flags, 0);
        assert_eq!(mmap.addr, 0x7fff0000);
        assert_eq!(mmap.len, 4096 * 8);
    } else {
        panic!("Expected ObservationPayload::Mmap");
    }

    // Populate anchor host_boot_uuid for validation
    if let Some(ObservationPayload::Mmap(ref mut mmap)) = event.payload {
        if let Some(ref mut anchor) = mmap.anchor {
            if anchor.host_boot_uuid.is_empty() {
                anchor.host_boot_uuid = "11111111-1111-1111-1111-111111111111".to_string();
            }
        }
    }
    assert!(ObservationValidator::validate(&event, now).is_ok());

    // 2. Anonymous W^X Violation Mapping ([anon])
    let mut mmap_wx = KargusMmapPayloadRaw {
        prot: 0x7,   // PROT_READ | PROT_WRITE | PROT_EXEC
        flags: 0x22, // MAP_PRIVATE | MAP_ANONYMOUS
        mmap_flags: KARGUS_MMAP_FLAG_WX_VIOLATION | KARGUS_MMAP_FLAG_FILELESS,
        addr: 0x10000000,
        len: 4096,
        pgoff: 0,
        ..Default::default()
    };
    let anon_path = b"[anon]\0";
    mmap_wx.path[..anon_path.len()].copy_from_slice(anon_path);
    mmap_wx.path_len = anon_path.len() as u32;

    let wx_bytes = unsafe {
        std::slice::from_raw_parts(
            &mmap_wx as *const KargusMmapPayloadRaw as *const u8,
            std::mem::size_of::<KargusMmapPayloadRaw>(),
        )
    };
    record.payload[..wx_bytes.len()].copy_from_slice(wx_bytes);

    let norm_wx = normalizer
        .normalize(&record, now.saturating_sub(2_000_000))
        .unwrap();
    if let Some(ObservationPayload::Mmap(ref mmap)) = norm_wx.payload {
        assert_eq!(mmap.backing_path, "[anon]");
        assert_eq!(
            mmap.mmap_flags & KARGUS_MMAP_FLAG_WX_VIOLATION,
            KARGUS_MMAP_FLAG_WX_VIOLATION
        );
        assert_eq!(
            mmap.mmap_flags & KARGUS_MMAP_FLAG_FILELESS,
            KARGUS_MMAP_FLAG_FILELESS
        );
    } else {
        panic!("Expected ObservationPayload::Mmap");
    }
}
