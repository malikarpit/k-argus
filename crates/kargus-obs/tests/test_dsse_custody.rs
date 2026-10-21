//! crates/kargus-obs/tests/test_dsse_custody.rs
//! Phase ENG-04 / Gate C03: DSSE Custody, Key Rotation, Freshness, and Boundary Delivery.
//! Validates:
//! - Exact received bytes verification (no re-serialization)
//! - Signer enrollment, key rotation overlap grace periods, revoked/expired/unenrolled key rejection
//! - Crash-persistent epoch and monotonic sequence verification
//! - Framing bounds, length ceilings, and partial frame rejection
//! - Signed false evidence treated strictly as an unadmitted assertion (Evidence != Authority)
//! - End-to-end boundary delivery over Unix Domain Socket stream

use kargus_obs::evidence::{
    DecoderError, EnrolledSignerRegistry, EvidenceObject, EvidenceSigner, FrameDecoder, KeyStatus,
    ShardedReplayCache, DSSE_PAYLOAD_TYPE_PROTO,
};
use kargus_obs::normalizer::proto::*;
use prost::Message;
use std::io::Cursor;
use std::os::unix::net::UnixStream;

fn make_valid_exec_event(seq: u64, pid: u32, path: &str) -> ObservationEvent {
    let t_entry = 1_000_000_000u64;
    let t_obs = 1_000_005_000u64;
    let t_recv = 1_000_020_000u64;
    let t_proc = 1_000_050_000u64;
    let t_valid = 1_005_000_000u64; // 5s TTL

    ObservationEvent {
        event_id: format!("ev-custody-{}", seq),
        temporal: Some(TemporalCoordinate {
            event_time_ns: t_entry,
            observe_time_ns: t_obs,
            receive_time_ns: t_recv,
            process_time_ns: t_proc,
            validity_time_ns: t_valid,
            clock_dispersion_ns: 1_000,
        }),
        syscall_type: SyscallType::BprmExec as i32,
        kernel_sequence: seq,
        payload: Some(ObservationPayload::Exec(ProcessExecutionEvent {
            anchor: Some(ProcessAnchor {
                host_boot_uuid: "11111111-2222-3333-4444-555555555555".to_string(),
                cgroup_uuid: "12345".to_string(),
                pidfd_birth_nsec: 999_999,
                host_pid: pid,
                mnt_ns_id: 4_026_531_840,
            }),
            binary_path: path.to_string(),
            argv: vec![path.to_string()],
            uid: 1000,
            gid: 1000,
            sha256_binary: vec![0xAB; 32],
            exec_flags: 0,
            traversal_uncertainty: false,
            parent_pid: 1,
            parent_anchor: None,
        })),
    }
}

#[test]
fn test_exact_received_bytes_verification() {
    let key_bytes = [0x11u8; 32];
    let signer = EvidenceSigner::from_bytes(&key_bytes);
    let mut registry = EnrolledSignerRegistry::new();
    let key_id = registry.enroll(*signer.verifying_key(), KeyStatus::Active);
    assert_eq!(key_id, signer.key_id());

    let payload = b"{\"syscall\": \"execve\", \"comm\": \"id\"}".to_vec();
    let envelope = EvidenceObject::create_signed(&signer, DSSE_PAYLOAD_TYPE_PROTO, payload.clone());

    // Exact verification succeeds
    let assertion = envelope
        .verify_against_registry(&registry, DSSE_PAYLOAD_TYPE_PROTO, 1_000_000_000)
        .expect("signature must verify against enrolled active key");
    assert_eq!(assertion.verified_signer_key_id, key_id);
    assert_eq!(assertion.envelope.payload, payload);

    // Tampering with payload bytes invalidates signature
    let mut tampered_envelope = envelope.clone();
    tampered_envelope.payload[0] ^= 0xFF;
    let res = tampered_envelope.verify_against_registry(
        &registry,
        DSSE_PAYLOAD_TYPE_PROTO,
        1_000_000_000,
    );
    assert!(res.is_err(), "Tampered payload must fail verification");

    // Type substitution attack is rejected
    let res_type = envelope.verify_against_registry(
        &registry,
        "application/vnd.kargus.capability.v1+json",
        1_000_000_000,
    );
    assert!(
        res_type.is_err(),
        "Payload type confusion must be rejected"
    );
}

#[test]
fn test_key_rotation_overlap_lifecycle() {
    let mut registry = EnrolledSignerRegistry::new();

    let old_key_bytes = [0x22u8; 32];
    let old_signer = EvidenceSigner::from_bytes(&old_key_bytes);
    let old_key_id = registry.enroll(
        *old_signer.verifying_key(),
        KeyStatus::Retiring {
            grace_until_ns: 2_000_000_000,
        },
    );

    let new_key_bytes = [0x33u8; 32];
    let new_signer = EvidenceSigner::from_bytes(&new_key_bytes);
    let new_key_id = registry.enroll(*new_signer.verifying_key(), KeyStatus::Active);

    let unenrolled_signer = EvidenceSigner::from_bytes(&[0x99u8; 32]);

    let payload = b"test payload for rotation".to_vec();
    let env_old =
        EvidenceObject::create_signed(&old_signer, DSSE_PAYLOAD_TYPE_PROTO, payload.clone());
    let env_new =
        EvidenceObject::create_signed(&new_signer, DSSE_PAYLOAD_TYPE_PROTO, payload.clone());
    let env_unenrolled =
        EvidenceObject::create_signed(&unenrolled_signer, DSSE_PAYLOAD_TYPE_PROTO, payload);

    // 1. Before grace period expiry (T = 1.5s): Both old (retiring) and new (active) succeed
    let t_during_grace = 1_500_000_000;
    assert!(env_old
        .verify_against_registry(&registry, DSSE_PAYLOAD_TYPE_PROTO, t_during_grace)
        .is_ok());
    assert!(env_new
        .verify_against_registry(&registry, DSSE_PAYLOAD_TYPE_PROTO, t_during_grace)
        .is_ok());

    // 2. Unenrolled key is rejected immediately
    let res_unenrolled = env_unenrolled.verify_against_registry(
        &registry,
        DSSE_PAYLOAD_TYPE_PROTO,
        t_during_grace,
    );
    assert!(
        matches!(
            res_unenrolled,
            Err(kargus_obs::evidence::DsseError::UnenrolledSigner(_))
        ),
        "Unenrolled signer must be rejected"
    );

    // 3. After grace period expiry (T = 2.5s): Old key is rejected as expired, new key remains valid
    let t_after_grace = 2_500_000_000;
    let res_expired =
        env_old.verify_against_registry(&registry, DSSE_PAYLOAD_TYPE_PROTO, t_after_grace);
    assert!(
        matches!(
            res_expired,
            Err(kargus_obs::evidence::DsseError::ExpiredKey { .. })
        ),
        "Retiring key past grace period must be rejected as expired"
    );
    assert!(
        env_new
            .verify_against_registry(&registry, DSSE_PAYLOAD_TYPE_PROTO, t_after_grace)
            .is_ok(),
        "Active key remains valid"
    );

    // 4. Compromised key revocation: immediately rejected regardless of time
    registry
        .update_status(
            &new_key_id,
            KeyStatus::Revoked {
                revoked_at_ns: 2_600_000_000,
                reason: "Suspected key leak in Zone 1 observer".to_string(),
            },
        )
        .expect("update status");

    let res_revoked = env_new.verify_against_registry(
        &registry,
        DSSE_PAYLOAD_TYPE_PROTO,
        2_700_000_000,
    );
    assert!(
        matches!(
            res_revoked,
            Err(kargus_obs::evidence::DsseError::RevokedKey { .. })
        ),
        "Revoked key must be rejected fail-closed"
    );

    // Updating status for non-existent key fails
    assert!(registry
        .update_status("nonexistent_key_id", KeyStatus::Active)
        .is_err());
    assert_eq!(registry.len(), 2);
    assert!(registry.get(&old_key_id).is_some());
}

#[test]
fn test_crash_persistent_epoch_monotonicity() {
    let tmp_dir = std::env::temp_dir();
    let store_path = tmp_dir.join(format!(
        "kargus_epoch_test_{}_{}.log",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));

    // Ensure clean state
    let _ = std::fs::remove_file(&store_path);

    // Broker 1 startup with persistent backing
    {
        let cache = ShardedReplayCache::with_persistent_path(&store_path)
            .expect("init persistent replay cache");
        assert!(cache.check_sequence("sensor-alpha", 1, 100).is_ok());
        assert!(cache.check_sequence("sensor-alpha", 1, 101).is_ok());
        assert!(cache.check_sequence("sensor-alpha", 1, 150).is_ok());
        // Duplicate sequence in same epoch rejected
        assert!(cache.check_sequence("sensor-alpha", 1, 150).is_err());
        assert!(cache.check_sequence("sensor-alpha", 1, 120).is_err());
    } // Broker 1 drops / crashes

    // Broker 2 restarts from the exact same persistent file
    {
        let cache2 = ShardedReplayCache::with_persistent_path(&store_path)
            .expect("restart persistent replay cache");

        // Stale sequence in old epoch must STILL be rejected after reboot!
        assert!(
            cache2.check_sequence("sensor-alpha", 1, 140).is_err(),
            "Replayed old sequence after crash must be rejected"
        );
        assert!(
            cache2.check_sequence("sensor-alpha", 1, 150).is_err(),
            "Last processed sequence after crash must be rejected"
        );

        // Advancing in the same epoch works
        assert!(cache2.check_sequence("sensor-alpha", 1, 151).is_ok());

        // Node reboot into epoch 2 resets sequence cleanly
        assert!(cache2.check_sequence("sensor-alpha", 2, 0).is_ok());
        assert!(cache2.check_sequence("sensor-alpha", 2, 1).is_ok());

        // Stale epoch 1 injected later is rejected
        assert!(
            cache2.check_sequence("sensor-alpha", 1, 999).is_err(),
            "Stale epoch after advance must be rejected"
        );
    }

    let _ = std::fs::remove_file(&store_path);
}

#[test]
fn test_framing_bounds_and_partial_stream() {
    let decoder = FrameDecoder::new(65536);

    // 1. Empty frame (0 bytes length)
    let empty_frame = 0u32.to_be_bytes();
    let mut cursor = Cursor::new(empty_frame);
    assert!(matches!(
        decoder.read_frame(&mut cursor),
        Err(DecoderError::EmptyFrame)
    ));

    // 2. Oversized frame (> 64KB)
    let mut oversized = Vec::new();
    oversized.extend_from_slice(&(70_000u32).to_be_bytes());
    let mut cursor = Cursor::new(oversized);
    assert!(matches!(
        decoder.read_frame(&mut cursor),
        Err(DecoderError::FrameTooLarge(70_000, 65536))
    ));

    // 3. Partial frame (header promises 100 bytes, stream provides 20 bytes then EOF)
    let mut partial = Vec::new();
    partial.extend_from_slice(&(100u32).to_be_bytes());
    partial.extend_from_slice(&[0xAA; 20]);
    let mut cursor = Cursor::new(partial);
    assert!(matches!(
        decoder.read_frame(&mut cursor),
        Err(DecoderError::UnexpectedEof)
    ));
}

#[test]
fn test_signed_false_evidence_treated_as_assertion_not_truth() {
    let signer = EvidenceSigner::from_bytes(&[0x44u8; 32]);
    let mut registry = EnrolledSignerRegistry::new();
    registry.enroll(*signer.verifying_key(), KeyStatus::Active);

    // Construct a signed event that claims impossible/false facts: host_pid = 0 (illegal in Linux)
    let mut invalid_event = make_valid_exec_event(1, 1234, "/bin/bash");
    if let Some(ObservationPayload::Exec(ref mut exec)) = invalid_event.payload {
        if let Some(ref mut anchor) = exec.anchor {
            anchor.host_pid = 0; // Invariant violation: PID 0 cannot be observed running /bin/bash
        }
    }

    let mut encoded = Vec::new();
    invalid_event
        .encode(&mut encoded)
        .expect("encode protobuf");

    // Producer signs this assertion
    let envelope = EvidenceObject::create_signed(&signer, DSSE_PAYLOAD_TYPE_PROTO, encoded);

    // 1. Cryptographic layer: verification against enrolled registry SUCCEEDS.
    // The signature is genuine; the envelope came from the enrolled signer.
    let assertion = envelope
        .verify_against_registry(&registry, DSSE_PAYLOAD_TYPE_PROTO, 1_000_010_000)
        .expect("Cryptographic signature over assertion is valid");

    // 2. Semantic admission layer: admitting the assertion into authoritative state FAILS fail-closed!
    // Demonstrates: Evidence != Authority. The signed assertion is rejected by invariant validation.
    let admission_res = assertion.admit_observation(1_000_020_000);
    assert!(
        matches!(
            admission_res,
            Err(kargus_obs::evidence::AdmitError::Validation(
                kargus_obs::validator::ValidationError::ZeroHostPid
            ))
        ),
        "Signed false evidence must be rejected before admission into Zone 2"
    );
}

#[test]
fn test_end_to_end_real_exec_observation_delivery() {
    let signer = EvidenceSigner::from_bytes(&[0x55u8; 32]);
    let mut registry = EnrolledSignerRegistry::new();
    let key_id = registry.enroll(*signer.verifying_key(), KeyStatus::Active);

    let (mut tx_stream, mut rx_stream) =
        UnixStream::pair().expect("create socket pair for transport");

    // Producer side: Create real exec event, encode, wrap in DSSE, frame, and stream
    let event = make_valid_exec_event(42, 5432, "/usr/bin/python3");
    let mut proto_bytes = Vec::new();
    event.encode(&mut proto_bytes).expect("encode proto");

    let envelope = EvidenceObject::create_signed(&signer, DSSE_PAYLOAD_TYPE_PROTO, proto_bytes);
    let mut framed_wire = Vec::new();
    envelope
        .serialize_framed(&mut framed_wire)
        .expect("serialize framed");

    use std::io::Write;
    tx_stream
        .write_all(&framed_wire)
        .expect("write framed wire to UDS");
    drop(tx_stream); // Close write end

    // Consumer / Assessor side: Read frame, decode DSSE envelope, verify against registry, admit observation
    let decoder = FrameDecoder::default();
    let received_envelope = decoder
        .read_evidence_object(&mut rx_stream)
        .expect("read evidence object from stream");

    let assertion = received_envelope
        .verify_against_registry(&registry, DSSE_PAYLOAD_TYPE_PROTO, 1_000_010_000)
        .expect("verify signature over received wire bytes");
    assert_eq!(assertion.verified_signer_key_id, key_id);

    let admitted = assertion
        .admit_observation(1_000_020_000)
        .expect("admit valid observation event");

    assert_eq!(admitted.kernel_sequence, 42);
    if let Some(ObservationPayload::Exec(ref exec)) = admitted.payload {
        assert_eq!(exec.anchor.as_ref().unwrap().host_pid, 5432);
        assert_eq!(exec.binary_path, "/usr/bin/python3");
    } else {
        panic!("Expected Exec payload");
    }

    // Also verify anti-replay ingestion
    let replay_cache = ShardedReplayCache::new();
    let digest: [u8; 32] = blake3::hash(&received_envelope.payload).into();
    assert!(
        replay_cache.check_and_insert(&digest),
        "First insertion into replay cache succeeds"
    );
    assert!(
        !replay_cache.check_and_insert(&digest),
        "Replayed event is detected and dropped"
    );
}
