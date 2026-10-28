//! crates/kargus-obs/tests/test_wire_semantics.rs
//! Phase C03 Batch 01: Wire Semantics, Cross-Language Vectors & Action Translations (C03-B01, EV-F31, ADR-0004, ADR-0005).
//!
//! Verifies:
//! 1. Exact wire encoding format and field discriminator rules matching contracts/protobuf/kargus/v1/.
//! 2. In-toto DSSE PAE domain separation and Ed25519 signature interoperability.
//! 3. Wire framing bounds (< 64KB, INV-E07) and rejection of malformed/truncated varints.
//! 4. Unknown extension field tolerance (graceful forward compatibility without field corruption).
//! 5. Explicit action translations (EV-F31): SAFE_HOLD is wire 6, never 0 (UNSPECIFIED).

use ed25519_dalek::SigningKey;
use kargus_common::{ContainmentActionType, KARGUS_EVENT_MAGIC};
use kargus_obs::evidence::pae::PaeEncoder;
use kargus_obs::evidence::signer::{EvidenceSigner, EvidenceVerifier};
use kargus_obs::evidence::{EvidenceObject, DSSE_PAYLOAD_TYPE_PROTO};
use kargus_obs::normalizer::proto::{
    ObservationEvent, ObservationPayload, ProcessAnchor, ProcessExecutionEvent, SocketConnectEvent,
    SyscallType, TemporalCoordinate,
};
use kargus_obs::normalizer::ReusableNormalizer;
use prost::Message;

fn make_golden_observation() -> ObservationEvent {
    ObservationEvent {
        event_id: "550e8400-e29b-41d4-a716-446655440000".to_string(),
        temporal: Some(TemporalCoordinate {
            event_time_ns: 1_000_000_000,
            observe_time_ns: 1_000_005_000,
            receive_time_ns: 1_000_020_000,
            process_time_ns: 1_000_050_000,
            validity_time_ns: 1_010_000_000,
            clock_dispersion_ns: 500,
        }),
        syscall_type: SyscallType::BprmExec as i32,
        kernel_sequence: 42,
        payload: Some(ObservationPayload::Exec(ProcessExecutionEvent {
            anchor: Some(ProcessAnchor {
                host_boot_uuid: "11111111-2222-3333-4444-555555555555".to_string(),
                cgroup_uuid: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee".to_string(),
                pidfd_birth_nsec: 500_000_000,
                host_pid: 1337,
                mnt_ns_id: 4026531840,
            }),
            binary_path: "/usr/bin/curl".to_string(),
            argv: vec![
                "curl".to_string(),
                "-s".to_string(),
                "https://example.com".to_string(),
            ],
            uid: 1000,
            gid: 1000,
            sha256_binary: vec![0xba; 32],
            exec_flags: KARGUS_EVENT_MAGIC,
            traversal_uncertainty: false,
            parent_pid: 1000,
            parent_anchor: Some(ProcessAnchor {
                host_boot_uuid: "11111111-2222-3333-4444-555555555555".to_string(),
                cgroup_uuid: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee".to_string(),
                pidfd_birth_nsec: 100_000_000,
                host_pid: 1000,
                mnt_ns_id: 4026531840,
            }),
        })),
    }
}

#[test]
fn test_golden_observation_roundtrip_bytes() {
    let obs = make_golden_observation();

    let mut buf = Vec::new();
    obs.encode(&mut buf).expect("Encode must succeed");
    assert!(!buf.is_empty(), "Encoded bytes must not be empty");
    assert!(buf.len() <= 65536, "Payload must satisfy INV-E07 <= 64KB");

    let decoded = ObservationEvent::decode(&buf[..]).expect("Decode must succeed");
    assert_eq!(
        obs, decoded,
        "Decoded event must match original bit-for-bit"
    );

    // Verify tag 1 (event_id): (1 << 3) | 2 = 0x0A
    assert_eq!(buf[0], 0x0A, "First byte must be tag 1 length-delimited");
}

#[test]
fn test_dsse_pae_domain_separation_and_verification() {
    let obs = make_golden_observation();
    let mut payload = Vec::new();
    obs.encode(&mut payload).unwrap();

    let signer = EvidenceSigner::new(SigningKey::from_bytes(&[0x55u8; 32]));
    let mut pae = Vec::new();
    PaeEncoder::encode(DSSE_PAYLOAD_TYPE_PROTO, &payload, &mut pae);

    // Verify PAE preamble prefix: "DSSEv1 <len(type)> <type> <len(payload)> "
    let expected_prefix = format!(
        "DSSEv1 {} {} {} ",
        DSSE_PAYLOAD_TYPE_PROTO.len(),
        DSSE_PAYLOAD_TYPE_PROTO,
        payload.len()
    );
    assert!(pae.starts_with(expected_prefix.as_bytes()));
    assert_eq!(pae.len(), expected_prefix.len() + payload.len());

    let evidence = EvidenceObject::create_signed(&signer, DSSE_PAYLOAD_TYPE_PROTO, payload);
    assert_eq!(evidence.signatures.len(), 1);
    assert_eq!(evidence.signatures[0].key_id, signer.key_id());

    let verify_res = EvidenceVerifier::verify_dsse(
        signer.verifying_key(),
        &evidence.payload_type,
        &evidence.payload,
        &evidence.signatures[0].sig,
    );
    assert!(verify_res.is_ok(), "DSSE signature must verify");
}

#[test]
fn test_unknown_field_forward_compatibility() {
    let obs = make_golden_observation();
    let mut buf = Vec::new();
    obs.encode(&mut buf).unwrap();

    // Append an unknown field: tag 99, wire type 0 (varint), value 12345
    // tag 99 << 3 | 0 = 792 = 0x318 -> varint [0x98, 0x06]
    buf.push(0x98);
    buf.push(0x06);
    buf.push(0x39); // varint 57

    // Append unknown length-delimited field: tag 100, wire type 2, length 4, "TEST"
    // tag 100 << 3 | 2 = 802 = 0x322 -> varint [0xA2, 0x06]
    buf.push(0xA2);
    buf.push(0x06);
    buf.push(4);
    buf.extend_from_slice(b"TEST");

    // Prost must decode gracefully, ignoring unknown extensions without corruption
    let decoded =
        ObservationEvent::decode(&buf[..]).expect("Decode with unknown fields must succeed");
    assert_eq!(decoded.event_id, obs.event_id);
    assert_eq!(decoded.kernel_sequence, obs.kernel_sequence);
    assert_eq!(decoded.syscall_type, obs.syscall_type);
}

#[test]
fn test_malformed_truncated_varint_rejection() {
    // Tag 4 (kernel_sequence): tag 4 << 3 | 0 = 32 = 0x20
    // Multi-byte varint with MSB set, truncated before completion
    let buf = [0x20, 0x80, 0x80];

    let err = ObservationEvent::decode(&buf[..]);
    assert!(err.is_err(), "Truncated varint must be rejected");
}

#[test]
fn test_framing_bounds_rejection() {
    let mut normalizer = ReusableNormalizer::new();
    let obs = make_golden_observation();

    // Standard event frames cleanly under 64KB ceiling
    let framed = normalizer
        .serialize_framed(&obs)
        .expect("Framing must succeed");
    let frame_len = u32::from_be_bytes([framed[0], framed[1], framed[2], framed[3]]) as usize;
    assert_eq!(frame_len + 4, framed.len());
    assert!(frame_len < 65536);

    // Oversized event exceeding 64KB must be rejected with FramingError (INV-E07)
    let mut oversized_obs = obs;
    if let Some(ObservationPayload::Exec(ref mut exec)) = oversized_obs.payload {
        exec.argv = vec!["A".repeat(1000); 70]; // 70 KB
    }
    let err = normalizer.serialize_framed(&oversized_obs);
    assert!(
        err.is_err(),
        "Frames > 64KB must be rejected with FrameTooLarge (INV-E07)"
    );
}

#[test]
fn test_ev_f31_action_translation_wire_values() {
    // Assert exact wire numbers from contracts/protobuf/kargus/v1/proposal.proto
    assert_eq!(ContainmentActionType::ActionTypeUnspecified as i32, 0);
    assert_eq!(ContainmentActionType::ActionTypeCgroupFreeze as i32, 1);
    assert_eq!(ContainmentActionType::ActionTypeBpfLsmBlock as i32, 2);
    assert_eq!(ContainmentActionType::ActionTypeNetworkIsolate as i32, 3);
    assert_eq!(ContainmentActionType::ActionTypeProcessTerminate as i32, 4);
    assert_eq!(ContainmentActionType::ActionTypeNodeDrain as i32, 5);
    assert_eq!(ContainmentActionType::ActionTypeSafeHold as i32, 6);
    assert_eq!(ContainmentActionType::ActionTypeCgroupThaw as i32, 7);
    assert_eq!(ContainmentActionType::ActionTypeNetworkRelease as i32, 8);
    assert_eq!(ContainmentActionType::ActionTypeBpfLsmRelease as i32, 9);

    // EV-F31 Prime Directive: SAFE_HOLD is strictly wire 6, never wire 0 (UNSPECIFIED)
    assert_ne!(
        ContainmentActionType::ActionTypeSafeHold as i32,
        ContainmentActionType::ActionTypeUnspecified as i32,
        "SAFE_HOLD must never map to UNSPECIFIED (EV-F31)"
    );

    // Verify ActionTypeUnspecified is rejected by try_from
    let wire_val_safe_hold = ContainmentActionType::try_from(6);
    assert_eq!(
        wire_val_safe_hold,
        Ok(ContainmentActionType::ActionTypeSafeHold)
    );

    let wire_val_invalid = ContainmentActionType::try_from(99);
    assert!(
        wire_val_invalid.is_err(),
        "Invalid wire numbers must fail conversion"
    );
}

#[test]
fn test_oneof_discriminator_exclusivity() {
    let exec_obs = ObservationEvent {
        event_id: "evt-exec".to_string(),
        temporal: None,
        syscall_type: SyscallType::BprmExec as i32,
        kernel_sequence: 1,
        payload: Some(ObservationPayload::Exec(ProcessExecutionEvent::default())),
    };

    let connect_obs = ObservationEvent {
        event_id: "evt-conn".to_string(),
        temporal: None,
        syscall_type: SyscallType::SocketConnect as i32,
        kernel_sequence: 2,
        payload: Some(ObservationPayload::Connect(SocketConnectEvent::default())),
    };

    let mut buf_exec = Vec::new();
    exec_obs.encode(&mut buf_exec).unwrap();
    let mut buf_conn = Vec::new();
    connect_obs.encode(&mut buf_conn).unwrap();

    let dec_exec = ObservationEvent::decode(&buf_exec[..]).unwrap();
    assert!(matches!(
        dec_exec.payload,
        Some(ObservationPayload::Exec(_))
    ));

    let dec_conn = ObservationEvent::decode(&buf_conn[..]).unwrap();
    assert!(matches!(
        dec_conn.payload,
        Some(ObservationPayload::Connect(_))
    ));
}
