use kargus_obs::evidence::EvidenceSigner;
use kargus_obs::normalizer::proto::{
    ObservationEvent, ObservationPayload, ProcessAnchor, ProcessExecutionEvent, SyscallType,
    TemporalCoordinate,
};
use kargus_obs::origin_timing::sign_encoded;
use kargus_protocol::{
    freshness::OriginTimingBinding,
    observation_v2::{ObservationEncoding, PAYLOAD_TYPE},
};
use prost::Message;

#[test]
fn signs_normalized_decimal_cgroup_and_incomplete_exec_parent_hint() {
    let boot = "01010101-0101-0101-0101-010101010101".to_string();
    let event = ObservationEvent {
        event_id: "normalized-exec-context".to_string(),
        temporal: Some(TemporalCoordinate {
            event_time_ns: 1,
            observe_time_ns: 2,
            receive_time_ns: 3,
            process_time_ns: 4,
            validity_time_ns: 9,
            clock_dispersion_ns: 0,
        }),
        syscall_type: SyscallType::BprmExec as i32,
        kernel_sequence: 1,
        payload: Some(ObservationPayload::Exec(ProcessExecutionEvent {
            anchor: Some(ProcessAnchor {
                host_boot_uuid: boot.clone(),
                cgroup_uuid: "42".to_string(),
                pidfd_birth_nsec: 50,
                host_pid: 42,
                mnt_ns_id: 9,
            }),
            binary_path: "/usr/bin/example".to_string(),
            parent_pid: 41,
            parent_anchor: Some(ProcessAnchor {
                host_boot_uuid: boot,
                cgroup_uuid: String::new(),
                pidfd_birth_nsec: 0,
                host_pid: 41,
                mnt_ns_id: 0,
            }),
            ..Default::default()
        })),
    };
    let observation = event.encode_to_vec();
    let timing = OriginTimingBinding {
        origin_boot_id: [1; 16],
        origin_clock_domain: 1,
        sample_origin_ns: 7,
        sample_utc_ns: 18,
        clock_uncertainty_ns: 0,
        sample_span_ns: 0,
        valid_until_utc_ns: 20,
        clock_quality: 1,
    };
    let signer = EvidenceSigner::from_bytes(&[0x42; 32]);
    let mut encoded = Vec::new();
    let signed = sign_encoded(
        &signer,
        ObservationEncoding::V1Proto,
        &observation,
        &timing,
        &mut encoded,
    )
    .expect("the real O1 protobuf shape must pass the shared origin-context gate");

    assert_eq!(signed.payload_type, PAYLOAD_TYPE);
    assert_eq!(signed.payload, encoded);
    signed.verify_signature(signer.verifying_key()).unwrap();
}
