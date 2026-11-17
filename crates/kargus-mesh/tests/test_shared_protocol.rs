//! D09/M2: origin signing and receiving share one transport-free wire contract.
use kargus_common::{ClockAssessment, ClockSyncState};
use kargus_protocol::freshness::{FreshnessLease, OriginClockDomain, ReceiverSample};

#[test]
fn shared_sampler_keeps_the_actual_platform_boundary() {
    let sampler: kargus_protocol::clock_sample::SystemClockSampler =
        kargus_mesh::clock_sample::SystemClockSampler::new().unwrap();
    #[cfg(not(target_os = "linux"))]
    assert!(matches!(
        sampler.capture(),
        Err(kargus_protocol::clock_sample::ClockSampleError::Unsupported)
    ));
    #[cfg(target_os = "linux")]
    assert!(!matches!(
        sampler.capture(),
        Err(kargus_protocol::clock_sample::ClockSampleError::Unsupported)
    ));
}

#[test]
fn source_and_mesh_share_exact_wire_bytes_and_conservative_lease_types() {
    let timing = kargus_mesh::freshness::OriginTimingBinding {
        origin_boot_id: [1; 16],
        origin_clock_domain: OriginClockDomain::Boottime as u32,
        sample_origin_ns: 1_000,
        sample_utc_ns: 10_000,
        clock_uncertainty_ns: 0,
        sample_span_ns: 0,
        valid_until_utc_ns: 11_000,
        clock_quality: 1,
    };
    let mut bytes = Vec::new();
    // Outer encoding deliberately preserves bytes without granting admission.
    kargus_protocol::observation_v2::encode(
        kargus_protocol::observation_v2::ObservationEncoding::V1Proto,
        b"not-an-admitted-observation",
        &timing,
        &mut bytes,
    )
    .unwrap();
    let decoded =
        kargus_mesh::observation_v2::decode(kargus_protocol::observation_v2::PAYLOAD_TYPE, &bytes)
            .unwrap();
    assert_eq!(decoded.observation, b"not-an-admitted-observation");
    assert!(decoded.validate_observation().is_err());
    assert_eq!(kargus_protocol::MAX_FRAME_SIZE, kargus_mesh::MAX_FRAME_SIZE);

    let receiver = ReceiverSample::from_assessment(
        [2; 16],
        &ClockAssessment {
            wall_unix_ns: 10_000,
            monotonic_ns: 5_000,
            boottime_ns: 5_000,
            uncertainty_ns: 0,
            sync_state: ClockSyncState::Synchronized,
        },
        0,
    )
    .unwrap();
    let lease = FreshnessLease::admit_in_domain(
        &decoded.timing,
        [1; 16],
        OriginClockDomain::Boottime,
        2_000,
        &receiver,
        [3; 32],
    )
    .unwrap();
    assert_eq!(lease.deadline_boottime_ns(), 6_000);
    // A mesh caller can resume the exact same selected checkpoint type.
    let resumed =
        kargus_mesh::freshness::FreshnessLease::resume(lease.into_checkpoint(), &receiver, [3; 32])
            .unwrap();
    assert_eq!(resumed.deadline_boottime_ns(), 6_000);
}
