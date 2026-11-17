//! Original observer DSSE signature binds both unchanged O1 bytes and timing.
use kargus_obs::{origin_timing::sign_encoded, EvidenceSigner};
use kargus_protocol::{
    freshness::OriginTimingBinding,
    observation_v2::{decode, ObservationEncoding, PAYLOAD_TYPE},
};
fn timing() -> OriginTimingBinding {
    OriginTimingBinding {
        origin_boot_id: [1; 16],
        origin_clock_domain: 2,
        sample_origin_ns: 7,
        sample_utc_ns: 18,
        clock_uncertainty_ns: 0,
        sample_span_ns: 0,
        valid_until_utc_ns: 20,
        clock_quality: 1,
    }
}
#[test]
fn one_original_signature_binds_exact_inner_bytes_and_timing() {
    let signer = EvidenceSigner::from_bytes(&[0x53; 32]);
    // Literal normalized exec with temporal 1/2/3/4/9 and immutable anchor.
    let anchor = [
        b"\x0a\x24".as_slice(),
        b"01010101-0101-0101-0101-010101010101",
        b"\x12\x02",
        b"42",
        b"\x18\x01\x20\x2a\x28\x09",
    ]
    .concat();
    let mut exec = vec![];
    prost::encoding::bytes::encode(1, &anchor, &mut exec);
    prost::encoding::string::encode(2, &"/usr/bin/sleep".to_string(), &mut exec);
    let mut observation =
        b"\x0a\x01x\x12\x0a\x08\x01\x10\x02\x18\x03\x20\x04\x28\x09\x18\x01\x20\x01".to_vec();
    prost::encoding::bytes::encode(5, &exec, &mut observation);
    let mut local = vec![];
    prost::encoding::bytes::encode(1, &observation, &mut local);
    local.extend_from_slice(b"\x10\x01\x18\x01\x20\x01\x28\x01");
    let mut buffer = Vec::with_capacity(65536);
    for encoding in [
        ObservationEncoding::V1Proto,
        ObservationEncoding::LocalV2Proto,
    ] {
        let inner = if encoding == ObservationEncoding::V1Proto {
            observation.as_slice()
        } else {
            local.as_slice()
        };
        let signed = sign_encoded(&signer, encoding, inner, &timing(), &mut buffer).unwrap();
        assert_eq!(signed.signatures.len(), 1);
        assert_eq!(signed.signatures[0].key_id, signer.key_id());
        signed
            .verify_signature_with_type(signer.verifying_key(), PAYLOAD_TYPE)
            .unwrap();
        let parsed = decode(&signed.payload_type, &signed.payload).unwrap();
        assert_eq!(parsed.observation, inner);
        parsed.validate_observation().unwrap();
        assert_eq!(parsed.encoding, encoding);
        assert_eq!(parsed.timing, timing());
        let mut altered = signed.clone();
        *altered.payload.last_mut().unwrap() ^= 1;
        assert!(altered.verify_signature(signer.verifying_key()).is_err());
        altered = signed.clone();
        altered.payload_type.push('x');
        assert!(altered.verify_signature(signer.verifying_key()).is_err());
    }
}

#[test]
fn invalid_inner_cannot_receive_an_origin_timing_signature() {
    let signer = EvidenceSigner::from_bytes(&[0x53; 32]);
    let mut buffer = Vec::with_capacity(65536);
    assert!(sign_encoded(
        &signer,
        ObservationEncoding::V1Proto,
        b"invalid",
        &timing(),
        &mut buffer
    )
    .is_err());
}
