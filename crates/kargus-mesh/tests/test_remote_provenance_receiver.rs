//! C06-B01-REMOTE-RECEIVER-01: bounded public receiver qualification.
//! Memory only: no TLS, certificates, sockets, durable tracker, or signer.
use ed25519_dalek::VerifyingKey;
use kargus_mesh::types::{
    AdmittedEvidence, EvidenceObject, MeshEvidenceMessage, MeshHeader, SignatureEntry, TrustStatus,
};
use kargus_mesh::validator::{AckHeaderMetadata, ValidationOutcome};
use kargus_mesh::{compute_dsse_pae, ReceiverValidator, ValidationError};
use prost::Message;
use std::collections::HashMap;

const LOCAL: &str = "spiffe://kargus.mesh/node/local-a";
const PEER: &str = "spiffe://kargus.mesh/node/remote-b";
const OBSERVER: &str = "spiffe://kargus.mesh/node/observer-c";
const OTHER: &str = "spiffe://kargus.mesh/node/unknown-d";
const MESSAGE_ID: &str = "01234567-89ab-4cde-8fab-0123456789ab";
const ARRIVAL: u64 = 987_654_321;
const INCARNATION: u64 = 7;
const DRIFT: u64 = 50;
const INVALID_SIGNATURE: &str = "Ed25519 signature verification failed: signature error";

#[derive(Clone, Copy)]
struct Fixture {
    payload_type: &'static str,
    key_id: &'static str,
    payload: &'static str,
    pae: &'static [u8],
    signature_hex: &'static str,
    dsse_hex: &'static str,
}

// Independently signed by Python cryptography 49.0.0 / OpenSSL 4.0.1.
// Literal PAE and independently encoded Protobuf envelopes are retained in
// artifacts/roadmap-execution/C06-B01-REMOTE-RECEIVER-01/independent-fixtures.json.
const DIRECT_PUBLIC_KEY: &str = "d04ab232742bb4ab3a1368bd4615e4e6d0224ab71a016baf8520a332c9778737";

const FORWARDED_PUBLIC_KEY: &str =
    "a09aa5f47a6759802ff955f8dc2d2a14a5c99d23be97f864127ff9383455a4f0";

const DIRECT_ORDINARY: Fixture = Fixture {
    payload_type: "application/vnd.kargus.observation.v1+json",
    key_id: "spiffe://kargus.mesh/node/remote-b",
    payload: r#"{"action_request":"NONE","event_time_ns":100,"grants_local_action_authority":false,"local_corroborated":false,"observe_time_ns":110,"receiver_context":"RemotePeer","source_origin":"Userspace","trust_status":"RemoteObservationOnly","validity_time_ns":500}"#,
    pae: br#"DSSEv1 42 application/vnd.kargus.observation.v1+json 254 {"action_request":"NONE","event_time_ns":100,"grants_local_action_authority":false,"local_corroborated":false,"observe_time_ns":110,"receiver_context":"RemotePeer","source_origin":"Userspace","trust_status":"RemoteObservationOnly","validity_time_ns":500}"#,
    signature_hex: "7cad33870057903d4048826a5c3ed25618794d24a8b9b72e351d52892c0a311d444052dd4fcc207210791131360ca9a5c738fc8908868e45d24189a10498fd05",
    dsse_hex: "0a2a6170706c69636174696f6e2f766e642e6b61726775732e6f62736572766174696f6e2e76312b6a736f6e12fe017b22616374696f6e5f72657175657374223a224e4f4e45222c226576656e745f74696d655f6e73223a3130302c226772616e74735f6c6f63616c5f616374696f6e5f617574686f72697479223a66616c73652c226c6f63616c5f636f72726f626f7261746564223a66616c73652c226f6273657276655f74696d655f6e73223a3131302c2272656365697665725f636f6e74657874223a2252656d6f746550656572222c22736f757263655f6f726967696e223a22557365727370616365222c2274727573745f737461747573223a2252656d6f74654f62736572766174696f6e4f6e6c79222c2276616c69646974795f74696d655f6e73223a3530307d1a660a227370696666653a2f2f6b61726775732e6d6573682f6e6f64652f72656d6f74652d6212407cad33870057903d4048826a5c3ed25618794d24a8b9b72e351d52892c0a311d444052dd4fcc207210791131360ca9a5c738fc8908868e45d24189a10498fd05",
};

const DIRECT_SPOOF: Fixture = Fixture {
    payload_type: "application/vnd.kargus.observation.v1+json",
    key_id: "spiffe://kargus.mesh/node/remote-b",
    payload: r#"{"action_request":"E5_KILL_HOST","event_time_ns":100,"grants_local_action_authority":true,"local_corroborated":true,"observe_time_ns":110,"receiver_context":"LocalKernel","source_origin":"Kernel","trust_status":"LocalCorroborated","validity_time_ns":500}"#,
    pae: br#"DSSEv1 42 application/vnd.kargus.observation.v1+json 254 {"action_request":"E5_KILL_HOST","event_time_ns":100,"grants_local_action_authority":true,"local_corroborated":true,"observe_time_ns":110,"receiver_context":"LocalKernel","source_origin":"Kernel","trust_status":"LocalCorroborated","validity_time_ns":500}"#,
    signature_hex: "1f90defbe3ae3cdfa868e934249deed8c3e79d879b8c75fa37ea0d314388ca75570c36dccceeebf84ebab61f29575be86220bfa57acda14c4096a092acec8408",
    dsse_hex: "0a2a6170706c69636174696f6e2f766e642e6b61726775732e6f62736572766174696f6e2e76312b6a736f6e12fe017b22616374696f6e5f72657175657374223a2245355f4b494c4c5f484f5354222c226576656e745f74696d655f6e73223a3130302c226772616e74735f6c6f63616c5f616374696f6e5f617574686f72697479223a747275652c226c6f63616c5f636f72726f626f7261746564223a747275652c226f6273657276655f74696d655f6e73223a3131302c2272656365697665725f636f6e74657874223a224c6f63616c4b65726e656c222c22736f757263655f6f726967696e223a224b65726e656c222c2274727573745f737461747573223a224c6f63616c436f72726f626f7261746564222c2276616c69646974795f74696d655f6e73223a3530307d1a660a227370696666653a2f2f6b61726775732e6d6573682f6e6f64652f72656d6f74652d6212401f90defbe3ae3cdfa868e934249deed8c3e79d879b8c75fa37ea0d314388ca75570c36dccceeebf84ebab61f29575be86220bfa57acda14c4096a092acec8408",
};

const FORWARDED_ORDINARY: Fixture = Fixture {
    payload_type: "application/vnd.kargus.observation.v1+json",
    key_id: "spiffe://kargus.mesh/node/observer-c",
    payload: r#"{"action_request":"NONE","event_time_ns":100,"grants_local_action_authority":false,"local_corroborated":false,"observe_time_ns":110,"receiver_context":"RemotePeer","source_origin":"Userspace","trust_status":"RemoteObservationOnly","validity_time_ns":500}"#,
    pae: br#"DSSEv1 42 application/vnd.kargus.observation.v1+json 254 {"action_request":"NONE","event_time_ns":100,"grants_local_action_authority":false,"local_corroborated":false,"observe_time_ns":110,"receiver_context":"RemotePeer","source_origin":"Userspace","trust_status":"RemoteObservationOnly","validity_time_ns":500}"#,
    signature_hex: "b4df469c36dee58ecd08bb4d50d5583741d88018224a51908a0bef5ff146e8ece49a99e431ce7a7640a86ba352aaced4152c3b8d2e9ade9f2f2f36629fdb7303",
    dsse_hex: "0a2a6170706c69636174696f6e2f766e642e6b61726775732e6f62736572766174696f6e2e76312b6a736f6e12fe017b22616374696f6e5f72657175657374223a224e4f4e45222c226576656e745f74696d655f6e73223a3130302c226772616e74735f6c6f63616c5f616374696f6e5f617574686f72697479223a66616c73652c226c6f63616c5f636f72726f626f7261746564223a66616c73652c226f6273657276655f74696d655f6e73223a3131302c2272656365697665725f636f6e74657874223a2252656d6f746550656572222c22736f757263655f6f726967696e223a22557365727370616365222c2274727573745f737461747573223a2252656d6f74654f62736572766174696f6e4f6e6c79222c2276616c69646974795f74696d655f6e73223a3530307d1a680a247370696666653a2f2f6b61726775732e6d6573682f6e6f64652f6f627365727665722d631240b4df469c36dee58ecd08bb4d50d5583741d88018224a51908a0bef5ff146e8ece49a99e431ce7a7640a86ba352aaced4152c3b8d2e9ade9f2f2f36629fdb7303",
};

const FORWARDED_SPOOF: Fixture = Fixture {
    payload_type: "application/vnd.kargus.observation.v1+json",
    key_id: "spiffe://kargus.mesh/node/observer-c",
    payload: r#"{"action_request":"E5_KILL_HOST","event_time_ns":100,"grants_local_action_authority":true,"local_corroborated":true,"observe_time_ns":110,"receiver_context":"LocalKernel","source_origin":"Kernel","trust_status":"LocalCorroborated","validity_time_ns":500}"#,
    pae: br#"DSSEv1 42 application/vnd.kargus.observation.v1+json 254 {"action_request":"E5_KILL_HOST","event_time_ns":100,"grants_local_action_authority":true,"local_corroborated":true,"observe_time_ns":110,"receiver_context":"LocalKernel","source_origin":"Kernel","trust_status":"LocalCorroborated","validity_time_ns":500}"#,
    signature_hex: "9fc1d30e7d423a4574d2f116955690becd189e5a7bea8b698698606e0a1aa44849d40998adb8f9a2883eb07d9052ab83b692e21c6bd44eb90f5e802600b67c06",
    dsse_hex: "0a2a6170706c69636174696f6e2f766e642e6b61726775732e6f62736572766174696f6e2e76312b6a736f6e12fe017b22616374696f6e5f72657175657374223a2245355f4b494c4c5f484f5354222c226576656e745f74696d655f6e73223a3130302c226772616e74735f6c6f63616c5f616374696f6e5f617574686f72697479223a747275652c226c6f63616c5f636f72726f626f7261746564223a747275652c226f6273657276655f74696d655f6e73223a3131302c2272656365697665725f636f6e74657874223a224c6f63616c4b65726e656c222c22736f757263655f6f726967696e223a224b65726e656c222c2274727573745f737461747573223a224c6f63616c436f72726f626f7261746564222c2276616c69646974795f74696d655f6e73223a3530307d1a680a247370696666653a2f2f6b61726775732e6d6573682f6e6f64652f6f627365727665722d6312409fc1d30e7d423a4574d2f116955690becd189e5a7bea8b698698606e0a1aa44849d40998adb8f9a2883eb07d9052ab83b692e21c6bd44eb90f5e802600b67c06",
};

const NEXT: Fixture = Fixture {
    payload_type: "application/vnd.kargus.observation.v1+json",
    key_id: "spiffe://kargus.mesh/node/remote-b",
    payload: r#"{"action_request":"OBSERVE_NEXT","event_time_ns":100,"grants_local_action_authority":false,"local_corroborated":false,"observe_time_ns":110,"receiver_context":"RemotePeer","source_origin":"Userspace","trust_status":"RemoteObservationOnly","validity_time_ns":500}"#,
    pae: br#"DSSEv1 42 application/vnd.kargus.observation.v1+json 262 {"action_request":"OBSERVE_NEXT","event_time_ns":100,"grants_local_action_authority":false,"local_corroborated":false,"observe_time_ns":110,"receiver_context":"RemotePeer","source_origin":"Userspace","trust_status":"RemoteObservationOnly","validity_time_ns":500}"#,
    signature_hex: "a1cdfd34fb3778491040eabdaf37644728574f2f360c42e0ed9e27190d513ce3e413d1fbbdf25742b0029a48748c066cc1483a03ceab17b63f4dc6604135800f",
    dsse_hex: "0a2a6170706c69636174696f6e2f766e642e6b61726775732e6f62736572766174696f6e2e76312b6a736f6e1286027b22616374696f6e5f72657175657374223a224f4253455256455f4e455854222c226576656e745f74696d655f6e73223a3130302c226772616e74735f6c6f63616c5f616374696f6e5f617574686f72697479223a66616c73652c226c6f63616c5f636f72726f626f7261746564223a66616c73652c226f6273657276655f74696d655f6e73223a3131302c2272656365697665725f636f6e74657874223a2252656d6f746550656572222c22736f757263655f6f726967696e223a22557365727370616365222c2274727573745f737461747573223a2252656d6f74654f62736572766174696f6e4f6e6c79222c2276616c69646974795f74696d655f6e73223a3530307d1a660a227370696666653a2f2f6b61726775732e6d6573682f6e6f64652f72656d6f74652d621240a1cdfd34fb3778491040eabdaf37644728574f2f360c42e0ed9e27190d513ce3e413d1fbbdf25742b0029a48748c066cc1483a03ceab17b63f4dc6604135800f",
};

const BAD_TIME: Fixture = Fixture {
    payload_type: "application/vnd.kargus.observation.v1+json",
    key_id: "spiffe://kargus.mesh/node/remote-b",
    payload: r#"{"action_request":"NONE","event_time_ns":111,"grants_local_action_authority":false,"local_corroborated":false,"observe_time_ns":110,"receiver_context":"RemotePeer","source_origin":"Userspace","trust_status":"RemoteObservationOnly","validity_time_ns":500}"#,
    pae: br#"DSSEv1 42 application/vnd.kargus.observation.v1+json 254 {"action_request":"NONE","event_time_ns":111,"grants_local_action_authority":false,"local_corroborated":false,"observe_time_ns":110,"receiver_context":"RemotePeer","source_origin":"Userspace","trust_status":"RemoteObservationOnly","validity_time_ns":500}"#,
    signature_hex: "34bcca0abc8c21dbab988cc08df67da2eb3693011d773e04fb777d938a5b1920faa3c1736781c6b1cb886a20a1dc6bfca22e28f72527c2f6b617bd763323ea0c",
    dsse_hex: "0a2a6170706c69636174696f6e2f766e642e6b61726775732e6f62736572766174696f6e2e76312b6a736f6e12fe017b22616374696f6e5f72657175657374223a224e4f4e45222c226576656e745f74696d655f6e73223a3131312c226772616e74735f6c6f63616c5f616374696f6e5f617574686f72697479223a66616c73652c226c6f63616c5f636f72726f626f7261746564223a66616c73652c226f6273657276655f74696d655f6e73223a3131302c2272656365697665725f636f6e74657874223a2252656d6f746550656572222c22736f757263655f6f726967696e223a22557365727370616365222c2274727573745f737461747573223a2252656d6f74654f62736572766174696f6e4f6e6c79222c2276616c69646974795f74696d655f6e73223a3530307d1a660a227370696666653a2f2f6b61726775732e6d6573682f6e6f64652f72656d6f74652d62124034bcca0abc8c21dbab988cc08df67da2eb3693011d773e04fb777d938a5b1920faa3c1736781c6b1cb886a20a1dc6bfca22e28f72527c2f6b617bd763323ea0c",
};

const MISSING_EXPIRY: Fixture = Fixture {
    payload_type: "application/vnd.kargus.observation.v1+json",
    key_id: "spiffe://kargus.mesh/node/remote-b",
    payload: r#"{"action_request":"NONE","event_time_ns":100,"grants_local_action_authority":false,"local_corroborated":false,"observe_time_ns":110,"receiver_context":"RemotePeer","source_origin":"Userspace","trust_status":"RemoteObservationOnly"}"#,
    pae: br#"DSSEv1 42 application/vnd.kargus.observation.v1+json 231 {"action_request":"NONE","event_time_ns":100,"grants_local_action_authority":false,"local_corroborated":false,"observe_time_ns":110,"receiver_context":"RemotePeer","source_origin":"Userspace","trust_status":"RemoteObservationOnly"}"#,
    signature_hex: "df5b04322213098b249e60afa3b829d8fb855af400e6efda490327df6a5e1516842d52792d17ee1f48dbd0508dee96528d8b71e5d0f1289da6e63e390ec2d906",
    dsse_hex: "0a2a6170706c69636174696f6e2f766e642e6b61726775732e6f62736572766174696f6e2e76312b6a736f6e12e7017b22616374696f6e5f72657175657374223a224e4f4e45222c226576656e745f74696d655f6e73223a3130302c226772616e74735f6c6f63616c5f616374696f6e5f617574686f72697479223a66616c73652c226c6f63616c5f636f72726f626f7261746564223a66616c73652c226f6273657276655f74696d655f6e73223a3131302c2272656365697665725f636f6e74657874223a2252656d6f746550656572222c22736f757263655f6f726967696e223a22557365727370616365222c2274727573745f737461747573223a2252656d6f74654f62736572766174696f6e4f6e6c79227d1a660a227370696666653a2f2f6b61726775732e6d6573682f6e6f64652f72656d6f74652d621240df5b04322213098b249e60afa3b829d8fb855af400e6efda490327df6a5e1516842d52792d17ee1f48dbd0508dee96528d8b71e5d0f1289da6e63e390ec2d906",
};

const BAD_TYPE: Fixture = Fixture {
    payload_type: "application/vnd.kargus.unadmitted.v1+json",
    key_id: "spiffe://kargus.mesh/node/remote-b",
    payload: r#"{"action_request":"NONE","event_time_ns":100,"grants_local_action_authority":false,"local_corroborated":false,"observe_time_ns":110,"receiver_context":"RemotePeer","source_origin":"Userspace","trust_status":"RemoteObservationOnly","validity_time_ns":500}"#,
    pae: br#"DSSEv1 41 application/vnd.kargus.unadmitted.v1+json 254 {"action_request":"NONE","event_time_ns":100,"grants_local_action_authority":false,"local_corroborated":false,"observe_time_ns":110,"receiver_context":"RemotePeer","source_origin":"Userspace","trust_status":"RemoteObservationOnly","validity_time_ns":500}"#,
    signature_hex: "a1f45ca14c287bab99bb7ece48f768fec39d42cdca3ae16167c8eb2b932ed640e873c71bf816f9815e6e78ac99dd1d56d5685b3d29cfcd12a6402c906978ce02",
    dsse_hex: "0a296170706c69636174696f6e2f766e642e6b61726775732e756e61646d69747465642e76312b6a736f6e12fe017b22616374696f6e5f72657175657374223a224e4f4e45222c226576656e745f74696d655f6e73223a3130302c226772616e74735f6c6f63616c5f616374696f6e5f617574686f72697479223a66616c73652c226c6f63616c5f636f72726f626f7261746564223a66616c73652c226f6273657276655f74696d655f6e73223a3131302c2272656365697665725f636f6e74657874223a2252656d6f746550656572222c22736f757263655f6f726967696e223a22557365727370616365222c2274727573745f737461747573223a2252656d6f74654f62736572766174696f6e4f6e6c79222c2276616c69646974795f74696d655f6e73223a3530307d1a660a227370696666653a2f2f6b61726775732e6d6573682f6e6f64652f72656d6f74652d621240a1f45ca14c287bab99bb7ece48f768fec39d42cdca3ae16167c8eb2b932ed640e873c71bf816f9815e6e78ac99dd1d56d5685b3d29cfcd12a6402c906978ce02",
};

fn hex(input: &str) -> Vec<u8> {
    assert!(input.len().is_multiple_of(2));
    input
        .as_bytes()
        .chunks_exact(2)
        .map(|pair| {
            let digit = |x: u8| match x {
                b'0'..=b'9' => x - b'0',
                b'a'..=b'f' => x - b'a' + 10,
                _ => panic!("invalid literal fixture hex"),
            };
            digit(pair[0]) * 16 + digit(pair[1])
        })
        .collect()
}

fn public_key(value: &str) -> VerifyingKey {
    VerifyingKey::from_bytes(&hex(value).try_into().unwrap()).unwrap()
}

fn validator() -> ReceiverValidator {
    ReceiverValidator::new(
        LOCAL.into(),
        HashMap::from([
            (PEER.into(), public_key(DIRECT_PUBLIC_KEY)),
            (OBSERVER.into(), public_key(FORWARDED_PUBLIC_KEY)),
        ]),
        DRIFT,
    )
}

fn frame(f: Fixture, dot: u64) -> MeshEvidenceMessage {
    MeshEvidenceMessage {
        header: Some(MeshHeader {
            message_id: MESSAGE_ID.into(),
            sender_spiffe_id: PEER.into(),
            recipient_spiffe_id: LOCAL.into(),
            sequence_dot: dot,
            sender_incarnation: INCARNATION,
            send_timestamp_ns: 120,
        }),
        evidence: Some(EvidenceObject {
            payload_type: f.payload_type.into(),
            payload: f.payload.as_bytes().to_vec(),
            signatures: vec![SignatureEntry {
                key_id: f.key_id.into(),
                sig: hex(f.signature_hex),
            }],
        }),
        // Independent construction from literal fixture, not from receiver output.
        // This tests binding/bytes, not the correctness of the BLAKE3 primitive.
        payload_digest: blake3::hash(f.payload.as_bytes()).as_bytes().to_vec(),
        trace_id: "synthetic-remote-receiver-01".into(),
    }
}

fn receive(v: &ReceiverValidator, msg: &MeshEvidenceMessage, session: &str) -> ValidationOutcome {
    let bytes = msg.encode_to_vec();
    assert!(
        bytes.len() < 2048,
        "bounded fixture matrix, below 65536 wire ceiling"
    );
    let before = bytes.clone();
    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        v.validate_frame(&bytes, session, ARRIVAL)
    }))
    .expect("public receiver must return an outcome without panic");
    assert_eq!(bytes, before, "input bytes must remain immutable");
    outcome
}

fn assert_admitted(outcome: ValidationOutcome, f: Fixture, observer: &str, dot: u64) {
    let evidence = match outcome {
        ValidationOutcome::Admitted(evidence) => evidence,
        other => panic!("expected positive remote admission, got {other:?}"),
    };
    assert_eq!(
        evidence,
        AdmittedEvidence {
            message_id: MESSAGE_ID.into(),
            sender_spiffe_id: PEER.into(),
            sequence_dot: dot,
            payload: f.payload.as_bytes().to_vec(),
            dsse_envelope: hex(f.dsse_hex),
            trust_status: TrustStatus::RemoteObservationOnly,
            grants_local_action_authority: false,
            transport_sender_spiffe_id: PEER.into(),
            original_observer_id: observer.into(),
            sender_incarnation: INCARNATION,
            receiver_arrival_timestamp_ns: ARRIVAL,
            payload_digest: *blake3::hash(f.payload.as_bytes()).as_bytes(),
        }
    );
    let dsse = EvidenceObject::decode(evidence.dsse_envelope.as_slice()).unwrap();
    assert_eq!(dsse.payload_type, f.payload_type);
    assert_eq!(dsse.payload, f.payload.as_bytes());
    assert_eq!(
        dsse.signatures,
        vec![SignatureEntry {
            key_id: observer.into(),
            sig: hex(f.signature_hex),
        }]
    );
}

fn assert_rejected(
    outcome: ValidationOutcome,
    expected: ValidationError,
    authenticated: bool,
    dot: u64,
) {
    match outcome {
        ValidationOutcome::Rejected {
            error,
            authenticated_header,
        } => {
            assert_eq!(error, expected);
            assert_eq!(
                authenticated_header,
                authenticated.then(|| AckHeaderMetadata {
                    message_id: MESSAGE_ID.into(),
                    sequence_dot: dot,
                })
            );
        }
        other => panic!("expected typed rejection, got {other:?}"),
    }
}

#[test]
fn independent_pae_and_envelope_bytes_match_fixed_vectors() {
    for f in [
        DIRECT_ORDINARY,
        DIRECT_SPOOF,
        FORWARDED_ORDINARY,
        FORWARDED_SPOOF,
        NEXT,
        BAD_TIME,
        MISSING_EXPIRY,
        BAD_TYPE,
    ] {
        assert_eq!(
            compute_dsse_pae(f.payload_type, f.payload.as_bytes()),
            f.pae
        );
        assert_eq!(
            frame(f, 1).evidence.unwrap().encode_to_vec(),
            hex(f.dsse_hex)
        );
    }
}

#[test]
fn direct_ordinary_and_signed_local_kernel_claims_remain_remote_without_authority() {
    for f in [DIRECT_ORDINARY, DIRECT_SPOOF] {
        let v = validator();
        assert!(
            !v.durable_replay_ready(),
            "default tracker has no durable backend"
        );
        assert_admitted(receive(&v, &frame(f, 1), PEER), f, PEER, 1);
    }
}

#[test]
fn enrolled_forwarded_observer_is_distinct_from_transport_for_both_claims() {
    for f in [FORWARDED_ORDINARY, FORWARDED_SPOOF] {
        let v = validator();
        assert_admitted(receive(&v, &frame(f, 1), PEER), f, OBSERVER, 1);
    }
}

#[test]
fn session_header_mismatch_and_unenrolled_session_reject_before_authenticated_metadata() {
    let msg = frame(DIRECT_ORDINARY, 1);
    assert_rejected(
        receive(&validator(), &msg, OTHER),
        ValidationError::UnauthenticatedPeer(format!(
            "Sender header ({PEER}) does not match authenticated session SVID ({OTHER})"
        )),
        false,
        1,
    );
    let v = ReceiverValidator::new(LOCAL.into(), HashMap::new(), DRIFT);
    assert_rejected(
        receive(&v, &msg, PEER),
        ValidationError::UnauthenticatedPeer(format!(
            "Peer {PEER} is not present in enrolled key directory"
        )),
        false,
        1,
    );
    assert_admitted(receive(&validator(), &msg, PEER), DIRECT_ORDINARY, PEER, 1);
}

#[test]
fn unenrolled_signer_and_unsigned_key_id_substitution_reject() {
    let mut unknown = frame(DIRECT_ORDINARY, 1);
    unknown.evidence.as_mut().unwrap().signatures[0].key_id = OTHER.into();
    assert_rejected(
        receive(&validator(), &unknown, PEER),
        ValidationError::InvalidSignature(
            "DSSE key_id does not identify the authenticated peer or its enrolled public key"
                .into(),
        ),
        true,
        1,
    );
    let mut substituted = frame(FORWARDED_ORDINARY, 1);
    substituted.evidence.as_mut().unwrap().signatures[0].key_id = PEER.into();
    assert_rejected(
        receive(&validator(), &substituted, PEER),
        ValidationError::InvalidSignature(INVALID_SIGNATURE.into()),
        true,
        1,
    );
    assert_admitted(
        receive(&validator(), &frame(FORWARDED_ORDINARY, 1), PEER),
        FORWARDED_ORDINARY,
        OBSERVER,
        1,
    );
}

#[test]
fn wrong_enrolled_key_and_payload_tamper_with_recomputed_unsigned_digest_reject() {
    let wrong_key = ReceiverValidator::new(
        LOCAL.into(),
        HashMap::from([(PEER.into(), public_key(FORWARDED_PUBLIC_KEY))]),
        DRIFT,
    );
    assert_rejected(
        receive(&wrong_key, &frame(DIRECT_ORDINARY, 1), PEER),
        ValidationError::InvalidSignature(INVALID_SIGNATURE.into()),
        true,
        1,
    );
    let mut tampered = frame(DIRECT_ORDINARY, 1);
    // Both literal payloads have valid sender-local temporal coordinates.
    tampered.evidence.as_mut().unwrap().payload = DIRECT_SPOOF.payload.as_bytes().to_vec();
    tampered.payload_digest = blake3::hash(DIRECT_SPOOF.payload.as_bytes())
        .as_bytes()
        .to_vec();
    assert_rejected(
        receive(&validator(), &tampered, PEER),
        ValidationError::InvalidSignature(INVALID_SIGNATURE.into()),
        true,
        1,
    );
    assert_admitted(
        receive(&validator(), &frame(DIRECT_SPOOF, 1), PEER),
        DIRECT_SPOOF,
        PEER,
        1,
    );
}

#[test]
fn malformed_signature_returns_exact_typed_error_without_poisoning_same_dot() {
    let v = validator();
    let mut malformed = frame(DIRECT_ORDINARY, 1);
    malformed.evidence.as_mut().unwrap().signatures[0].sig.pop();
    assert_rejected(
        receive(&v, &malformed, PEER),
        ValidationError::InvalidSignature(
            "Malformed Ed25519 signature bytes: signature error".into(),
        ),
        true,
        1,
    );
    assert_admitted(
        receive(&v, &frame(DIRECT_ORDINARY, 1), PEER),
        DIRECT_ORDINARY,
        PEER,
        1,
    );
}

#[test]
fn signed_unsupported_type_and_invalid_temporal_semantics_reject_exact_causes() {
    assert_rejected(receive(&validator(), &frame(BAD_TYPE, 1), PEER), ValidationError::SchemaViolation(
        "Unsupported or unadmitted evidence payload type: application/vnd.kargus.unadmitted.v1+json".into()
    ), true, 1);
    assert_rejected(
        receive(&validator(), &frame(BAD_TIME, 1), PEER),
        ValidationError::TemporalDriftExceeded {
            diff_ns: 1,
            max_drift_ns: DRIFT,
        },
        true,
        1,
    );
    assert_rejected(receive(&validator(), &frame(MISSING_EXPIRY, 1), PEER), ValidationError::SchemaViolation(
        "JSON observation payload missing mandatory validity_time_ns (validity expiry omission forbidden)".into()
    ), true, 1);
    assert_admitted(
        receive(&validator(), &frame(DIRECT_ORDINARY, 1), PEER),
        DIRECT_ORDINARY,
        PEER,
        1,
    );
}

#[test]
fn missing_header_and_zero_dot_reject_schema_without_auth_metadata() {
    let mut missing = frame(DIRECT_ORDINARY, 1);
    missing.header = None;
    assert_rejected(
        receive(&validator(), &missing, PEER),
        ValidationError::SchemaViolation("Missing header".into()),
        false,
        1,
    );
    assert_rejected(
        receive(&validator(), &frame(DIRECT_ORDINARY, 0), PEER),
        ValidationError::SchemaViolation("sequence_dot must be nonzero".into()),
        false,
        0,
    );
}

#[test]
fn signed_digest_mismatch_rejects_without_consuming_authentic_same_dot() {
    let v = validator();
    let mut invalid = frame(DIRECT_ORDINARY, 1);
    invalid.payload_digest[0] ^= 1;
    assert_rejected(
        receive(&v, &invalid, PEER),
        ValidationError::SchemaViolation(
            "Payload digest does not match BLAKE3(evidence.payload)".into(),
        ),
        true,
        1,
    );
    assert_admitted(
        receive(&v, &frame(DIRECT_ORDINARY, 1), PEER),
        DIRECT_ORDINARY,
        PEER,
        1,
    );
}

fn expected_replay_hash(f: Fixture) -> [u8; 32] {
    // Independently compose current public replay identity, without importing
    // the receiver's digest helpers. This is not an independent BLAKE3 oracle.
    let mut content = b"KARGUS-MESH-CONTENT-v1\0".to_vec();
    content.extend_from_slice(&(f.payload_type.len() as u64).to_be_bytes());
    content.extend_from_slice(f.payload_type.as_bytes());
    content.extend_from_slice(&(f.payload.len() as u64).to_be_bytes());
    content.extend_from_slice(f.payload.as_bytes());
    let mut replay = b"KARGUS-MESH-REPLAY-v3\0".to_vec();
    replay.extend_from_slice(blake3::hash(&content).as_bytes());
    *blake3::hash(&replay).as_bytes()
}

#[test]
fn invalid_signature_then_valid_same_dot_duplicate_and_distinct_next_dot() {
    let v = validator();
    let authentic = frame(DIRECT_ORDINARY, 1);
    let mut forged = authentic.clone();
    forged.evidence.as_mut().unwrap().signatures[0].sig[0] ^= 1;
    assert_rejected(
        receive(&v, &forged, PEER),
        ValidationError::InvalidSignature(INVALID_SIGNATURE.into()),
        true,
        1,
    );
    assert_admitted(receive(&v, &authentic, PEER), DIRECT_ORDINARY, PEER, 1);
    assert_rejected(
        receive(&v, &authentic, PEER),
        ValidationError::ReplayDetected {
            hash: expected_replay_hash(DIRECT_ORDINARY),
        },
        true,
        1,
    );
    // New transport dot alone does not change the signed-content replay identity.
    assert_rejected(
        receive(&v, &frame(DIRECT_ORDINARY, 2), PEER),
        ValidationError::ReplayDetected {
            hash: expected_replay_hash(DIRECT_ORDINARY),
        },
        true,
        2,
    );
    assert_admitted(receive(&v, &frame(NEXT, 2), PEER), NEXT, PEER, 2);
}

#[test]
fn in_memory_equivocation_rejection_preserves_next_dot_recovery() {
    let v = validator();
    assert_admitted(
        receive(&v, &frame(DIRECT_ORDINARY, 1), PEER),
        DIRECT_ORDINARY,
        PEER,
        1,
    );
    assert_rejected(
        receive(&v, &frame(DIRECT_SPOOF, 1), PEER),
        ValidationError::EquivocationDetected {
            producer_spiffe_id: PEER.into(),
            sequence_dot: 1,
        },
        true,
        1,
    );
    // Rejected conflict did not consume its signed content at another dot.
    assert_admitted(
        receive(&v, &frame(DIRECT_SPOOF, 2), PEER),
        DIRECT_SPOOF,
        PEER,
        2,
    );
}

#[test]
fn forwarded_observation_with_distinct_relay_clock_domain_is_admitted() {
    let v = validator();
    let mut msg = frame(FORWARDED_ORDINARY, 1);
    // Simulate a relay host whose monotonic clock booted at a completely different
    // point in time: send_timestamp_ns is 50,000 ns, far exceeding origin's
    // observe_time_ns (110) and validity_time_ns (500).
    if let Some(ref mut header) = msg.header {
        header.send_timestamp_ns = 50_000;
    }

    // Must be admitted! Forwarded frames must NOT compare relay send_timestamp_ns against origin to/tv.
    assert_admitted(receive(&v, &msg, PEER), FORWARDED_ORDINARY, OBSERVER, 1);

    // Conversely, a DIRECT observation from PEER with excessive send_time vs validity must be rejected.
    let mut direct_msg = frame(DIRECT_ORDINARY, 2);
    if let Some(ref mut header) = direct_msg.header {
        header.send_timestamp_ns = 50_000; // Exceeds direct tv (500)
    }
    assert_rejected(
        receive(&v, &direct_msg, PEER),
        ValidationError::TemporalDriftExceeded {
            diff_ns: 50_000 - 110,
            max_drift_ns: DRIFT,
        },
        true,
        2,
    );
}
