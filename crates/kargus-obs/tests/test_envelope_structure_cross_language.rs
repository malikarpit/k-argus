//! O16 finite outer-envelope grammar only. Shared literal bytes, no live observation.
use ed25519_dalek::VerifyingKey;
use kargus_obs::evidence::{EnrolledSignerRegistry, EvidenceObject, KeyStatus, PaeEncoder};
use kargus_obs::normalizer::proto::{ObservationEvent, ObservationPayload};
use prost::Message;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

const VECTORS: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../tests/wire/envelope_structure/vectors.txt"
));
const TYPE: &str = "application/vnd.kargus.observation.v1+proto";
const KEY: &str = "51f1365add907c3dcaead8fae90cfe55";
fn hex(text: &str) -> Vec<u8> {
    assert!(text.len().is_multiple_of(2) && text.len() < 8192);
    text.as_bytes()
        .chunks_exact(2)
        .map(|pair| {
            let digit = |b| match b {
                b'0'..=b'9' => b - b'0',
                b'a'..=b'f' => b - b'a' + 10,
                _ => panic!("invalid fixed hex"),
            };
            (digit(pair[0]) << 4) | digit(pair[1])
        })
        .collect()
}
fn positive(f: &BTreeMap<&str, &str>, registry: &EnrolledSignerRegistry, label: &str) {
    let body = hex(f["body"]);
    let before = body.clone();
    let env = EvidenceObject::decode(body.as_slice()).expect("positive outer decode");
    assert_eq!(body, before);
    assert_eq!(env.payload_type, TYPE);
    assert_eq!(env.payload, hex(f["payload"]));
    assert_eq!(env.signatures.len(), 1);
    assert_eq!(env.signatures[0].key_id, KEY);
    assert_eq!(env.signatures[0].sig, hex(f["signature"]));
    assert_eq!(PaeEncoder::encode_to_vec(TYPE, &env.payload), hex(f["pae"]));
    let assertion = env
        .verify_against_registry(registry, TYPE, 150)
        .expect("actual enrolled registry verification");
    assert_eq!(assertion.verified_signer_key_id, KEY);
    assert_eq!(assertion.envelope, env);
    let event = ObservationEvent::decode(env.payload.as_slice()).expect("selected inner decode");
    assert_eq!(event.event_id, "o16-fixed-exec");
    assert_eq!(event.kernel_sequence, 42);
    assert_eq!(event.syscall_type, 1);
    let t = event.temporal.unwrap();
    assert_eq!(
        (
            t.event_time_ns,
            t.observe_time_ns,
            t.receive_time_ns,
            t.process_time_ns,
            t.validity_time_ns,
            t.clock_dispersion_ns
        ),
        (100, 110, 120, 125, 200, 5)
    );
    let Some(ObservationPayload::Exec(exec)) = event.payload else {
        panic!("expected exec")
    };
    let anchor = exec.anchor.unwrap();
    assert_eq!(
        anchor.host_boot_uuid,
        "11111111-2222-3333-4444-555555555555"
    );
    assert_eq!(anchor.cgroup_uuid, "42");
    assert_eq!(
        (anchor.pidfd_birth_nsec, anchor.host_pid, anchor.mnt_ns_id),
        (50, 7, 9)
    );
    assert_eq!(exec.binary_path, "/usr/bin/true");
    assert_eq!(exec.argv, ["true"]);
    assert_eq!(
        (exec.uid, exec.gid, exec.exec_flags, exec.parent_pid),
        (1000, 1000, 1, 3)
    );
    assert_eq!(exec.sha256_binary, [0xba; 32]);
    assert!(!exec.traversal_uncertainty && exec.parent_anchor.is_none());
    // Cross-check only; the expected body was manually assembled independently.
    assert_eq!(env.encode_to_vec(), body);
    println!(
        "O16_CASE {}",
        serde_json::json!({"language":"rust","case":label,"result":"accepted_registry_inner_exact","body_sha256":format!("{:x}",Sha256::digest(&body))})
    );
}
#[test]
fn shared_outer_envelope_structure() {
    assert!(VECTORS.len() < 4096);
    assert_eq!(
        format!("{:x}", Sha256::digest(VECTORS.as_bytes())),
        "c0aa364016aeef98e1c2f02193c2d601d87e524e90ef09b10ba6c5a048bc7af0"
    );
    let mut f = BTreeMap::new();
    for line in VECTORS
        .lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
    {
        let (k, v) = line.split_once('=').unwrap();
        assert!(f.insert(k, v).is_none());
    }
    assert_eq!(f["payload_type"], TYPE);
    assert_eq!(f["key_id"], KEY);
    let public: [u8; 32] = hex(f["public_key"]).try_into().unwrap();
    let mut registry = EnrolledSignerRegistry::new();
    assert_eq!(
        registry.enroll(
            VerifyingKey::from_bytes(&public).unwrap(),
            KeyStatus::Active
        ),
        KEY
    );
    positive(&f, &registry, "positive");
    let suffixes = [
        ("bad_tag", "80"),
        ("bad_length", "2280"),
        ("short_length", "220200"),
        ("short_i64", "2100000000000000"),
        ("short_i32", "25000000"),
        ("bad_wire", "26"),
    ];
    for (name, expected) in suffixes {
        assert_eq!(f[name], expected);
        let mut input = hex(f["body"]);
        input.extend(hex(expected));
        assert!(input.len() < 4096);
        let before = input.clone();
        // Failure must be at the actual outer prost decode seam, before crypto.
        let err = EvidenceObject::decode(input.as_slice())
            .expect_err("malformed full outer envelope must not decode");
        assert_eq!(input, before);
        println!(
            "O16_CASE {}",
            serde_json::json!({"language":"rust","case":name,"result":"outer_decode_error","error":err.to_string(),"input_sha256":format!("{:x}",Sha256::digest(&input))})
        );
        positive(&f, &registry, &format!("positive_after_{name}"));
    }
}
