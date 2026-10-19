//! crates/kargus-obs/tests/test_adversarial_evidence.rs
//! Phase ENG-04: Adversarial Evidence Test Suite.
//! Validates DSSE signing, verification, tampering rejection, sharded deduplication,
//! and epoch-monotonic reboot recovery (INV-E01..INV-E07, ADR-0004, ADR-0005).

use ed25519_dalek::SigningKey;
use kargus_obs::evidence::pae::PaeEncoder;
use kargus_obs::evidence::replay::ShardedReplayCache;
use kargus_obs::evidence::signer::{DsseError, EvidenceSigner, EvidenceVerifier};
use kargus_obs::evidence::EvidenceObject;

#[test]
fn test_dsse_roundtrip_valid() {
    // Deterministic RFC 8032 test key (zero external dependencies, air-gapped safe)
    let signing_key = SigningKey::from_bytes(&[0x42u8; 32]);
    let signer = EvidenceSigner::new(signing_key);

    let payload_type = "application/vnd.kargus.observation.v1+proto";
    let payload = b"canonical_observation_payload_bytes";

    let mut pae = Vec::new();
    PaeEncoder::encode(payload_type, payload, &mut pae);
    let sig = signer.sign_pae(&pae);

    let result = EvidenceVerifier::verify_dsse(signer.verifying_key(), payload_type, payload, &sig);
    assert!(
        result.is_ok(),
        "Valid DSSE envelope signature must verify successfully"
    );
}

#[test]
fn test_adversarial_tampered_payload_rejected() {
    let signing_key = SigningKey::from_bytes(&[0x42u8; 32]);
    let signer = EvidenceSigner::new(signing_key);

    let payload_type = "application/vnd.kargus.observation.v1+proto";
    let payload = b"canonical_observation_payload_bytes";

    let mut pae = Vec::new();
    PaeEncoder::encode(payload_type, payload, &mut pae);
    let sig = signer.sign_pae(&pae);

    // Tamper with payload
    let tampered_payload = b"tampered_observation_payload_bytes";
    let result =
        EvidenceVerifier::verify_dsse(signer.verifying_key(), payload_type, tampered_payload, &sig);
    assert!(
        result.is_err(),
        "Verification of tampered payload must fail (INV-E01)"
    );
}

#[test]
fn test_adversarial_tampered_signature_rejected() {
    let signing_key = SigningKey::from_bytes(&[0x42u8; 32]);
    let signer = EvidenceSigner::new(signing_key);

    let payload_type = "application/vnd.kargus.observation.v1+proto";
    let payload = b"canonical_observation_payload_bytes";

    let mut pae = Vec::new();
    PaeEncoder::encode(payload_type, payload, &mut pae);
    let mut sig = signer.sign_pae(&pae);
    sig[0] ^= 0xFF; // Flip bit in signature

    let result = EvidenceVerifier::verify_dsse(signer.verifying_key(), payload_type, payload, &sig);
    assert!(
        result.is_err(),
        "Verification with flipped signature bit must fail (INV-E02)"
    );
}

#[test]
fn test_adversarial_truncated_signature_rejected() {
    let signing_key = SigningKey::from_bytes(&[0x42u8; 32]);
    let signer = EvidenceSigner::new(signing_key);

    let payload_type = "application/vnd.kargus.observation.v1+proto";
    let payload = b"canonical_observation_payload_bytes";

    let mut pae = Vec::new();
    PaeEncoder::encode(payload_type, payload, &mut pae);
    let mut sig = signer.sign_pae(&pae);
    sig.truncate(32); // Truncate to 32 bytes instead of 64

    let res = EvidenceVerifier::verify_dsse(signer.verifying_key(), payload_type, payload, &sig);
    assert_eq!(res, Err(DsseError::MalformedSignatureBytes));
}

#[test]
fn test_adversarial_payload_type_confusion_rejected() {
    let signing_key = SigningKey::from_bytes(&[0x42u8; 32]);
    let signer = EvidenceSigner::new(signing_key);

    let payload_type = "application/vnd.kargus.capability.v1+json";
    let payload = b"{\"capability\": \"root\"}".to_vec();

    let evidence = EvidenceObject::create_signed(&signer, payload_type, payload);

    // Verifier expecting an observation event rejects capability token envelope
    let res = evidence.verify_signature_with_type(
        signer.verifying_key(),
        "application/vnd.kargus.observation.v1+json",
    );
    assert!(matches!(res, Err(DsseError::PayloadTypeMismatch { .. })));
}

#[test]
fn test_adversarial_replay_cache_deduplication() {
    let cache = ShardedReplayCache::new();
    let digest = blake3::hash(b"sample_event_digest").into();

    assert!(
        cache.check_and_insert(&digest),
        "First insertion must succeed"
    );
    assert!(
        !cache.check_and_insert(&digest),
        "Replay must be detected and rejected (INV-E06)"
    );
}

#[test]
fn test_epoch_monotonic_reboot_recovery() {
    let cache = ShardedReplayCache::new();
    let sensor = "sensor-node-01";

    // Epoch 1 normal progression
    assert!(cache.check_sequence(sensor, 1, 100).is_ok());
    assert!(cache.check_sequence(sensor, 1, 101).is_ok());
    assert!(
        cache.check_sequence(sensor, 1, 101).is_err(),
        "Sequence regression in same epoch must be rejected"
    );

    // Node reboots -> Epoch 2, sequence counter resets to 0
    assert!(
        cache.check_sequence(sensor, 2, 0).is_ok(),
        "Post-reboot incremented epoch must be accepted"
    );
    assert!(cache.check_sequence(sensor, 2, 1).is_ok());

    // Stale epoch from network partition arrives
    assert!(
        cache.check_sequence(sensor, 1, 500).is_err(),
        "Stale epoch sequence must be rejected"
    );
}

#[test]
fn test_evidence_object_end_to_end_envelope() {
    let signing_key = SigningKey::from_bytes(&[0x77u8; 32]);
    let signer = EvidenceSigner::new(signing_key);

    let payload_type = "application/vnd.kargus.observation.v1+json";
    let payload = b"{\"syscall\": \"execve\", \"comm\": \"ls\"}".to_vec();

    let evidence = EvidenceObject::create_signed(&signer, payload_type, payload.clone());

    assert_eq!(evidence.payload_type, payload_type);
    assert_eq!(evidence.payload, payload);
    assert_eq!(evidence.signatures.len(), 1);
    assert_eq!(evidence.signatures[0].key_id, signer.key_id());

    // Verification succeeds
    assert!(evidence.verify_signature(signer.verifying_key()).is_ok());
}
