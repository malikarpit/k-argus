//! Bounded regressions for cache-aged retrieval and proof-file input; fixture data only.
use ed25519_dalek::{Signature, Signer, SigningKey};
use kargus_mesh::equivocation::{
    mesh_content_digest, mesh_replay_digest, AntiEquivocationTracker,
    DurableEquivocationProofStore, EquivocationError,
};
use kargus_mesh::types::proto::{EvidenceObject, MeshEvidenceMessage, MeshHeader, SignatureEntry};
use kargus_mesh::validator::compute_dsse_pae;
use prost::Message;
use std::os::unix::fs::PermissionsExt;
use std::sync::{mpsc, Arc};
use std::time::Duration;

const PEER: &str = "spiffe://fixture.invalid/producer";
const NOW: u64 = 2_000_000_000;

fn message(slot: u64, tag: u8) -> MeshEvidenceMessage {
    let key = SigningKey::from_bytes(&[77; 32]); // Public, non-production fixture key.
    let payload_type = "application/vnd.kargus.observation.v1+json";
    let payload = serde_json::json!({"event_id":format!("fixture-{tag}"),
        "event_time_ns":100,"observe_time_ns":200,"validity_time_ns":10_000_000_000u64,
        "data":tag})
    .to_string()
    .into_bytes();
    let signature = key.sign(&compute_dsse_pae(payload_type, &payload));
    MeshEvidenceMessage {
        header: Some(MeshHeader {
            message_id: format!(
                "550e8400-e29b-41d4-a716-{:012}",
                slot * 100 + u64::from(tag)
            ),
            sender_spiffe_id: PEER.into(),
            recipient_spiffe_id: "spiffe://fixture.invalid/receiver".into(),
            sequence_dot: slot,
            sender_incarnation: 1,
            send_timestamp_ns: 1_000_000_000,
        }),
        payload_digest: blake3::hash(&payload).as_bytes().to_vec(),
        evidence: Some(EvidenceObject {
            payload_type: payload_type.into(),
            payload,
            signatures: vec![SignatureEntry {
                key_id: PEER.into(),
                sig: signature.to_vec(),
            }],
        }),
        trace_id: "proof-fallback-fixture".into(),
    }
}

fn digest(frame: &MeshEvidenceMessage) -> [u8; 32] {
    let evidence = frame.evidence.as_ref().unwrap();
    mesh_content_digest(&evidence.payload_type, &evidence.payload)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Availability {
    Present,
    Missing,
    Corrupt,
    Misbound,
    MemoryOnly,
}

struct Outcome {
    rejection: EquivocationError,
    ready: bool,
    accepted_after_rejection: bool,
    rejected_replay_after_acceptance: bool,
    original: MeshEvidenceMessage,
    conflicting: MeshEvidenceMessage,
}

fn run_case(availability: Availability) -> Outcome {
    let directory = tempfile::tempdir().unwrap();
    std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let tracker = Arc::new(if availability == Availability::MemoryOnly {
        AntiEquivocationTracker::default()
    } else {
        AntiEquivocationTracker::open_persistent(directory.path()).unwrap()
    });
    let original = message(1, 1);
    for slot in 1..=6 {
        let frame = message(slot, slot as u8);
        let content = digest(&frame);
        tracker
            .observe_authenticated(
                PEER,
                slot,
                content,
                mesh_replay_digest(&content),
                &frame,
                NOW,
            )
            .unwrap();
    }
    // Six dots leave slot 1 inside the replay window, outside the four-frame cache.
    if matches!(
        availability,
        Availability::Missing | Availability::Corrupt | Availability::Misbound
    ) {
        let hash = digest(&original)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        let path = directory
            .path()
            .join("proof-vault")
            .join(format!("{}_1_{hash}.bin", blake3::hash(PEER.as_bytes())));
        assert!(path.is_file());
        if availability == Availability::Missing {
            std::fs::remove_file(path).unwrap();
        } else if availability == Availability::Corrupt {
            std::fs::write(path, [0xff, 0xff, 0xff]).unwrap();
        } else {
            std::fs::write(path, message(1, 42).encode_to_vec()).unwrap();
        }
    }
    let conflicting = message(1, 99);
    let worker_tracker = tracker.clone();
    let worker_original = original.clone();
    let worker_conflict = conflicting.clone();
    let (sender, receiver) = mpsc::sync_channel(1);
    let worker = std::thread::spawn(move || {
        let content = digest(&worker_conflict);
        let replay = mesh_replay_digest(&content);
        let rejection = worker_tracker
            .observe_authenticated(PEER, 1, content, replay, &worker_conflict, NOW)
            .expect_err("a conflicting dot must be rejected");
        let ready = worker_tracker.durable_backend_ready();
        // A rejected conflict cannot consume its replay identity or poison the store.
        let next = message(7, 99);
        let accepted_after_rejection = worker_tracker
            .observe_authenticated(PEER, 7, content, replay, &next, NOW)
            .is_ok();
        let repacked = message(8, 99);
        let rejected_replay_after_acceptance = matches!(
            worker_tracker.observe_authenticated(PEER, 8, content, replay, &repacked, NOW),
            Err(EquivocationError::ReplayDetected(found)) if found == replay
        );
        sender
            .send(Outcome {
                rejection,
                ready,
                accepted_after_rejection,
                rejected_replay_after_acceptance,
                original: worker_original,
                conflicting: worker_conflict,
            })
            .unwrap();
    });
    let outcome = receiver
        .recv_timeout(Duration::from_secs(2))
        .expect("aged-proof handler failed to return within the regression liveness bound");
    worker.join().unwrap();
    assert_eq!(outcome.ready, availability != Availability::MemoryOnly);
    assert!(outcome.accepted_after_rejection);
    assert!(outcome.rejected_replay_after_acceptance);
    outcome
}

#[test]
fn persistent_aged_proof_returns_original_signed_frames_without_deadlock() {
    let outcome = run_case(Availability::Present);
    let EquivocationError::EquivocationDetected(proof) = outcome.rejection else {
        panic!("available original frame must produce the existing proof outcome");
    };
    assert_eq!(proof.producer_spiffe_id, PEER);
    assert_eq!(proof.sequence_dot, 1);
    let frames = [proof.message_1.unwrap(), proof.message_2.unwrap()];
    let mut actual = frames
        .iter()
        .map(Message::encode_to_vec)
        .collect::<Vec<_>>();
    let mut expected = vec![
        outcome.original.encode_to_vec(),
        outcome.conflicting.encode_to_vec(),
    ];
    actual.sort();
    expected.sort();
    assert_eq!(
        actual, expected,
        "never reconstruct a replacement for an earlier signed frame"
    );
    let key = SigningKey::from_bytes(&[77; 32]).verifying_key();
    for frame in frames {
        let evidence = frame.evidence.as_ref().unwrap();
        let signature = Signature::from_slice(&evidence.signatures[0].sig).unwrap();
        key.verify_strict(
            &compute_dsse_pae(&evidence.payload_type, &evidence.payload),
            &signature,
        )
        .unwrap();
    }
}

fn assert_unavailable(outcome: Outcome) {
    let EquivocationError::EquivocationEvidenceUnavailable {
        producer_spiffe_id,
        sequence_dot,
        first_content_digest,
        second_content_digest,
    } = outcome.rejection
    else {
        panic!("missing prior bytes must remain unavailable, never fabricated")
    };
    assert_eq!(producer_spiffe_id, PEER);
    assert_eq!(sequence_dot, 1);
    assert_eq!(first_content_digest, digest(&outcome.original));
    assert_eq!(second_content_digest, digest(&outcome.conflicting));
}

#[test]
fn missing_aged_frame_is_unavailable_without_blocking_or_poisoning() {
    assert_unavailable(run_case(Availability::Missing));
}

#[test]
fn malformed_aged_frame_is_unavailable_without_blocking_or_poisoning() {
    assert_unavailable(run_case(Availability::Corrupt));
}

#[test]
fn memory_only_cache_miss_remains_unavailable() {
    assert_unavailable(run_case(Availability::MemoryOnly));
}

#[test]
fn misbound_aged_frame_is_unavailable_without_poisoning_replay_state() {
    assert_unavailable(run_case(Availability::Misbound));
}

fn vault() -> (tempfile::TempDir, DurableEquivocationProofStore) {
    let root = tempfile::tempdir().unwrap();
    std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let store = DurableEquivocationProofStore::open(root.path()).unwrap();
    (root, store)
}

fn proof_path(root: &std::path::Path, content: &[u8; 32]) -> std::path::PathBuf {
    let hex = content
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    root.join("proof-vault")
        .join(format!("{}_1_{hex}.bin", blake3::hash(PEER.as_bytes())))
}

fn write_private(path: &std::path::Path, bytes: &[u8]) {
    std::fs::write(path, bytes).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
}

fn frame_of_size(size: usize) -> MeshEvidenceMessage {
    let mut frame = message(1, 1);
    // Padding changes only transport metadata; the signed payload remains intact.
    let (mut low, mut high) = (0, size);
    while low < high {
        let middle = low + (high - low) / 2;
        frame.trace_id = "x".repeat(middle);
        if frame.encoded_len() < size {
            low = middle + 1;
        } else {
            high = middle;
        }
    }
    frame.trace_id = "x".repeat(low);
    assert_eq!(frame.encoded_len(), size);
    frame
}

#[test]
fn proof_vault_exact_wire_ceiling_and_read_only_frame_round_trip() {
    let (root, store) = vault();
    let frame = frame_of_size(kargus_mesh::codec::MAX_FRAME_SIZE);
    let content = digest(&frame);
    store.store_frame(PEER, 1, &content, &frame).unwrap();
    let path = proof_path(root.path(), &content);
    assert_eq!(std::fs::metadata(&path).unwrap().len(), 65_536);
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o400)).unwrap();
    let loaded = store.load_frame(PEER, 1, &content).unwrap().unwrap();
    assert_eq!(loaded.encode_to_vec(), frame.encode_to_vec());
}

#[test]
fn proof_vault_writer_rejects_oversize_before_touching_files() {
    let (root, store) = vault();
    let frame = frame_of_size(kargus_mesh::codec::MAX_FRAME_SIZE + 1);
    let content = digest(&frame);
    let target = proof_path(root.path(), &content);
    let temporary = target.with_extension("bin.tmp");
    write_private(&temporary, b"owned sentinel");
    assert!(store.store_frame(PEER, 1, &content, &frame).is_err());
    assert!(!target.exists());
    assert_eq!(std::fs::read(temporary).unwrap(), b"owned sentinel");
}

#[test]
fn proof_vault_reader_rejects_oversize_even_when_protobuf_is_valid() {
    let (root, store) = vault();
    let frame = frame_of_size(kargus_mesh::codec::MAX_FRAME_SIZE + 1);
    let content = digest(&frame);
    write_private(&proof_path(root.path(), &content), &frame.encode_to_vec());
    assert!(store.load_frame(PEER, 1, &content).is_err());
}

fn malformed_bindings() -> Vec<(&'static str, MeshEvidenceMessage)> {
    let mut cases = Vec::new();
    let original = message(1, 1);
    let mut frame = original.clone();
    frame.header.as_mut().unwrap().sender_spiffe_id = "spiffe://fixture.invalid/other".into();
    cases.push(("wrong producer", frame));
    let mut frame = original.clone();
    frame.header.as_mut().unwrap().sequence_dot = 2;
    cases.push(("wrong sequence", frame));
    cases.push((
        "different valid signed payload at requested filename",
        message(1, 2),
    ));
    let mut frame = original.clone();
    frame.payload_digest[0] ^= 1;
    cases.push(("wrong payload digest", frame));
    let mut frame = original.clone();
    frame.header = None;
    cases.push(("absent header", frame));
    let mut frame = original.clone();
    frame.evidence = None;
    cases.push(("absent evidence", frame));
    let mut frame = original.clone();
    frame.evidence.as_mut().unwrap().signatures.clear();
    cases.push(("absent signature", frame));
    let mut frame = original.clone();
    let evidence = frame.evidence.as_mut().unwrap();
    evidence.signatures.push(evidence.signatures[0].clone());
    cases.push(("multiple signatures", frame));
    let mut frame = original.clone();
    frame.evidence.as_mut().unwrap().signatures[0].sig.pop();
    cases.push(("short signature", frame));
    let mut frame = original;
    frame.evidence.as_mut().unwrap().signatures[0]
        .key_id
        .clear();
    cases.push(("absent key identifier", frame));
    cases
}

#[test]
fn proof_vault_reader_binds_decoded_frame_to_request() {
    let expected = digest(&message(1, 1));
    let mut accepted = Vec::new();
    for (name, frame) in malformed_bindings() {
        let (root, store) = vault();
        write_private(&proof_path(root.path(), &expected), &frame.encode_to_vec());
        if store.load_frame(PEER, 1, &expected).is_ok() {
            accepted.push(name);
        }
    }
    assert!(
        accepted.is_empty(),
        "unrejected malformed files: {accepted:?}"
    );
}

#[test]
fn proof_vault_writer_rejects_misbound_frames_before_publishing() {
    let expected = digest(&message(1, 1));
    let mut accepted = Vec::new();
    for (name, frame) in malformed_bindings() {
        let (root, store) = vault();
        if store.store_frame(PEER, 1, &expected, &frame).is_ok()
            || std::fs::read_dir(root.path().join("proof-vault"))
                .unwrap()
                .next()
                .is_some()
        {
            accepted.push(name);
        }
    }
    assert!(
        accepted.is_empty(),
        "published malformed inputs: {accepted:?}"
    );
}

#[test]
fn proof_vault_missing_file_and_nonempty_key_alias_remain_supported() {
    let (_root, store) = vault();
    let mut frame = message(1, 1);
    let content = digest(&frame);
    assert!(store.load_frame(PEER, 1, &content).unwrap().is_none());
    // Structural acceptance is distinct from the receiver's enrollment/auth checks.
    frame.evidence.as_mut().unwrap().signatures[0].key_id = "fixture-enrolled-key-alias".into();
    store.store_frame(PEER, 1, &content, &frame).unwrap();
    assert_eq!(store.load_frame(PEER, 1, &content).unwrap().unwrap(), frame);
}

#[test]
fn proof_vault_invalid_request_keys_are_rejected_without_file_mutation() {
    let (root, store) = vault();
    let frame = message(1, 1);
    let content = digest(&frame);
    for (peer, slot) in [(String::new(), 1), ("x".repeat(513), 1), (PEER.into(), 0)] {
        assert!(store.store_frame(&peer, slot, &content, &frame).is_err());
        assert!(store.load_frame(&peer, slot, &content).is_err());
    }
    assert_eq!(
        std::fs::read_dir(root.path().join("proof-vault"))
            .unwrap()
            .count(),
        0
    );
}

#[test]
fn proof_vault_nonregular_or_shared_files_never_become_proofs() {
    use std::os::unix::ffi::OsStrExt;
    let content = digest(&message(1, 1));
    for kind in [
        "fifo",
        "symlink",
        "hardlink",
        "directory",
        "public-mode",
        "empty",
    ] {
        let (root, store) = vault();
        let path = proof_path(root.path(), &content);
        let owned = root.path().join("owned-frame");
        match kind {
            "fifo" => {
                let c_path = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
                // SAFETY: owned temporary pathname is NUL terminated and remains alive.
                assert_eq!(unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) }, 0);
            }
            "directory" => std::fs::create_dir(&path).unwrap(),
            "empty" => write_private(&path, b""),
            "public-mode" => {
                write_private(&path, &message(1, 1).encode_to_vec());
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
            }
            _ => {
                write_private(&owned, &message(1, 1).encode_to_vec());
                if kind == "symlink" {
                    std::os::unix::fs::symlink(&owned, &path).unwrap();
                } else {
                    std::fs::hard_link(&owned, &path).unwrap();
                }
            }
        }
        let (sender, receiver) = mpsc::sync_channel(1);
        let worker = std::thread::spawn(move || {
            sender
                .send(!matches!(store.load_frame(PEER, 1, &content), Ok(Some(_))))
                .unwrap();
        });
        assert!(
            receiver.recv_timeout(Duration::from_secs(2)).expect(kind),
            "{kind}"
        );
        worker.join().unwrap();
    }
}
