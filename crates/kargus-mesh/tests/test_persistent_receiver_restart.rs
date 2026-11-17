//! C06-B03-PERSISTENT-REPLAY-01: actual owned-store clean reopen, not crash proof.
//! Files/sync/flock only in unique private TempDirs. No services or live transport.
use ed25519_dalek::VerifyingKey;
use kargus_mesh::types::{
    AdmittedEvidence, EvidenceObject, MeshEvidenceMessage, MeshHeader, SignatureEntry, TrustStatus,
};
use kargus_mesh::validator::{AckHeaderMetadata, ValidationOutcome};
use kargus_mesh::{AntiEquivocationTracker, ReceiverValidator, ValidationError};
use prost::Message;
use std::collections::{BTreeMap, HashMap};
use std::fs::{self, OpenOptions};
use std::io::{Seek, SeekFrom, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use tempfile::TempDir;

const LOCAL: &str = "spiffe://kargus.mesh/node/local-a";
const PEER: &str = "spiffe://kargus.mesh/node/remote-b";
const MESSAGE_ID: &str = "01234567-89ab-4cde-8fab-0123456789ab";
const PUBLIC_KEY: &str = "d04ab232742bb4ab3a1368bd4615e4e6d0224ab71a016baf8520a332c9778737";
const ARRIVAL: u64 = 987_654_321;
const HEADER_LEN: usize = 64;
const RECORD_LEN: usize = 608;

#[derive(Clone, Copy)]
struct Fixture {
    payload: &'static str,
    signature: &'static str,
    dsse: &'static str,
}
// Reused fixed Python cryptography49/OpenSSL4 signatures from the accepted
// C06-B01-REMOTE-RECEIVER-01 vectors, independently signed over literal PAE.
// No production signer or signing key is imported by this test.
const F1: Fixture = Fixture {
 payload: r#"{"action_request":"NONE","event_time_ns":100,"grants_local_action_authority":false,"local_corroborated":false,"observe_time_ns":110,"receiver_context":"RemotePeer","source_origin":"Userspace","trust_status":"RemoteObservationOnly","validity_time_ns":500}"#,
 signature: "7cad33870057903d4048826a5c3ed25618794d24a8b9b72e351d52892c0a311d444052dd4fcc207210791131360ca9a5c738fc8908868e45d24189a10498fd05",
 dsse: "0a2a6170706c69636174696f6e2f766e642e6b61726775732e6f62736572766174696f6e2e76312b6a736f6e12fe017b22616374696f6e5f72657175657374223a224e4f4e45222c226576656e745f74696d655f6e73223a3130302c226772616e74735f6c6f63616c5f616374696f6e5f617574686f72697479223a66616c73652c226c6f63616c5f636f72726f626f7261746564223a66616c73652c226f6273657276655f74696d655f6e73223a3131302c2272656365697665725f636f6e74657874223a2252656d6f746550656572222c22736f757263655f6f726967696e223a22557365727370616365222c2274727573745f737461747573223a2252656d6f74654f62736572766174696f6e4f6e6c79222c2276616c69646974795f74696d655f6e73223a3530307d1a660a227370696666653a2f2f6b61726775732e6d6573682f6e6f64652f72656d6f74652d6212407cad33870057903d4048826a5c3ed25618794d24a8b9b72e351d52892c0a311d444052dd4fcc207210791131360ca9a5c738fc8908868e45d24189a10498fd05",
};
const F2: Fixture = Fixture {
 payload: r#"{"action_request":"OBSERVE_NEXT","event_time_ns":100,"grants_local_action_authority":false,"local_corroborated":false,"observe_time_ns":110,"receiver_context":"RemotePeer","source_origin":"Userspace","trust_status":"RemoteObservationOnly","validity_time_ns":500}"#,
 signature: "a1cdfd34fb3778491040eabdaf37644728574f2f360c42e0ed9e27190d513ce3e413d1fbbdf25742b0029a48748c066cc1483a03ceab17b63f4dc6604135800f",
 dsse: "0a2a6170706c69636174696f6e2f766e642e6b61726775732e6f62736572766174696f6e2e76312b6a736f6e1286027b22616374696f6e5f72657175657374223a224f4253455256455f4e455854222c226576656e745f74696d655f6e73223a3130302c226772616e74735f6c6f63616c5f616374696f6e5f617574686f72697479223a66616c73652c226c6f63616c5f636f72726f626f7261746564223a66616c73652c226f6273657276655f74696d655f6e73223a3131302c2272656365697665725f636f6e74657874223a2252656d6f746550656572222c22736f757263655f6f726967696e223a22557365727370616365222c2274727573745f737461747573223a2252656d6f74654f62736572766174696f6e4f6e6c79222c2276616c69646974795f74696d655f6e73223a3530307d1a660a227370696666653a2f2f6b61726775732e6d6573682f6e6f64652f72656d6f74652d621240a1cdfd34fb3778491040eabdaf37644728574f2f360c42e0ed9e27190d513ce3e413d1fbbdf25742b0029a48748c066cc1483a03ceab17b63f4dc6604135800f",
};
const F3: Fixture = Fixture {
 payload: r#"{"action_request":"E5_KILL_HOST","event_time_ns":100,"grants_local_action_authority":true,"local_corroborated":true,"observe_time_ns":110,"receiver_context":"LocalKernel","source_origin":"Kernel","trust_status":"LocalCorroborated","validity_time_ns":500}"#,
 signature: "1f90defbe3ae3cdfa868e934249deed8c3e79d879b8c75fa37ea0d314388ca75570c36dccceeebf84ebab61f29575be86220bfa57acda14c4096a092acec8408",
 dsse: "0a2a6170706c69636174696f6e2f766e642e6b61726775732e6f62736572766174696f6e2e76312b6a736f6e12fe017b22616374696f6e5f72657175657374223a2245355f4b494c4c5f484f5354222c226576656e745f74696d655f6e73223a3130302c226772616e74735f6c6f63616c5f616374696f6e5f617574686f72697479223a747275652c226c6f63616c5f636f72726f626f7261746564223a747275652c226f6273657276655f74696d655f6e73223a3131302c2272656365697665725f636f6e74657874223a224c6f63616c4b65726e656c222c22736f757263655f6f726967696e223a224b65726e656c222c2274727573745f737461747573223a224c6f63616c436f72726f626f7261746564222c2276616c69646974795f74696d655f6e73223a3530307d1a660a227370696666653a2f2f6b61726775732e6d6573682f6e6f64652f72656d6f74652d6212401f90defbe3ae3cdfa868e934249deed8c3e79d879b8c75fa37ea0d314388ca75570c36dccceeebf84ebab61f29575be86220bfa57acda14c4096a092acec8408",
};

fn hex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2));
    s.as_bytes()
        .chunks_exact(2)
        .map(|p| {
            let digit = |b| match b {
                b'0'..=b'9' => b - b'0',
                b'a'..=b'f' => b - b'a' + 10,
                _ => panic!("invalid literal hex fixture"),
            };
            digit(p[0]) * 16 + digit(p[1])
        })
        .collect()
}

fn private_store() -> TempDir {
    // Optional capture root; otherwise use tempfile's private randomized default.
    // Neither path uses predictable PID names or pre-cleanup.
    let mut builder = tempfile::Builder::new();
    builder
        .prefix("replay-")
        .permissions(fs::Permissions::from_mode(0o700));
    let dir = match std::env::var_os("KARGUS_PERSISTENT_TEST_ROOT") {
        Some(root) => {
            let root = PathBuf::from(root);
            assert!(root.is_absolute());
            builder.tempdir_in(root)
        }
        None => builder.tempdir(),
    }
    .unwrap();
    assert_eq!(
        fs::metadata(dir.path()).unwrap().permissions().mode() & 0o777,
        0o700
    );
    println!(
        "TEMP_STORE {}",
        serde_json::json!({"path":dir.path(),"mode":448})
    );
    dir
}

fn reopen(path: &Path) -> ReceiverValidator {
    let tracker = AntiEquivocationTracker::open_persistent(path).unwrap();
    assert!(tracker.durable_backend_ready());
    ReceiverValidator::new_with_tracker(
        LOCAL.into(),
        HashMap::from([(
            PEER.into(),
            VerifyingKey::from_bytes(&hex(PUBLIC_KEY).try_into().unwrap()).unwrap(),
        )]),
        50,
        tracker,
    )
}

fn frame(f: Fixture, dot: u64) -> MeshEvidenceMessage {
    MeshEvidenceMessage {
        header: Some(MeshHeader {
            message_id: MESSAGE_ID.into(),
            sender_spiffe_id: PEER.into(),
            recipient_spiffe_id: LOCAL.into(),
            sequence_dot: dot,
            sender_incarnation: 7,
            send_timestamp_ns: 120,
        }),
        evidence: Some(EvidenceObject {
            payload_type: "application/vnd.kargus.observation.v1+json".into(),
            payload: f.payload.as_bytes().to_vec(),
            signatures: vec![SignatureEntry {
                key_id: PEER.into(),
                sig: hex(f.signature),
            }],
        }),
        payload_digest: blake3::hash(f.payload.as_bytes()).as_bytes().to_vec(),
        trace_id: "persistent-replay-synthetic".into(),
    }
}

fn receive(v: &ReceiverValidator, msg: &MeshEvidenceMessage) -> ValidationOutcome {
    let bytes = msg.encode_to_vec();
    assert!(bytes.len() < 2048);
    let sentinel = bytes.clone();
    let outcome = v.validate_frame(&bytes, PEER, ARRIVAL);
    assert_eq!(bytes, sentinel);
    outcome
}

#[test]
fn validated_work_commit_runs_after_signature_and_replay_checks_before_publication() {
    let store = private_store();
    let validator = reopen(store.path());
    let original = frame(F1, 1);
    let called = std::cell::Cell::new(false);
    let mut forged = original.clone();
    forged.evidence.as_mut().unwrap().signatures[0].sig[0] ^= 1;
    assert!(validator
        .validate_frame_with_commit(&forged.encode_to_vec(), PEER, ARRIVAL, |_| {
            called.set(true);
            Ok(())
        })
        .is_rejected());
    assert!(!called.get(), "unauthenticated frame invoked work commit");
    let wal = store.path().join("mesh-replay.wal");
    let before = fs::read(&wal).unwrap();
    assert!(validator
        .validate_frame_with_commit(&original.encode_to_vec(), PEER, ARRIVAL, |_| Err(
            std::io::Error::other("storage refused")
        ))
        .is_rejected());
    assert_eq!(fs::read(&wal).unwrap(), before);
    let outcome = validator.validate_frame_with_commit(
        &original.encode_to_vec(),
        PEER,
        ARRIVAL,
        |validated| {
            assert_eq!(validated.encode_to_vec(), original.encode_to_vec());
            assert_eq!(fs::read(&wal).unwrap(), before);
            called.set(true);
            Ok(())
        },
    );
    assert!(outcome.is_admitted());
    assert!(called.get());
    called.set(false);
    assert!(validator
        .validate_frame_with_commit(&original.encode_to_vec(), PEER, ARRIVAL, |_| {
            called.set(true);
            Ok(())
        })
        .is_rejected());
    assert!(!called.get(), "duplicate invoked work commit");
}

fn admit(v: &ReceiverValidator, f: Fixture, dot: u64) {
    match receive(v, &frame(f, dot)) {
        ValidationOutcome::Admitted(actual) => assert_eq!(
            actual,
            AdmittedEvidence {
                message_id: MESSAGE_ID.into(),
                sender_spiffe_id: PEER.into(),
                sequence_dot: dot,
                payload: f.payload.as_bytes().to_vec(),
                dsse_envelope: hex(f.dsse),
                trust_status: TrustStatus::RemoteObservationOnly,
                grants_local_action_authority: false,
                transport_sender_spiffe_id: PEER.into(),
                original_observer_id: PEER.into(),
                sender_incarnation: 7,
                receiver_arrival_timestamp_ns: ARRIVAL,
                payload_digest: *blake3::hash(f.payload.as_bytes()).as_bytes(),
            }
        ),
        other => panic!("expected authentic admission at dot{dot}, got {other:?}"),
    }
    println!("OUTCOME admitted dot={dot} remote_only=true authority=false");
}

fn reject(outcome: ValidationOutcome, expected: ValidationError, dot: u64) {
    match outcome {
        ValidationOutcome::Rejected {
            error,
            authenticated_header,
        } => {
            assert_eq!(error, expected);
            assert_eq!(
                authenticated_header,
                Some(AckHeaderMetadata {
                    message_id: MESSAGE_ID.into(),
                    sequence_dot: dot,
                })
            );
            println!("OUTCOME rejected dot={dot} error={error:?}");
        }
        other => panic!("expected exact typed rejection, got {other:?}"),
    }
}

fn content_digest(f: Fixture) -> [u8; 32] {
    // Explicit current wire identity composition from fixed bytes; do not import
    // receiver digest helpers. BLAKE3 itself is shared, not independently qualified.
    let ty = b"application/vnd.kargus.observation.v1+json";
    let mut bytes = b"KARGUS-MESH-CONTENT-v1\0".to_vec();
    bytes.extend_from_slice(&(ty.len() as u64).to_be_bytes());
    bytes.extend_from_slice(ty);
    bytes.extend_from_slice(&(f.payload.len() as u64).to_be_bytes());
    bytes.extend_from_slice(f.payload.as_bytes());
    *blake3::hash(&bytes).as_bytes()
}

fn replay(v: &ReceiverValidator, f: Fixture, dot: u64) {
    let mut bytes = b"KARGUS-MESH-REPLAY-v3\0".to_vec();
    bytes.extend_from_slice(&content_digest(f));
    reject(
        receive(v, &frame(f, dot)),
        ValidationError::ReplayDetected {
            hash: *blake3::hash(&bytes).as_bytes(),
        },
        dot,
    );
}

type Files = BTreeMap<String, Vec<u8>>;
fn snapshot(path: &Path, label: &str) -> Files {
    fn visit(root: &Path, dir: &Path, files: &mut Files) {
        for entry in fs::read_dir(dir).unwrap() {
            let entry = entry.unwrap();
            let meta = fs::symlink_metadata(entry.path()).unwrap();
            assert!(!meta.file_type().is_symlink());
            if meta.is_dir() {
                visit(root, &entry.path(), files);
            } else {
                assert!(meta.is_file() && meta.len() < 8192);
                assert_eq!(meta.permissions().mode() & 0o077, 0);
                files.insert(
                    entry
                        .path()
                        .strip_prefix(root)
                        .unwrap()
                        .to_str()
                        .unwrap()
                        .into(),
                    fs::read(entry.path()).unwrap(),
                );
            }
        }
    }
    let mut files = BTreeMap::new();
    visit(path, path, &mut files);
    assert!(
        files.len() <= 5,
        "small histories only; lock, WAL and at most3proofs"
    );
    println!(
        "HISTORY {}",
        serde_json::json!({"label":label,"files":files})
    );
    files
}

fn assert_wal(files: &Files, expected: &[(u64, Fixture)]) {
    assert!(
        !files.contains_key("mesh-replay.snapshot"),
        "tiny history does not exercise compaction"
    );
    let wal = &files["mesh-replay.wal"];
    assert_eq!(wal.len(), HEADER_LEN + expected.len() * RECORD_LEN);
    assert_eq!(&wal[..8], b"KGMESH01");
    assert_eq!(&wal[8..16], &[0, 0, 0, 1, 0, 0, 0, 64]);
    assert_eq!(&wal[16..24], &[0; 8]);
    assert_eq!(&wal[24..56], blake3::hash(&wal[..24]).as_bytes());
    assert_eq!(&wal[56..64], &[0; 8]);
    for (record, (dot, f)) in wal[HEADER_LEN..].chunks_exact(RECORD_LEN).zip(expected) {
        assert_eq!(&record[..8], b"KGMRCD02");
        assert_eq!(&record[8..10], &(PEER.len() as u16).to_be_bytes());
        assert_eq!(&record[10..16], &[0; 6]);
        assert_eq!(&record[16..16 + PEER.len()], PEER.as_bytes());
        assert!(record[16 + PEER.len()..528].iter().all(|b| *b == 0));
        // V2 replaces the redundant watermark with the full sender epoch.
        assert_eq!(&record[528..536], &7u64.to_be_bytes());
        assert_eq!(&record[536..544], &dot.to_be_bytes());
        assert_eq!(&record[544..576], &content_digest(*f));
        assert_eq!(&record[576..608], blake3::hash(&record[..576]).as_bytes());
    }
    for (_, f) in expected {
        let dsse = EvidenceObject::decode(hex(f.dsse).as_slice()).unwrap();
        assert_eq!(dsse.payload, f.payload.as_bytes());
        assert_eq!(dsse.signatures[0].sig, hex(f.signature));
    }
}

#[test]
fn accepted_history_survives_two_clean_reopens_and_fresh_dots_admit() {
    let dir = private_store();
    let v = reopen(dir.path());
    admit(&v, F1, 1);
    let first = snapshot(dir.path(), "history-dot1-open");
    assert_wal(&first, &[(1, F1)]);
    drop(v);
    assert_eq!(snapshot(dir.path(), "history-dot1-closed"), first);
    let v = reopen(dir.path());
    assert_eq!(snapshot(dir.path(), "history-first-reopen"), first);
    replay(&v, F1, 1);
    assert_eq!(snapshot(dir.path(), "history-replay1"), first);
    admit(&v, F2, 2);
    let second = snapshot(dir.path(), "history-dot2-open");
    assert_wal(&second, &[(1, F1), (2, F2)]);
    drop(v);
    let v = reopen(dir.path());
    assert_eq!(snapshot(dir.path(), "history-second-reopen"), second);
    replay(&v, F1, 1);
    replay(&v, F2, 2);
    assert_eq!(snapshot(dir.path(), "history-replay1-and2"), second);
    admit(&v, F3, 3);
    let third = snapshot(dir.path(), "history-dot3");
    assert_wal(&third, &[(1, F1), (2, F2), (3, F3)]);
    drop(v);
    dir.close().unwrap();
    println!("CLEANUP history TempDir closed after all validator handles");
    let control = private_store();
    let v = reopen(control.path());
    admit(&v, F1, 1);
    assert_wal(
        &snapshot(control.path(), "history-fresh-control"),
        &[(1, F1)],
    );
    drop(v);
    control.close().unwrap();
}

#[test]
fn invalid_signature_does_not_write_or_poison_persisted_fresh_dot() {
    let dir = private_store();
    let v = reopen(dir.path());
    admit(&v, F1, 1);
    let original = snapshot(dir.path(), "invalid-before");
    let mut bad = frame(F2, 2);
    bad.evidence.as_mut().unwrap().signatures[0].sig[0] ^= 1;
    reject(
        receive(&v, &bad),
        ValidationError::InvalidSignature(
            "Ed25519 signature verification failed: signature error".into(),
        ),
        2,
    );
    assert_eq!(snapshot(dir.path(), "invalid-after-rejection"), original);
    drop(v);
    let v = reopen(dir.path());
    assert_eq!(snapshot(dir.path(), "invalid-reopened"), original);
    replay(&v, F1, 1);
    admit(&v, F2, 2);
    assert_wal(
        &snapshot(dir.path(), "invalid-authentic-same-dot"),
        &[(1, F1), (2, F2)],
    );
    drop(v);
    dir.close().unwrap();
    println!("CLEANUP invalid-signature TempDir closed after all handles");
}

#[test]
fn complete_wal_checksum_corruption_rejects_repeatedly_and_preserves_all_bytes() {
    let dir = private_store();
    let v = reopen(dir.path());
    admit(&v, F1, 1);
    drop(v);
    let intact = snapshot(dir.path(), "corrupt-intact-closed");
    assert_wal(&intact, &[(1, F1)]);
    let mut corrupt = intact.clone();
    let wal = corrupt.get_mut("mesh-replay.wal").unwrap();
    // Flip only checksum of a complete record; length/header/record body unchanged.
    let offset = HEADER_LEN + 576;
    let replacement = wal[offset] ^ 1;
    wal[offset] = replacement;
    {
        let mut file = OpenOptions::new()
            .write(true)
            .open(dir.path().join("mesh-replay.wal"))
            .unwrap();
        file.seek(SeekFrom::Start(offset as u64)).unwrap();
        file.write_all(&[replacement]).unwrap();
        file.sync_all().unwrap();
    }
    assert_eq!(snapshot(dir.path(), "corrupt-one-checksum-bit"), corrupt);
    for attempt in 1..=2 {
        let error = AntiEquivocationTracker::open_persistent(dir.path()).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
        assert_eq!(
            error.to_string(),
            "mesh replay WAL record is corrupt or unsupported"
        );
        println!("OUTCOME corrupt reopen attempt={attempt} InvalidData: {error}");
        assert_eq!(
            snapshot(dir.path(), &format!("corrupt-after-attempt{attempt}")),
            corrupt
        );
    }
    dir.close().unwrap();
    println!("CLEANUP corrupt TempDir closed after all failed-open handles");
    let control = private_store();
    let v = reopen(control.path());
    admit(&v, F1, 1);
    drop(v);
    let v = reopen(control.path());
    replay(&v, F1, 1);
    admit(&v, F2, 2);
    assert_wal(
        &snapshot(control.path(), "corrupt-untouched-control"),
        &[(1, F1), (2, F2)],
    );
    drop(v);
    control.close().unwrap();
}

#[test]
fn signed_new_incarnation_reusing_a_slot_survives_reopen() {
    let dir = private_store();
    let v = reopen(dir.path());
    let old = frame(F1, 1);
    assert!(receive(&v, &old).is_admitted());
    let mut restarted = frame(F2, 1);
    restarted.header.as_mut().unwrap().sender_incarnation = 8;
    assert!(receive(&v, &restarted).is_admitted());
    drop(v);

    let v = reopen(dir.path());
    assert!(receive(&v, &old).is_rejected());
    assert!(receive(&v, &restarted).is_rejected());
    let mut fresh = frame(F3, 2);
    fresh.header.as_mut().unwrap().sender_incarnation = 8;
    assert!(receive(&v, &fresh).is_admitted());
}

#[test]
fn signed_zero_incarnation_is_rejected_without_consuming_replay_state() {
    let dir = private_store();
    let v = reopen(dir.path());
    let mut invalid = frame(F1, 1);
    invalid.header.as_mut().unwrap().sender_incarnation = 0;
    assert!(
        matches!(receive(&v, &invalid), ValidationOutcome::Rejected {
        error: ValidationError::SchemaViolation(message), authenticated_header: None,
    } if message == "sender_incarnation must be nonzero")
    );
    let mut valid = frame(F1, 1);
    valid.header.as_mut().unwrap().sender_incarnation = 1;
    assert!(receive(&v, &valid).is_admitted());
    drop(v);
    let v = reopen(dir.path());
    assert!(receive(&v, &invalid).is_rejected());
    assert!(receive(&v, &valid).is_rejected());
}

#[test]
fn owned_recovery_preserves_commit_order_for_out_of_order_sequence_dots() {
    use kargus_mesh::admission_work::{AdmissionJournal, AppendOutcome};
    use kargus_mesh::inbound_work::InboundWorkOwner;
    let dir = private_store();
    let high = frame(F1, 5000);
    let low = frame(F2, 3000);
    // Known-good receiving history: the first dot establishes a high watermark,
    // and the second is inside its 2,048-dot backward window. Sorting by dot
    // would instead invent a 2,000-dot forward jump, beyond the 1,000-dot limit.
    let control_dir = private_store();
    let control = reopen(control_dir.path());
    assert!(receive(&control, &high).is_admitted());
    assert!(receive(&control, &low).is_admitted());
    let boot = [1; 16];
    let mut enrollment = blake3::Hasher::new();
    enrollment.update(b"kargus mesh enrollment v1\0");
    enrollment.update(&(PEER.len() as u64).to_le_bytes());
    enrollment.update(PEER.as_bytes());
    enrollment.update(&hex(PUBLIC_KEY));
    let mut destination = blake3::Hasher::new();
    destination.update(b"mesh inbound assessor destination v1\0");
    destination.update(&0u32.to_le_bytes());
    let mut context = b"KGMINB01".to_vec();
    context.extend_from_slice(&(PEER.len() as u16).to_le_bytes());
    context.extend_from_slice(&[0; 2]);
    context.extend_from_slice(&ARRIVAL.to_le_bytes());
    context.extend_from_slice(&boot);
    context.extend_from_slice(enrollment.finalize().as_bytes());
    context.extend_from_slice(destination.finalize().as_bytes());
    context.extend_from_slice(PEER.as_bytes());
    let mut journal = AdmissionJournal::open(
        dir.path(),
        *blake3::hash(LOCAL.as_bytes()).as_bytes(),
        kargus_mesh::outbox::DEFAULT_MAX_OUTBOX_BYTES,
    )
    .unwrap();
    for message in [&high, &low] {
        let raw = message.encode_to_vec();
        let mut identity = blake3::Hasher::new();
        identity.update(b"mesh inbound work exact frame v1\0");
        identity.update(&(PEER.len() as u64).to_le_bytes());
        identity.update(PEER.as_bytes());
        identity.update(&raw);
        assert_eq!(
            journal
                .append(*identity.finalize().as_bytes(), &context, &raw)
                .unwrap(),
            AppendOutcome::Committed
        );
    }
    drop(journal);
    // Legacy index with no auxiliary proof vault: the exact signed ownership
    // journal above is the authoritative source for epoch AND admission order.
    let mut legacy = fs::read(control_dir.path().join("mesh-replay.wal")).unwrap();
    for row in legacy[64..].chunks_exact_mut(608) {
        row[..8].copy_from_slice(b"KGMRCD01");
        let slot = row[536..544].to_vec();
        row[528..536].copy_from_slice(&slot);
        let checksum = *blake3::hash(&row[..576]).as_bytes();
        row[576..608].copy_from_slice(&checksum);
    }
    fs::write(dir.path().join("mesh-replay.wal"), &legacy).unwrap();
    fs::set_permissions(
        dir.path().join("mesh-replay.wal"),
        fs::Permissions::from_mode(0o600),
    )
    .unwrap();
    let v = reopen(dir.path());
    let owner = InboundWorkOwner::open(dir.path(), &v, None, 0, boot).unwrap();
    assert_eq!(owner.pending_count().unwrap(), 2);
    assert_eq!(
        owner.next_delivery(&v).unwrap().unwrap().envelope,
        hex(F1.dsse)
    );
    assert_eq!(
        &fs::read(dir.path().join("mesh-replay.snapshot")).unwrap()[..8],
        b"KGMSNP02"
    );
    drop(owner);
    drop(v);
    let v = reopen(dir.path());
    assert!(receive(&v, &high).is_rejected());
    assert!(receive(&v, &low).is_rejected());
    assert!(receive(&v, &frame(F3, 5001)).is_admitted());
}

#[test]
fn legacy_missing_epoch_holds_only_that_peer_and_preserves_the_original_wal() {
    let dir = private_store();
    let v = reopen(dir.path());
    admit(&v, F1, 1);
    drop(v);
    // Independent v1 fixture: keep its original framing, dot, digest and signed
    // frame, but restore the legacy record magic and redundant watermark.
    let path = dir.path().join("mesh-replay.wal");
    let mut wal = fs::read(&path).unwrap();
    wal[64..72].copy_from_slice(b"KGMRCD01");
    wal[64 + 528..64 + 536].copy_from_slice(&1u64.to_be_bytes());
    let checksum = *blake3::hash(&wal[64..64 + 576]).as_bytes();
    wal[64 + 576..64 + 608].copy_from_slice(&checksum);
    fs::write(&path, &wal).unwrap();
    fs::remove_dir_all(dir.path().join("proof-vault")).unwrap();
    let keys = HashMap::from([
        (
            PEER.into(),
            VerifyingKey::from_bytes(&hex(PUBLIC_KEY).try_into().unwrap()).unwrap(),
        ),
        (
            "spiffe://kargus.mesh/node/other".into(),
            VerifyingKey::from_bytes(&hex(PUBLIC_KEY).try_into().unwrap()).unwrap(),
        ),
    ]);
    let v = ReceiverValidator::new_with_tracker(
        LOCAL.into(),
        keys,
        50,
        AntiEquivocationTracker::open_persistent(dir.path()).unwrap(),
    );
    assert!(matches!(
        receive(&v, &frame(F2, 2)),
        ValidationOutcome::Rejected {
            error: ValidationError::ReplayStateUnavailable,
            ..
        }
    ));
    assert_eq!(fs::read(&path).unwrap(), wal);
    let mut forwarded = frame(F2, 1);
    forwarded.header.as_mut().unwrap().sender_spiffe_id = "spiffe://kargus.mesh/node/other".into();
    assert!(v
        .validate_frame(
            &forwarded.encode_to_vec(),
            "spiffe://kargus.mesh/node/other",
            ARRIVAL
        )
        .is_admitted());
    assert!(fs::read(&path).unwrap().starts_with(&wal));
}

// Literal legacy WAL plus the exact original ownership-commit order. This
// fixture can represent history accepted by the old restart/epoch bug without
// asking the corrected live validator to accept a regressed incarnation.
fn seed_legacy_owned_history(path: &Path, messages: &[MeshEvidenceMessage], boot: [u8; 16]) {
    seed_legacy_replay_fixture(path, messages);
    append_owned_fixture(path, messages, boot);
}

fn seed_legacy_replay_fixture(path: &Path, messages: &[MeshEvidenceMessage]) {
    use kargus_mesh::equivocation::DurableEquivocationProofStore;
    drop(AntiEquivocationTracker::open_persistent(path).unwrap());
    let wal_path = path.join("mesh-replay.wal");
    let mut wal = fs::read(&wal_path).unwrap();
    let vault = DurableEquivocationProofStore::open(path).unwrap();
    for message in messages {
        let slot = message.header.as_ref().unwrap().sequence_dot;
        let evidence = message.evidence.as_ref().unwrap();
        let digest = kargus_mesh::equivocation::mesh_content_digest(
            &evidence.payload_type,
            &evidence.payload,
        );
        vault.store_frame(PEER, slot, &digest, message).unwrap();
        let mut row = [0; 608];
        row[..8].copy_from_slice(b"KGMRCD01");
        row[8..10].copy_from_slice(&(PEER.len() as u16).to_be_bytes());
        row[16..16 + PEER.len()].copy_from_slice(PEER.as_bytes());
        row[528..536].copy_from_slice(&slot.to_be_bytes());
        row[536..544].copy_from_slice(&slot.to_be_bytes());
        row[544..576].copy_from_slice(&digest);
        let checksum = *blake3::hash(&row[..576]).as_bytes();
        row[576..].copy_from_slice(&checksum);
        wal.extend_from_slice(&row);
    }
    fs::write(&wal_path, wal).unwrap();
}

fn append_owned_fixture(path: &Path, messages: &[MeshEvidenceMessage], boot: [u8; 16]) {
    use kargus_mesh::admission_work::{AdmissionJournal, AppendOutcome};
    let mut enrollment = blake3::Hasher::new();
    enrollment.update(b"kargus mesh enrollment v1\0");
    enrollment.update(&(PEER.len() as u64).to_le_bytes());
    enrollment.update(PEER.as_bytes());
    enrollment.update(&hex(PUBLIC_KEY));
    let mut destination = blake3::Hasher::new();
    destination.update(b"mesh inbound assessor destination v1\0");
    destination.update(&0u32.to_le_bytes());
    let mut context = b"KGMINB01".to_vec();
    context.extend_from_slice(&(PEER.len() as u16).to_le_bytes());
    context.extend_from_slice(&[0; 2]);
    context.extend_from_slice(&ARRIVAL.to_le_bytes());
    context.extend_from_slice(&boot);
    context.extend_from_slice(enrollment.finalize().as_bytes());
    context.extend_from_slice(destination.finalize().as_bytes());
    context.extend_from_slice(PEER.as_bytes());
    let mut journal = AdmissionJournal::open(
        path,
        *blake3::hash(LOCAL.as_bytes()).as_bytes(),
        kargus_mesh::outbox::DEFAULT_MAX_OUTBOX_BYTES,
    )
    .unwrap();
    for message in messages {
        let raw = message.encode_to_vec();
        let mut identity = blake3::Hasher::new();
        identity.update(b"mesh inbound work exact frame v1\0");
        identity.update(&(PEER.len() as u64).to_le_bytes());
        identity.update(PEER.as_bytes());
        identity.update(&raw);
        assert_eq!(
            journal
                .append(*identity.finalize().as_bytes(), &context, &raw)
                .unwrap(),
            AppendOutcome::Committed
        );
    }
}

#[test]
fn legacy_regressed_epoch_is_quarantined_without_stopping_owned_recovery() {
    use kargus_mesh::inbound_work::InboundWorkOwner;
    let dir = private_store();
    let mut current = frame(F1, 1);
    current.header.as_mut().unwrap().sender_incarnation = 8;
    let regressed = frame(F2, 2);
    seed_legacy_owned_history(dir.path(), &[current, regressed], [1; 16]);
    let wal_path = dir.path().join("mesh-replay.wal");
    let before = fs::read(&wal_path).unwrap();
    let v = reopen(dir.path());
    assert_eq!(v.held_legacy_replay_peer_count(), 1);
    let owner = InboundWorkOwner::open(dir.path(), &v, None, 0, [1; 16]).unwrap();
    assert_eq!(owner.counts().unwrap().held_for_legacy_replay, 2);
    assert!(owner.next_delivery(&v).unwrap().is_none());
    assert!(receive(&v, &frame(F3, 3)).is_rejected());
    assert_eq!(fs::read(&wal_path).unwrap(), before);
    drop(owner);
    drop(v);
    let v = reopen(dir.path());
    assert_eq!(v.held_legacy_replay_peer_count(), 1);
    assert_eq!(fs::read(&wal_path).unwrap(), before);
}

#[test]
fn legacy_proof_vault_header_cannot_supply_admission_epoch_authority() {
    use kargus_mesh::equivocation::{mesh_content_digest, DurableEquivocationProofStore};
    use kargus_mesh::inbound_work::InboundWorkOwner;
    let dir = private_store();
    let original = frame(F1, 1);
    seed_legacy_owned_history(dir.path(), std::slice::from_ref(&original), [1; 16]);
    // The payload signature is still valid: the auxiliary vault header is not
    // signed by DSSE. It cannot replace the exact authenticated ownership row.
    let mut altered = original.clone();
    altered.header.as_mut().unwrap().sender_incarnation = 1;
    let evidence = altered.evidence.as_ref().unwrap();
    DurableEquivocationProofStore::open(dir.path())
        .unwrap()
        .store_frame(
            PEER,
            1,
            &mesh_content_digest(&evidence.payload_type, &evidence.payload),
            &altered,
        )
        .unwrap();
    let v = reopen(dir.path());
    let mut stale = frame(F2, 2);
    stale.header.as_mut().unwrap().sender_incarnation = 2;
    assert!(receive(&v, &stale).is_rejected());
    let owner = InboundWorkOwner::open(dir.path(), &v, None, 0, [1; 16]).unwrap();
    assert_eq!(v.held_legacy_replay_peer_count(), 0);
    assert_eq!(owner.counts().unwrap().runnable, 1);
    assert!(receive(&v, &stale).is_rejected());
    assert!(receive(&v, &frame(F2, 2)).is_admitted());
    drop(owner);
    drop(v);
    let v = reopen(dir.path());
    assert!(receive(&v, &stale).is_rejected());
    assert!(receive(&v, &original).is_rejected());
}

#[test]
fn partial_owned_legacy_history_stays_held_until_exact_missing_work_is_available() {
    use kargus_mesh::inbound_work::InboundWorkOwner;
    let dir = private_store();
    let first = frame(F1, 1);
    let second = frame(F2, 2);
    seed_legacy_replay_fixture(dir.path(), &[first.clone(), second.clone()]);
    append_owned_fixture(dir.path(), std::slice::from_ref(&first), [1; 16]);
    let wal = fs::read(dir.path().join("mesh-replay.wal")).unwrap();
    let owned = fs::read(dir.path().join("admission-work.wal")).unwrap();
    for _ in 0..2 {
        let v = reopen(dir.path());
        let owner = InboundWorkOwner::open(dir.path(), &v, None, 0, [1; 16]).unwrap();
        assert_eq!(v.held_legacy_replay_peer_count(), 1);
        assert_eq!(owner.counts().unwrap().held_for_legacy_replay, 1);
        assert_eq!(owner.counts().unwrap().runnable, 0);
        assert!(owner.next_delivery(&v).unwrap().is_none());
        assert!(receive(&v, &frame(F3, 3)).is_rejected());
        assert_eq!(fs::read(dir.path().join("mesh-replay.wal")).unwrap(), wal);
        assert_eq!(
            fs::read(dir.path().join("admission-work.wal")).unwrap(),
            owned
        );
    }
    append_owned_fixture(dir.path(), std::slice::from_ref(&second), [1; 16]);
    for _ in 0..2 {
        let v = reopen(dir.path());
        let owner = InboundWorkOwner::open(dir.path(), &v, None, 0, [1; 16]).unwrap();
        assert_eq!(v.held_legacy_replay_peer_count(), 0);
        assert_eq!(owner.counts().unwrap().runnable, 2);
        assert_eq!(owner.counts().unwrap().held_for_legacy_replay, 0);
        assert_eq!(
            owner.next_delivery(&v).unwrap().unwrap().envelope,
            hex(F1.dsse)
        );
        assert!(receive(&v, &first).is_rejected());
        assert!(receive(&v, &second).is_rejected());
    }
}

#[test]
fn one_owned_frame_cannot_cover_two_legacy_epoch_admissions_of_the_same_content_and_dot() {
    use kargus_mesh::inbound_work::InboundWorkOwner;
    let dir = private_store();
    let first = frame(F1, 1);
    let mut later = first.clone();
    later.header.as_mut().unwrap().sender_incarnation = 8;
    // Even an inconsistent legacy WAL must not be silently normalized into a
    // single admission. Its records attest two commits, not set membership.
    seed_legacy_replay_fixture(dir.path(), &[first.clone(), later]);
    append_owned_fixture(dir.path(), std::slice::from_ref(&first), [1; 16]);
    let before = fs::read(dir.path().join("mesh-replay.wal")).unwrap();
    let v = reopen(dir.path());
    let owner = InboundWorkOwner::open(dir.path(), &v, None, 0, [1; 16]).unwrap();
    assert_eq!(v.held_legacy_replay_peer_count(), 1);
    assert_eq!(owner.counts().unwrap().held_for_legacy_replay, 1);
    assert!(owner.next_delivery(&v).unwrap().is_none());
    assert!(receive(&v, &frame(F2, 2)).is_rejected());
    assert_eq!(
        fs::read(dir.path().join("mesh-replay.wal")).unwrap(),
        before
    );
}

#[test]
fn matching_owned_content_does_not_prove_legacy_snapshot_epoch_or_wal_overlap() {
    use kargus_mesh::inbound_work::InboundWorkOwner;
    let dir = private_store();
    seed_legacy_owned_history(dir.path(), &[frame(F1, 1)], [1; 16]);
    let wal = fs::read(dir.path().join("mesh-replay.wal")).unwrap();
    let entry = &wal[72..64 + 576];
    let mut snapshot = b"KGMSNP01".to_vec();
    snapshot.extend_from_slice(&1u32.to_be_bytes());
    snapshot.extend_from_slice(&1u32.to_be_bytes());
    snapshot.extend_from_slice(&1u64.to_be_bytes());
    snapshot.extend_from_slice(&568u64.to_be_bytes());
    snapshot.extend_from_slice(blake3::hash(entry).as_bytes());
    snapshot.extend_from_slice(entry);
    let snapshot_path = dir.path().join("mesh-replay.snapshot");
    fs::write(&snapshot_path, &snapshot).unwrap();
    fs::set_permissions(&snapshot_path, fs::Permissions::from_mode(0o600)).unwrap();
    for _ in 0..2 {
        let v = reopen(dir.path());
        let owner = InboundWorkOwner::open(dir.path(), &v, None, 0, [1; 16]).unwrap();
        assert_eq!(v.held_legacy_replay_peer_count(), 1);
        assert_eq!(owner.counts().unwrap().held_for_legacy_replay, 1);
        assert!(owner.next_delivery(&v).unwrap().is_none());
        assert!(receive(&v, &frame(F2, 2)).is_rejected());
        assert_eq!(fs::read(&snapshot_path).unwrap(), snapshot);
        assert_eq!(fs::read(dir.path().join("mesh-replay.wal")).unwrap(), wal);
    }
}
