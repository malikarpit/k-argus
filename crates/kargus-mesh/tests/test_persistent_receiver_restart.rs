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
        assert_eq!(&record[..8], b"KGMRCD01");
        assert_eq!(&record[8..10], &(PEER.len() as u16).to_be_bytes());
        assert_eq!(&record[10..16], &[0; 6]);
        assert_eq!(&record[16..16 + PEER.len()], PEER.as_bytes());
        assert!(record[16 + PEER.len()..528].iter().all(|b| *b == 0));
        assert_eq!(&record[528..536], &dot.to_be_bytes());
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
