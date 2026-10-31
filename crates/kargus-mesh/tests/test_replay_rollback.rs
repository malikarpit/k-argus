//! MESH-01 safety regression: a downstream failure must not erase committed
//! replay/equivocation history. Synthetic tracker inputs, no signature claim.
use kargus_mesh::equivocation::{mesh_content_digest, mesh_replay_digest};
use kargus_mesh::types::{EvidenceObject, MeshEvidenceMessage, MeshHeader};
use kargus_mesh::AntiEquivocationTracker;
use std::os::unix::fs::PermissionsExt;

const PEER: &str = "spiffe://kargus.mesh/node/rollback-control";
fn message(payload: &[u8]) -> MeshEvidenceMessage {
    MeshEvidenceMessage {
        header: Some(MeshHeader {
            message_id: "rollback-control".into(),
            sender_spiffe_id: PEER.into(),
            recipient_spiffe_id: "local".into(),
            sequence_dot: 1,
            sender_incarnation: 1,
            send_timestamp_ns: 1,
        }),
        evidence: Some(EvidenceObject {
            payload_type: "synthetic".into(),
            payload: payload.to_vec(),
            signatures: vec![],
        }),
        payload_digest: blake3::hash(payload).as_bytes().to_vec(),
        trace_id: "synthetic".into(),
    }
}
fn observe(tracker: &AntiEquivocationTracker, msg: &MeshEvidenceMessage) -> bool {
    let evidence = msg.evidence.as_ref().unwrap();
    let content = mesh_content_digest(&evidence.payload_type, &evidence.payload);
    tracker
        .observe_authenticated(PEER, 1, content, mesh_replay_digest(&content), msg, 1)
        .is_ok()
}

#[test]
fn downstream_failure_cannot_reopen_an_accepted_dot_or_rewrite_its_history() {
    let owned = tempfile::tempdir().unwrap();
    std::fs::set_permissions(owned.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let original = message(b"original accepted content");
    let changed = message(b"changed content in the same dot");
    let tracker = AntiEquivocationTracker::open_persistent(owned.path()).unwrap();
    assert!(observe(&tracker, &original));
    let before = std::fs::read(owned.path().join("mesh-replay.wal")).unwrap();
    let rollback = tracker.rollback(PEER, 1);
    assert!(
        !observe(&tracker, &changed),
        "rollback reopened an accepted dot for changed content"
    );
    assert!(
        !observe(&tracker, &original),
        "rollback reopened accepted evidence as fresh"
    );
    assert!(
        rollback.is_err(),
        "committed replay rollback must be refused"
    );
    assert_eq!(
        std::fs::read(owned.path().join("mesh-replay.wal")).unwrap(),
        before
    );
    drop(tracker);
    let recovered = AntiEquivocationTracker::open_persistent(owned.path()).unwrap();
    assert!(!observe(&recovered, &original));
    assert!(!observe(&recovered, &changed));
}

#[test]
fn durable_work_commit_precedes_replay_and_storage_refusal_leaves_dot_retryable() {
    use kargus_mesh::admission_work::AdmissionJournal;
    use kargus_mesh::equivocation::AuthenticatedAdmission;
    use prost::Message;
    let replay = tempfile::tempdir().unwrap();
    let work = tempfile::tempdir().unwrap();
    for path in [replay.path(), work.path()] {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let tracker = AntiEquivocationTracker::open_persistent(replay.path()).unwrap();
    let mut journal = AdmissionJournal::open(work.path(), [7; 32], 4096).unwrap();
    let msg = message(b"durable original");
    let e = msg.evidence.as_ref().unwrap();
    let content = mesh_content_digest(&e.payload_type, &e.payload);
    let admission = || AuthenticatedAdmission {
        peer_id: PEER,
        slot: 1,
        content_digest: content,
        replay_digest: mesh_replay_digest(&content),
        message: &msg,
        detected_timestamp_ns: 1,
    };
    let wal = replay.path().join("mesh-replay.wal");
    let before = std::fs::read(&wal).unwrap();
    let path = work.path().join("admission-work.wal");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o400)).unwrap();
    assert!(tracker
        .observe_authenticated_with_commit(admission(), || {
            journal
                .append(content, b"bound validated context", &msg.encode_to_vec())
                .map(|_| ())
        })
        .is_err());
    assert_eq!(std::fs::read(&wal).unwrap(), before);
    drop(journal);
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    let mut journal = AdmissionJournal::open(work.path(), [7; 32], 4096).unwrap();
    tracker
        .observe_authenticated_with_commit(admission(), || {
            assert_eq!(
                std::fs::read(&wal).unwrap(),
                before,
                "replay published before work commit"
            );
            journal
                .append(content, b"bound validated context", &msg.encode_to_vec())
                .map(|_| ())
        })
        .unwrap();
    let after = std::fs::read(&wal).unwrap();
    assert!(after.len() > before.len());
    let called = std::cell::Cell::new(false);
    assert!(tracker
        .observe_authenticated_with_commit(admission(), || {
            called.set(true);
            Ok(())
        })
        .is_err());
    assert!(!called.get(), "duplicate invoked durable commit callback");
    drop(journal);
    let mut reopened = AdmissionJournal::open(work.path(), [7; 32], 4096).unwrap();
    let mut context = [0; 128];
    let mut frame = [0; 1024];
    let read = reopened
        .read_into(content, &mut context, &mut frame)
        .unwrap();
    assert_eq!(&frame[..read.frame_len], msg.encode_to_vec());
}

#[test]
fn refused_work_for_new_peers_does_not_consume_peer_capacity() {
    use kargus_mesh::equivocation::AuthenticatedAdmission;
    let tracker = AntiEquivocationTracker::default();
    let msg = message(b"unavailable work owner");
    for index in 0..65 {
        let peer = format!("spiffe://kargus.mesh/node/refused-{index}");
        assert!(tracker
            .observe_authenticated_with_commit(
                AuthenticatedAdmission {
                    peer_id: &peer,
                    slot: 1,
                    content_digest: [1; 32],
                    replay_digest: [2; 32],
                    message: &msg,
                    detected_timestamp_ns: 1
                },
                || Err(std::io::Error::other("storage unavailable"))
            )
            .is_err());
    }
    assert!(
        observe(&tracker, &msg),
        "refused peers exhausted valid admission capacity"
    );
}

#[test]
fn conflicting_producers_cannot_both_commit_work_for_one_dot() {
    use kargus_mesh::equivocation::AuthenticatedAdmission;
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Barrier,
    };
    let tracker = Arc::new(AntiEquivocationTracker::default());
    let ready = Arc::new(Barrier::new(2));
    let committed = Arc::new(AtomicUsize::new(0));
    let mut threads = Vec::new();
    for payload in [b"first".as_slice(), b"conflicting".as_slice()] {
        let msg = message(payload);
        let tracker = Arc::clone(&tracker);
        let ready = Arc::clone(&ready);
        let committed = Arc::clone(&committed);
        threads.push(std::thread::spawn(move || {
            let evidence = msg.evidence.as_ref().unwrap();
            let content = mesh_content_digest(&evidence.payload_type, &evidence.payload);
            ready.wait();
            tracker
                .observe_authenticated_with_commit(
                    AuthenticatedAdmission {
                        peer_id: PEER,
                        slot: 1,
                        content_digest: content,
                        replay_digest: mesh_replay_digest(&content),
                        message: &msg,
                        detected_timestamp_ns: 1,
                    },
                    || {
                        committed.fetch_add(1, Ordering::SeqCst);
                        Ok(())
                    },
                )
                .is_ok()
        }));
    }
    assert_eq!(
        threads
            .into_iter()
            .filter_map(|thread| thread.join().unwrap().then_some(()))
            .count(),
        1
    );
    assert_eq!(committed.load(Ordering::SeqCst), 1);
}
