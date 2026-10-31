//! T11a durable per-recipient attempt component tests. No socket send, clock
//! qualification, freshness lease, or remote effect is exercised here.

use ed25519_dalek::VerifyingKey;
use kargus_mesh::outbound_attempt::{AckOutcome, OutboundAttempt};
use kargus_mesh::outbound_work::{
    LocalObserverIdentity, OutboundError, OutboundPeer, OutboundWorkOwner,
};
use kargus_mesh::types::proto::{MeshHeader, MeshStatus};
use kargus_mesh::types::{EvidenceObject, SignatureEntry};
use prost::Message;
use std::fs::{self, OpenOptions};
use std::io::{self, Seek, SeekFrom, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

const MESH: &str = "spiffe://kargus.mesh/node/local-a";
const ORIGIN: &str = "spiffe://kargus.mesh/node/observer-a";
const PAYLOAD: &[u8] = br#"{"action_request":"NONE","event_time_ns":100,"grants_local_action_authority":false,"local_corroborated":false,"observe_time_ns":110,"receiver_context":"RemotePeer","source_origin":"Userspace","trust_status":"RemoteObservationOnly","validity_time_ns":500}"#;

fn hex(value: &str) -> Vec<u8> {
    value
        .as_bytes()
        .chunks_exact(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

fn key() -> VerifyingKey {
    VerifyingKey::from_bytes(
        &hex("d04ab232742bb4ab3a1368bd4615e4e6d0224ab71a016baf8520a332c9778737")
            .try_into()
            .unwrap(),
    )
    .unwrap()
}

fn evidence() -> Vec<u8> {
    envelope(PAYLOAD, "7cad33870057903d4048826a5c3ed25618794d24a8b9b72e351d52892c0a311d444052dd4fcc207210791131360ca9a5c738fc8908868e45d24189a10498fd05")
}

fn fresh_evidence() -> Vec<u8> {
    let payload = PAYLOAD
        .windows(b"\"NONE\"".len())
        .position(|part| part == b"\"NONE\"")
        .map(|start| {
            let mut bytes = Vec::with_capacity(PAYLOAD.len() + 8);
            bytes.extend_from_slice(&PAYLOAD[..start]);
            bytes.extend_from_slice(b"\"OBSERVE_NEXT\"");
            bytes.extend_from_slice(&PAYLOAD[start + 6..]);
            bytes
        })
        .expect("fixed source vector includes the replacement marker");
    envelope(&payload, "a1cdfd34fb3778491040eabdaf37644728574f2f360c42e0ed9e27190d513ce3e413d1fbbdf25742b0029a48748c066cc1483a03ceab17b63f4dc6604135800f")
}

fn envelope(payload: &[u8], signature: &str) -> Vec<u8> {
    let bytes = EvidenceObject {
        payload_type: "application/vnd.kargus.observation.v1+json".into(),
        payload: payload.to_vec(),
        signatures: vec![SignatureEntry {
            key_id: ORIGIN.into(),
            sig: hex(signature),
        }],
    }
    .encode_to_vec();
    let mut with_unknown = bytes;
    // Unknown field 9, varint 123. The DSSE signature covers the payload, while
    // this outer envelope byte must remain unchanged across custody and send.
    with_unknown.extend_from_slice(&[0x48, 0x7b]);
    with_unknown
}

fn peers(count: usize) -> Vec<OutboundPeer> {
    (0..count)
        .map(|index| OutboundPeer {
            identity: format!("spiffe://kargus.mesh/node/receiver-{index:02}"),
            address: format!("127.0.0.1:{}", 51820 + index).parse().unwrap(),
            public_key: key(),
        })
        .collect()
}

fn root() -> tempfile::TempDir {
    tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap()
}

fn open_delivery(path: &Path, count: usize, max_bytes: usize, boot: u8) -> OutboundWorkOwner {
    OutboundWorkOwner::open_for_delivery(
        path,
        MESH,
        LocalObserverIdentity {
            identity: ORIGIN.into(),
            uid: 501,
            public_key: key(),
        },
        peers(count),
        [boot; 16],
        max_bytes,
    )
    .unwrap()
}

fn corrupt_terminal_receipt(path: &Path, later_terminal_records: i64) -> Vec<u8> {
    let wal = path.join("admission-work.wal");
    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&wal)
        .unwrap();
    let length = file.seek(SeekFrom::End(0)).unwrap();
    assert!(length >= 112);
    let offset = -(112 * later_terminal_records + 103);
    file.seek(SeekFrom::End(offset)).unwrap(); // reason byte in a 112-byte receipt header
    file.write_all(&[0x7f]).unwrap();
    file.sync_data().unwrap();
    fs::read(wal).unwrap()
}

fn varint(bytes: &[u8], cursor: &mut usize) -> io::Result<u64> {
    let mut value = 0u64;
    for shift in (0..70).step_by(7) {
        let byte = *bytes
            .get(*cursor)
            .ok_or_else(|| io::Error::from(io::ErrorKind::UnexpectedEof))?;
        *cursor += 1;
        if shift == 63 && byte > 1 {
            return Err(io::Error::from(io::ErrorKind::InvalidData));
        }
        value |= u64::from(byte & 0x7f)
            .checked_shl(shift)
            .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidData))?;
        if byte & 0x80 == 0 {
            return Ok(value);
        }
    }
    Err(io::Error::from(io::ErrorKind::InvalidData))
}

fn outer_fields(frame: &[u8]) -> io::Result<[Vec<u8>; 4]> {
    let mut result: [Vec<u8>; 4] = std::array::from_fn(|_| Vec::new());
    let mut seen = [false; 4];
    let mut cursor = 0;
    while cursor < frame.len() {
        let key = varint(frame, &mut cursor)?;
        let field = (key >> 3) as usize;
        if key & 7 != 2 || !(1..=4).contains(&field) || seen[field - 1] {
            return Err(io::Error::from(io::ErrorKind::InvalidData));
        }
        let length = usize::try_from(varint(frame, &mut cursor)?)
            .map_err(|_| io::Error::from(io::ErrorKind::InvalidData))?;
        let end = cursor
            .checked_add(length)
            .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidData))?;
        result[field - 1] = frame
            .get(cursor..end)
            .ok_or_else(|| io::Error::from(io::ErrorKind::UnexpectedEof))?
            .to_vec();
        cursor = end;
        seen[field - 1] = true;
    }
    if seen.iter().any(|value| !value) {
        return Err(io::Error::from(io::ErrorKind::InvalidData));
    }
    Ok(result)
}

fn verify_attempt(attempt: &OutboundAttempt, raw_dsse: &[u8]) -> MeshHeader {
    let fields = outer_fields(&attempt.frame_bytes).unwrap();
    let header = MeshHeader::decode(fields[0].as_slice()).unwrap();
    assert_eq!(fields[1], raw_dsse);
    assert_eq!(fields[2], blake3::hash(PAYLOAD).as_bytes());
    assert_eq!(header.message_id, attempt.message_id);
    assert_eq!(header.sequence_dot, attempt.sequence_dot);
    assert_eq!(header.sender_incarnation, attempt.sender_incarnation);
    assert_eq!(header.send_timestamp_ns, attempt.send_timestamp_ns);
    assert_eq!(header.recipient_spiffe_id, attempt.recipient_identity);
    assert_eq!(header.sender_spiffe_id, MESH);
    assert_eq!(attempt.evidence_digest, {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"KARGUS-MESH-CONTENT-v1\0");
        hasher.update(&("application/vnd.kargus.observation.v1+json".len() as u64).to_be_bytes());
        hasher.update(b"application/vnd.kargus.observation.v1+json");
        hasher.update(&(PAYLOAD.len() as u64).to_be_bytes());
        hasher.update(PAYLOAD);
        *hasher.finalize().as_bytes()
    });
    header
}

#[test]
fn nine_recipient_attempts_survive_partial_receipts_and_restart_byte_for_byte() {
    let root = root();
    let raw = evidence();
    let owner = open_delivery(root.path(), 9, 16 * 1024 * 1024, 1);
    let accepted = owner.admit(501, &raw, 300).unwrap();
    assert!(!accepted.already_owned);
    assert_eq!(owner.pending_count().unwrap(), 1);
    let attempts = owner.pending_attempts(accepted.identity).unwrap();
    assert_eq!(attempts.len(), 9);
    assert_eq!(
        attempts
            .iter()
            .map(|item| item.sequence_dot)
            .collect::<Vec<_>>(),
        vec![1; 9]
    );
    let incarnation = attempts[0].sender_incarnation;
    assert_ne!(incarnation, 0);
    for item in &attempts {
        assert_eq!(item.sender_incarnation, incarnation);
        assert_eq!(verify_attempt(item, &raw).sender_incarnation, incarnation);
    }

    for item in attempts.iter().take(8) {
        assert_eq!(
            owner
                .record_authenticated_ack(
                    &item.recipient_identity,
                    &item.message_id,
                    item.sequence_dot,
                    MeshStatus::Accepted as i32,
                )
                .unwrap(),
            AckOutcome::Recorded
        );
    }
    assert_eq!(owner.pending_count().unwrap(), 1);
    let last = attempts[8].clone();
    let wal_before = fs::read(root.path().join("admission-work.wal")).unwrap();
    drop(owner);

    let owner = open_delivery(root.path(), 9, 16 * 1024 * 1024, 2);
    assert_eq!(owner.pending_count().unwrap(), 1);
    let recovered = owner.pending_attempts(accepted.identity).unwrap();
    assert_eq!(recovered.len(), 1);
    assert_eq!(recovered[0], last);
    assert!(!wal_before.is_empty());
    assert_eq!(
        owner
            .record_authenticated_ack(
                &last.recipient_identity,
                &last.message_id,
                last.sequence_dot,
                MeshStatus::Accepted as i32,
            )
            .unwrap(),
        AckOutcome::Recorded
    );
    assert_eq!(owner.pending_count().unwrap(), 0);
    assert_eq!(
        owner
            .record_authenticated_ack(
                &last.recipient_identity,
                &last.message_id,
                last.sequence_dot,
                MeshStatus::Accepted as i32,
            )
            .unwrap(),
        AckOutcome::AlreadyRecorded
    );
}

#[test]
fn recipient_dot_and_node_incarnation_advance_from_recovered_attempt_history() {
    let root = root();
    let owner = open_delivery(root.path(), 1, 1024 * 1024, 8);
    let first = owner.admit(501, &evidence(), 800).unwrap().identity;
    let first_attempt = owner.pending_attempts(first).unwrap().remove(0);
    owner
        .record_authenticated_ack(
            &first_attempt.recipient_identity,
            &first_attempt.message_id,
            first_attempt.sequence_dot,
            MeshStatus::Accepted as i32,
        )
        .unwrap();
    drop(owner);

    let owner = open_delivery(root.path(), 1, 1024 * 1024, 9);
    let second = owner.admit(501, &fresh_evidence(), 900).unwrap().identity;
    let second_attempt = owner.pending_attempts(second).unwrap().remove(0);
    assert_eq!(second_attempt.sequence_dot, first_attempt.sequence_dot + 1);
    assert_eq!(
        second_attempt.sender_incarnation,
        first_attempt.sender_incarnation
    );
    assert_ne!(second_attempt.message_id, first_attempt.message_id);
}

#[test]
fn acknowledgement_must_match_expected_peer_message_dot_and_positive_status() {
    let root = root();
    let owner = open_delivery(root.path(), 1, 1024 * 1024, 3);
    let raw = evidence();
    let work = owner.admit(501, &raw, 400).unwrap().identity;
    let attempt = owner.pending_attempts(work).unwrap().remove(0);
    for (peer, message, dot, status) in [
        (
            "spiffe://kargus.mesh/node/wrong",
            attempt.message_id.as_str(),
            attempt.sequence_dot,
            MeshStatus::Accepted as i32,
        ),
        (
            &attempt.recipient_identity,
            "550e8400-e29b-41d4-a716-446655440000",
            attempt.sequence_dot,
            MeshStatus::Accepted as i32,
        ),
        (
            &attempt.recipient_identity,
            attempt.message_id.as_str(),
            attempt.sequence_dot + 1,
            MeshStatus::Accepted as i32,
        ),
        (
            &attempt.recipient_identity,
            attempt.message_id.as_str(),
            attempt.sequence_dot,
            MeshStatus::RejectedReplayDetected as i32,
        ),
    ] {
        assert!(matches!(
            owner.record_authenticated_ack(peer, message, dot, status),
            Err(OutboundError::InvalidAcknowledgement)
        ));
    }
    assert_eq!(owner.pending_attempts(work).unwrap(), vec![attempt]);
}

#[test]
fn duplicate_ack_revalidates_retained_child_and_terminal_bytes() {
    let root = root();
    let owner = open_delivery(root.path(), 1, 1024 * 1024, 12);
    let work = owner.admit(501, &evidence(), 1200).unwrap().identity;
    let attempt = owner.pending_attempts(work).unwrap().remove(0);
    assert_eq!(
        owner
            .record_authenticated_ack(
                &attempt.recipient_identity,
                &attempt.message_id,
                attempt.sequence_dot,
                MeshStatus::Accepted as i32,
            )
            .unwrap(),
        AckOutcome::Recorded
    );
    let corrupted = corrupt_terminal_receipt(root.path(), 1);
    assert!(matches!(
        owner.record_authenticated_ack(
            &attempt.recipient_identity,
            &attempt.message_id,
            attempt.sequence_dot,
            MeshStatus::Accepted as i32,
        ),
        Err(OutboundError::Storage(_))
    ));
    assert_eq!(
        fs::read(root.path().join("admission-work.wal")).unwrap(),
        corrupted
    );
}

#[test]
fn parent_completion_revalidates_every_child_receipt_before_retirement() {
    let root = root();
    let owner = open_delivery(root.path(), 2, 1024 * 1024, 13);
    let work = owner.admit(501, &evidence(), 1300).unwrap().identity;
    let attempts = owner.pending_attempts(work).unwrap();
    let first = &attempts[0];
    assert_eq!(
        owner
            .record_authenticated_ack(
                &first.recipient_identity,
                &first.message_id,
                first.sequence_dot,
                MeshStatus::Accepted as i32,
            )
            .unwrap(),
        AckOutcome::Recorded
    );
    let corrupted = corrupt_terminal_receipt(root.path(), 0);
    let last = &attempts[1];
    assert!(matches!(
        owner.record_authenticated_ack(
            &last.recipient_identity,
            &last.message_id,
            last.sequence_dot,
            MeshStatus::Accepted as i32,
        ),
        Err(OutboundError::Storage(_))
    ));
    assert_eq!(owner.pending_count().unwrap(), 1);
    let after_second_ack = fs::read(root.path().join("admission-work.wal")).unwrap();
    assert!(after_second_ack.starts_with(&corrupted));
}

#[test]
fn delivery_preflight_preserves_legacy_custody_when_all_children_cannot_fit() {
    let root = root();
    let raw = evidence();
    let path = root.path().join("admission-work.wal");
    let owner = open_delivery(root.path(), 9, 4096, 4);
    let before = fs::read(&path).unwrap();
    assert!(matches!(
        owner.admit(501, &raw, 500),
        Err(OutboundError::ResourceLimit)
    ));
    assert_eq!(owner.pending_count().unwrap(), 0);
    assert_eq!(fs::read(path).unwrap(), before);
}

#[test]
fn legacy_custody_can_progress_and_older_owner_refuses_event_rows_without_rewrite() {
    let root = root();
    let raw = evidence();
    let path = root.path().join("admission-work.wal");
    let legacy = OutboundWorkOwner::open(
        root.path(),
        MESH,
        LocalObserverIdentity {
            identity: ORIGIN.into(),
            uid: 501,
            public_key: key(),
        },
        peers(1),
        [5; 16],
        1024 * 1024,
    )
    .unwrap();
    let first = legacy.admit(501, &raw, 600).unwrap();
    let legacy_wal = fs::read(&path).unwrap();
    drop(legacy);

    let delivery = open_delivery(root.path(), 1, 1024 * 1024, 6);
    let resumed = delivery.admit(501, &raw, 700).unwrap();
    assert!(resumed.already_owned);
    assert_eq!(resumed.identity, first.identity);
    assert_eq!(delivery.pending_attempts(first.identity).unwrap().len(), 1);
    let wal_with_event = fs::read(&path).unwrap();
    let head_path = root.path().join("admission-work.head");
    let head_with_event = fs::read(&head_path).unwrap();
    assert!(wal_with_event.starts_with(&legacy_wal));
    drop(delivery);

    assert!(OutboundWorkOwner::open(
        root.path(),
        MESH,
        LocalObserverIdentity {
            identity: ORIGIN.into(),
            uid: 501,
            public_key: key(),
        },
        peers(1),
        [7; 16],
        1024 * 1024,
    )
    .is_err());
    assert_eq!(fs::read(path).unwrap(), wal_with_event);
    assert_eq!(fs::read(head_path).unwrap(), head_with_event);
}

#[test]
fn attempt_cannot_name_another_attempt_as_its_parent() {
    use kargus_mesh::admission_work::{AdmissionJournal, WorkIdentity, WorkState};

    let root = root();
    let owner = open_delivery(root.path(), 1, 1024 * 1024, 1);
    owner.admit(501, &evidence(), 600).unwrap();
    drop(owner);
    let mut binding = blake3::Hasher::new();
    binding.update(b"mesh local outbound journal v1\0");
    binding.update(MESH.as_bytes());
    let mut journal =
        AdmissionJournal::open(root.path(), *binding.finalize().as_bytes(), 1024 * 1024).unwrap();
    let mut inventory = vec![
        WorkIdentity {
            identity: [0; 32],
            state: WorkState::Pending,
        };
        journal.entry_count()
    ];
    journal.inventory_into(&mut inventory).unwrap();
    let mut context = [0; 1024];
    let mut frame = vec![0; 65536];
    let child = inventory
        .into_iter()
        .find_map(|entry| {
            let read = journal
                .read_into(entry.identity, &mut context, &mut frame)
                .unwrap();
            (&context[..8] == b"KGMATT01").then(|| {
                (
                    entry.identity,
                    context[..read.context_len].to_vec(),
                    frame[..read.frame_len].to_vec(),
                )
            })
        })
        .unwrap();
    // Literal format mutation: replace the parent work ID with the retained
    // child ID. The generic journal is structurally valid; owner recovery must
    // reject the type-confused reference before treating it as signed evidence.
    let mut invalid_context = child.1;
    invalid_context[8..40].copy_from_slice(&child.0);
    let recipient = peers(1).remove(0).identity;
    let mut identity = blake3::Hasher::new();
    identity.update(b"kargus outbound recipient attempt v1\0");
    identity.update(&child.0);
    identity.update(&(recipient.len() as u64).to_le_bytes());
    identity.update(recipient.as_bytes());
    journal
        .append(*identity.finalize().as_bytes(), &invalid_context, &child.2)
        .unwrap();
    drop(journal);
    let wal_path = root.path().join("admission-work.wal");
    let head_path = root.path().join("admission-work.head");
    let wal = fs::read(&wal_path).unwrap();
    let head = fs::read(&head_path).unwrap();
    // Reopening uses independently randomized HashMaps. Both missing-reference
    // and already-indexed-child orders must return an error without a panic.
    for _ in 0..32 {
        assert!(OutboundWorkOwner::open_for_delivery(
            root.path(),
            MESH,
            LocalObserverIdentity {
                identity: ORIGIN.into(),
                uid: 501,
                public_key: key(),
            },
            peers(1),
            [1; 16],
            1024 * 1024,
        )
        .is_err());
        assert_eq!(fs::read(&wal_path).unwrap(), wal);
        assert_eq!(fs::read(&head_path).unwrap(), head);
    }
}

#[test]
fn peer_query_methods_return_ordered_attempts_and_lowest_dots() {
    let r = root();
    let owner = open_delivery(r.path(), 2, 1024 * 1024, 1);
    let peer_list = owner.peers();
    assert_eq!(peer_list.len(), 2);
    let peer_a = peer_list[0].identity.clone();
    let peer_b = peer_list[1].identity.clone();

    // 1. Initial state: no pending attempts
    let initial_dots = owner.lowest_unresolved_dots_per_peer().unwrap();
    assert!(initial_dots.is_empty());
    assert!(owner
        .next_pending_attempt_for_peer(&peer_a)
        .unwrap()
        .is_none());

    // 2. Admit first observation (dot 1 for both peers)
    let _first = owner.admit(501, &evidence(), 1000).unwrap();
    let dots_after_first = owner.lowest_unresolved_dots_per_peer().unwrap();
    assert_eq!(dots_after_first.get(&peer_a), Some(&1));
    assert_eq!(dots_after_first.get(&peer_b), Some(&1));

    // 3. Admit second observation (dot 2 for both peers)
    let _second = owner.admit(501, &fresh_evidence(), 2000).unwrap();
    let dots_after_second = owner.lowest_unresolved_dots_per_peer().unwrap();
    assert_eq!(dots_after_second.get(&peer_a), Some(&1));
    assert_eq!(dots_after_second.get(&peer_b), Some(&1));

    // 4. Query next pending for peer A: must be dot 1
    let att1_a = owner
        .next_pending_attempt_for_peer(&peer_a)
        .unwrap()
        .unwrap();
    assert_eq!(att1_a.sequence_dot, 1);
    assert_eq!(att1_a.recipient_identity, peer_a);

    // 5. ACK dot 1 for peer A
    let ack_outcome = owner
        .record_authenticated_ack(&peer_a, &att1_a.message_id, 1, MeshStatus::Accepted as i32)
        .unwrap();
    assert_eq!(ack_outcome, AckOutcome::Recorded);

    // 6. Now lowest dot for peer A must advance to 2, while peer B remains 1
    let dots_after_ack = owner.lowest_unresolved_dots_per_peer().unwrap();
    assert_eq!(dots_after_ack.get(&peer_a), Some(&2));
    assert_eq!(dots_after_ack.get(&peer_b), Some(&1));

    // 7. Next pending for peer A must now be dot 2
    let att2_a = owner
        .next_pending_attempt_for_peer(&peer_a)
        .unwrap()
        .unwrap();
    assert_eq!(att2_a.sequence_dot, 2);

    // 8. Next pending for peer B is still dot 1
    let att1_b = owner
        .next_pending_attempt_for_peer(&peer_b)
        .unwrap()
        .unwrap();
    assert_eq!(att1_b.sequence_dot, 1);

    // 9. ACK all remaining attempts
    owner
        .record_authenticated_ack(&peer_a, &att2_a.message_id, 2, MeshStatus::Accepted as i32)
        .unwrap();
    owner
        .record_authenticated_ack(&peer_b, &att1_b.message_id, 1, MeshStatus::Accepted as i32)
        .unwrap();
    let att2_b = owner
        .next_pending_attempt_for_peer(&peer_b)
        .unwrap()
        .unwrap();
    owner
        .record_authenticated_ack(&peer_b, &att2_b.message_id, 2, MeshStatus::Accepted as i32)
        .unwrap();

    // 10. All resolved: lowest dots map is empty, next_pending returns None
    let final_dots = owner.lowest_unresolved_dots_per_peer().unwrap();
    assert!(final_dots.is_empty());
    assert!(owner
        .next_pending_attempt_for_peer(&peer_a)
        .unwrap()
        .is_none());
    assert!(owner
        .next_pending_attempt_for_peer(&peer_b)
        .unwrap()
        .is_none());
}

fn set_journal_dispositions(
    path: &Path,
    parent: [u8; 32],
    children: &[Option<kargus_mesh::admission_work::Disposition>],
    parent_disposition: Option<kargus_mesh::admission_work::Disposition>,
) {
    use kargus_mesh::admission_work::{AdmissionJournal, WorkIdentity, WorkState};
    let mut binding = blake3::Hasher::new();
    binding.update(b"mesh local outbound journal v1\0");
    binding.update(MESH.as_bytes());
    let mut journal =
        AdmissionJournal::open(path, *binding.finalize().as_bytes(), 1024 * 1024).unwrap();
    let mut inventory = vec![
        WorkIdentity {
            identity: [0; 32],
            state: WorkState::Pending
        };
        journal.entry_count()
    ];
    journal.inventory_into(&mut inventory).unwrap();
    let mut context = [0; 1024];
    let mut frame = vec![0; 65536];
    let mut child_ids = Vec::new();
    for entry in inventory {
        journal
            .read_into(entry.identity, &mut context, &mut frame)
            .unwrap();
        if &context[..8] == b"KGMATT01" {
            assert_eq!(&context[8..40], &parent);
            child_ids.push((
                u16::from_le_bytes(context[40..42].try_into().unwrap()),
                entry.identity,
            ));
        }
    }
    child_ids.sort_unstable();
    assert_eq!(child_ids.len(), children.len());
    for ((_, id), disposition) in child_ids.into_iter().zip(children) {
        if let Some(disposition) = disposition {
            journal.retire(id, *disposition).unwrap();
        }
    }
    if let Some(disposition) = parent_disposition {
        journal.retire(parent, disposition).unwrap();
    }
}

#[test]
fn expired_and_mixed_recipient_receipts_reopen_without_rewriting_history() {
    use kargus_mesh::admission_work::{Disposition, WorkState};
    // The second mixed order expires the last child, while the first ACKs it.
    for expired in [vec![true], vec![true, false], vec![false, true]] {
        let r = root();
        let owner = open_delivery(r.path(), expired.len(), 1024 * 1024, 1);
        let admitted = owner.admit(501, &evidence(), 600).unwrap();
        let attempts = owner.pending_attempts(admitted.identity).unwrap();
        for (attempt, expired) in attempts.iter().zip(&expired) {
            if *expired {
                owner
                    .record_attempt_expired(
                        &attempt.recipient_identity,
                        &attempt.message_id,
                        attempt.sequence_dot,
                    )
                    .unwrap();
            } else {
                owner
                    .record_authenticated_ack(
                        &attempt.recipient_identity,
                        &attempt.message_id,
                        attempt.sequence_dot,
                        MeshStatus::Accepted as i32,
                    )
                    .unwrap();
            }
        }
        assert_eq!(owner.pending_count().unwrap(), 0);
        drop(owner);
        let wal_path = r.path().join("admission-work.wal");
        let head_path = r.path().join("admission-work.head");
        let wal = fs::read(&wal_path).unwrap();
        let head = fs::read(&head_path).unwrap();
        let expected = if expired.iter().all(|value| *value) {
            Disposition::Expired
        } else {
            Disposition::DownstreamOwned
        };
        for _ in 0..3 {
            let owner = open_delivery(r.path(), expired.len(), 1024 * 1024, 1);
            assert_eq!(owner.pending_count().unwrap(), 0);
            assert!(owner
                .pending_attempts(admitted.identity)
                .unwrap()
                .is_empty());
            let retry = owner.admit(501, &evidence(), 600).unwrap();
            assert!(retry.already_owned);
            assert_eq!(retry.state, WorkState::Terminal(expected));
            assert_eq!(fs::read(&wal_path).unwrap(), wal);
            assert_eq!(fs::read(&head_path).unwrap(), head);
        }
    }
}

#[test]
fn recovery_finishes_only_the_missing_parent_receipt_for_expired_or_mixed_children() {
    use kargus_mesh::admission_work::{Disposition, WorkState};
    for children in [
        vec![Some(Disposition::Expired)],
        vec![
            Some(Disposition::Expired),
            Some(Disposition::DownstreamOwned),
        ],
    ] {
        let r = root();
        let owner = open_delivery(r.path(), children.len(), 1024 * 1024, 1);
        let admitted = owner.admit(501, &evidence(), 600).unwrap();
        drop(owner);
        // Use the public journal to stop at the exact child-receipts/parent cut.
        set_journal_dispositions(r.path(), admitted.identity, &children, None);
        let wal_path = r.path().join("admission-work.wal");
        let prefix = fs::read(&wal_path).unwrap();
        let owner = open_delivery(r.path(), children.len(), 1024 * 1024, 1);
        assert_eq!(owner.pending_count().unwrap(), 0);
        let expected = if children
            .iter()
            .all(|value| *value == Some(Disposition::Expired))
        {
            Disposition::Expired
        } else {
            Disposition::DownstreamOwned
        };
        assert_eq!(
            owner.admit(501, &evidence(), 600).unwrap().state,
            WorkState::Terminal(expected)
        );
        drop(owner);
        let completed = fs::read(&wal_path).unwrap();
        assert_eq!(&completed[..prefix.len()], prefix);
        assert_eq!(completed.len(), prefix.len() + 112);
        let owner = open_delivery(r.path(), children.len(), 1024 * 1024, 1);
        assert_eq!(owner.pending_count().unwrap(), 0);
        assert_eq!(fs::read(&wal_path).unwrap(), completed);
    }
}

#[test]
fn contradictory_parent_reasons_or_unhandled_child_outcomes_preserve_input() {
    use kargus_mesh::admission_work::Disposition;
    for (child, parent) in [
        (
            Some(Disposition::Expired),
            Some(Disposition::DownstreamOwned),
        ),
        (
            Some(Disposition::DownstreamOwned),
            Some(Disposition::Expired),
        ),
        (
            Some(Disposition::DownstreamOwned),
            Some(Disposition::Revoked),
        ),
        (None, Some(Disposition::Expired)),
        (Some(Disposition::Revoked), None),
    ] {
        let r = root();
        let owner = open_delivery(r.path(), 1, 1024 * 1024, 1);
        let admitted = owner.admit(501, &evidence(), 600).unwrap();
        drop(owner);
        set_journal_dispositions(r.path(), admitted.identity, &[child], parent);
        let wal_path = r.path().join("admission-work.wal");
        let head_path = r.path().join("admission-work.head");
        let wal = fs::read(&wal_path).unwrap();
        let head = fs::read(&head_path).unwrap();
        assert!(
            OutboundWorkOwner::open_for_delivery(
                r.path(),
                MESH,
                LocalObserverIdentity {
                    identity: ORIGIN.into(),
                    uid: 501,
                    public_key: key()
                },
                peers(1),
                [1; 16],
                1024 * 1024
            )
            .is_err(),
            "child={child:?}, parent={parent:?}"
        );
        assert_eq!(fs::read(&wal_path).unwrap(), wal);
        assert_eq!(fs::read(&head_path).unwrap(), head);
    }
}
