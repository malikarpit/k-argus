//! T07 durable custody oracle. Independent fixed Python/OpenSSL DSSE vectors;
//! no downstream delivery, clock validity or assessment/effect claim.
use ed25519_dalek::VerifyingKey;
use kargus_mesh::outbound_work::{
    LocalObserverIdentity, OutboundError, OutboundPeer, OutboundWorkOwner,
};
use kargus_mesh::types::{EvidenceObject, SignatureEntry};
use prost::Message;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Arc;

const MESH: &str = "spiffe://kargus.mesh/node/local-a";
const ORIGIN: &str = "spiffe://kargus.mesh/node/remote-b";
const DESTINATION: &str = "spiffe://kargus.mesh/node/destination-c";
const PAYLOAD: &str = r#"{"action_request":"NONE","event_time_ns":100,"grants_local_action_authority":false,"local_corroborated":false,"observe_time_ns":110,"receiver_context":"RemotePeer","source_origin":"Userspace","trust_status":"RemoteObservationOnly","validity_time_ns":500}"#;
fn hex(s: &str) -> Vec<u8> {
    s.as_bytes()
        .chunks_exact(2)
        .map(|p| u8::from_str_radix(std::str::from_utf8(p).unwrap(), 16).unwrap())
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
fn observer() -> LocalObserverIdentity {
    LocalObserverIdentity {
        identity: ORIGIN.into(),
        uid: 501,
        public_key: key(),
    }
}
fn peers() -> Vec<OutboundPeer> {
    vec![OutboundPeer {
        identity: DESTINATION.into(),
        address: "127.0.0.1:51820".parse().unwrap(),
        public_key: key(),
    }]
}
fn envelope(fresh: bool) -> Vec<u8> {
    EvidenceObject{
    payload_type:"application/vnd.kargus.observation.v1+json".into(),
    payload:if fresh{PAYLOAD.replace("\"NONE\"","\"OBSERVE_NEXT\"").into_bytes()}else{PAYLOAD.as_bytes().to_vec()},
    signatures:vec![SignatureEntry{key_id:ORIGIN.into(),sig:hex(if fresh{"a1cdfd34fb3778491040eabdaf37644728574f2f360c42e0ed9e27190d513ce3e413d1fbbdf25742b0029a48748c066cc1483a03ceab17b63f4dc6604135800f"}else{"7cad33870057903d4048826a5c3ed25618794d24a8b9b72e351d52892c0a311d444052dd4fcc207210791131360ca9a5c738fc8908868e45d24189a10498fd05"})}],
}.encode_to_vec()
}
fn dir() -> tempfile::TempDir {
    tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in("/tmp")
        .unwrap()
}
fn open(root: &Path) -> OutboundWorkOwner {
    OutboundWorkOwner::open(root, MESH, observer(), peers(), [1; 16], 4096).unwrap()
}

#[test]
fn exact_envelope_and_frozen_recipient_custody_survive_ack_loss_reopen_and_new_boot() {
    let root = dir();
    let owner = open(root.path());
    let raw = envelope(false);
    let first = owner.admit(501, &raw, 130).unwrap();
    assert!(!first.already_owned);
    assert_eq!(owner.pending_count().unwrap(), 1);
    let path = root.path().join("admission-work.wal");
    let before = fs::read(&path).unwrap();
    assert!(matches!(
        owner.admit(501, &vec![0; 65536], 140),
        Err(OutboundError::FrameCeiling)
    ));
    for arrival in [0, 10_000_000_000_000_000_000, u64::MAX] {
        assert!(matches!(
            owner.admit(501, &raw, arrival),
            Err(OutboundError::InvalidEnvelope)
        ));
    }
    // Independent literal record/context parser, not the production reader.
    assert_eq!(&before[..8], b"KGMWAL02");
    assert_eq!(&before[80..88], b"KGMWREC2");
    let context_len = u16::from_le_bytes(before[90..92].try_into().unwrap()) as usize;
    let frame_len = u32::from_le_bytes(before[92..96].try_into().unwrap()) as usize;
    let context = &before[192..192 + context_len];
    assert_eq!(&context[..8], b"KGMOUT01");
    assert_eq!(u32::from_le_bytes(context[8..12].try_into().unwrap()), 501);
    assert_eq!(&context[16..32], &[1; 16]);
    assert_eq!(u64::from_le_bytes(context[64..72].try_into().unwrap()), 130);
    assert_eq!(u16::from_le_bytes(context[104..106].try_into().unwrap()), 1);
    assert_eq!(&context[110..], DESTINATION.as_bytes());
    assert_eq!(frame_len, raw.len());
    assert_eq!(&before[192 + context_len..], raw);
    assert!(owner.admit(501, &raw, 140).unwrap().already_owned);
    assert_eq!(fs::read(&path).unwrap(), before);
    drop(owner);
    let owner =
        OutboundWorkOwner::open(root.path(), MESH, observer(), peers(), [2; 16], 4096).unwrap();
    let retry = owner.admit(501, &raw, 150).unwrap();
    assert_eq!(retry.identity, first.identity);
    assert!(retry.already_owned);
    assert_eq!(
        fs::read(&path).unwrap(),
        before,
        "retry renewed persisted arrival/boot"
    );
    assert!(
        !owner
            .admit(501, &envelope(true), 160)
            .unwrap()
            .already_owned
    );
    assert_eq!(owner.pending_count().unwrap(), 2);
}

#[test]
fn identity_signature_malformed_and_renumbered_envelope_refusals_preserve_history() {
    let root = dir();
    let owner = open(root.path());
    let raw = envelope(false);
    owner.admit(501, &raw, 130).unwrap();
    let path = root.path().join("admission-work.wal");
    let before = fs::read(&path).unwrap();
    assert!(matches!(
        owner.admit(502, &raw, 140),
        Err(OutboundError::Unauthenticated)
    ));
    let mut forged = EvidenceObject::decode(raw.as_slice()).unwrap();
    forged.signatures[0].sig[0] ^= 1;
    assert!(matches!(
        owner.admit(501, &forged.encode_to_vec(), 140),
        Err(OutboundError::InvalidSignature)
    ));
    for end in 0..raw.len() {
        assert!(owner.admit(501, &raw[..end], 140).is_err());
    }
    let mut duplicate = raw.clone();
    duplicate.extend([0x1a, 0x00]);
    assert!(owner.admit(501, &duplicate, 140).is_err());
    let mut altered = raw.clone();
    altered.extend([0x80, 0x01, 0x01]);
    assert!(matches!(
        owner.admit(501, &altered, 140),
        Err(OutboundError::Replayed)
    ));
    let mut changed_id = EvidenceObject::decode(raw.as_slice()).unwrap();
    changed_id.signatures[0].key_id = format!("blake3:{}", blake3::hash(key().as_bytes()).to_hex());
    assert!(matches!(
        owner.admit(501, &changed_id.encode_to_vec(), 140),
        Err(OutboundError::Replayed)
    ));
    assert_eq!(fs::read(&path).unwrap(), before);
    assert_eq!(owner.pending_count().unwrap(), 1);
    assert!(owner.admit(501, &raw, 150).unwrap().already_owned);
}

#[test]
fn quota_and_storage_refusal_never_claim_custody_and_original_retry_still_works() {
    let root = dir();
    let owner =
        OutboundWorkOwner::open(root.path(), MESH, observer(), peers(), [1; 16], 1024).unwrap();
    let path = root.path().join("admission-work.wal");
    let before = fs::read(&path).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o400)).unwrap();
    assert!(matches!(
        owner.admit(501, &envelope(false), 130),
        Err(OutboundError::Storage(_))
    ));
    assert_eq!(fs::read(&path).unwrap(), before);
    drop(owner);
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    let owner =
        OutboundWorkOwner::open(root.path(), MESH, observer(), peers(), [1; 16], 1024).unwrap();
    owner.admit(501, &envelope(false), 140).unwrap();
    let before = fs::read(&path).unwrap();
    assert!(matches!(
        owner.admit(501, &envelope(true), 150),
        Err(OutboundError::ResourceLimit)
    ));
    assert_eq!(fs::read(&path).unwrap(), before);
    assert!(
        owner
            .admit(501, &envelope(false), 160)
            .unwrap()
            .already_owned
    );
}

#[test]
fn changed_origin_uid_key_endpoint_or_recipient_set_needs_migration_and_preserves_bytes() {
    let root = dir();
    let owner = open(root.path());
    owner.admit(501, &envelope(false), 130).unwrap();
    drop(owner);
    let path = root.path().join("admission-work.wal");
    let before = fs::read(&path).unwrap();
    for change in 0..5 {
        let mut origin = observer();
        let mut destinations = peers();
        match change {
            0 => origin.uid += 1,
            1 => origin.identity = "spiffe://kargus.mesh/node/other-origin".into(),
            2 => destinations[0].address = "127.0.0.1:51821".parse().unwrap(),
            3 => destinations[0].identity = "spiffe://kargus.mesh/node/other-target".into(),
            _ => {
                destinations[0].public_key = VerifyingKey::from_bytes(
                    &hex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
                        .try_into()
                        .unwrap(),
                )
                .unwrap()
            }
        }
        assert!(
            OutboundWorkOwner::open(root.path(), MESH, origin, destinations, [1; 16], 4096)
                .is_err()
        );
        assert_eq!(fs::read(&path).unwrap(), before);
    }
    assert!(
        open(root.path())
            .admit(501, &envelope(false), 140)
            .unwrap()
            .already_owned
    );
}

#[test]
fn recipient_configuration_is_explicit_bounded_unique_and_order_independent() {
    let root = dir();
    assert!(OutboundWorkOwner::open(root.path(), MESH, observer(), vec![], [1; 16], 4096).is_err());
    let mut duplicate = peers();
    duplicate.push(duplicate[0].clone());
    assert!(
        OutboundWorkOwner::open(root.path(), MESH, observer(), duplicate, [1; 16], 4096).is_err()
    );
    let mut invalid = peers();
    invalid[0].address = "0.0.0.0:51820".parse().unwrap();
    assert!(
        OutboundWorkOwner::open(root.path(), MESH, observer(), invalid, [1; 16], 4096).is_err()
    );
    let mut destinations = peers();
    destinations.push(OutboundPeer {
        identity: "spiffe://kargus.mesh/node/destination-d".into(),
        address: "[::1]:51821".parse().unwrap(),
        public_key: key(),
    });
    let owner = OutboundWorkOwner::open(
        root.path(),
        MESH,
        observer(),
        destinations.clone(),
        [1; 16],
        4096,
    )
    .unwrap();
    owner.admit(501, &envelope(false), 130).unwrap();
    drop(owner);
    destinations.reverse();
    let owner = OutboundWorkOwner::open(root.path(), MESH, observer(), destinations, [2; 16], 4096)
        .unwrap();
    assert!(
        owner
            .admit(501, &envelope(false), 140)
            .unwrap()
            .already_owned
    );
}

#[tokio::test]
async fn durable_ingress_reserves_only_id_notifications_and_backpressures_without_new_work() {
    use std::sync::Arc;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::UnixStream;
    let root = dir();
    let work = root.path().join("work");
    fs::create_dir(&work).unwrap();
    fs::set_permissions(&work, fs::Permissions::from_mode(0o700)).unwrap();
    let uid = unsafe { libc::geteuid() };
    let mut origin = observer();
    origin.uid = uid;
    let owner =
        Arc::new(OutboundWorkOwner::open(&work, MESH, origin, peers(), [1; 16], 4096).unwrap());
    let path = root.path().join("observer.sock");
    let (_ingress, mut notifications) =
        kargus_mesh::LocalObserverIngress::bind_durable(&path, uid, 1, owner.clone())
            .await
            .unwrap();
    let mut stream = UnixStream::connect(&path).await.unwrap();
    let first = envelope(false);
    let second = envelope(true);
    let mut ack = [0; 4];
    stream
        .write_all(&(first.len() as u32).to_be_bytes())
        .await
        .unwrap();
    stream.write_all(&first).await.unwrap();
    tokio::time::timeout(Duration::from_secs(2), stream.read_exact(&mut ack))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(ack, [0; 4]);
    assert_eq!(owner.pending_count().unwrap(), 1);
    let journal = work.join("admission-work.wal");
    let before = fs::read(&journal).unwrap();
    stream
        .write_all(&(second.len() as u32).to_be_bytes())
        .await
        .unwrap();
    stream.write_all(&second).await.unwrap();
    tokio::time::timeout(Duration::from_secs(2), stream.read_exact(&mut ack))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(u32::from_be_bytes(ack), 9);
    assert_eq!(fs::read(&journal).unwrap(), before);
    let first_id = notifications.recv().await.unwrap();
    assert_eq!(first_id.len(), 32);
    stream
        .write_all(&(second.len() as u32).to_be_bytes())
        .await
        .unwrap();
    stream.write_all(&second).await.unwrap();
    tokio::time::timeout(Duration::from_secs(2), stream.read_exact(&mut ack))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(ack, [0; 4]);
    assert_eq!(owner.pending_count().unwrap(), 2);
    assert_ne!(notifications.recv().await.unwrap(), first_id);
    // Closing the notification receiver refuses before committing a new frame.
    drop(notifications);
    let before = fs::read(&journal).unwrap();
    stream
        .write_all(&(first.len() as u32).to_be_bytes())
        .await
        .unwrap();
    stream.write_all(&first).await.unwrap();
    let result = tokio::time::timeout(Duration::from_secs(2), stream.read_exact(&mut ack))
        .await
        .unwrap();
    assert!(result.is_err());
    assert_eq!(fs::read(&journal).unwrap(), before);
}

#[tokio::test]
async fn durable_ingress_rejects_uid_and_malformed_frames_but_accepts_partial_and_coalesced_valid_frames(
) {
    use std::sync::Arc;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::UnixStream;
    let root = dir();
    let work = root.path().join("work");
    fs::create_dir(&work).unwrap();
    fs::set_permissions(&work, fs::Permissions::from_mode(0o700)).unwrap();
    let uid = unsafe { libc::geteuid() };
    let mut origin = observer();
    origin.uid = uid;
    let owner =
        Arc::new(OutboundWorkOwner::open(&work, MESH, origin, peers(), [1; 16], 4096).unwrap());
    let journal = work.join("admission-work.wal");
    let initial = fs::read(&journal).unwrap();
    let wrong = root.path().join("wrong.sock");
    let (_denied, _) =
        kargus_mesh::LocalObserverIngress::bind_durable(&wrong, uid + 1, 2, owner.clone())
            .await
            .unwrap();
    let mut stream = UnixStream::connect(&wrong).await.unwrap();
    let mut ack = [0; 4];
    assert!(
        tokio::time::timeout(Duration::from_secs(2), stream.read_exact(&mut ack))
            .await
            .unwrap()
            .is_err()
    );
    assert_eq!(fs::read(&journal).unwrap(), initial);
    let path = root.path().join("observer.sock");
    let (_ingress, mut notifications) =
        kargus_mesh::LocalObserverIngress::bind_durable(&path, uid, 4, owner.clone())
            .await
            .unwrap();
    for length in [0_u32, 65537] {
        let mut stream = UnixStream::connect(&path).await.unwrap();
        stream.write_all(&length.to_be_bytes()).await.unwrap();
        assert!(
            tokio::time::timeout(Duration::from_secs(2), stream.read_exact(&mut ack))
                .await
                .unwrap()
                .is_err()
        );
    }
    {
        let mut stream = UnixStream::connect(&path).await.unwrap();
        stream.write_all(&[0, 0]).await.unwrap();
    }
    let mut stream = UnixStream::connect(&path).await.unwrap();
    stream.write_all(&1_u32.to_be_bytes()).await.unwrap();
    stream.write_all(&[255]).await.unwrap();
    tokio::time::timeout(Duration::from_secs(2), stream.read_exact(&mut ack))
        .await
        .unwrap()
        .unwrap();
    assert_ne!(ack, [0; 4]);
    assert_eq!(fs::read(&journal).unwrap(), initial);
    let first = envelope(false);
    let second = envelope(true);
    let prefix = (first.len() as u32).to_be_bytes();
    stream.write_all(&prefix[..1]).await.unwrap();
    stream.write_all(&prefix[1..]).await.unwrap();
    stream.write_all(&first[..5]).await.unwrap();
    let mut rest = first[5..].to_vec();
    rest.extend_from_slice(&(second.len() as u32).to_be_bytes());
    rest.extend_from_slice(&second);
    stream.write_all(&rest).await.unwrap();
    let mut receipts = [0; 8];
    tokio::time::timeout(Duration::from_secs(2), stream.read_exact(&mut receipts))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(receipts, [0; 8]);
    assert_ne!(
        notifications.recv().await.unwrap(),
        notifications.recv().await.unwrap()
    );
    assert_eq!(owner.pending_count().unwrap(), 2);
}

#[tokio::test]
async fn d08_ingress_refuses_to_unlink_regular_file_and_preserves_foreign_replacement() {
    let temp = dir();
    let regular_file = temp.path().join("fake_socket.sock");
    let content = b"critical regular file content must never be unlinked";
    fs::write(&regular_file, content).unwrap();

    let owner = Arc::new(open(temp.path()));
    let uid = unsafe { libc::geteuid() };

    // 1. Attempting to bind over an existing regular file must fail and preserve file bytes
    let bind_res =
        kargus_mesh::LocalObserverIngress::bind_durable(&regular_file, uid, 1, owner.clone()).await;
    assert!(bind_res.is_err(), "Binding over a regular file must fail");
    assert_eq!(
        fs::read(&regular_file).unwrap(),
        content,
        "Regular file bytes must be preserved"
    );

    // 2. Successful binding on valid socket path
    let sock_path = temp.path().join("real_socket.sock");
    let (ingress, _rx) =
        kargus_mesh::LocalObserverIngress::bind_durable(&sock_path, uid, 1, owner.clone())
            .await
            .unwrap();
    assert!(sock_path.exists());

    // 3. Simulate foreign replacement: remove the socket and replace it with a regular file
    fs::remove_file(&sock_path).unwrap();
    let foreign_content = b"foreign replaced file";
    fs::write(&sock_path, foreign_content).unwrap();

    // 4. Dropping the ingress must NOT delete the replaced regular file
    drop(ingress);
    assert!(
        sock_path.exists(),
        "Replaced regular file must not be unlinked on ingress drop"
    );
    assert_eq!(
        fs::read(&sock_path).unwrap(),
        foreign_content,
        "Replaced file bytes must remain intact"
    );
}
