// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
// Copyright (c) 2026 Arpit. All rights reserved.
//! Real Rust -> C++ UDS custody/restart oracle. This is not Linux service/BPF
//! qualification or a complete PEP-effect test. No remote claim enters Zone 3A.
use ed25519_dalek::{Signer, SigningKey};
use kargus_mesh::assessor_ingress::{MeshIngress, MeshReceipt, ReceiptOutcome, ReceiptReason};
use kargus_mesh::types::proto::{EvidenceObject, MeshEvidenceMessage, MeshHeader, SignatureEntry};
use prost::Message;
use std::fs;
use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

const PEER: &str = "spiffe://mesh/node/a";
const OBSERVER: &str = "spiffe://mesh/node/b";
fn integer(mut value: u64, out: &mut Vec<u8>) {
    while value > 127 {
        out.push((value as u8 & 127) | 128);
        value >>= 7;
    }
    out.push(value as u8);
}
fn number(tag: u8, value: u64, out: &mut Vec<u8>) {
    out.push(tag << 3);
    integer(value, out);
}
fn bytes(tag: u8, value: &[u8], out: &mut Vec<u8>) {
    out.push((tag << 3) | 2);
    integer(value.len() as u64, out);
    out.extend(value);
}
fn frame(key: &SigningKey, forged: bool) -> Vec<u8> {
    let mut anchor = Vec::new();
    bytes(1, b"123e4567-e89b-12d3-a456-426614174000", &mut anchor);
    bytes(2, b"12345", &mut anchor);
    number(3, 50, &mut anchor);
    number(4, 4321, &mut anchor);
    number(5, 4026531840, &mut anchor);
    let mut exec = Vec::new();
    bytes(1, &anchor, &mut exec);
    bytes(2, b"/tmp/fileless-malware", &mut exec);
    number(
        7,
        u64::from(kargus_common::KARGUS_EXEC_FLAG_FILELESS),
        &mut exec,
    );
    let mut temporal = Vec::new();
    for (tag, value) in [(1, 100), (2, 110), (3, 120), (4, 130), (5, 200)] {
        number(tag, value, &mut temporal);
    }
    let mut payload = Vec::new();
    bytes(1, b"remote-only-exec", &mut payload);
    bytes(2, &temporal, &mut payload);
    number(3, 1, &mut payload);
    number(4, 1, &mut payload);
    bytes(5, &exec, &mut payload);
    let kind = "application/vnd.kargus.observation.v1+proto";
    let mut pae = format!("DSSEv1 {} {} {} ", kind.len(), kind, payload.len()).into_bytes();
    pae.extend(&payload);
    let mut signature = key.sign(&pae).to_bytes().to_vec();
    if forged {
        signature[0] ^= 1;
    }
    MeshEvidenceMessage {
        header: Some(MeshHeader {
            message_id: "00000000-0000-4000-8000-000000000001".into(),
            sender_spiffe_id: PEER.into(),
            recipient_spiffe_id: "spiffe://mesh/node/c".into(),
            sequence_dot: 1,
            sender_incarnation: 7,
            send_timestamp_ns: 140,
        }),
        evidence: Some(EvidenceObject {
            payload_type: kind.into(),
            payload: payload.clone(),
            signatures: vec![SignatureEntry {
                key_id: OBSERVER.into(),
                sig: signature,
            }],
        }),
        payload_digest: blake3::hash(&payload).as_bytes().to_vec(),
        trace_id: "interop".into(),
    }
    .encode_to_vec()
}
fn request(frame: &[u8]) -> Vec<u8> {
    let mut hash = blake3::Hasher::new();
    hash.update(b"mesh inbound work exact frame v1\0");
    hash.update(&(PEER.len() as u64).to_le_bytes());
    hash.update(PEER.as_bytes());
    hash.update(frame);
    let request = MeshIngress {
        work_identity: *hash.finalize().as_bytes(),
        receiver_boot_id: kargus_mesh::inbound_work::current_boot_identity().unwrap(),
        receiver_arrival_monotonic_ns: kargus_common::try_monotonic_now_ns().unwrap(),
        transport_sender_spiffe_id: PEER,
        original_observer_id: OBSERVER,
        original_mesh_frame: frame,
    };
    let mut body = Vec::new();
    request.encode(&mut body).unwrap();
    body
}
struct Assessor {
    child: Child,
    stream: Option<UnixStream>,
}
impl Drop for Assessor {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
fn start(binary: &Path, root: &Path) -> Assessor {
    let log = fs::File::create(root.join("assessor.log")).unwrap();
    let uid = unsafe { libc::geteuid() }.to_string();
    let child = Command::new(binary)
        .args(["--daemon", "--ipc-socket"])
        .arg(root.join("obs.sock"))
        .arg("--peer-socket")
        .arg(root.join("mesh.sock"))
        .args([
            "--allowed-peer-uid",
            &uid,
            "--allowed-peer-mesh-uid",
            &uid,
            "--evidence-key-file",
        ])
        .arg(root.join("local.pub"))
        .arg("--mesh-evidence-key-file")
        .arg(format!("{OBSERVER}={}", root.join("remote.pub").display()))
        .arg("--mesh-state-dir")
        .arg(root.join("state"))
        .arg("--proposal-socket")
        .arg(root.join("authority.sock"))
        .stdout(Stdio::null())
        .stderr(log)
        .spawn()
        .unwrap();
    let mut process = Assessor {
        child,
        stream: None,
    };
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        assert!(
            process.child.try_wait().unwrap().is_none(),
            "assessor exited: {}",
            fs::read_to_string(root.join("assessor.log")).unwrap()
        );
        if let Ok(stream) = UnixStream::connect(root.join("mesh.sock")) {
            process.stream = Some(stream);
            return process;
        }
        assert!(
            Instant::now() < deadline,
            "assessor readiness: {}",
            fs::read_to_string(root.join("assessor.log")).unwrap()
        );
        std::thread::sleep(Duration::from_millis(10));
    }
}
fn exchange(process: &mut Assessor, root: &Path, body: &[u8]) -> MeshReceipt {
    let stream = process.stream.as_mut().unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    stream
        .set_write_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    kargus_common::verify_socket_peer_credentials(stream.as_raw_fd(), unsafe { libc::geteuid() })
        .unwrap();
    stream
        .write_all(&(body.len() as u32).to_be_bytes())
        .unwrap();
    stream.write_all(body).unwrap();
    let mut receipt = [0; 88];
    stream.read_exact(&mut receipt).unwrap_or_else(|error| {
        panic!(
            "receipt {error}: {}",
            fs::read_to_string(root.join("assessor.log")).unwrap()
        )
    });
    MeshReceipt::decode(&receipt).unwrap()
}
fn archive(root: &Path) -> PathBuf {
    fs::read_dir(root.join("state"))
        .unwrap()
        .map(|item| item.unwrap().path())
        .find(|path| {
            path.file_name()
                .unwrap()
                .to_string_lossy()
                .ends_with(".archive")
        })
        .unwrap()
}

#[test]
#[ignore = "requires KARGUS_ASSESS_BIN pointing to the freshly built C++ assessor"]
fn actual_cpp_assessor_retains_remote_context_without_local_authority() {
    let binary =
        PathBuf::from(std::env::var_os("KARGUS_ASSESS_BIN").expect("explicit built assessor path"));
    let owned = tempfile::Builder::new()
        .prefix("kargus-mesh-interop-")
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in("/tmp")
        .unwrap();
    let root = fs::canonicalize(owned.path()).unwrap();
    fs::create_dir(root.join("state")).unwrap();
    fs::set_permissions(root.join("state"), fs::Permissions::from_mode(0o700)).unwrap();
    let key = SigningKey::from_bytes(&[7; 32]);
    fs::write(
        root.join("local.pub"),
        SigningKey::from_bytes(&[8; 32]).verifying_key().to_bytes(),
    )
    .unwrap();
    fs::write(root.join("remote.pub"), key.verifying_key().to_bytes()).unwrap();
    let authority = UnixListener::bind(root.join("authority.sock")).unwrap();
    authority.set_nonblocking(true).unwrap();
    let raw = frame(&key, false);
    let body = request(&raw);
    let parsed = MeshIngress::decode(&body).unwrap();
    let mut first = start(&binary, &root);
    let receipt = exchange(&mut first, &root, &body);
    assert_eq!(receipt.outcome, ReceiptOutcome::Retained);
    assert!(receipt.confirms_custody(&parsed, blake3::hash(&body).as_bytes()));
    // The sender's expiry 200 is unrelated to receiver uptime. Custody accepts
    // exact historical bytes without fabricating live freshness or a proposal.
    let retained = fs::read(archive(&root)).unwrap();
    assert!(retained.windows(body.len()).any(|bytes| bytes == body));
    assert!(matches!(authority.accept(),Err(error)if error.kind()==std::io::ErrorKind::WouldBlock));
    drop(first);
    // Current enrollment changes; an existing custody receipt remains historical.
    fs::write(
        root.join("remote.pub"),
        SigningKey::from_bytes(&[9; 32]).verifying_key().to_bytes(),
    )
    .unwrap();
    let mut restarted = start(&binary, &root);
    let duplicate = exchange(&mut restarted, &root, &body);
    assert_eq!(duplicate.outcome, ReceiptOutcome::AlreadyRetained);
    assert!(duplicate.confirms_custody(&parsed, blake3::hash(&body).as_bytes()));
    assert_eq!(fs::read(archive(&root)).unwrap(), retained);
    let forged_frame = frame(&key, true);
    let forged_body = request(&forged_frame);
    let rejected = exchange(&mut restarted, &root, &forged_body);
    assert_eq!(rejected.outcome, ReceiptOutcome::Rejected);
    assert_eq!(rejected.reason, ReceiptReason::Unauthenticated);
    assert_eq!(fs::read(archive(&root)).unwrap(), retained);
    assert!(matches!(authority.accept(),Err(error)if error.kind()==std::io::ErrorKind::WouldBlock));
}
