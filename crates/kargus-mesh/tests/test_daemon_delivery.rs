// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
// Copyright (c) 2026 Arpit. All rights reserved.

//! REC-TEN-NODE-MESH-03 / ACK-D01: actual daemon acceptance must retain work.
//! This tests mesh delivery ownership, not assessment completion or PEP effects.

use ed25519_dalek::{Signature, VerifyingKey};
use kargus_mesh::codec::MAX_FRAME_SIZE;
use kargus_mesh::types::proto::EvidenceObject;
use prost::Message;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::net::{SocketAddr, TcpListener};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixListener;

#[path = "support/certificates.rs"]
mod certificates;

const A: &str = "spiffe://kargus.mesh/node/node-a";
const B: &str = "spiffe://kargus.mesh/node/node-b";

fn evidence_from_request(body: &[u8]) -> EvidenceObject {
    let request = kargus_mesh::assessor_ingress::MeshIngress::decode(body).unwrap();
    kargus_mesh::types::proto::MeshEvidenceMessage::decode(request.original_mesh_frame)
        .unwrap()
        .evidence
        .unwrap()
}
fn custody_receipt(body: &[u8]) -> [u8; 88] {
    use kargus_mesh::assessor_ingress::{MeshIngress, MeshReceipt, ReceiptOutcome, ReceiptReason};
    let request = MeshIngress::decode(body).unwrap();
    MeshReceipt {
        outcome: ReceiptOutcome::Retained,
        reason: ReceiptReason::None,
        receiver_boot_id: request.receiver_boot_id,
        work_identity: request.work_identity,
        request_digest: *blake3::hash(body).as_bytes(),
    }
    .encode()
}

struct Daemon {
    child: Child,
    log: PathBuf,
}

impl Daemon {
    async fn start(certs: &Path, state: &Path, socket: &Path, log: PathBuf) -> Self {
        Self::start_with_assessor_uid(certs, state, socket, log, unsafe { libc::geteuid() }).await
    }

    async fn start_with_assessor_uid(
        certs: &Path,
        state: &Path,
        socket: &Path,
        log: PathBuf,
        uid: u32,
    ) -> Self {
        Self::start_with_ingress(certs, state, socket, log, uid, None).await
    }

    async fn start_with_ingress(
        certs: &Path,
        state: &Path,
        socket: &Path,
        log: PathBuf,
        uid: u32,
        ingress: Option<(&Path, u32)>,
    ) -> Self {
        let reservation = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = reservation.local_addr().unwrap();
        drop(reservation);
        let stderr = File::create(&log).unwrap();
        let mut command = Command::new(env!("CARGO_BIN_EXE_kargus-mesh"));
        command
            .env_remove("KARGUS_ASSESS_SOCKET")
            .env_remove("KARGUS_MESH_INGRESS_SOCKET")
            .env_remove("KARGUS_OBSERVER_UID")
            .args(["--listen", &addr.to_string(), "--spiffe-id", B])
            .arg("--cert")
            .arg(certs.join("node-b.crt"))
            .arg("--key")
            .arg(certs.join("node-b.key"))
            .arg("--ca")
            .arg(certs.join("mesh-ca.crt"))
            .arg("--state-dir")
            .arg(state)
            .args(["--allowed-peer", A, "--peer-key"])
            .arg(format!("{A}={}", certs.join("node-a.pub").display()))
            .arg("--egress-socket")
            .arg(socket)
            .arg("--assessor-uid")
            .arg(uid.to_string())
            .stdout(Stdio::null())
            .stderr(stderr);
        if let Some((path, observer_uid)) = ingress {
            command
                .arg("--ingress-socket")
                .arg(path)
                .arg("--allowed-observer-uid")
                .arg(observer_uid.to_string())
                .args(["--observer-identity", A, "--observer-key"])
                .arg(certs.join("node-a.pub"))
                .arg("--outbound-peer")
                .arg(format!("{A}=127.0.0.1:51821"));
        }
        let child = command.spawn().unwrap();
        let mut daemon = Self { child, log };
        let ready = tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                assert!(
                    daemon.child.try_wait().unwrap().is_none(),
                    "daemon exited before readiness: {}",
                    fs::read_to_string(&daemon.log).unwrap_or_default()
                );
                if tokio::net::TcpStream::connect(addr).await.is_ok() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await;
        assert!(
            ready.is_ok(),
            "daemon readiness deadline exceeded for {}. Log:\n{}",
            addr,
            fs::read_to_string(&daemon.log).unwrap_or_default()
        );
        // The address is recorded by the test, independently of daemon logs.
        fs::write(daemon.log.with_extension("address"), addr.to_string()).unwrap();
        daemon
    }

    fn address(&self) -> SocketAddr {
        fs::read_to_string(self.log.with_extension("address"))
            .unwrap()
            .parse()
            .unwrap()
    }

    fn crash(&mut self) {
        if self.child.try_wait().unwrap().is_none() {
            self.child.kill().unwrap();
        }
        self.child.wait().unwrap();
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        // Preserve daemon diagnostics before this test's private directory is
        // removed during panic unwinding. Do not emit certificate/key files.
        if std::thread::panicking() {
            if let Ok(log) = fs::read_to_string(&self.log) {
                eprintln!("DAEMON_FAILURE_LOG {}\n{log}", self.log.display());
            }
        }
        if self.child.try_wait().ok().flatten().is_none() {
            let _ = self.child.kill();
        }
        let _ = self.child.wait();
    }
}

struct Consumer {
    envelopes: Arc<Mutex<Vec<Vec<u8>>>>,
    received: Arc<AtomicUsize>,
    task: tokio::task::JoinHandle<()>,
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wrong_assessor_uid_cannot_receive_or_retire_owned_evidence() {
    let certificates = certificates::generate_test_certs();
    let certs = certificates.path().join("certs");
    let owned = tempfile::Builder::new()
        .prefix("kargus-uid-")
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in("/tmp")
        .unwrap();
    let state = owned.path().join("state");
    fs::create_dir(&state).unwrap();
    fs::set_permissions(&state, fs::Permissions::from_mode(0o700)).unwrap();
    let socket = owned.path().join("assessor.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    let refused = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut byte = [0];
        assert_eq!(
            stream.read(&mut byte).await.unwrap(),
            0,
            "evidence leaked to an assessor with the wrong UID"
        );
    });
    let wrong_uid = unsafe { libc::geteuid() }.checked_add(1).unwrap();
    let mut daemon = Daemon::start_with_assessor_uid(
        &certs,
        &state,
        &socket,
        owned.path().join("daemon.log"),
        wrong_uid,
    )
    .await;
    let input = owned.path().join("input.json");
    fixture(&input, "wrong-assessor-uid", 10_000_000_000);
    assert!(
        send(&certs, daemon.address(), &input, 1)
            .await
            .status
            .success(),
        "durable mesh ownership should not depend on current assessor availability"
    );
    tokio::time::timeout(Duration::from_secs(2), refused)
        .await
        .unwrap()
        .unwrap();
    daemon.crash();
    let bytes = fs::read(state.join("inbound-work/admission-work.wal")).unwrap();
    assert_eq!(bytes[88], 1);
    let context_len = u16::from_le_bytes(bytes[90..92].try_into().unwrap()) as usize;
    let frame_len = u32::from_le_bytes(bytes[92..96].try_into().unwrap()) as usize;
    assert_eq!(
        bytes.len(),
        80 + 112 + context_len + frame_len,
        "wrong-UID assessor discharged durable ownership"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn incomplete_assessor_ack_retains_work_for_a_fresh_consumer() {
    for ack_bytes in [0, 2, 4, 87, 88] {
        let certificates = certificates::generate_test_certs();
        let certs = certificates.path().join("certs");
        let owned = tempfile::Builder::new()
            .prefix("kargus-ack-")
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir_in("/tmp")
            .unwrap();
        let state = owned.path().join("state");
        fs::create_dir(&state).unwrap();
        fs::set_permissions(&state, fs::Permissions::from_mode(0o700)).unwrap();
        let socket = owned.path().join("assessor.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        let partial = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut prefix = [0; 4];
            stream.read_exact(&mut prefix).await.unwrap();
            let size = u32::from_be_bytes(prefix) as usize;
            assert!((1..=MAX_FRAME_SIZE).contains(&size));
            let mut frame = vec![0; size];
            stream.read_exact(&mut frame).await.unwrap();
            stream.write_all(&[0; 88][..ack_bytes]).await.unwrap();
            // Partial receipts, legacy ACK_OK, and invalid full records transfer no custody.
            frame
        });
        let mut daemon =
            Daemon::start(&certs, &state, &socket, owned.path().join("daemon.log")).await;
        let original_file = owned.path().join("original.json");
        let original = fixture(&original_file, "partial-receipt-original", 10_000_000_000);
        let sent = send(&certs, daemon.address(), &original_file, 1).await;
        assert!(
            sent.status.success(),
            "partial receipt case={ack_bytes}: {}",
            String::from_utf8_lossy(&sent.stderr)
        );
        let frame = tokio::time::timeout(Duration::from_secs(2), partial)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(evidence_from_request(&frame).payload, original);
        let spool = state.join("inbound-work/admission-work.wal");
        let retained = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if fs::metadata(&spool).unwrap().len() > 80 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await;
        assert!(
            retained.is_ok(),
            "{ack_bytes}-byte assessor ACK discarded unacknowledged evidence"
        );
        // A partial receipt must leave exactly the accepted work record and no
        // terminal record. Inspect the literal storage frame independently.
        tokio::time::sleep(Duration::from_millis(100)).await;
        daemon.crash();
        let bytes = fs::read(&spool).unwrap();
        assert_eq!(&bytes[80..88], b"KGMWREC2");
        assert_eq!(bytes[88], 1, "partial ACK became terminal ownership");
        let context_len = u16::from_le_bytes(bytes[90..92].try_into().unwrap()) as usize;
        let frame_len = u32::from_le_bytes(bytes[92..96].try_into().unwrap()) as usize;
        assert_eq!(
            bytes.len(),
            80 + 112 + context_len + frame_len,
            "partial ACK appended a false completion record"
        );
        fs::remove_file(&socket).unwrap();
        let key = VerifyingKey::from_bytes(
            &fs::read(certs.join("node-a.pub"))
                .unwrap()
                .try_into()
                .unwrap(),
        )
        .unwrap();
        let consumer = Consumer::start_with_connection_limit(
            &socket,
            &owned.path().join("receipts"),
            key,
            true,
        );
        let daemon =
            Daemon::start(&certs, &state, &socket, owned.path().join("restarted.log")).await;
        let control_file = owned.path().join("control.json");
        let control = fixture(
            &control_file,
            "partial-receipt-fresh-control",
            10_000_000_000,
        );
        assert!(send(&certs, daemon.address(), &control_file, 2)
            .await
            .status
            .success());
        let recovered = tokio::time::timeout(Duration::from_secs(2), async {
            while !consumer.has_payload(&original) || !consumer.has_payload(&control) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await;
        assert!(
            recovered.is_ok(),
            "retained original={} fresh={} work_bytes={} after {ack_bytes}-byte ACK; daemon: {}",
            consumer.has_payload(&original),
            consumer.has_payload(&control),
            fs::metadata(&spool).unwrap().len(),
            fs::read_to_string(&daemon.log).unwrap()
        );
    }
}

impl Consumer {
    fn start(socket: &Path, receipt: &Path, key: VerifyingKey) -> Self {
        Self::start_with_connection_limit(socket, receipt, key, false)
    }

    fn start_with_connection_limit(
        socket: &Path,
        receipt: &Path,
        key: VerifyingKey,
        one_frame: bool,
    ) -> Self {
        let listener = UnixListener::bind(socket).unwrap();
        let mut receipts = OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(receipt)
            .unwrap();
        let envelopes = Arc::new(Mutex::new(Vec::new()));
        let received = Arc::new(AtomicUsize::new(0));
        let received_by_task = received.clone();
        let captured = Arc::clone(&envelopes);
        let task = tokio::spawn(async move {
            loop {
                let (mut stream, _) = listener.accept().await.unwrap();
                loop {
                    let mut length = [0; 4];
                    if stream.read_exact(&mut length).await.is_err() {
                        break;
                    }
                    let size = u32::from_be_bytes(length) as usize;
                    assert!((1..=MAX_FRAME_SIZE).contains(&size));
                    let mut frame = vec![0; size];
                    stream.read_exact(&mut frame).await.unwrap();
                    let evidence = evidence_from_request(&frame);
                    assert_eq!(evidence.signatures.len(), 1);
                    // Independent DSSE PAE construction from the in-toto byte contract.
                    let mut pae = format!(
                        "DSSEv1 {} {} {} ",
                        evidence.payload_type.len(),
                        evidence.payload_type,
                        evidence.payload.len()
                    )
                    .into_bytes();
                    pae.extend_from_slice(&evidence.payload);
                    key.verify_strict(
                        &pae,
                        &Signature::from_slice(&evidence.signatures[0].sig).unwrap(),
                    )
                    .unwrap();
                    assert!(
                        received_by_task.fetch_add(1, Ordering::SeqCst) < 32,
                        "bounded consumer frame-attempt capacity exceeded"
                    );
                    {
                        let mut committed = captured.lock().unwrap();
                        if !committed.contains(&frame) {
                            assert!(committed.len() < 16, "bounded receipt capacity exceeded");
                            receipts.write_all(&length).unwrap();
                            receipts.write_all(&frame).unwrap();
                            receipts.sync_data().unwrap();
                            committed.push(frame.clone());
                        }
                    }
                    // This independent consumer durably owns context + original
                    // frame bytes before issuing a bound historical custody receipt.
                    if stream.write_all(&custody_receipt(&frame)).await.is_err() {
                        break;
                    }
                    // Let the independent spool connection make progress even
                    // while the immediate-delivery connection would stay open.
                    if one_frame {
                        break;
                    }
                }
            }
        });
        Self {
            envelopes,
            received,
            task,
        }
    }

    fn has_payload(&self, expected: &[u8]) -> bool {
        self.envelopes
            .lock()
            .unwrap()
            .iter()
            .any(|frame| evidence_from_request(frame).payload == expected)
    }
}

impl Drop for Consumer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn fixture(path: &Path, event: &str, lifetime_ns: u64) -> Vec<u8> {
    let now = kargus_common::try_monotonic_now_ns().unwrap();
    let bytes = serde_json::to_vec(&serde_json::json!({
        "event_id": event,
        "event_time_ns": now - 50_000,
        "observe_time_ns": now - 10_000,
        "validity_time_ns": now + lifetime_ns,
    }))
    .unwrap();
    fs::write(path, &bytes).unwrap();
    bytes
}

async fn send(certs: &Path, addr: SocketAddr, fixture: &Path, dot: u64) -> std::process::Output {
    send_many(certs, addr, &[fixture], dot, None).await
}

fn exact_frame(certs: &Path, payload: &[u8], dot: u64) -> Vec<u8> {
    use ed25519_dalek::{Signer, SigningKey};
    use kargus_mesh::types::proto::{MeshEvidenceMessage, MeshHeader, SignatureEntry};
    let key = SigningKey::from_bytes(
        &fs::read(certs.join("node-a.raw.key"))
            .unwrap()
            .try_into()
            .unwrap(),
    );
    let mime = "application/vnd.kargus.observation.v1+json";
    let mut pae = format!("DSSEv1 {} {} {} ", mime.len(), mime, payload.len()).into_bytes();
    pae.extend_from_slice(payload);
    MeshEvidenceMessage {
        header: Some(MeshHeader {
            message_id: format!("00000000-0000-4000-8000-{dot:012x}"),
            sender_spiffe_id: A.into(),
            recipient_spiffe_id: B.into(),
            sequence_dot: dot,
            sender_incarnation: 1,
            send_timestamp_ns: kargus_common::try_monotonic_now_ns().unwrap(),
        }),
        evidence: Some(EvidenceObject {
            payload_type: mime.into(),
            payload: payload.to_vec(),
            signatures: vec![SignatureEntry {
                key_id: A.into(),
                sig: key.sign(&pae).to_bytes().to_vec(),
            }],
        }),
        payload_digest: blake3::hash(payload).as_bytes().to_vec(),
        trace_id: "exact-retry-test".into(),
    }
    .encode_to_vec()
}

async fn exchange_exact(
    certs: &Path,
    addr: SocketAddr,
    raw: &[u8],
    deliver_ack_to_sender: bool,
) -> Option<kargus_mesh::types::proto::MeshAckMessage> {
    use futures_util::{SinkExt, StreamExt};
    use kargus_mesh::{
        create_client_config, parse_certificate, parse_private_key, MeshLengthPrefixedCodec,
        SpiffeVerifier,
    };
    tokio::time::timeout(Duration::from_secs(2), async {
        let config = create_client_config(
            parse_certificate(&fs::read(certs.join("node-a.crt")).unwrap()).unwrap(),
            parse_private_key(&fs::read(certs.join("node-a.key")).unwrap()).unwrap(),
            Arc::new(SpiffeVerifier::new(
                "kargus.mesh",
                vec![B.into()],
                parse_certificate(&fs::read(certs.join("mesh-ca.crt")).unwrap())
                    .unwrap()
                    .as_ref()
                    .to_vec(),
            )),
        )
        .unwrap();
        let stream = loop {
            match tokio::net::TcpStream::connect(addr).await {
                Ok(stream) => break stream,
                Err(err) if err.kind() == std::io::ErrorKind::ConnectionRefused => {
                    tokio::time::sleep(Duration::from_millis(25)).await;
                }
                Err(err) => panic!("unexpected TCP connect error to {addr}: {err}"),
            }
        };
        let tls = tokio_rustls::TlsConnector::from(Arc::new(config))
            .connect(
                rustls::pki_types::ServerName::try_from("kargus.mesh".to_owned()).unwrap(),
                stream,
            )
            .await
            .unwrap();
        let mut framed = tokio_util::codec::Framed::new(tls, MeshLengthPrefixedCodec);
        framed.send(raw.to_vec()).await.unwrap();
        let receipt = kargus_mesh::types::proto::MeshAckMessage::decode(
            framed.next().await.unwrap().unwrap().as_slice(),
        )
        .unwrap();
        if deliver_ack_to_sender {
            Some(receipt)
        } else {
            // Act as the fault boundary: observe the receiver's acceptance,
            // then discard the receipt before the logical sender can see it.
            // Merely seeing WAL file growth could kill a still-uncommitted
            // append and incorrectly require ALREADY_DURABLY_OWNED on retry.
            assert_eq!(
                receipt.status,
                kargus_mesh::types::proto::MeshStatus::Accepted as i32
            );
            None
        }
    })
    .await
    .expect("bounded exact-frame exchange deadline exceeded")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn exact_retry_after_lost_peer_ack_confirms_existing_ownership_without_new_work() {
    use kargus_mesh::types::proto::{MeshEvidenceMessage, MeshStatus};
    let certificates = certificates::generate_test_certs();
    let certs = certificates.path().join("certs");
    let owned = tempfile::Builder::new()
        .prefix("kargus-peer-retry-")
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in("/tmp")
        .unwrap();
    let state = owned.path().join("state");
    fs::create_dir(&state).unwrap();
    fs::set_permissions(&state, fs::Permissions::from_mode(0o700)).unwrap();
    let socket = owned.path().join("assessor.sock");
    let mut daemon = Daemon::start(&certs, &state, &socket, owned.path().join("before.log")).await;
    let payload = fixture(
        &owned.path().join("input.json"),
        "lost-peer-ack",
        10_000_000_000,
    );
    let raw = exact_frame(&certs, &payload, 1);
    assert!(exchange_exact(&certs, daemon.address(), &raw, false)
        .await
        .is_none());
    let journal = state.join("inbound-work/admission-work.wal");
    tokio::time::timeout(Duration::from_secs(2), async {
        while fs::metadata(&journal).unwrap().len() <= 80 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    daemon.crash();
    let mut daemon = Daemon::start(&certs, &state, &socket, owned.path().join("pending.log")).await;
    let before = fs::read(&journal).unwrap();
    let replay_before = fs::read(state.join("mesh-replay.wal")).unwrap();
    for _ in 0..2 {
        let ack = exchange_exact(&certs, daemon.address(), &raw, true)
            .await
            .unwrap();
        assert_eq!(
            ack.status,
            MeshStatus::Accepted as i32,
            "durable exact retry did not confirm ownership: {}",
            ack.error_detail
        );
        assert_eq!(ack.ack_message_id, "00000000-0000-4000-8000-000000000001");
        assert_eq!(ack.sequence_dot, 1);
        assert!(ack.error_detail.contains("ALREADY_DURABLY_OWNED"));
        assert_eq!(
            fs::read(&journal).unwrap(),
            before,
            "exact retry created new work"
        );
        assert_eq!(
            fs::read(state.join("mesh-replay.wal")).unwrap(),
            replay_before
        );
    }
    // The same signed evidence under a different attempt is still a replay.
    let mut changed = MeshEvidenceMessage::decode(raw.as_slice()).unwrap();
    changed.header.as_mut().unwrap().message_id = "00000000-0000-4000-8000-000000000099".into();
    let ack = exchange_exact(&certs, daemon.address(), &changed.encode_to_vec(), true)
        .await
        .unwrap();
    assert_eq!(ack.status, MeshStatus::RejectedReplayDetected as i32);
    let mut forged = MeshEvidenceMessage::decode(raw.as_slice()).unwrap();
    forged.evidence.as_mut().unwrap().signatures[0].sig[0] ^= 1;
    let ack = exchange_exact(&certs, daemon.address(), &forged.encode_to_vec(), true)
        .await
        .unwrap();
    assert_eq!(ack.status, MeshStatus::RejectedInvalidSignature as i32);
    let other_payload = fixture(
        &owned.path().join("conflict.json"),
        "different-content-same-dot",
        10_000_000_000,
    );
    let conflict = exact_frame(&certs, &other_payload, 1);
    let ack = exchange_exact(&certs, daemon.address(), &conflict, true)
        .await
        .unwrap();
    assert_eq!(ack.status, MeshStatus::RejectedEquivocationDetected as i32);
    assert_eq!(
        fs::read(&journal).unwrap(),
        before,
        "rejected input changed owned bytes"
    );
    let key = VerifyingKey::from_bytes(
        &fs::read(certs.join("node-a.pub"))
            .unwrap()
            .try_into()
            .unwrap(),
    )
    .unwrap();
    let consumer = Consumer::start(&socket, &owned.path().join("receipts"), key);
    tokio::time::timeout(Duration::from_secs(2), async {
        while !consumer.has_payload(&payload)
            || fs::metadata(&journal).unwrap().len() <= before.len() as u64
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    daemon.crash();
    let daemon = Daemon::start(&certs, &state, &socket, owned.path().join("completed.log")).await;
    let completed = fs::read(&journal).unwrap();
    let ack = exchange_exact(&certs, daemon.address(), &raw, true)
        .await
        .unwrap();
    assert_eq!(ack.status, MeshStatus::Accepted as i32);
    assert!(ack.error_detail.contains("ALREADY_DURABLY_OWNED"));
    tokio::time::sleep(Duration::from_millis(600)).await;
    assert_eq!(
        consumer.received.load(Ordering::SeqCst),
        1,
        "owned retry caused another assessor delivery"
    );
    assert_eq!(fs::read(&journal).unwrap(), completed);
    let control_path = owned.path().join("control.json");
    let control = fixture(&control_path, "fresh-after-owned-retry", 10_000_000_000);
    assert!(send(&certs, daemon.address(), &control_path, 2)
        .await
        .status
        .success());
    tokio::time::timeout(Duration::from_secs(2), async {
        while !consumer.has_payload(&control) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn retained_evidence_reissued_beyond_the_window_is_rejected_by_the_recovered_daemon() {
    use kargus_mesh::equivocation::{mesh_content_digest, mesh_replay_digest};
    use kargus_mesh::types::proto::{MeshEvidenceMessage, MeshStatus};
    let certificates = certificates::generate_test_certs();
    let certs = certificates.path().join("certs");
    let owned = tempfile::Builder::new()
        .prefix("kargus-peer-retained-")
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in("/tmp")
        .unwrap();
    let state = owned.path().join("state");
    fs::create_dir(&state).unwrap();
    fs::set_permissions(&state, fs::Permissions::from_mode(0o700)).unwrap();
    let socket = owned.path().join("assessor.sock");
    let key = VerifyingKey::from_bytes(
        &fs::read(certs.join("node-a.pub"))
            .unwrap()
            .try_into()
            .unwrap(),
    )
    .unwrap();
    let consumer = Consumer::start(&socket, &owned.path().join("receipts"), key);
    let mut daemon = Daemon::start(&certs, &state, &socket, owned.path().join("before.log")).await;
    let payload = fixture(
        &owned.path().join("input.json"),
        "retained-beyond-window",
        60_000_000_000,
    );
    let raw = exact_frame(&certs, &payload, 1);
    let ack = exchange_exact(&certs, daemon.address(), &raw, true)
        .await
        .unwrap();
    assert_eq!(ack.status, MeshStatus::Accepted as i32);
    let journal = state.join("inbound-work/admission-work.wal");
    // The independent consumer syncs the exact signed envelope before ACK.
    // The extra 112 bytes are the journal's explicit terminal record.
    tokio::time::timeout(Duration::from_secs(2), async {
        while !consumer.has_payload(&payload)
            || fs::metadata(&journal).unwrap().len()
                != (80 + 112 + 100 + A.len() + raw.len() + 112) as u64
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    daemon.crash();
    // Advance only this stopped daemon's durable transport index with
    // synthetic authenticated controls. This is not a 2,051-event E2E claim.
    let tracker = kargus_mesh::AntiEquivocationTracker::open_persistent(&state).unwrap();
    for dot in [1_001_u64, 2_001, 2_051] {
        let mut control = MeshEvidenceMessage::decode(raw.as_slice()).unwrap();
        control.header.as_mut().unwrap().sequence_dot = dot;
        let digest = mesh_content_digest("synthetic-window-control", &dot.to_le_bytes());
        tracker
            .observe_authenticated(A, dot, digest, mesh_replay_digest(&digest), &control, 1)
            .unwrap();
    }
    drop(tracker);
    let work_before = fs::read(&journal).unwrap();
    let replay_before = fs::read(state.join("mesh-replay.wal")).unwrap();
    let daemon = Daemon::start(&certs, &state, &socket, owned.path().join("recovered.log")).await;
    let reissued = exact_frame(&certs, &payload, 2_052);
    let mut forged = MeshEvidenceMessage::decode(reissued.as_slice()).unwrap();
    forged.evidence.as_mut().unwrap().signatures[0].sig[0] ^= 1;
    let ack = exchange_exact(&certs, daemon.address(), &forged.encode_to_vec(), true)
        .await
        .unwrap();
    assert_eq!(ack.status, MeshStatus::RejectedInvalidSignature as i32);
    let ack = exchange_exact(&certs, daemon.address(), &reissued, true)
        .await
        .unwrap();
    assert_eq!(
        ack.status,
        MeshStatus::RejectedReplayDetected as i32,
        "{}",
        ack.error_detail
    );
    assert!(!ack.error_detail.contains("ALREADY_DURABLY_OWNED"));
    assert_eq!(fs::read(&journal).unwrap(), work_before);
    assert_eq!(
        fs::read(state.join("mesh-replay.wal")).unwrap(),
        replay_before
    );
    // An exact stale attempt can still receive its historical ownership
    // receipt, without authorizing a new transmission to the assessor.
    let ack = exchange_exact(&certs, daemon.address(), &raw, true)
        .await
        .unwrap();
    assert_eq!(ack.status, MeshStatus::Accepted as i32);
    assert!(ack.error_detail.contains("ALREADY_DURABLY_OWNED"));
    tokio::time::sleep(Duration::from_millis(600)).await;
    assert_eq!(consumer.received.load(Ordering::SeqCst), 1);
    assert_eq!(fs::read(&journal).unwrap(), work_before);
    let fresh = fixture(
        &owned.path().join("fresh.json"),
        "new-evidence-same-refused-dot",
        10_000_000_000,
    );
    let fresh_raw = exact_frame(&certs, &fresh, 2_052);
    let ack = exchange_exact(&certs, daemon.address(), &fresh_raw, true)
        .await
        .unwrap();
    assert_eq!(ack.status, MeshStatus::Accepted as i32);
    tokio::time::timeout(Duration::from_secs(2), async {
        while !consumer.has_payload(&fresh) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
}

async fn send_many(
    certs: &Path,
    addr: SocketAddr,
    fixtures: &[&Path],
    dot: u64,
    count: Option<usize>,
) -> std::process::Output {
    let mut command = tokio::process::Command::new(env!("CARGO_BIN_EXE_kargus-mesh-send"));
    command
        .kill_on_drop(true)
        .args([
            "--target",
            &addr.to_string(),
            "--spiffe-id",
            A,
            "--recipient-id",
            B,
        ])
        .arg("--cert")
        .arg(certs.join("node-a.crt"))
        .arg("--key")
        .arg(certs.join("node-a.key"))
        .arg("--ca")
        .arg(certs.join("mesh-ca.crt"))
        .arg("--evidence-key")
        .arg(certs.join("node-a.raw.key"))
        .args(["--sequence-dot", &dot.to_string()]);
    for path in fixtures {
        command.arg("--evidence-file").arg(path);
    }
    if let Some(count) = count {
        command.args(["--count", &count.to_string()]);
    }
    tokio::time::timeout(Duration::from_secs(3), command.output())
        .await
        .expect("sender exceeded bounded deadline")
        .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn explicit_batch_sends_five_distinct_inputs_and_still_rejects_duplicate_evidence() {
    let certificates = certificates::generate_test_certs();
    let certs = certificates.path().join("certs");
    let owned = tempfile::Builder::new()
        .prefix("kargus-batch-")
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in("/tmp")
        .unwrap();
    let state = owned.path().join("state");
    fs::create_dir(&state).unwrap();
    fs::set_permissions(&state, fs::Permissions::from_mode(0o700)).unwrap();
    let socket = owned.path().join("assessor.sock");
    let key = VerifyingKey::from_bytes(
        &fs::read(certs.join("node-a.pub"))
            .unwrap()
            .try_into()
            .unwrap(),
    )
    .unwrap();
    let consumer = Consumer::start(&socket, &owned.path().join("receipts"), key);
    let daemon = Daemon::start(&certs, &state, &socket, owned.path().join("daemon.log")).await;
    let paths: Vec<_> = (0..5)
        .map(|index| owned.path().join(format!("event-{index}.json")))
        .collect();
    let payloads: Vec<_> = paths
        .iter()
        .enumerate()
        .map(|(index, path)| fixture(path, &format!("distinct-{index}"), 10_000_000_000))
        .collect();
    let refs: Vec<_> = paths.iter().map(PathBuf::as_path).collect();
    let sent = send_many(&certs, daemon.address(), &refs, 1, Some(5)).await;
    assert!(
        sent.status.success(),
        "{}",
        String::from_utf8_lossy(&sent.stderr)
    );
    tokio::time::timeout(Duration::from_secs(2), async {
        while !payloads.iter().all(|p| consumer.has_payload(p)) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    let replay = send(&certs, daemon.address(), &paths[0], 6).await;
    assert!(!replay.status.success());
    assert!(String::from_utf8_lossy(&replay.stderr).contains("Replay"));
    let mismatch = send_many(&certs, daemon.address(), &[&paths[0]], 7, Some(5)).await;
    assert!(!mismatch.status.success());
    assert!(String::from_utf8_lossy(&mismatch.stderr).contains("explicit input count"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sender_rejects_accepted_ack_with_wrong_message_or_sequence() {
    use futures_util::{SinkExt, StreamExt};
    use kargus_mesh::codec::MeshLengthPrefixedCodec;
    use kargus_mesh::tls::{
        create_server_config, parse_certificate, parse_private_key, SpiffeVerifier,
    };
    use kargus_mesh::types::proto::{MeshAckMessage, MeshEvidenceMessage, MeshStatus};
    for ack_case in 0..4 {
        let wrong_dot = ack_case == 1;
        let certificates = certificates::generate_test_certs();
        let certs = certificates.path().join("certs");
        let owned = tempfile::Builder::new()
            .prefix("kargus-ack-binding-")
            .tempdir_in("/tmp")
            .unwrap();
        let fixture_path = owned.path().join("input.json");
        fixture(&fixture_path, "ack-binding", 10_000_000_000);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let verifier = Arc::new(SpiffeVerifier::new(
            "kargus.mesh",
            vec![A.into()],
            parse_certificate(&fs::read(certs.join("mesh-ca.crt")).unwrap())
                .unwrap()
                .as_ref()
                .to_vec(),
        ));
        let config = create_server_config(
            parse_certificate(&fs::read(certs.join("node-b.crt")).unwrap()).unwrap(),
            parse_private_key(&fs::read(certs.join("node-b.key")).unwrap()).unwrap(),
            verifier,
        )
        .unwrap();
        let peer = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let tls = tokio_rustls::TlsAcceptor::from(Arc::new(config))
                .accept(stream)
                .await
                .unwrap();
            let mut framed = tokio_util::codec::Framed::new(tls, MeshLengthPrefixedCodec);
            let msg = MeshEvidenceMessage::decode(framed.next().await.unwrap().unwrap().as_slice())
                .unwrap();
            let header = msg.header.unwrap();
            if ack_case == 2 {
                return;
            }
            framed
                .send(
                    MeshAckMessage {
                        ack_message_id: if ack_case != 0 {
                            header.message_id
                        } else {
                            "wrong-message".into()
                        },
                        sequence_dot: header.sequence_dot + u64::from(wrong_dot),
                        status: if ack_case == 3 {
                            MeshStatus::RejectedSchemaViolation as i32
                        } else {
                            MeshStatus::Accepted as i32
                        },
                        error_detail: String::new(),
                        receive_timestamp_ns: 1,
                    }
                    .encode_to_vec(),
                )
                .await
                .unwrap();
        });
        let result = send(&certs, address, &fixture_path, 1).await;
        tokio::time::timeout(Duration::from_secs(2), peer)
            .await
            .unwrap()
            .unwrap();
        assert!(
            !result.status.success(),
            "sender accepted an unrelated ACK (wrong_dot={wrong_dot})"
        );
        if ack_case < 2 {
            assert!(String::from_utf8_lossy(&result.stderr).contains("ACK binding"));
        }
        if ack_case == 3 {
            assert!(String::from_utf8_lossy(&result.stderr).contains("Peer rejected"));
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sender_preflight_bounds_and_private_key_permissions_refuse_before_connect() {
    let certificates = certificates::generate_test_certs();
    let certs = certificates.path().join("certs");
    let owned = tempfile::Builder::new()
        .prefix("kargus-preflight-")
        .tempdir_in("/tmp")
        .unwrap();
    let input = owned.path().join("input");
    fs::write(&input, vec![b'x'; MAX_FRAME_SIZE + 1]).unwrap();
    let address = "127.0.0.1:9".parse().unwrap();
    let too_large = send_many(&certs, address, &[&input], 1, None).await;
    assert!(!too_large.status.success());
    assert!(String::from_utf8_lossy(&too_large.stderr).contains("maximum allowed size"));
    fs::write(&input, vec![b'x'; MAX_FRAME_SIZE]).unwrap();
    let paths = vec![input.as_path(); 257];
    let aggregate = send_many(&certs, address, &paths, 1, None).await;
    assert!(!aggregate.status.success());
    assert!(String::from_utf8_lossy(&aggregate.stderr).contains("aggregate payload limit"));
    let overflow = send_many(&certs, address, &[&input, &input], u64::MAX, None).await;
    assert!(!overflow.status.success());
    assert!(String::from_utf8_lossy(&overflow.stderr).contains("sequence dot overflow"));
    fs::write(&input, b"{}").unwrap();
    fs::set_permissions(
        certs.join("node-a.raw.key"),
        fs::Permissions::from_mode(0o644),
    )
    .unwrap();
    let key_mode = send(&certs, address, &input, 1).await;
    assert!(!key_mode.status.success());
    assert!(!String::from_utf8_lossy(&key_mode.stderr).contains("Connecting to peer"));
    fs::set_permissions(
        certs.join("node-a.raw.key"),
        fs::Permissions::from_mode(0o600),
    )
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn uncertain_owned_proof_never_returns_accepted_and_bad_signatures_still_reject_first() {
    use kargus_mesh::types::proto::{MeshEvidenceMessage, MeshStatus};
    for corrupt in [false, true] {
        let certificates = certificates::generate_test_certs();
        let certs = certificates.path().join("certs");
        let owned = tempfile::Builder::new()
            .prefix("kargus-proof-")
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir_in("/tmp")
            .unwrap();
        let state = owned.path().join("state");
        fs::create_dir(&state).unwrap();
        fs::set_permissions(&state, fs::Permissions::from_mode(0o700)).unwrap();
        let socket = owned.path().join("assessor.sock");
        let mut daemon =
            Daemon::start(&certs, &state, &socket, owned.path().join("before.log")).await;
        let payload = fixture(
            &owned.path().join("input.json"),
            "proof-failure",
            10_000_000_000,
        );
        let raw = exact_frame(&certs, &payload, 1);
        assert_eq!(
            exchange_exact(&certs, daemon.address(), &raw, true)
                .await
                .unwrap()
                .status,
            MeshStatus::Accepted as i32
        );
        let path = state.join("inbound-work/admission-work.wal");
        let before = fs::read(&path).unwrap();
        let mut fault_bytes = before.clone();
        if corrupt {
            *fault_bytes.last_mut().unwrap() ^= 1;
            fs::write(&path, &fault_bytes).unwrap();
        } else {
            fs::set_permissions(&path, fs::Permissions::from_mode(0o400)).unwrap();
        }
        let ack = exchange_exact(&certs, daemon.address(), &raw, true)
            .await
            .unwrap();
        assert_eq!(
            ack.status,
            MeshStatus::RejectedReplayStateUnavailable as i32,
            "uncertain ownership was confirmed as accepted (corrupt={corrupt})"
        );
        assert_eq!(
            fs::read(&path).unwrap(),
            fault_bytes,
            "failed proof rewrote retained history"
        );
        let mut forged = MeshEvidenceMessage::decode(raw.as_slice()).unwrap();
        forged.evidence.as_mut().unwrap().signatures[0].sig[0] ^= 1;
        let ack = exchange_exact(&certs, daemon.address(), &forged.encode_to_vec(), true)
            .await
            .unwrap();
        assert_eq!(ack.status, MeshStatus::RejectedInvalidSignature as i32);
        daemon.crash();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        fs::write(&path, &before).unwrap(); // Restore only this owned fault injection.
        let daemon =
            Daemon::start(&certs, &state, &socket, owned.path().join("restored.log")).await;
        let ack = exchange_exact(&certs, daemon.address(), &raw, true)
            .await
            .unwrap();
        assert_eq!(ack.status, MeshStatus::Accepted as i32);
        assert!(ack.error_detail.contains("ALREADY_DURABLY_OWNED"));
        assert_eq!(fs::read(&path).unwrap(), before);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn expired_owned_retry_is_a_historical_receipt_and_never_resurrects_delivery() {
    use kargus_mesh::types::proto::MeshStatus;
    let certificates = certificates::generate_test_certs();
    let certs = certificates.path().join("certs");
    let owned = tempfile::Builder::new()
        .prefix("kargus-expired-proof-")
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in("/tmp")
        .unwrap();
    let state = owned.path().join("state");
    fs::create_dir(&state).unwrap();
    fs::set_permissions(&state, fs::Permissions::from_mode(0o700)).unwrap();
    let socket = owned.path().join("assessor.sock");
    let daemon = Daemon::start(&certs, &state, &socket, owned.path().join("daemon.log")).await;
    let payload = fixture(
        &owned.path().join("old.json"),
        "expired-owned-proof",
        500_000_000,
    );
    let raw = exact_frame(&certs, &payload, 1);
    assert_eq!(
        exchange_exact(&certs, daemon.address(), &raw, true)
            .await
            .unwrap()
            .status,
        MeshStatus::Accepted as i32
    );
    let path = state.join("inbound-work/admission-work.wal");
    let pending_len = fs::metadata(&path).unwrap().len();
    tokio::time::timeout(Duration::from_secs(3), async {
        while fs::metadata(&path).unwrap().len() <= pending_len {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    let expired = fs::read(&path).unwrap();
    let ack = exchange_exact(&certs, daemon.address(), &raw, true)
        .await
        .unwrap();
    assert_eq!(ack.status, MeshStatus::Accepted as i32);
    assert!(ack
        .error_detail
        .contains("ALREADY_DURABLY_OWNED:Terminal(Expired)"));
    assert_eq!(fs::read(&path).unwrap(), expired);
    let key = VerifyingKey::from_bytes(
        &fs::read(certs.join("node-a.pub"))
            .unwrap()
            .try_into()
            .unwrap(),
    )
    .unwrap();
    let consumer = Consumer::start(&socket, &owned.path().join("receipts"), key);
    let control_path = owned.path().join("control.json");
    let control = fixture(&control_path, "fresh-after-expired-receipt", 10_000_000_000);
    assert!(send(&certs, daemon.address(), &control_path, 2)
        .await
        .status
        .success());
    tokio::time::timeout(Duration::from_secs(2), async {
        while !consumer.has_payload(&control) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    tokio::time::sleep(Duration::from_millis(600)).await;
    assert!(!consumer.has_payload(&payload));
    assert_eq!(consumer.received.load(Ordering::SeqCst), 1);
}

/// Construct a committed, signed recovery input with a different receiver boot.
/// This is a real-daemon recovery-metadata simulation, not a VM reboot or proof
/// of cross-boot clock accuracy. Startup must still authenticate the full frame.
fn seed_old_boot_work(
    certs: &Path,
    state: &Path,
    socket: &Path,
    raw: &[u8],
) -> ([u8; 32], Vec<u8>) {
    use kargus_mesh::admission_work::AdmissionJournal;
    let root = state.join("inbound-work");
    fs::create_dir(&root).unwrap();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
    let mut journal = AdmissionJournal::open(
        &root,
        *blake3::hash(B.as_bytes()).as_bytes(),
        kargus_mesh::DEFAULT_MAX_OUTBOX_BYTES,
    )
    .unwrap();
    let mut boot = kargus_mesh::inbound_work::current_boot_identity().unwrap();
    boot[0] ^= 0x80;
    let mut enrollment = blake3::Hasher::new();
    enrollment.update(b"kargus mesh enrollment v1\0");
    enrollment.update(&(A.len() as u64).to_le_bytes());
    enrollment.update(A.as_bytes());
    enrollment.update(&fs::read(certs.join("node-a.pub")).unwrap());
    let mut destination = blake3::Hasher::new();
    destination.update(b"mesh inbound assessor destination v1\0");
    destination.update(&unsafe { libc::geteuid() }.to_le_bytes());
    destination.update(socket.to_str().unwrap().as_bytes());
    let mut context = vec![0; 100 + A.len()];
    context[..8].copy_from_slice(b"KGMINB01");
    context[8..10].copy_from_slice(&(A.len() as u16).to_le_bytes());
    context[12..20].copy_from_slice(&kargus_common::try_monotonic_now_ns().unwrap().to_le_bytes());
    context[20..36].copy_from_slice(&boot);
    context[36..68].copy_from_slice(enrollment.finalize().as_bytes());
    context[68..100].copy_from_slice(destination.finalize().as_bytes());
    context[100..].copy_from_slice(A.as_bytes());
    let mut identity = blake3::Hasher::new();
    identity.update(b"mesh inbound work exact frame v1\0");
    identity.update(&(A.len() as u64).to_le_bytes());
    identity.update(A.as_bytes());
    identity.update(raw);
    let id = *identity.finalize().as_bytes();
    journal.append(id, &context, raw).unwrap();
    drop(journal);
    (id, fs::read(root.join("admission-work.wal")).unwrap())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn old_boot_pending_work_is_retained_without_starving_new_work_after_restarts() {
    use kargus_mesh::types::proto::MeshStatus;
    let certificates = certificates::generate_test_certs();
    let certs = certificates.path().join("certs");
    let owned = tempfile::Builder::new()
        .prefix("kargus-boot-held-")
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in("/tmp")
        .unwrap();
    let state = owned.path().join("state");
    fs::create_dir(&state).unwrap();
    fs::set_permissions(&state, fs::Permissions::from_mode(0o700)).unwrap();
    let socket = owned.path().join("assessor.sock");
    let old = fixture(
        &owned.path().join("old.json"),
        "held-from-old-boot",
        10_000_000_000,
    );
    let raw = exact_frame(&certs, &old, 1);
    let (old_id, old_bytes) = seed_old_boot_work(&certs, &state, &socket, &raw);
    let key = VerifyingKey::from_bytes(
        &fs::read(certs.join("node-a.pub"))
            .unwrap()
            .try_into()
            .unwrap(),
    )
    .unwrap();
    let consumer = Consumer::start(&socket, &owned.path().join("receipts"), key);
    let path = state.join("inbound-work/admission-work.wal");
    for (expected_terminals, run, dot) in [(1, "first", 2), (2, "second", 3)] {
        let mut daemon = Daemon::start(
            &certs,
            &state,
            &socket,
            owned.path().join(format!("{run}.log")),
        )
        .await;
        let ack = exchange_exact(&certs, daemon.address(), &raw, true)
            .await
            .unwrap();
        assert_eq!(ack.status, MeshStatus::Accepted as i32);
        assert!(ack.error_detail.contains("ALREADY_DURABLY_OWNED:Pending"));
        let control_path = owned.path().join(format!("{run}.json"));
        let control = fixture(
            &control_path,
            &format!("current-boot-{run}"),
            10_000_000_000,
        );
        assert!(send(&certs, daemon.address(), &control_path, dot)
            .await
            .status
            .success());
        let delivered = tokio::time::timeout(Duration::from_secs(2), async {
            while !consumer.has_payload(&control) {
                assert!(!consumer.task.is_finished(), "independent consumer failed");
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await;
        assert!(
            delivered.is_ok(),
            "old-boot pending head starved accepted fresh work on {run} recovery: {}",
            fs::read_to_string(&daemon.log).unwrap()
        );
        assert!(
            !consumer.has_payload(&old),
            "uncertain old-boot work was delivered live"
        );
        // Observe the complete terminal append before injecting SIGKILL. This
        // test does not require exactly-once transport after a lost assessor ACK.
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                let bytes = fs::read(&path).unwrap();
                let mut offset = 80;
                let mut terminals = 0;
                while offset + 112 <= bytes.len() {
                    if bytes[offset + 8] == 2 {
                        terminals += 1;
                    }
                    let context =
                        u16::from_le_bytes(bytes[offset + 10..offset + 12].try_into().unwrap())
                            as usize;
                    let frame =
                        u32::from_le_bytes(bytes[offset + 12..offset + 16].try_into().unwrap())
                            as usize;
                    offset += 112 + context + frame;
                }
                if offset == bytes.len() && terminals == expected_terminals {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("fresh control's durable terminal receipt did not complete");
        daemon.crash();
        let bytes = fs::read(&path).unwrap();
        assert!(
            bytes.starts_with(&old_bytes),
            "recovery rewrote old work or its timing basis"
        );
        let mut offset = 80;
        let mut old_records = 0;
        while offset < bytes.len() {
            assert!(offset + 112 <= bytes.len(), "torn retained record");
            assert_eq!(&bytes[offset..offset + 8], b"KGMWREC2");
            if bytes[offset + 16..offset + 48] == old_id {
                old_records += 1;
                assert_eq!(
                    bytes[offset + 8],
                    1,
                    "held work was falsely terminally retired"
                );
            }
            let context =
                u16::from_le_bytes(bytes[offset + 10..offset + 12].try_into().unwrap()) as usize;
            let frame =
                u32::from_le_bytes(bytes[offset + 12..offset + 16].try_into().unwrap()) as usize;
            offset += 112 + context + frame;
            assert!(offset <= bytes.len());
        }
        assert_eq!(old_records, 1);
    }
    assert_eq!(
        consumer.received.load(Ordering::SeqCst),
        2,
        "held input leaked or fresh inputs were transmitted twice"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn daemon_refuses_rolled_back_owned_prefix_and_recovers_only_restored_work() {
    use kargus_mesh::types::proto::MeshStatus;
    let certificates = certificates::generate_test_certs();
    let certs = certificates.path().join("certs");
    let owned = tempfile::Builder::new()
        .prefix("kargus-head-recovery-")
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in("/tmp")
        .unwrap();
    let state = owned.path().join("state");
    fs::create_dir(&state).unwrap();
    fs::set_permissions(&state, fs::Permissions::from_mode(0o700)).unwrap();
    let socket = owned.path().join("assessor.sock");
    let mut daemon = Daemon::start(&certs, &state, &socket, owned.path().join("before.log")).await;
    let first = fixture(
        &owned.path().join("first.json"),
        "head-first",
        10_000_000_000,
    );
    let raw = exact_frame(&certs, &first, 1);
    assert_eq!(
        exchange_exact(&certs, daemon.address(), &raw, true)
            .await
            .unwrap()
            .status,
        MeshStatus::Accepted as i32
    );
    let path = state.join("inbound-work/admission-work.wal");
    let prefix = fs::read(&path).unwrap();
    let second_path = owned.path().join("second.json");
    let second = fixture(&second_path, "head-second", 10_000_000_000);
    assert!(send(&certs, daemon.address(), &second_path, 2)
        .await
        .status
        .success());
    daemon.crash();
    let complete = fs::read(&path).unwrap();
    assert!(complete.len() > prefix.len());
    fs::write(&path, &prefix).unwrap();
    let reservation = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = reservation.local_addr().unwrap();
    drop(reservation);
    let mut check = tokio::process::Command::new(env!("CARGO_BIN_EXE_kargus-mesh"));
    check
        .kill_on_drop(true)
        .env_remove("KARGUS_ASSESS_SOCKET")
        .env_remove("KARGUS_MESH_INGRESS_SOCKET")
        .env_remove("KARGUS_OBSERVER_UID")
        .args(["--listen", &address.to_string(), "--spiffe-id", B])
        .arg("--cert")
        .arg(certs.join("node-b.crt"))
        .arg("--key")
        .arg(certs.join("node-b.key"))
        .arg("--ca")
        .arg(certs.join("mesh-ca.crt"))
        .arg("--state-dir")
        .arg(&state)
        .args(["--allowed-peer", A, "--peer-key"])
        .arg(format!("{A}={}", certs.join("node-a.pub").display()))
        .arg("--egress-socket")
        .arg(&socket)
        .arg("--assessor-uid")
        .arg(unsafe { libc::geteuid() }.to_string());
    let refused = tokio::time::timeout(Duration::from_secs(3), check.output())
        .await
        .unwrap()
        .unwrap();
    assert!(
        !refused.status.success(),
        "rolled-back owned work was exposed as healthy"
    );
    assert!(String::from_utf8_lossy(&refused.stderr).contains("committed head"));
    assert!(
        tokio::net::TcpStream::connect(address).await.is_err(),
        "listener exposed before recovery proved the committed prefix"
    );
    assert_eq!(fs::read(&path).unwrap(), prefix);
    assert!(!state.join("inbound-work/admission-work.torn").exists());
    fs::write(&path, &complete).unwrap(); // Restore only the test's own storage fault.
    let key = VerifyingKey::from_bytes(
        &fs::read(certs.join("node-a.pub"))
            .unwrap()
            .try_into()
            .unwrap(),
    )
    .unwrap();
    let consumer = Consumer::start(&socket, &owned.path().join("receipts"), key);
    let daemon = Daemon::start(&certs, &state, &socket, owned.path().join("restored.log")).await;
    let control_path = owned.path().join("control.json");
    let control = fixture(&control_path, "head-restored-fresh", 10_000_000_000);
    assert!(send(&certs, daemon.address(), &control_path, 3)
        .await
        .status
        .success());
    tokio::time::timeout(Duration::from_secs(2), async {
        while !consumer.has_payload(&first)
            || !consumer.has_payload(&second)
            || !consumer.has_payload(&control)
        {
            assert!(!consumer.task.is_finished());
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(consumer.received.load(Ordering::SeqCst), 3);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn durable_head_write_failure_is_unavailable_then_recovers_the_exact_unknown_tail() {
    use kargus_mesh::types::proto::MeshStatus;
    assert_ne!(
        unsafe { libc::geteuid() },
        0,
        "metadata write refusal requires non-root"
    );
    let certificates = certificates::generate_test_certs();
    let certs = certificates.path().join("certs");
    let owned = tempfile::Builder::new()
        .prefix("kargus-head-unknown-")
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in("/tmp")
        .unwrap();
    let state = owned.path().join("state");
    fs::create_dir(&state).unwrap();
    fs::set_permissions(&state, fs::Permissions::from_mode(0o700)).unwrap();
    let socket = owned.path().join("assessor.sock");
    let mut daemon = Daemon::start(&certs, &state, &socket, owned.path().join("before.log")).await;
    let root = state.join("inbound-work");
    let wal = root.join("admission-work.wal");
    let old_head = fs::read(root.join("admission-work.head")).unwrap();
    let before = fs::read(&wal).unwrap();
    let original = fixture(
        &owned.path().join("original.json"),
        "head-unknown-tail",
        10_000_000_000,
    );
    let raw = exact_frame(&certs, &original, 1);
    fs::set_permissions(&root, fs::Permissions::from_mode(0o500)).unwrap();
    let ack = exchange_exact(&certs, daemon.address(), &raw, true)
        .await
        .unwrap();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(
        ack.status,
        MeshStatus::RejectedReplayStateUnavailable as i32,
        "accepted before the committed head could be persisted"
    );
    assert_eq!(
        fs::read(root.join("admission-work.head")).unwrap(),
        old_head
    );
    let unknown = fs::read(&wal).unwrap();
    assert!(unknown.starts_with(&before) && unknown.len() > before.len());
    daemon.crash();
    let key = VerifyingKey::from_bytes(
        &fs::read(certs.join("node-a.pub"))
            .unwrap()
            .try_into()
            .unwrap(),
    )
    .unwrap();
    let consumer = Consumer::start(&socket, &owned.path().join("receipts"), key);
    let daemon = Daemon::start(&certs, &state, &socket, owned.path().join("recovered.log")).await;
    let ack = exchange_exact(&certs, daemon.address(), &raw, true)
        .await
        .unwrap();
    assert_eq!(ack.status, MeshStatus::Accepted as i32);
    assert!(ack.error_detail.contains("ALREADY_DURABLY_OWNED"));
    let control_path = owned.path().join("control.json");
    let control = fixture(&control_path, "head-unknown-fresh", 10_000_000_000);
    assert!(send(&certs, daemon.address(), &control_path, 2)
        .await
        .status
        .success());
    tokio::time::timeout(Duration::from_secs(2), async {
        while !consumer.has_payload(&original) || !consumer.has_payload(&control) {
            assert!(!consumer.task.is_finished());
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(consumer.received.load(Ordering::SeqCst), 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn accepted_evidence_survives_spool_refusal_and_daemon_sigkill() {
    storage_refusal_and_restart(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn authoritative_work_refusal_does_not_ack_or_consume_replay() {
    storage_refusal_and_restart(true).await;
}

async fn storage_refusal_and_restart(refuse_work: bool) {
    assert_ne!(
        unsafe { libc::geteuid() },
        0,
        "storage refusal oracle requires non-root"
    );
    let certificates = certificates::generate_test_certs();
    let certs = certificates.path().join("certs");
    let owned = tempfile::Builder::new()
        .prefix("kargus-daemon-delivery-")
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in("/tmp")
        .unwrap();
    let state = owned.path().join("state");
    fs::create_dir(&state).unwrap();
    fs::set_permissions(&state, fs::Permissions::from_mode(0o700)).unwrap();
    let socket = owned.path().join("assessor.sock");
    let mut daemon = Daemon::start(&certs, &state, &socket, owned.path().join("before.log")).await;
    let spool = state.join("inbound_assessor.spool");
    let refused_path = if refuse_work {
        state.join("inbound-work/admission-work.wal")
    } else {
        spool.clone()
    };
    let before_refusal = fs::read(&refused_path).unwrap();
    fs::set_permissions(&refused_path, fs::Permissions::from_mode(0o400)).unwrap();
    let original_file = owned.path().join("original.json");
    let original = fixture(
        &original_file,
        "accepted-before-storage-refusal",
        10_000_000_000,
    );
    let initial = send(&certs, daemon.address(), &original_file, 1).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    let after_initial = fs::metadata(&spool).unwrap().len();
    if refuse_work {
        assert!(!initial.status.success(), "unowned work was ACKed");
        assert_eq!(fs::read(&refused_path).unwrap(), before_refusal);
    } else {
        assert!(
            initial.status.success(),
            "independent work owner failed to retain input"
        );
    }
    fs::set_permissions(&refused_path, fs::Permissions::from_mode(0o600)).unwrap();
    daemon.crash();

    let key = VerifyingKey::from_bytes(
        &fs::read(certs.join("node-a.pub"))
            .unwrap()
            .try_into()
            .unwrap(),
    )
    .unwrap();
    let consumer = Consumer::start(&socket, &owned.path().join("consumer.receipts"), key);
    let restarted = Daemon::start(&certs, &state, &socket, owned.path().join("after.log")).await;
    let retry = send(&certs, restarted.address(), &original_file, 1).await;
    if refuse_work {
        assert!(
            retry.status.success(),
            "refused work consumed replay identity"
        );
    }
    let control_file = owned.path().join("control.json");
    let control = fixture(
        &control_file,
        "fresh-after-storage-restored",
        10_000_000_000,
    );
    let fresh = send(&certs, restarted.address(), &control_file, 2).await;
    assert!(
        fresh.status.success(),
        "fresh valid control failed: {}",
        String::from_utf8_lossy(&fresh.stderr)
    );
    let recovered = tokio::time::timeout(Duration::from_secs(2), async {
        while !(consumer.has_payload(&original) && consumer.has_payload(&control)) {
            assert!(!consumer.task.is_finished(), "independent consumer failed");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .is_ok();
    eprintln!(
        "ACK-D01 initial_accepted={} spool_bytes={} exact_retry_accepted={} fresh_control_accepted={} original_receipt={} control_receipt={}",
        initial.status.success(), after_initial, retry.status.success(), fresh.status.success(),
        consumer.has_payload(&original), consumer.has_payload(&control)
    );
    assert!(
        recovered && (initial.status.success() || retry.status.success()),
        "accepted evidence lost across storage refusal/SIGKILL, or a refused input was not retryable; retry: {}",
        String::from_utf8_lossy(&retry.stderr)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn evidence_expired_while_assessor_unavailable_is_not_delivered_live() {
    let certificates = certificates::generate_test_certs();
    let certs = certificates.path().join("certs");
    let owned = tempfile::Builder::new()
        .prefix("kargus-daemon-expiry-")
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in("/tmp")
        .unwrap();
    let state = owned.path().join("state");
    fs::create_dir(&state).unwrap();
    fs::set_permissions(&state, fs::Permissions::from_mode(0o700)).unwrap();
    let socket = owned.path().join("assessor.sock");
    let daemon = Daemon::start(&certs, &state, &socket, owned.path().join("daemon.log")).await;
    let expired_file = owned.path().join("expired.json");
    let expired = fixture(
        &expired_file,
        "expires-during-assessor-outage",
        1_000_000_000,
    );
    let initial = send(&certs, daemon.address(), &expired_file, 1).await;
    assert!(
        initial.status.success(),
        "initial fresh observation was not accepted"
    );
    // Producer, daemon and consumer share this kernel's MONOTONIC domain only.
    // This does not qualify unrelated-host clocks or relay freshness.
    tokio::time::sleep(Duration::from_millis(1200)).await;
    let declared_expiry = serde_json::from_slice::<serde_json::Value>(&expired).unwrap()
        ["validity_time_ns"]
        .as_u64()
        .unwrap();
    assert!(kargus_common::try_monotonic_now_ns().unwrap() > declared_expiry);
    let key = VerifyingKey::from_bytes(
        &fs::read(certs.join("node-a.pub"))
            .unwrap()
            .try_into()
            .unwrap(),
    )
    .unwrap();
    let consumer = Consumer::start(&socket, &owned.path().join("consumer.receipts"), key);
    let stale_delivered = tokio::time::timeout(Duration::from_secs(2), async {
        while !consumer.has_payload(&expired) {
            assert!(!consumer.task.is_finished(), "independent consumer failed");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .is_ok();
    let control_file = owned.path().join("control.json");
    let control = fixture(&control_file, "fresh-after-expired-queue", 10_000_000_000);
    let fresh = send(&certs, daemon.address(), &control_file, 2).await;
    assert!(fresh.status.success(), "fresh recovery control failed");
    tokio::time::timeout(Duration::from_secs(2), async {
        while !consumer.has_payload(&control) {
            assert!(!consumer.task.is_finished(), "independent consumer failed");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("fresh recovery control did not reach the independent consumer");
    eprintln!(
        "AGE-D01 initial_accepted={} stale_delivered={} fresh_control_receipt={}",
        initial.status.success(),
        stale_delivered,
        consumer.has_payload(&control)
    );
    assert!(
        !stale_delivered,
        "expired queued evidence was delivered live"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn observer_storage_refusal_never_returns_success_before_durable_ownership() {
    use tokio::net::UnixStream;
    let certificates = certificates::generate_test_certs();
    let certs = certificates.path().join("certs");
    let owned = tempfile::Builder::new()
        .prefix("kargus-local-owner-")
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in("/tmp")
        .unwrap();
    let state = owned.path().join("state");
    fs::create_dir(&state).unwrap();
    fs::set_permissions(&state, fs::Permissions::from_mode(0o700)).unwrap();
    let socket = owned.path().join("assessor.sock");
    let ingress = owned.path().join("observer.sock");
    let uid = unsafe { libc::geteuid() };
    let mut daemon = Daemon::start_with_ingress(
        &certs,
        &state,
        &socket,
        owned.path().join("before.log"),
        uid,
        Some((&ingress, uid)),
    )
    .await;
    let payload = fixture(
        &owned.path().join("observer.json"),
        "local-storage-refusal",
        10_000_000_000,
    );
    let raw = exact_frame(&certs, &payload, 1);
    let message = kargus_mesh::types::proto::MeshEvidenceMessage::decode(raw.as_slice()).unwrap();
    let envelope = message.evidence.unwrap().encode_to_vec();
    let durable = state.join("outbound-work/admission-work.wal");
    let path = if durable.exists() {
        durable
    } else {
        state.join("outbound_peer.spool")
    };
    let before = fs::read(&path).unwrap();
    let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o400)).unwrap();
    let mut stream = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            match UnixStream::connect(&ingress).await {
                Ok(s) => break s,
                Err(_) => tokio::time::sleep(Duration::from_millis(5)).await,
            }
        }
    })
    .await
    .unwrap();
    stream
        .write_all(&(envelope.len() as u32).to_be_bytes())
        .await
        .unwrap();
    stream.write_all(&envelope).await.unwrap();
    let mut ack = [0; 4];
    let received = tokio::time::timeout(Duration::from_secs(2), stream.read_exact(&mut ack))
        .await
        .unwrap();
    assert!(
        received.is_err() || ack != [0; 4],
        "observer received ACK_OK before refused outbound storage"
    );
    assert_eq!(fs::read(&path).unwrap(), before);
    daemon.crash();
    fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
    let mut daemon = Daemon::start_with_ingress(
        &certs,
        &state,
        &socket,
        owned.path().join("restored.log"),
        uid,
        Some((&ingress, uid)),
    )
    .await;
    let mut stream = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            match UnixStream::connect(&ingress).await {
                Ok(s) => break s,
                Err(_) => tokio::time::sleep(Duration::from_millis(5)).await,
            }
        }
    })
    .await
    .unwrap();
    stream
        .write_all(&(envelope.len() as u32).to_be_bytes())
        .await
        .unwrap();
    stream.write_all(&envelope).await.unwrap();
    tokio::time::timeout(Duration::from_secs(2), stream.read_exact(&mut ack))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        ack, [0; 4],
        "restored storage must accept signed fresh work"
    );
    let committed = fs::read(&path).unwrap();
    assert_eq!(&committed[..8], b"KGMWAL02");
    let context_len = u16::from_le_bytes(committed[90..92].try_into().unwrap()) as usize;
    let frame_len = u32::from_le_bytes(committed[92..96].try_into().unwrap()) as usize;
    assert_eq!(frame_len, envelope.len());
    assert_eq!(&committed[192 + context_len..][..frame_len], envelope);
    // Lost receipt/exact retry does not append another work obligation.
    stream
        .write_all(&(envelope.len() as u32).to_be_bytes())
        .await
        .unwrap();
    stream.write_all(&envelope).await.unwrap();
    drop(stream);
    tokio::time::sleep(Duration::from_millis(100)).await;
    daemon.crash();
    assert_eq!(fs::read(&path).unwrap(), committed);
    // Configuration omission must not hide previously accepted obligations.
    let missing_log = owned.path().join("missing-outbound-config.log");
    let mut missing = Command::new(env!("CARGO_BIN_EXE_kargus-mesh"))
        .env_remove("KARGUS_ASSESS_SOCKET")
        .env_remove("KARGUS_MESH_INGRESS_SOCKET")
        .env_remove("KARGUS_OBSERVER_UID")
        .args(["--listen", "127.0.0.1:0", "--spiffe-id", B, "--cert"])
        .arg(certs.join("node-b.crt"))
        .arg("--key")
        .arg(certs.join("node-b.key"))
        .arg("--ca")
        .arg(certs.join("mesh-ca.crt"))
        .arg("--state-dir")
        .arg(&state)
        .args(["--allowed-peer", A, "--peer-key"])
        .arg(format!("{A}={}", certs.join("node-a.pub").display()))
        .arg("--egress-socket")
        .arg(&socket)
        .arg("--assessor-uid")
        .arg(uid.to_string())
        .stdout(Stdio::null())
        .stderr(File::create(&missing_log).unwrap())
        .spawn()
        .unwrap();
    let stopped = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if let Some(status) = missing.try_wait().unwrap() {
                break status;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    if stopped.is_err() {
        missing.kill().unwrap();
        missing.wait().unwrap();
    }
    assert!(
        matches!(stopped,Ok(status) if !status.success()),
        "omitting outbound config silently hid retained custody"
    );
    assert!(fs::read_to_string(&missing_log)
        .unwrap()
        .contains("outbound"));
    assert_eq!(fs::read(&path).unwrap(), committed);
    let daemon = Daemon::start_with_ingress(
        &certs,
        &state,
        &socket,
        owned.path().join("recovered.log"),
        uid,
        Some((&ingress, uid)),
    )
    .await;
    let mut stream = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            match UnixStream::connect(&ingress).await {
                Ok(s) => break s,
                Err(_) => tokio::time::sleep(Duration::from_millis(5)).await,
            }
        }
    })
    .await
    .unwrap();
    stream
        .write_all(&(envelope.len() as u32).to_be_bytes())
        .await
        .unwrap();
    stream.write_all(&envelope).await.unwrap();
    tokio::time::timeout(Duration::from_secs(2), stream.read_exact(&mut ack))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(ack, [0; 4]);
    assert_eq!(fs::read(&path).unwrap(), committed);
    let _ = daemon;
}
