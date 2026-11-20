// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
// Copyright (c) 2026 Arpit. All rights reserved.

//! REC-TEN-NODE-MESH-03 / Step 5: Immutable Relay & Verification integration tests (T13, MESH-05).
//! Verifies immutable A -> B -> C relay, byte-for-byte provenance preservation,
//! independent clock domains, zero action authority, expiry gating, and route loop prevention.

use ed25519_dalek::{Signer, SigningKey};
use kargus_mesh::types::proto::{EvidenceObject, SignatureEntry};
use prost::Message;
use std::fs::{self, File};
use std::net::{SocketAddr, TcpListener};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};

#[path = "support/certificates.rs"]
mod certificates;

const NODE_1: &str = "spiffe://kargus.mesh/node/node-1";
const NODE_2: &str = "spiffe://kargus.mesh/node/node-2";
const NODE_3: &str = "spiffe://kargus.mesh/node/node-3";

struct DaemonProcess {
    child: Child,
    log: PathBuf,
    addr: SocketAddr,
}

impl DaemonProcess {
    async fn wait_ready(&mut self) {
        let addr = self.addr;
        let ready = tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                assert!(
                    self.child.try_wait().unwrap().is_none(),
                    "daemon exited before readiness: {}",
                    fs::read_to_string(&self.log).unwrap_or_default()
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
            "daemon readiness deadline exceeded for {}. Daemon log:\n{}",
            addr,
            fs::read_to_string(&self.log).unwrap_or_default()
        );
    }

    fn kill(&mut self) {
        if self.child.try_wait().unwrap().is_none() {
            let _ = self.child.kill();
        }
        let _ = self.child.wait();
    }
}

impl Drop for DaemonProcess {
    fn drop(&mut self) {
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

impl Consumer {
    fn start(socket_path: &Path) -> Self {
        let listener = UnixListener::bind(socket_path).unwrap();
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut retained = std::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(socket_path.with_extension("retained"))
            .unwrap();
        std::fs::File::open(socket_path.parent().unwrap())
            .unwrap()
            .sync_all()
            .unwrap();
        let envelopes = Arc::new(Mutex::new(Vec::new()));
        let received = Arc::new(AtomicUsize::new(0));
        let captured = envelopes.clone();
        let counter = received.clone();

        let task = tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                loop {
                    let mut length = [0u8; 4];
                    if stream.read_exact(&mut length).await.is_err() {
                        break;
                    }
                    let len = u32::from_be_bytes(length) as usize;
                    assert!((1..=65536).contains(&len));
                    let mut body = vec![0u8; len];
                    if stream.read_exact(&mut body).await.is_err() {
                        break;
                    }
                    use kargus_mesh::assessor_ingress::{
                        MeshIngress, MeshReceipt, ReceiptOutcome, ReceiptReason,
                    };
                    let request = MeshIngress::decode(&body).unwrap();
                    let evidence = kargus_mesh::types::proto::MeshEvidenceMessage::decode(
                        request.original_mesh_frame,
                    )
                    .unwrap()
                    .evidence
                    .unwrap();
                    retained.write_all(&length).unwrap();
                    retained.write_all(&body).unwrap();
                    retained.sync_all().unwrap();
                    let receipt = MeshReceipt {
                        outcome: ReceiptOutcome::Retained,
                        reason: ReceiptReason::None,
                        receiver_boot_id: request.receiver_boot_id,
                        work_identity: request.work_identity,
                        request_digest: *blake3::hash(&body).as_bytes(),
                    }
                    .encode();
                    captured.lock().unwrap().push(evidence.encode_to_vec());
                    assert!(counter.fetch_add(1, Ordering::SeqCst) < 32);
                    if stream.write_all(&receipt).await.is_err() {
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

    fn count(&self) -> usize {
        self.received.load(Ordering::SeqCst)
    }

    fn first_envelope(&self) -> Option<Vec<u8>> {
        self.envelopes.lock().unwrap().first().cloned()
    }
}

impl Drop for Consumer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn reserve_addr() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    drop(listener);
    addr
}

fn create_signed_envelope(
    certs: &Path,
    node_name: &str,
    node_spiffe: &str,
    payload: &[u8],
) -> Vec<u8> {
    let key = SigningKey::from_bytes(
        &fs::read(certs.join(format!("{node_name}.raw.key")))
            .unwrap()
            .try_into()
            .unwrap(),
    );
    let mime = "application/vnd.kargus.observation.v1+json";
    let mut pae = format!("DSSEv1 {} {} {} ", mime.len(), mime, payload.len()).into_bytes();
    pae.extend_from_slice(payload);
    let sig = key.sign(&pae).to_bytes().to_vec();

    let obj = EvidenceObject {
        payload_type: mime.into(),
        payload: payload.to_vec(),
        signatures: vec![SignatureEntry {
            key_id: node_spiffe.into(),
            sig,
        }],
    };
    obj.encode_to_vec()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn immutable_relay_a_to_b_to_c_preserves_exact_bytes_and_zero_authority() {
    let certificates = certificates::generate_test_certs_with_nodes(3);
    let certs = certificates.path().join("certs");

    let test_dir = tempfile::Builder::new()
        .prefix("kargus-m2-relay-")
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in("/tmp")
        .unwrap();

    let uid = unsafe { libc::geteuid() };

    // 1. Setup Node 3 (Receiver C)
    let state_c = test_dir.path().join("state-c");
    fs::create_dir_all(&state_c).unwrap();
    fs::set_permissions(&state_c, fs::Permissions::from_mode(0o700)).unwrap();
    let egress_c = test_dir.path().join("egress-c.sock");
    let consumer_c = Consumer::start(&egress_c);
    let addr_c = reserve_addr();
    let log_c = test_dir.path().join("node-c.log");
    let stderr_c = File::create(&log_c).unwrap();

    let mut cmd_c = Command::new(env!("CARGO_BIN_EXE_kargus-mesh"));
    cmd_c
        .env_remove("KARGUS_ASSESS_SOCKET")
        .env_remove("KARGUS_MESH_INGRESS_SOCKET")
        .env_remove("KARGUS_OBSERVER_UID")
        .args(["--listen", &addr_c.to_string(), "--spiffe-id", NODE_3])
        .arg("--cert")
        .arg(certs.join("node-3.crt"))
        .arg("--key")
        .arg(certs.join("node-3.key"))
        .arg("--ca")
        .arg(certs.join("mesh-ca.crt"))
        .arg("--state-dir")
        .arg(&state_c)
        .args(["--allowed-peer", NODE_2, "--peer-key"])
        .arg(format!("{NODE_2}={}", certs.join("node-2.pub").display()))
        .args(["--allowed-peer", NODE_1, "--peer-key"])
        .arg(format!("{NODE_1}={}", certs.join("node-1.pub").display()))
        .arg("--egress-socket")
        .arg(&egress_c)
        .arg("--assessor-uid")
        .arg(uid.to_string())
        .stdout(Stdio::null())
        .stderr(stderr_c);

    let mut daemon_c = DaemonProcess {
        child: cmd_c.spawn().unwrap(),
        log: log_c.clone(),
        addr: addr_c,
    };
    daemon_c.wait_ready().await;

    // 2. Setup Node 2 (Intermediate Relay B)
    let state_b = test_dir.path().join("state-b");
    fs::create_dir_all(&state_b).unwrap();
    fs::set_permissions(&state_b, fs::Permissions::from_mode(0o700)).unwrap();
    let addr_b = reserve_addr();
    let log_b = test_dir.path().join("node-b.log");
    let stderr_b = File::create(&log_b).unwrap();

    let mut cmd_b = Command::new(env!("CARGO_BIN_EXE_kargus-mesh"));
    cmd_b
        .env_remove("KARGUS_ASSESS_SOCKET")
        .env_remove("KARGUS_MESH_INGRESS_SOCKET")
        .env_remove("KARGUS_OBSERVER_UID")
        .args(["--listen", &addr_b.to_string(), "--spiffe-id", NODE_2])
        .arg("--cert")
        .arg(certs.join("node-2.crt"))
        .arg("--key")
        .arg(certs.join("node-2.key"))
        .arg("--ca")
        .arg(certs.join("mesh-ca.crt"))
        .arg("--state-dir")
        .arg(&state_b)
        .args(["--allowed-peer", NODE_1, "--peer-key"])
        .arg(format!("{NODE_1}={}", certs.join("node-1.pub").display()))
        .args(["--allowed-peer", NODE_3, "--peer-key"])
        .arg(format!("{NODE_3}={}", certs.join("node-3.pub").display()))
        .args(["--relay-peer", &format!("{NODE_3}={addr_c}")])
        .stdout(Stdio::null())
        .stderr(stderr_b);

    let mut daemon_b = DaemonProcess {
        child: cmd_b.spawn().unwrap(),
        log: log_b.clone(),
        addr: addr_b,
    };
    daemon_b.wait_ready().await;

    // 3. Setup Node 1 (Sender A)
    let state_a = test_dir.path().join("state-a");
    fs::create_dir_all(&state_a).unwrap();
    fs::set_permissions(&state_a, fs::Permissions::from_mode(0o700)).unwrap();
    let ingress_a = test_dir.path().join("ingress-a.sock");
    let addr_a = reserve_addr();
    let log_a = test_dir.path().join("node-a.log");
    let stderr_a = File::create(&log_a).unwrap();

    let mut cmd_a = Command::new(env!("CARGO_BIN_EXE_kargus-mesh"));
    cmd_a
        .env_remove("KARGUS_ASSESS_SOCKET")
        .env_remove("KARGUS_MESH_INGRESS_SOCKET")
        .env_remove("KARGUS_OBSERVER_UID")
        .args(["--listen", &addr_a.to_string(), "--spiffe-id", NODE_1])
        .arg("--cert")
        .arg(certs.join("node-1.crt"))
        .arg("--key")
        .arg(certs.join("node-1.key"))
        .arg("--ca")
        .arg(certs.join("mesh-ca.crt"))
        .arg("--state-dir")
        .arg(&state_a)
        .args(["--allowed-peer", NODE_2, "--peer-key"])
        .arg(format!("{NODE_2}={}", certs.join("node-2.pub").display()))
        .args(["--outbound-peer", &format!("{NODE_2}={addr_b}")])
        .arg("--ingress-socket")
        .arg(&ingress_a)
        .arg("--allowed-observer-uid")
        .arg(uid.to_string())
        .args(["--observer-identity", NODE_1, "--observer-key"])
        .arg(certs.join("node-1.pub"))
        .stdout(Stdio::null())
        .stderr(stderr_a);

    let mut daemon_a = DaemonProcess {
        child: cmd_a.spawn().unwrap(),
        log: log_a.clone(),
        addr: addr_a,
    };
    daemon_a.wait_ready().await;

    // 4. Send Observation to Node 1's local ingress socket
    let now = kargus_common::try_monotonic_now_ns().unwrap();
    let te = now.saturating_sub(10_000);
    let to = now.saturating_sub(5_000);
    let tv = now + 60_000_000_000; // 60s validity

    let observation_payload = serde_json::json!({
        "event_id": "relay-proof-event-001",
        "host_boot_uuid": "boot-node-1-canonical",
        "event_time_ns": te,
        "observe_time_ns": to,
        "validity_time_ns": tv,
        "content": "execve(/usr/bin/security-probe)",
    })
    .to_string()
    .into_bytes();

    let signed_dsse_envelope =
        create_signed_envelope(&certs, "node-1", NODE_1, &observation_payload);

    let mut ingress_stream = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            if let Ok(stream) = UnixStream::connect(&ingress_a).await {
                return stream;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();

    let mut length_prefix = [0u8; 4];
    length_prefix.copy_from_slice(&(signed_dsse_envelope.len() as u32).to_be_bytes());
    ingress_stream.write_all(&length_prefix).await.unwrap();
    ingress_stream
        .write_all(&signed_dsse_envelope)
        .await
        .unwrap();

    let mut ack = [0u8; 4];
    ingress_stream.read_exact(&mut ack).await.unwrap();
    assert_eq!(
        ack, [0u8; 4],
        "Local observer ingress must receive accepted ACK"
    );

    // 5. Wait for Node 3's consumer to receive the relayed envelope
    let delivered = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if consumer_c.count() >= 1 {
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await;

    assert!(
        delivered.is_ok(),
        "Node C must receive relayed evidence within timeout. Log B:\n{}\nLog C:\n{}",
        fs::read_to_string(&log_b).unwrap_or_default(),
        fs::read_to_string(&log_c).unwrap_or_default()
    );

    // 6. Byte-for-Byte Immutability Proof
    let received_envelope = consumer_c
        .first_envelope()
        .expect("must have received envelope");
    let received_evidence =
        EvidenceObject::decode(received_envelope.as_slice()).expect("decode EvidenceObject");
    let original_evidence = EvidenceObject::decode(signed_dsse_envelope.as_slice())
        .expect("decode original EvidenceObject");

    assert_eq!(
        received_evidence.payload, original_evidence.payload,
        "Relayed payload must match Node A's original payload byte-for-byte"
    );
    assert_eq!(
        received_evidence.payload_type, original_evidence.payload_type,
        "Relayed payload_type must match Node A's original payload_type"
    );
    assert_eq!(
        received_evidence.signatures.len(),
        1,
        "Relayed evidence must retain exactly one signature"
    );
    assert_eq!(
        received_evidence.signatures[0].key_id, NODE_1,
        "Relayed signature key_id must remain Node A's identity (NOT Node B)"
    );
    assert_eq!(
        received_evidence.signatures[0].sig, original_evidence.signatures[0].sig,
        "Relayed signature bytes must match Node A's original signature byte-for-byte (NO RE-SIGNING)"
    );

    // 7. Verify Log Invariants
    let b_verified = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let b_output = fs::read_to_string(&log_b).unwrap_or_default();
            if b_output.contains("[RELAY-WORKER] Successfully relayed msg_id=")
                && b_output.contains(&format!("origin={NODE_1}"))
            {
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
    assert!(
        b_verified.is_ok(),
        "Node B log must record successful relay transmission. Log B:\n{}",
        fs::read_to_string(&log_b).unwrap_or_default()
    );

    let c_verified = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let c_output = fs::read_to_string(&log_c).unwrap_or_default();
            if c_output.contains(&format!("sender={NODE_2}"))
                && c_output.contains("trust_status=RemoteObservationOnly action_authority=false")
            {
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
    assert!(
        c_verified.is_ok(),
        "Node C must admit relayed evidence with zero local action authority. Log C:\n{}",
        fs::read_to_string(&log_c).unwrap_or_default()
    );

    daemon_a.kill();
    daemon_b.kill();
    daemon_c.kill();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn relay_drops_expired_evidence_without_live_transmission() {
    let certificates = certificates::generate_test_certs_with_nodes(3);
    let certs = certificates.path().join("certs");

    let test_dir = tempfile::Builder::new()
        .prefix("kargus-m2-relay-exp-")
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in("/tmp")
        .unwrap();

    let uid = unsafe { libc::geteuid() };

    let addr_c = reserve_addr();

    // Setup Node 2 with relay to Node 3 (Node 3 is not started yet, causing relay worker to backoff and detect expiry)
    let state_b = test_dir.path().join("state-b");
    fs::create_dir_all(&state_b).unwrap();
    fs::set_permissions(&state_b, fs::Permissions::from_mode(0o700)).unwrap();
    let addr_b = reserve_addr();
    let log_b = test_dir.path().join("node-b.log");
    let stderr_b = File::create(&log_b).unwrap();

    let mut cmd_b = Command::new(env!("CARGO_BIN_EXE_kargus-mesh"));
    cmd_b
        .env_remove("KARGUS_ASSESS_SOCKET")
        .env_remove("KARGUS_MESH_INGRESS_SOCKET")
        .env_remove("KARGUS_OBSERVER_UID")
        .args(["--listen", &addr_b.to_string(), "--spiffe-id", NODE_2])
        .arg("--cert")
        .arg(certs.join("node-2.crt"))
        .arg("--key")
        .arg(certs.join("node-2.key"))
        .arg("--ca")
        .arg(certs.join("mesh-ca.crt"))
        .arg("--state-dir")
        .arg(&state_b)
        .args(["--allowed-peer", NODE_1, "--peer-key"])
        .arg(format!("{NODE_1}={}", certs.join("node-1.pub").display()))
        .args(["--allowed-peer", NODE_3, "--peer-key"])
        .arg(format!("{NODE_3}={}", certs.join("node-3.pub").display()))
        .args(["--relay-peer", &format!("{NODE_3}={addr_c}")])
        .stdout(Stdio::null())
        .stderr(stderr_b);

    let mut daemon_b = DaemonProcess {
        child: cmd_b.spawn().unwrap(),
        log: log_b.clone(),
        addr: addr_b,
    };
    daemon_b.wait_ready().await;

    // Setup Node 1
    let state_a = test_dir.path().join("state-a");
    fs::create_dir_all(&state_a).unwrap();
    fs::set_permissions(&state_a, fs::Permissions::from_mode(0o700)).unwrap();
    let ingress_a = test_dir.path().join("ingress-a.sock");
    let addr_a = reserve_addr();
    let log_a = test_dir.path().join("node-a.log");
    let stderr_a = File::create(&log_a).unwrap();

    let mut cmd_a = Command::new(env!("CARGO_BIN_EXE_kargus-mesh"));
    cmd_a
        .env_remove("KARGUS_ASSESS_SOCKET")
        .env_remove("KARGUS_MESH_INGRESS_SOCKET")
        .env_remove("KARGUS_OBSERVER_UID")
        .args(["--listen", &addr_a.to_string(), "--spiffe-id", NODE_1])
        .arg("--cert")
        .arg(certs.join("node-1.crt"))
        .arg("--key")
        .arg(certs.join("node-1.key"))
        .arg("--ca")
        .arg(certs.join("mesh-ca.crt"))
        .arg("--state-dir")
        .arg(&state_a)
        .args(["--allowed-peer", NODE_2, "--peer-key"])
        .arg(format!("{NODE_2}={}", certs.join("node-2.pub").display()))
        .args(["--outbound-peer", &format!("{NODE_2}={addr_b}")])
        .arg("--ingress-socket")
        .arg(&ingress_a)
        .arg("--allowed-observer-uid")
        .arg(uid.to_string())
        .args(["--observer-identity", NODE_1, "--observer-key"])
        .arg(certs.join("node-1.pub"))
        .stdout(Stdio::null())
        .stderr(stderr_a);

    let mut daemon_a = DaemonProcess {
        child: cmd_a.spawn().unwrap(),
        log: log_a.clone(),
        addr: addr_a,
    };
    daemon_a.wait_ready().await;

    // Send observation with 150ms validity: valid when sent by Node 1 and admitted by Node 2,
    // but expires during Node 2's relay backoff before Node 3 is ready
    let now = kargus_common::try_monotonic_now_ns().unwrap();
    let te = now.saturating_sub(10_000);
    let to = now.saturating_sub(5_000);
    let tv = now + 150_000_000; // 150ms validity

    let expired_payload = serde_json::json!({
        "event_id": "relay-expired-event-002",
        "host_boot_uuid": "boot-node-1-canonical",
        "event_time_ns": te,
        "observe_time_ns": to,
        "validity_time_ns": tv,
        "content": "execve(/usr/bin/expired-probe)",
    })
    .to_string()
    .into_bytes();

    let signed_envelope = create_signed_envelope(&certs, "node-1", NODE_1, &expired_payload);

    let mut ingress_stream = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            if let Ok(stream) = UnixStream::connect(&ingress_a).await {
                return stream;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    let mut prefix = [0u8; 4];
    prefix.copy_from_slice(&(signed_envelope.len() as u32).to_be_bytes());
    ingress_stream.write_all(&prefix).await.unwrap();
    ingress_stream.write_all(&signed_envelope).await.unwrap();

    let mut ack = [0u8; 4];
    ingress_stream.read_exact(&mut ack).await.unwrap();
    assert_eq!(ack, [0u8; 4]);

    // Wait for Node B's relay worker to observe expiry
    let expired_logged = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let b_log = fs::read_to_string(&log_b).unwrap_or_default();
            if b_log.contains("[RELAY-WORKER] Dropping expired evidence for relay peer") {
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;

    assert!(
        expired_logged.is_ok(),
        "Node B must record dropping expired evidence during relay backoff. Output B:\n{}",
        fs::read_to_string(&log_b).unwrap_or_default()
    );

    // Now start Node 3 and verify it NEVER receives the dropped expired frame
    let state_c = test_dir.path().join("state-c");
    fs::create_dir_all(&state_c).unwrap();
    fs::set_permissions(&state_c, fs::Permissions::from_mode(0o700)).unwrap();
    let egress_c = test_dir.path().join("egress-c.sock");
    let consumer_c = Consumer::start(&egress_c);
    let log_c = test_dir.path().join("node-c.log");
    let stderr_c = File::create(&log_c).unwrap();

    let mut cmd_c = Command::new(env!("CARGO_BIN_EXE_kargus-mesh"));
    cmd_c
        .env_remove("KARGUS_ASSESS_SOCKET")
        .env_remove("KARGUS_MESH_INGRESS_SOCKET")
        .env_remove("KARGUS_OBSERVER_UID")
        .args(["--listen", &addr_c.to_string(), "--spiffe-id", NODE_3])
        .arg("--cert")
        .arg(certs.join("node-3.crt"))
        .arg("--key")
        .arg(certs.join("node-3.key"))
        .arg("--ca")
        .arg(certs.join("mesh-ca.crt"))
        .arg("--state-dir")
        .arg(&state_c)
        .args(["--allowed-peer", NODE_2, "--peer-key"])
        .arg(format!("{NODE_2}={}", certs.join("node-2.pub").display()))
        .args(["--allowed-peer", NODE_1, "--peer-key"])
        .arg(format!("{NODE_1}={}", certs.join("node-1.pub").display()))
        .arg("--egress-socket")
        .arg(&egress_c)
        .arg("--assessor-uid")
        .arg(uid.to_string())
        .stdout(Stdio::null())
        .stderr(stderr_c);

    let mut daemon_c = DaemonProcess {
        child: cmd_c.spawn().unwrap(),
        log: log_c.clone(),
        addr: addr_c,
    };
    daemon_c.wait_ready().await;

    // Sleep 300ms to verify no stray frames arrive
    tokio::time::sleep(Duration::from_millis(300)).await;

    assert_eq!(
        consumer_c.count(),
        0,
        "Node C must NOT receive expired evidence relayed across hops"
    );

    daemon_a.kill();
    daemon_b.kill();
    daemon_c.kill();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn relay_rejects_unenrolled_origin_on_final_receiver() {
    let certificates = certificates::generate_test_certs_with_nodes(3);
    let certs = certificates.path().join("certs");

    let test_dir = tempfile::Builder::new()
        .prefix("kargus-m2-relay-unenrolled-")
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in("/tmp")
        .unwrap();

    let uid = unsafe { libc::geteuid() };

    // Setup Node 3 WITHOUT enrolling Node 1 (only enrolls Node 2)
    let state_c = test_dir.path().join("state-c");
    fs::create_dir_all(&state_c).unwrap();
    fs::set_permissions(&state_c, fs::Permissions::from_mode(0o700)).unwrap();
    let egress_c = test_dir.path().join("egress-c.sock");
    let consumer_c = Consumer::start(&egress_c);
    let addr_c = reserve_addr();
    let log_c = test_dir.path().join("node-c.log");
    let stderr_c = File::create(&log_c).unwrap();

    let mut cmd_c = Command::new(env!("CARGO_BIN_EXE_kargus-mesh"));
    cmd_c
        .env_remove("KARGUS_ASSESS_SOCKET")
        .env_remove("KARGUS_MESH_INGRESS_SOCKET")
        .env_remove("KARGUS_OBSERVER_UID")
        .args(["--listen", &addr_c.to_string(), "--spiffe-id", NODE_3])
        .arg("--cert")
        .arg(certs.join("node-3.crt"))
        .arg("--key")
        .arg(certs.join("node-3.key"))
        .arg("--ca")
        .arg(certs.join("mesh-ca.crt"))
        .arg("--state-dir")
        .arg(&state_c)
        // ONLY ENROLL NODE 2, OMIT NODE 1!
        .args(["--allowed-peer", NODE_2, "--peer-key"])
        .arg(format!("{NODE_2}={}", certs.join("node-2.pub").display()))
        .arg("--egress-socket")
        .arg(&egress_c)
        .arg("--assessor-uid")
        .arg(uid.to_string())
        .stdout(Stdio::null())
        .stderr(stderr_c);

    let mut daemon_c = DaemonProcess {
        child: cmd_c.spawn().unwrap(),
        log: log_c.clone(),
        addr: addr_c,
    };
    daemon_c.wait_ready().await;

    // Setup Node 2 with relay to Node 3
    let state_b = test_dir.path().join("state-b");
    fs::create_dir_all(&state_b).unwrap();
    fs::set_permissions(&state_b, fs::Permissions::from_mode(0o700)).unwrap();
    let addr_b = reserve_addr();
    let log_b = test_dir.path().join("node-b.log");
    let stderr_b = File::create(&log_b).unwrap();

    let mut cmd_b = Command::new(env!("CARGO_BIN_EXE_kargus-mesh"));
    cmd_b
        .env_remove("KARGUS_ASSESS_SOCKET")
        .env_remove("KARGUS_MESH_INGRESS_SOCKET")
        .env_remove("KARGUS_OBSERVER_UID")
        .args(["--listen", &addr_b.to_string(), "--spiffe-id", NODE_2])
        .arg("--cert")
        .arg(certs.join("node-2.crt"))
        .arg("--key")
        .arg(certs.join("node-2.key"))
        .arg("--ca")
        .arg(certs.join("mesh-ca.crt"))
        .arg("--state-dir")
        .arg(&state_b)
        .args(["--allowed-peer", NODE_1, "--peer-key"])
        .arg(format!("{NODE_1}={}", certs.join("node-1.pub").display()))
        .args(["--allowed-peer", NODE_3, "--peer-key"])
        .arg(format!("{NODE_3}={}", certs.join("node-3.pub").display()))
        .args(["--relay-peer", &format!("{NODE_3}={addr_c}")])
        .stdout(Stdio::null())
        .stderr(stderr_b);

    let mut daemon_b = DaemonProcess {
        child: cmd_b.spawn().unwrap(),
        log: log_b.clone(),
        addr: addr_b,
    };
    daemon_b.wait_ready().await;

    // Setup Node 1
    let state_a = test_dir.path().join("state-a");
    fs::create_dir_all(&state_a).unwrap();
    fs::set_permissions(&state_a, fs::Permissions::from_mode(0o700)).unwrap();
    let ingress_a = test_dir.path().join("ingress-a.sock");
    let addr_a = reserve_addr();
    let log_a = test_dir.path().join("node-a.log");
    let stderr_a = File::create(&log_a).unwrap();

    let mut cmd_a = Command::new(env!("CARGO_BIN_EXE_kargus-mesh"));
    cmd_a
        .env_remove("KARGUS_ASSESS_SOCKET")
        .env_remove("KARGUS_MESH_INGRESS_SOCKET")
        .env_remove("KARGUS_OBSERVER_UID")
        .args(["--listen", &addr_a.to_string(), "--spiffe-id", NODE_1])
        .arg("--cert")
        .arg(certs.join("node-1.crt"))
        .arg("--key")
        .arg(certs.join("node-1.key"))
        .arg("--ca")
        .arg(certs.join("mesh-ca.crt"))
        .arg("--state-dir")
        .arg(&state_a)
        .args(["--allowed-peer", NODE_2, "--peer-key"])
        .arg(format!("{NODE_2}={}", certs.join("node-2.pub").display()))
        .args(["--outbound-peer", &format!("{NODE_2}={addr_b}")])
        .arg("--ingress-socket")
        .arg(&ingress_a)
        .arg("--allowed-observer-uid")
        .arg(uid.to_string())
        .args(["--observer-identity", NODE_1, "--observer-key"])
        .arg(certs.join("node-1.pub"))
        .stdout(Stdio::null())
        .stderr(stderr_a);

    let mut daemon_a = DaemonProcess {
        child: cmd_a.spawn().unwrap(),
        log: log_a.clone(),
        addr: addr_a,
    };
    daemon_a.wait_ready().await;

    // Send valid observation from Node 1
    let now = kargus_common::try_monotonic_now_ns().unwrap();
    let te = now.saturating_sub(10_000);
    let to = now.saturating_sub(5_000);
    let tv = now + 60_000_000_000;

    let payload = serde_json::json!({
        "event_id": "relay-unenrolled-origin-003",
        "host_boot_uuid": "boot-node-1-canonical",
        "event_time_ns": te,
        "observe_time_ns": to,
        "validity_time_ns": tv,
        "content": "execve(/usr/bin/unenrolled-origin)",
    })
    .to_string()
    .into_bytes();

    let signed_envelope = create_signed_envelope(&certs, "node-1", NODE_1, &payload);

    let mut ingress_stream = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            if let Ok(stream) = UnixStream::connect(&ingress_a).await {
                return stream;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    let mut prefix = [0u8; 4];
    prefix.copy_from_slice(&(signed_envelope.len() as u32).to_be_bytes());
    ingress_stream.write_all(&prefix).await.unwrap();
    ingress_stream.write_all(&signed_envelope).await.unwrap();

    let mut ack = [0u8; 4];
    ingress_stream.read_exact(&mut ack).await.unwrap();
    assert_eq!(ack, [0u8; 4]);

    // Wait for Node B to attempt relay
    let rejected = tokio::time::timeout(Duration::from_secs(4), async {
        loop {
            let b_log = fs::read_to_string(&log_b).unwrap_or_default();
            if b_log.contains("rejected relay msg_id=") {
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;

    assert!(
        rejected.is_ok(),
        "Node B must record that Node C rejected the relay with unenrolled origin. Log B:\n{}\nLog C:\n{}",
        fs::read_to_string(&log_b).unwrap_or_default(),
        fs::read_to_string(&log_c).unwrap_or_default()
    );

    assert_eq!(
        consumer_c.count(),
        0,
        "Node C must never admit unenrolled origin evidence"
    );

    daemon_a.kill();
    daemon_b.kill();
    daemon_c.kill();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn relay_loop_prevention_never_bounces_frame_back_to_sender() {
    let certificates = certificates::generate_test_certs_with_nodes(2);
    let certs = certificates.path().join("certs");

    let test_dir = tempfile::Builder::new()
        .prefix("kargus-m2-relay-loop-")
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in("/tmp")
        .unwrap();

    let uid = unsafe { libc::geteuid() };

    // Setup Node 2 with relay peer pointing BACK to Node 1!
    let state_b = test_dir.path().join("state-b");
    fs::create_dir_all(&state_b).unwrap();
    fs::set_permissions(&state_b, fs::Permissions::from_mode(0o700)).unwrap();
    let addr_b = reserve_addr();
    let log_b = test_dir.path().join("node-b.log");
    let stderr_b = File::create(&log_b).unwrap();

    let addr_a = reserve_addr();

    let mut cmd_b = Command::new(env!("CARGO_BIN_EXE_kargus-mesh"));
    cmd_b
        .env_remove("KARGUS_ASSESS_SOCKET")
        .env_remove("KARGUS_MESH_INGRESS_SOCKET")
        .env_remove("KARGUS_OBSERVER_UID")
        .args(["--listen", &addr_b.to_string(), "--spiffe-id", NODE_2])
        .arg("--cert")
        .arg(certs.join("node-2.crt"))
        .arg("--key")
        .arg(certs.join("node-2.key"))
        .arg("--ca")
        .arg(certs.join("mesh-ca.crt"))
        .arg("--state-dir")
        .arg(&state_b)
        .args(["--allowed-peer", NODE_1, "--peer-key"])
        .arg(format!("{NODE_1}={}", certs.join("node-1.pub").display()))
        // Relay configured to point back to Node 1!
        .args(["--relay-peer", &format!("{NODE_1}={addr_a}")])
        .stdout(Stdio::null())
        .stderr(stderr_b);

    let mut daemon_b = DaemonProcess {
        child: cmd_b.spawn().unwrap(),
        log: log_b.clone(),
        addr: addr_b,
    };
    daemon_b.wait_ready().await;

    // Setup Node 1
    let state_a = test_dir.path().join("state-a");
    fs::create_dir_all(&state_a).unwrap();
    fs::set_permissions(&state_a, fs::Permissions::from_mode(0o700)).unwrap();
    let ingress_a = test_dir.path().join("ingress-a.sock");
    let egress_a = test_dir.path().join("egress-a.sock");
    let consumer_a = Consumer::start(&egress_a);
    let log_a = test_dir.path().join("node-a.log");
    let stderr_a = File::create(&log_a).unwrap();

    let mut cmd_a = Command::new(env!("CARGO_BIN_EXE_kargus-mesh"));
    cmd_a
        .env_remove("KARGUS_ASSESS_SOCKET")
        .env_remove("KARGUS_MESH_INGRESS_SOCKET")
        .env_remove("KARGUS_OBSERVER_UID")
        .args(["--listen", &addr_a.to_string(), "--spiffe-id", NODE_1])
        .arg("--cert")
        .arg(certs.join("node-1.crt"))
        .arg("--key")
        .arg(certs.join("node-1.key"))
        .arg("--ca")
        .arg(certs.join("mesh-ca.crt"))
        .arg("--state-dir")
        .arg(&state_a)
        .args(["--allowed-peer", NODE_2, "--peer-key"])
        .arg(format!("{NODE_2}={}", certs.join("node-2.pub").display()))
        .args(["--outbound-peer", &format!("{NODE_2}={addr_b}")])
        .arg("--ingress-socket")
        .arg(&ingress_a)
        .arg("--allowed-observer-uid")
        .arg(uid.to_string())
        .args(["--observer-identity", NODE_1, "--observer-key"])
        .arg(certs.join("node-1.pub"))
        .arg("--egress-socket")
        .arg(&egress_a)
        .arg("--assessor-uid")
        .arg(uid.to_string())
        .stdout(Stdio::null())
        .stderr(stderr_a);

    let mut daemon_a = DaemonProcess {
        child: cmd_a.spawn().unwrap(),
        log: log_a.clone(),
        addr: addr_a,
    };
    daemon_a.wait_ready().await;

    // Send valid observation from Node 1 to Node 2
    let now = kargus_common::try_monotonic_now_ns().unwrap();
    let te = now.saturating_sub(10_000);
    let to = now.saturating_sub(5_000);
    let tv = now + 60_000_000_000;

    let payload = serde_json::json!({
        "event_id": "relay-loop-test-004",
        "host_boot_uuid": "boot-node-1-canonical",
        "event_time_ns": te,
        "observe_time_ns": to,
        "validity_time_ns": tv,
        "content": "execve(/usr/bin/loop-test)",
    })
    .to_string()
    .into_bytes();

    let signed_envelope = create_signed_envelope(&certs, "node-1", NODE_1, &payload);

    let mut ingress_stream = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            if let Ok(stream) = UnixStream::connect(&ingress_a).await {
                return stream;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    let mut prefix = [0u8; 4];
    prefix.copy_from_slice(&(signed_envelope.len() as u32).to_be_bytes());
    ingress_stream.write_all(&prefix).await.unwrap();
    ingress_stream.write_all(&signed_envelope).await.unwrap();

    let mut ack = [0u8; 4];
    ingress_stream.read_exact(&mut ack).await.unwrap();
    assert_eq!(ack, [0u8; 4]);

    // Wait for delivery to Node 2
    tokio::time::sleep(Duration::from_millis(500)).await;

    // Node 1's egress consumer must have 0 items (Node 2 must NOT bounce the frame back to Node 1)
    assert_eq!(
        consumer_a.count(), 0,
        "Node 2 must not bounce relayed evidence back to the sender / origin (route loop prevented)"
    );

    let b_output = fs::read_to_string(&log_b).unwrap_or_default();
    assert!(
        !b_output.contains(&format!("to peer {NODE_1}")),
        "Node 2 must never relay back to Node 1"
    );

    daemon_a.kill();
    daemon_b.kill();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn relay_max_hops_enforces_configured_hop_budget_across_four_nodes() {
    const NODE_4: &str = "spiffe://kargus.mesh/node/node-4";
    let certificates = certificates::generate_test_certs_with_nodes(4);
    let certs = certificates.path().join("certs");

    let test_dir = tempfile::Builder::new()
        .prefix("kargus-m3-relay-hops-")
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in("/tmp")
        .unwrap();

    let uid = unsafe { libc::geteuid() };

    // Node 4 (would be 2nd relay hop: A -> B (hop 0) -> C (hop 1) -> D (hop 2))
    let state_d = test_dir.path().join("state-d");
    fs::create_dir_all(&state_d).unwrap();
    fs::set_permissions(&state_d, fs::Permissions::from_mode(0o700)).unwrap();
    let egress_d = test_dir.path().join("egress-d.sock");
    let consumer_d = Consumer::start(&egress_d);
    let addr_d = reserve_addr();
    let log_d = test_dir.path().join("node-d.log");
    let stderr_d = File::create(&log_d).unwrap();

    let mut cmd_d = Command::new(env!("CARGO_BIN_EXE_kargus-mesh"));
    cmd_d
        .env_remove("KARGUS_ASSESS_SOCKET")
        .env_remove("KARGUS_MESH_INGRESS_SOCKET")
        .env_remove("KARGUS_OBSERVER_UID")
        .args(["--listen", &addr_d.to_string(), "--spiffe-id", NODE_4])
        .arg("--cert")
        .arg(certs.join("node-4.crt"))
        .arg("--key")
        .arg(certs.join("node-4.key"))
        .arg("--ca")
        .arg(certs.join("mesh-ca.crt"))
        .arg("--state-dir")
        .arg(&state_d)
        .args(["--allowed-peer", NODE_3, "--peer-key"])
        .arg(format!("{NODE_3}={}", certs.join("node-3.pub").display()))
        .args(["--allowed-peer", NODE_1, "--peer-key"])
        .arg(format!("{NODE_1}={}", certs.join("node-1.pub").display()))
        .args(["--max-relay-hops", "1"])
        .arg("--egress-socket")
        .arg(&egress_d)
        .arg("--assessor-uid")
        .arg(uid.to_string())
        .stdout(Stdio::null())
        .stderr(stderr_d);

    let mut daemon_d = DaemonProcess {
        child: cmd_d.spawn().unwrap(),
        log: log_d.clone(),
        addr: addr_d,
    };
    daemon_d.wait_ready().await;

    // Node 3 (accepts hop 1 from Node 2, must NOT forward hop 2 to Node 4 due to --max-relay-hops 1)
    let state_c = test_dir.path().join("state-c");
    fs::create_dir_all(&state_c).unwrap();
    fs::set_permissions(&state_c, fs::Permissions::from_mode(0o700)).unwrap();
    let egress_c = test_dir.path().join("egress-c.sock");
    let consumer_c = Consumer::start(&egress_c);
    let addr_c = reserve_addr();
    let log_c = test_dir.path().join("node-c.log");
    let stderr_c = File::create(&log_c).unwrap();

    let mut cmd_c = Command::new(env!("CARGO_BIN_EXE_kargus-mesh"));
    cmd_c
        .env_remove("KARGUS_ASSESS_SOCKET")
        .env_remove("KARGUS_MESH_INGRESS_SOCKET")
        .env_remove("KARGUS_OBSERVER_UID")
        .args(["--listen", &addr_c.to_string(), "--spiffe-id", NODE_3])
        .arg("--cert")
        .arg(certs.join("node-3.crt"))
        .arg("--key")
        .arg(certs.join("node-3.key"))
        .arg("--ca")
        .arg(certs.join("mesh-ca.crt"))
        .arg("--state-dir")
        .arg(&state_c)
        .args(["--allowed-peer", NODE_2, "--peer-key"])
        .arg(format!("{NODE_2}={}", certs.join("node-2.pub").display()))
        .args(["--allowed-peer", NODE_1, "--peer-key"])
        .arg(format!("{NODE_1}={}", certs.join("node-1.pub").display()))
        .args(["--allowed-peer", NODE_4, "--peer-key"])
        .arg(format!("{NODE_4}={}", certs.join("node-4.pub").display()))
        .args(["--relay-peer", &format!("{NODE_4}={addr_d}")])
        .args(["--max-relay-hops", "1"])
        .arg("--egress-socket")
        .arg(&egress_c)
        .arg("--assessor-uid")
        .arg(uid.to_string())
        .stdout(Stdio::null())
        .stderr(stderr_c);

    let mut daemon_c = DaemonProcess {
        child: cmd_c.spawn().unwrap(),
        log: log_c.clone(),
        addr: addr_c,
    };
    daemon_c.wait_ready().await;

    // Node 2 (receives hop 0 from Node 1, relays hop 1 to Node 3)
    let state_b = test_dir.path().join("state-b");
    fs::create_dir_all(&state_b).unwrap();
    fs::set_permissions(&state_b, fs::Permissions::from_mode(0o700)).unwrap();
    let addr_b = reserve_addr();
    let log_b = test_dir.path().join("node-b.log");
    let stderr_b = File::create(&log_b).unwrap();

    let mut cmd_b = Command::new(env!("CARGO_BIN_EXE_kargus-mesh"));
    cmd_b
        .env_remove("KARGUS_ASSESS_SOCKET")
        .env_remove("KARGUS_MESH_INGRESS_SOCKET")
        .env_remove("KARGUS_OBSERVER_UID")
        .args(["--listen", &addr_b.to_string(), "--spiffe-id", NODE_2])
        .arg("--cert")
        .arg(certs.join("node-2.crt"))
        .arg("--key")
        .arg(certs.join("node-2.key"))
        .arg("--ca")
        .arg(certs.join("mesh-ca.crt"))
        .arg("--state-dir")
        .arg(&state_b)
        .args(["--allowed-peer", NODE_1, "--peer-key"])
        .arg(format!("{NODE_1}={}", certs.join("node-1.pub").display()))
        .args(["--allowed-peer", NODE_3, "--peer-key"])
        .arg(format!("{NODE_3}={}", certs.join("node-3.pub").display()))
        .args(["--relay-peer", &format!("{NODE_3}={addr_c}")])
        .args(["--max-relay-hops", "1"])
        .stdout(Stdio::null())
        .stderr(stderr_b);

    let mut daemon_b = DaemonProcess {
        child: cmd_b.spawn().unwrap(),
        log: log_b.clone(),
        addr: addr_b,
    };
    daemon_b.wait_ready().await;

    // Node 1 (origin)
    let state_a = test_dir.path().join("state-a");
    fs::create_dir_all(&state_a).unwrap();
    fs::set_permissions(&state_a, fs::Permissions::from_mode(0o700)).unwrap();
    let ingress_a = test_dir.path().join("ingress-a.sock");
    let addr_a = reserve_addr();
    let log_a = test_dir.path().join("node-a.log");
    let stderr_a = File::create(&log_a).unwrap();

    let mut cmd_a = Command::new(env!("CARGO_BIN_EXE_kargus-mesh"));
    cmd_a
        .env_remove("KARGUS_ASSESS_SOCKET")
        .env_remove("KARGUS_MESH_INGRESS_SOCKET")
        .env_remove("KARGUS_OBSERVER_UID")
        .args(["--listen", &addr_a.to_string(), "--spiffe-id", NODE_1])
        .arg("--cert")
        .arg(certs.join("node-1.crt"))
        .arg("--key")
        .arg(certs.join("node-1.key"))
        .arg("--ca")
        .arg(certs.join("mesh-ca.crt"))
        .arg("--state-dir")
        .arg(&state_a)
        .args(["--allowed-peer", NODE_2, "--peer-key"])
        .arg(format!("{NODE_2}={}", certs.join("node-2.pub").display()))
        .args(["--outbound-peer", &format!("{NODE_2}={addr_b}")])
        .arg("--ingress-socket")
        .arg(&ingress_a)
        .arg("--allowed-observer-uid")
        .arg(uid.to_string())
        .args(["--observer-identity", NODE_1, "--observer-key"])
        .arg(certs.join("node-1.pub"))
        .stdout(Stdio::null())
        .stderr(stderr_a);

    let mut daemon_a = DaemonProcess {
        child: cmd_a.spawn().unwrap(),
        log: log_a.clone(),
        addr: addr_a,
    };
    daemon_a.wait_ready().await;

    let now = kargus_common::try_monotonic_now_ns().unwrap();
    let payload = serde_json::json!({
        "event_id": "relay-hop-bound-053",
        "host_boot_uuid": "boot-node-1-canonical",
        "event_time_ns": now.saturating_sub(10_000),
        "observe_time_ns": now.saturating_sub(5_000),
        "validity_time_ns": now + 60_000_000_000,
        "content": "execve(/usr/bin/hop-bound-test)",
    })
    .to_string()
    .into_bytes();

    let signed_envelope = create_signed_envelope(&certs, "node-1", NODE_1, &payload);
    let mut ingress_stream = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            if let Ok(stream) = UnixStream::connect(&ingress_a).await {
                return stream;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    ingress_stream
        .write_all(&(signed_envelope.len() as u32).to_be_bytes())
        .await
        .unwrap();
    ingress_stream.write_all(&signed_envelope).await.unwrap();
    let mut ack = [0u8; 4];
    ingress_stream.read_exact(&mut ack).await.unwrap();
    assert_eq!(ack, [0u8; 4]);

    let delivered_c = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if consumer_c.count() >= 1 {
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await;
    assert!(
        delivered_c.is_ok(),
        "Node C must receive 1-hop relayed frame. Log B:\n{}\nLog C:\n{}",
        fs::read_to_string(&log_b).unwrap_or_default(),
        fs::read_to_string(&log_c).unwrap_or_default()
    );

    // Wait for hop-budget check at Node C and verify Node D never receives a 2nd relay hop.
    let hop_exhausted = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let c_log = fs::read_to_string(&log_c).unwrap_or_default();
            if c_log.contains("Relay hop budget exhausted") {
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await;
    assert!(
        hop_exhausted.is_ok(),
        "Node C must log hop budget exhaustion. Log C:\n{}",
        fs::read_to_string(&log_c).unwrap_or_default()
    );
    tokio::time::sleep(Duration::from_millis(250)).await;
    assert_eq!(
        consumer_d.count(),
        0,
        "Node D must NOT receive evidence beyond --max-relay-hops 1"
    );

    daemon_a.kill();
    daemon_b.kill();
    daemon_c.kill();
    daemon_d.kill();
}
