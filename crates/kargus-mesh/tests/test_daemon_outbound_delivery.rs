// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
// Copyright (c) 2026 Arpit. All rights reserved.

//! REC-TEN-NODE-MESH-03 / Milestone 2: Automatic Outbound Delivery Worker integration tests (MESH-02).
//! Verifies automatic fanout, partition isolation, and crash/restart resumption.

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

const NODE_A: &str = "spiffe://kargus.mesh/node/node-a";
const NODE_B: &str = "spiffe://kargus.mesh/node/node-b";

struct DaemonProcess {
    child: Child,
    log: PathBuf,
    addr: SocketAddr,
}

impl DaemonProcess {
    async fn start_receiver(
        certs: &Path,
        state: &Path,
        egress_sock: &Path,
        log: PathBuf,
        addr: SocketAddr,
    ) -> Self {
        let stderr = File::create(&log).unwrap();
        let mut command = Command::new(env!("CARGO_BIN_EXE_kargus-mesh"));
        command
            .arg("--trace-demo-receipts")
            .env_remove("KARGUS_ASSESS_SOCKET")
            .env_remove("KARGUS_MESH_INGRESS_SOCKET")
            .env_remove("KARGUS_OBSERVER_UID")
            .args(["--listen", &addr.to_string(), "--spiffe-id", NODE_B])
            .arg("--cert")
            .arg(certs.join("node-b.crt"))
            .arg("--key")
            .arg(certs.join("node-b.key"))
            .arg("--ca")
            .arg(certs.join("mesh-ca.crt"))
            .arg("--state-dir")
            .arg(state)
            .args(["--allowed-peer", NODE_A, "--peer-key"])
            .arg(format!("{NODE_A}={}", certs.join("node-a.pub").display()))
            .arg("--egress-socket")
            .arg(egress_sock)
            .arg("--assessor-uid")
            .arg(unsafe { libc::geteuid() }.to_string())
            .stdout(Stdio::null())
            .stderr(stderr);

        let child = command.spawn().unwrap();
        let mut daemon = Self { child, log, addr };
        daemon.wait_ready().await;
        daemon
    }

    async fn start_sender(
        certs: &Path,
        state: &Path,
        ingress_sock: &Path,
        peer_addr: SocketAddr,
        log: PathBuf,
        addr: SocketAddr,
    ) -> Self {
        Self::start_sender_multi(
            certs,
            state,
            ingress_sock,
            NODE_A,
            "node-a.crt",
            "node-a.key",
            &[(NODE_B, peer_addr, certs.join("node-b.pub"))],
            log,
            addr,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn start_sender_multi(
        certs: &Path,
        state: &Path,
        ingress_sock: &Path,
        sender_id: &str,
        sender_cert: &str,
        sender_key: &str,
        peers: &[(&str, SocketAddr, PathBuf)],
        log: PathBuf,
        addr: SocketAddr,
    ) -> Self {
        let uid = unsafe { libc::geteuid() };
        let stderr = File::create(&log).unwrap();
        let mut command = Command::new(env!("CARGO_BIN_EXE_kargus-mesh"));
        command
            .arg("--trace-demo-receipts")
            .env_remove("KARGUS_ASSESS_SOCKET")
            .env_remove("KARGUS_MESH_INGRESS_SOCKET")
            .env_remove("KARGUS_OBSERVER_UID")
            .args(["--listen", &addr.to_string(), "--spiffe-id", sender_id])
            .arg("--cert")
            .arg(certs.join(sender_cert))
            .arg("--key")
            .arg(certs.join(sender_key))
            .arg("--ca")
            .arg(certs.join("mesh-ca.crt"))
            .arg("--state-dir")
            .arg(state)
            .arg("--ingress-socket")
            .arg(ingress_sock)
            .arg("--allowed-observer-uid")
            .arg(uid.to_string())
            .args(["--observer-identity", sender_id, "--observer-key"])
            .arg(certs.join(format!("{}.pub", sender_id.split('/').next_back().unwrap())));

        for (peer_id, peer_addr, peer_pub_path) in peers {
            command
                .args(["--allowed-peer", peer_id, "--peer-key"])
                .arg(format!("{peer_id}={}", peer_pub_path.display()))
                .arg("--outbound-peer")
                .arg(format!("{peer_id}={peer_addr}"));
        }

        command
            .arg("--trace-demo-receipts")
            .stdout(Stdio::null())
            .stderr(stderr);

        let child = command.spawn().unwrap();
        let mut daemon = Self { child, log, addr };
        daemon.wait_ready().await;
        daemon
    }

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
                    let mut frame = vec![0u8; len];
                    if stream.read_exact(&mut frame).await.is_err() {
                        break;
                    }
                    use kargus_mesh::assessor_ingress::{
                        MeshIngress, MeshReceipt, ReceiptOutcome, ReceiptReason,
                    };
                    let request = MeshIngress::decode(&frame).unwrap();
                    let evidence = kargus_mesh::types::proto::MeshEvidenceMessage::decode(
                        request.original_mesh_frame,
                    )
                    .unwrap()
                    .evidence
                    .unwrap();
                    retained.write_all(&length).unwrap();
                    retained.write_all(&frame).unwrap();
                    retained.sync_all().unwrap();
                    let receipt = MeshReceipt {
                        outcome: ReceiptOutcome::Retained,
                        reason: ReceiptReason::None,
                        receiver_boot_id: request.receiver_boot_id,
                        work_identity: request.work_identity,
                        request_digest: *blake3::hash(&frame).as_bytes(),
                    }
                    .encode();
                    assert!(counter.fetch_add(1, Ordering::SeqCst) < 32);
                    captured.lock().unwrap().push(evidence.encode_to_vec());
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
}

impl Drop for Consumer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn create_signed_envelope(certs: &Path, payload: &[u8]) -> Vec<u8> {
    let key = SigningKey::from_bytes(
        &fs::read(certs.join("node-a.raw.key"))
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
            key_id: NODE_A.into(),
            sig,
        }],
    };
    obj.encode_to_vec()
}

fn reserve_addr() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    drop(listener);
    addr
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn automatic_delivery_worker_transmits_ingress_event_to_peer_and_retires_child() {
    let certificates = certificates::generate_test_certs();
    let certs = certificates.path().join("certs");

    let test_dir = tempfile::Builder::new()
        .prefix("kargus-m2-delivery-")
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in("/tmp")
        .unwrap();

    let state_b = test_dir.path().join("state-b");
    fs::create_dir_all(&state_b).unwrap();
    fs::set_permissions(&state_b, fs::Permissions::from_mode(0o700)).unwrap();
    let egress_b = test_dir.path().join("egress-b.sock");
    let consumer = Consumer::start(&egress_b);

    let addr_b = reserve_addr();
    let mut daemon_b = DaemonProcess::start_receiver(
        &certs,
        &state_b,
        &egress_b,
        test_dir.path().join("daemon-b.log"),
        addr_b,
    )
    .await;

    let state_a = test_dir.path().join("state-a");
    fs::create_dir_all(&state_a).unwrap();
    fs::set_permissions(&state_a, fs::Permissions::from_mode(0o700)).unwrap();
    let ingress_a = test_dir.path().join("ingress-a.sock");

    let addr_a = reserve_addr();
    let mut daemon_a = DaemonProcess::start_sender(
        &certs,
        &state_a,
        &ingress_a,
        addr_b,
        test_dir.path().join("daemon-a.log"),
        addr_a,
    )
    .await;

    // Connect observer to Daemon A ingress socket
    let mut stream = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            match UnixStream::connect(&ingress_a).await {
                Ok(s) => break s,
                Err(_) => tokio::time::sleep(Duration::from_millis(5)).await,
            }
        }
    })
    .await
    .expect("connect to Daemon A ingress");

    let now = kargus_common::try_monotonic_now_ns().unwrap();
    let payload = serde_json::to_vec(&serde_json::json!({
        "event_id": "m2-auto-delivery-01",
        "event_time_ns": now - 50_000,
        "observe_time_ns": now - 10_000,
        "validity_time_ns": now + 60_000_000_000u64,
    }))
    .unwrap();
    let envelope = create_signed_envelope(&certs, &payload);

    // Ingress write: length prefix + envelope bytes
    stream
        .write_all(&(envelope.len() as u32).to_be_bytes())
        .await
        .unwrap();
    stream.write_all(&envelope).await.unwrap();

    // Ingress local ACK: [0; 4]
    let mut ack = [0u8; 4];
    tokio::time::timeout(Duration::from_secs(2), stream.read_exact(&mut ack))
        .await
        .expect("ingress ACK within 2s")
        .unwrap();
    assert_eq!(ack, [0; 4], "observer must receive successful ACK [0; 4]");

    // Verify Daemon B receives the evidence automatically via mTLS delivery worker
    let delivered = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if consumer.count() >= 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    assert!(
        delivered.is_ok(),
        "Daemon B consumer did not receive evidence within 5s; Daemon A log: {}\nDaemon B log: {}",
        fs::read_to_string(&daemon_a.log).unwrap_or_default(),
        fs::read_to_string(&daemon_b.log).unwrap_or_default()
    );

    // Verify received envelope matches exactly
    let received_envelope = consumer.envelopes.lock().unwrap().pop().unwrap();
    assert_eq!(received_envelope, envelope);

    // Verify Daemon A records authenticated ACK in its journal
    let ack_recorded = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let log = fs::read_to_string(&daemon_a.log).unwrap_or_default();
            if log.contains("Successfully delivered and journaled ACK") {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    assert!(
        ack_recorded.is_ok(),
        "Daemon A did not record ACK: {}",
        fs::read_to_string(&daemon_a.log).unwrap_or_default()
    );

    // Stop daemons and inspect WAL state
    daemon_a.kill();
    daemon_b.kill();

    let peer_trace = fs::read_to_string(&daemon_a.log).unwrap();
    let assessor_trace = fs::read_to_string(&daemon_b.log).unwrap();
    assert!(
        peer_trace.contains("event=DEMO_RECEIPT direction=peer_rx"),
        "{peer_trace}"
    );
    assert!(
        assessor_trace.contains("event=DEMO_RECEIPT direction=assessor_rx"),
        "{assessor_trace}"
    );

    // Verify Daemon A's WAL retired the child attempt
    let wal_path = state_a.join("outbound-work/admission-work.wal");
    assert!(wal_path.exists(), "Daemon A outbound WAL must exist");

    // Open Daemon A outbound work owner in delivery mode and assert 0 pending items
    let key = ed25519_dalek::VerifyingKey::from_bytes(
        &fs::read(certs.join("node-a.pub"))
            .unwrap()
            .try_into()
            .unwrap(),
    )
    .unwrap();
    let vk_b = ed25519_dalek::VerifyingKey::from_bytes(
        &fs::read(certs.join("node-b.pub"))
            .unwrap()
            .try_into()
            .unwrap(),
    )
    .unwrap();

    let owner_a = kargus_mesh::outbound_work::OutboundWorkOwner::open_for_delivery(
        &state_a.join("outbound-work"),
        NODE_A,
        kargus_mesh::outbound_work::LocalObserverIdentity {
            identity: NODE_A.into(),
            uid: unsafe { libc::geteuid() },
            public_key: key,
        },
        vec![kargus_mesh::outbound_work::OutboundPeer {
            identity: NODE_B.into(),
            address: addr_b,
            public_key: vk_b,
        }],
        [1; 16],
        kargus_mesh::DEFAULT_MAX_OUTBOX_BYTES,
    )
    .expect("re-open Daemon A outbound work after delivery");

    assert_eq!(
        owner_a.pending_count().unwrap(),
        0,
        "All attempts and parents must be retired to DownstreamOwned after authenticated ACK"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn outbound_worker_restart_resumes_pending_delivery_from_journal() {
    let certificates = certificates::generate_test_certs();
    let certs = certificates.path().join("certs");

    let test_dir = tempfile::Builder::new()
        .prefix("kargus-m2-restart-")
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in("/tmp")
        .unwrap();

    let state_a = test_dir.path().join("state-a");
    fs::create_dir_all(&state_a).unwrap();
    fs::set_permissions(&state_a, fs::Permissions::from_mode(0o700)).unwrap();
    let ingress_a = test_dir.path().join("ingress-a.sock");

    let addr_b = reserve_addr();
    let addr_a = reserve_addr();

    // 1. Start Sender while Receiver is offline
    let mut daemon_a = DaemonProcess::start_sender(
        &certs,
        &state_a,
        &ingress_a,
        addr_b,
        test_dir.path().join("daemon-a-1.log"),
        addr_a,
    )
    .await;

    // Connect observer and write event
    let mut stream = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            match UnixStream::connect(&ingress_a).await {
                Ok(s) => break s,
                Err(_) => tokio::time::sleep(Duration::from_millis(5)).await,
            }
        }
    })
    .await
    .expect("connect to Daemon A ingress");

    let now = kargus_common::try_monotonic_now_ns().unwrap();
    let payload = serde_json::to_vec(&serde_json::json!({
        "event_id": "m2-restart-resumption-01",
        "event_time_ns": now - 50_000,
        "observe_time_ns": now - 10_000,
        "validity_time_ns": now + 60_000_000_000u64,
    }))
    .unwrap();
    let envelope = create_signed_envelope(&certs, &payload);

    stream
        .write_all(&(envelope.len() as u32).to_be_bytes())
        .await
        .unwrap();
    stream.write_all(&envelope).await.unwrap();

    let mut ack = [0u8; 4];
    stream.read_exact(&mut ack).await.unwrap();
    assert_eq!(ack, [0; 4]);
    drop(stream);

    // Let the sender fail connection to offline receiver and back off
    tokio::time::sleep(Duration::from_millis(200)).await;

    // 2. Kill Sender (crash/restart simulation)
    daemon_a.kill();

    // 3. Bring Receiver online
    let state_b = test_dir.path().join("state-b");
    fs::create_dir_all(&state_b).unwrap();
    fs::set_permissions(&state_b, fs::Permissions::from_mode(0o700)).unwrap();
    let egress_b = test_dir.path().join("egress-b.sock");
    let consumer = Consumer::start(&egress_b);

    let mut daemon_b = DaemonProcess::start_receiver(
        &certs,
        &state_b,
        &egress_b,
        test_dir.path().join("daemon-b.log"),
        addr_b,
    )
    .await;

    // 4. Restart Sender on same state
    let _ = fs::remove_file(&ingress_a);
    let mut daemon_a_recovered = DaemonProcess::start_sender(
        &certs,
        &state_a,
        &ingress_a,
        addr_b,
        test_dir.path().join("daemon-a-2.log"),
        addr_a,
    )
    .await;

    // 5. Verify Receiver consumer gets the evidence automatically from WAL recovery
    let delivered = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if consumer.count() >= 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;

    assert!(
        delivered.is_ok(),
        "Receiver did not receive recovered pending evidence within 5s; Daemon A-2 log: {}\nDaemon B log: {}",
        fs::read_to_string(&daemon_a_recovered.log).unwrap_or_default(),
        fs::read_to_string(&daemon_b.log).unwrap_or_default()
    );

    let received_envelope = consumer.envelopes.lock().unwrap().pop().unwrap();
    assert_eq!(received_envelope, envelope);

    daemon_a_recovered.kill();
    daemon_b.kill();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn outbound_worker_partition_isolation_does_not_stall_healthy_peers() {
    let certificates = certificates::generate_test_certs_with_nodes(2);
    let certs = certificates.path().join("certs");

    let test_dir = tempfile::Builder::new()
        .prefix("kargus-m2-isolation-")
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in("/tmp")
        .unwrap();

    // Node B: Online receiver
    let state_b = test_dir.path().join("state-b");
    fs::create_dir_all(&state_b).unwrap();
    fs::set_permissions(&state_b, fs::Permissions::from_mode(0o700)).unwrap();
    let egress_b = test_dir.path().join("egress-b.sock");
    let consumer = Consumer::start(&egress_b);

    let addr_b = reserve_addr();
    let mut daemon_b = DaemonProcess::start_receiver(
        &certs,
        &state_b,
        &egress_b,
        test_dir.path().join("daemon-b.log"),
        addr_b,
    )
    .await;

    // Node 1: Offline peer (unbound address, nothing listening)
    let node_1_id = "spiffe://kargus.mesh/node/node-1";
    let addr_offline = reserve_addr();

    // Sender: Configured with both Node B (online) and Node 1 (offline)
    let state_a = test_dir.path().join("state-a");
    fs::create_dir_all(&state_a).unwrap();
    fs::set_permissions(&state_a, fs::Permissions::from_mode(0o700)).unwrap();
    let ingress_a = test_dir.path().join("ingress-a.sock");
    let addr_a = reserve_addr();

    let mut daemon_a = DaemonProcess::start_sender_multi(
        &certs,
        &state_a,
        &ingress_a,
        NODE_A,
        "node-a.crt",
        "node-a.key",
        &[
            (NODE_B, addr_b, certs.join("node-b.pub")),
            (node_1_id, addr_offline, certs.join("node-1.pub")),
        ],
        test_dir.path().join("daemon-a.log"),
        addr_a,
    )
    .await;

    // Send event to Daemon A ingress
    let mut stream = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            match UnixStream::connect(&ingress_a).await {
                Ok(s) => break s,
                Err(_) => tokio::time::sleep(Duration::from_millis(5)).await,
            }
        }
    })
    .await
    .expect("connect to Daemon A ingress");

    let now = kargus_common::try_monotonic_now_ns().unwrap();
    let payload = serde_json::to_vec(&serde_json::json!({
        "event_id": "m2-partition-isolation-01",
        "event_time_ns": now - 50_000,
        "observe_time_ns": now - 10_000,
        "validity_time_ns": now + 60_000_000_000u64,
    }))
    .unwrap();
    let envelope = create_signed_envelope(&certs, &payload);

    stream
        .write_all(&(envelope.len() as u32).to_be_bytes())
        .await
        .unwrap();
    stream.write_all(&envelope).await.unwrap();

    let mut ack = [0u8; 4];
    stream.read_exact(&mut ack).await.unwrap();
    assert_eq!(ack, [0; 4]);

    // Node B must receive the evidence promptly despite Node 1 being offline
    let delivered = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            if consumer.count() >= 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;

    assert!(
        delivered.is_ok(),
        "Node B did not receive evidence promptly; partition isolation failed! Daemon A log: {}\nDaemon B log: {}",
        fs::read_to_string(&daemon_a.log).unwrap_or_default(),
        fs::read_to_string(&daemon_b.log).unwrap_or_default()
    );

    let received_envelope = consumer.envelopes.lock().unwrap().pop().unwrap();
    assert_eq!(received_envelope, envelope);

    // Verify Daemon A logged the ACK for Node B while logging connect failure for Node 1
    let logs_verified = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let log = fs::read_to_string(&daemon_a.log).unwrap_or_default();
            if log.contains("Successfully delivered and journaled ACK for peer spiffe://kargus.mesh/node/node-b")
                && (log.contains("Connect to spiffe://kargus.mesh/node/node-1") || log.contains("failed"))
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await;

    assert!(
        logs_verified.is_ok(),
        "Daemon A log missing isolation proof: {}",
        fs::read_to_string(&daemon_a.log).unwrap_or_default()
    );

    daemon_a.kill();
    daemon_b.kill();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn outbound_worker_drops_expired_attempt_without_live_transmission() {
    let certificates = certificates::generate_test_certs();
    let certs = certificates.path().join("certs");

    let test_dir = tempfile::Builder::new()
        .prefix("kargus-m3-expiry-")
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in("/tmp")
        .unwrap();

    let state_b = test_dir.path().join("state-b");
    fs::create_dir_all(&state_b).unwrap();
    fs::set_permissions(&state_b, fs::Permissions::from_mode(0o700)).unwrap();
    let egress_b = test_dir.path().join("egress-b.sock");
    let consumer = Consumer::start(&egress_b);

    let addr_b = reserve_addr();
    let mut daemon_b = DaemonProcess::start_receiver(
        &certs,
        &state_b,
        &egress_b,
        test_dir.path().join("daemon-b.log"),
        addr_b,
    )
    .await;

    let state_a = test_dir.path().join("state-a");
    fs::create_dir_all(&state_a).unwrap();
    fs::set_permissions(&state_a, fs::Permissions::from_mode(0o700)).unwrap();
    let ingress_a = test_dir.path().join("ingress-a.sock");
    let addr_a = reserve_addr();

    let mut daemon_a = DaemonProcess::start_sender(
        &certs,
        &state_a,
        &ingress_a,
        addr_b,
        test_dir.path().join("daemon-a.log"),
        addr_a,
    )
    .await;

    // Connect observer to Daemon A ingress socket
    let mut stream = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            match UnixStream::connect(&ingress_a).await {
                Ok(s) => break s,
                Err(_) => tokio::time::sleep(Duration::from_millis(5)).await,
            }
        }
    })
    .await
    .expect("connect to Daemon A ingress");

    // Ingress accepts evidence that is valid at ingress admission, but expires very shortly (10ms)
    let now = kargus_common::try_monotonic_now_ns().unwrap();
    let payload = serde_json::to_vec(&serde_json::json!({
        "event_id": "m3-queued-expiry-01",
        "event_time_ns": now - 50_000,
        "observe_time_ns": now - 10_000,
        "validity_time_ns": now + 10_000_000u64, // expires in 10ms
    }))
    .unwrap();
    let envelope = create_signed_envelope(&certs, &payload);

    // Sleep for 20ms so it is expired by the time the worker processes it
    tokio::time::sleep(Duration::from_millis(20)).await;

    stream
        .write_all(&(envelope.len() as u32).to_be_bytes())
        .await
        .unwrap();
    stream.write_all(&envelope).await.unwrap();

    let mut ack = [0u8; 4];
    stream.read_exact(&mut ack).await.unwrap();
    assert_eq!(ack, [0; 4]);

    // Verify Daemon A logs that it dropped the expired attempt
    let drop_logged = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let log = fs::read_to_string(&daemon_a.log).unwrap_or_default();
            if log.contains("Dropping expired attempt for peer") {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await;

    assert!(
        drop_logged.is_ok(),
        "Daemon A did not drop expired attempt: {}",
        fs::read_to_string(&daemon_a.log).unwrap_or_default()
    );

    // Consumer on Node B must NOT receive this expired evidence
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(
        consumer.count(),
        0,
        "Expired evidence must NEVER be delivered live to peer!"
    );

    daemon_a.kill();
    daemon_b.kill();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn outbound_expiry_is_rechecked_after_tls_and_a_fresh_control_still_sends() {
    use futures_util::{SinkExt, StreamExt};
    use kargus_mesh::tls::{
        create_server_config, parse_certificate, parse_private_key, SpiffeVerifier,
    };
    use kargus_mesh::types::proto::{MeshAckMessage, MeshEvidenceMessage, MeshStatus};
    let certificates = certificates::generate_test_certs();
    let certs = certificates.path().join("certs");
    let dir = tempfile::Builder::new()
        .prefix("kargus-review-expiry-")
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in("/tmp")
        .unwrap();
    let ca = parse_certificate(&fs::read(certs.join("mesh-ca.crt")).unwrap()).unwrap();
    let verifier = Arc::new(SpiffeVerifier::new(
        "kargus.mesh",
        vec![NODE_A.into()],
        ca.as_ref().to_vec(),
    ));
    let config = create_server_config(
        parse_certificate(&fs::read(certs.join("node-b.crt")).unwrap()).unwrap(),
        parse_private_key(&fs::read(certs.join("node-b.key")).unwrap()).unwrap(),
        verifier,
    )
    .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let peer_addr = listener.local_addr().unwrap();
    let state = dir.path().join("state");
    fs::create_dir(&state).unwrap();
    fs::set_permissions(&state, fs::Permissions::from_mode(0o700)).unwrap();
    let ingress = dir.path().join("ingress.sock");
    let mut daemon = DaemonProcess::start_sender(
        &certs,
        &state,
        &ingress,
        peer_addr,
        dir.path().join("daemon.log"),
        reserve_addr(),
    )
    .await;
    let mut local = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            match UnixStream::connect(&ingress).await {
                Ok(value) => break value,
                Err(_) => tokio::time::sleep(Duration::from_millis(5)).await,
            }
        }
    })
    .await
    .unwrap();
    let now = kargus_common::try_monotonic_now_ns().unwrap();
    let expiry = now + 1_200_000_000;
    let payload = serde_json::to_vec(&serde_json::json!({
        "event_id":"independent-review-late-send", "event_time_ns":now-50_000,
        "observe_time_ns":now-10_000, "validity_time_ns":expiry,
    }))
    .unwrap();
    let envelope = create_signed_envelope(&certs, &payload);
    let server = tokio::spawn(async move {
        let (tcp, _) = tokio::time::timeout(Duration::from_secs(3), listener.accept())
            .await
            .unwrap()
            .unwrap();
        let accepted_ns = kargus_common::try_monotonic_now_ns().unwrap();
        assert!(
            accepted_ns < expiry,
            "control: attempt must begin while valid"
        );
        while kargus_common::try_monotonic_now_ns().unwrap() <= expiry + 50_000_000 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let tls = acceptor.accept(tcp).await.unwrap();
        let mut framed =
            tokio_util::codec::Framed::new(tls, kargus_mesh::codec::MeshLengthPrefixedCodec);
        let stale = tokio::time::timeout(Duration::from_millis(500), framed.next()).await;
        let stale_received = matches!(stale, Ok(Some(Ok(_))));
        // A new valid observation must still progress after the expired attempt.
        let (tcp, _) = tokio::time::timeout(Duration::from_secs(3), listener.accept())
            .await
            .unwrap()
            .unwrap();
        let tls = acceptor.accept(tcp).await.unwrap();
        let mut framed =
            tokio_util::codec::Framed::new(tls, kargus_mesh::codec::MeshLengthPrefixedCodec);
        let frame = tokio::time::timeout(Duration::from_secs(2), framed.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let message = MeshEvidenceMessage::decode(frame.as_slice()).unwrap();
        let actual_evidence = message.evidence.unwrap().encode_to_vec();
        let header = message.header.unwrap();
        framed
            .send(
                MeshAckMessage {
                    ack_message_id: header.message_id,
                    sequence_dot: header.sequence_dot,
                    status: MeshStatus::Accepted as i32,
                    error_detail: String::new(),
                    receive_timestamp_ns: kargus_common::try_monotonic_now_ns().unwrap(),
                }
                .encode_to_vec(),
            )
            .await
            .unwrap();
        (stale_received, actual_evidence)
    });
    local
        .write_all(&(envelope.len() as u32).to_be_bytes())
        .await
        .unwrap();
    local.write_all(&envelope).await.unwrap();
    let mut ack = [0; 4];
    local.read_exact(&mut ack).await.unwrap();
    assert_eq!(ack, [0; 4]);
    while kargus_common::try_monotonic_now_ns().unwrap() <= expiry + 600_000_000 {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let fresh_now = kargus_common::try_monotonic_now_ns().unwrap();
    let fresh_payload = serde_json::to_vec(&serde_json::json!({
        "event_id":"fresh-after-delayed-tls", "event_time_ns":fresh_now-50_000,
        "observe_time_ns":fresh_now-10_000, "validity_time_ns":fresh_now+10_000_000_000u64,
    }))
    .unwrap();
    let fresh = create_signed_envelope(&certs, &fresh_payload);
    local
        .write_all(&(fresh.len() as u32).to_be_bytes())
        .await
        .unwrap();
    local.write_all(&fresh).await.unwrap();
    local.read_exact(&mut ack).await.unwrap();
    assert_eq!(ack, [0; 4]);
    let outcome = tokio::time::timeout(Duration::from_secs(4), server).await;
    daemon.kill();
    let (stale_received, fresh_received) = outcome.expect("fresh control deadline").unwrap();
    assert!(
        !stale_received,
        "expired evidence crossed the wire after delayed TLS"
    );
    assert_eq!(
        fresh_received, fresh,
        "fresh control must preserve exact signed bytes"
    );
}
