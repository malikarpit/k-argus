use ed25519_dalek::VerifyingKey;
use kargus_mesh::equivocation::AntiEquivocationTracker;
use kargus_mesh::tls::{parse_certificate, parse_private_key, SpiffeVerifier};
use kargus_mesh::transport::{MeshServer, DEFAULT_MAX_QUEUE_CAPACITY};
use kargus_mesh::validator::ReceiverValidator;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let args: Vec<String> = std::env::args().collect();

    let mut listen_addr = "127.0.0.1:51820".to_string();
    let mut local_spiffe_id = "spiffe://kargus.mesh/node/node-b".to_string();
    let mut cert_path = "/tmp/kargus-certs/node-b.crt".to_string();
    let mut key_path = "/tmp/kargus-certs/node-b.key".to_string();
    let mut ca_path = "/tmp/kargus-certs/mesh-ca.crt".to_string();
    let mut state_dir = "/var/lib/kargus/kargus-mesh".to_string();
    let mut allowed_peers: Vec<String> = Vec::new();
    let mut peer_key_paths: Vec<(String, String)> = Vec::new();
    let mut peer_pubkeys = HashMap::new();
    let mut egress_socket: Option<String> = std::env::var("KARGUS_ASSESS_SOCKET").ok();
    let mut ingress_socket: Option<String> = std::env::var("KARGUS_MESH_INGRESS_SOCKET").ok();
    let mut allowed_observer_uid: Option<u32> = std::env::var("KARGUS_OBSERVER_UID")
        .ok()
        .and_then(|s| s.parse().ok());

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--listen" if i + 1 < args.len() => {
                listen_addr = args[i + 1].clone();
                i += 2;
            }
            "--spiffe-id" if i + 1 < args.len() => {
                local_spiffe_id = args[i + 1].clone();
                i += 2;
            }
            "--cert" if i + 1 < args.len() => {
                cert_path = args[i + 1].clone();
                i += 2;
            }
            "--key" if i + 1 < args.len() => {
                key_path = args[i + 1].clone();
                i += 2;
            }
            "--ca" if i + 1 < args.len() => {
                ca_path = args[i + 1].clone();
                i += 2;
            }
            "--state-dir" if i + 1 < args.len() => {
                state_dir = args[i + 1].clone();
                i += 2;
            }
            "--egress-socket" if i + 1 < args.len() => {
                egress_socket = Some(args[i + 1].clone());
                i += 2;
            }
            "--ingress-socket" if i + 1 < args.len() => {
                ingress_socket = Some(args[i + 1].clone());
                i += 2;
            }
            "--allowed-observer-uid" if i + 1 < args.len() => {
                allowed_observer_uid = Some(
                    args[i + 1]
                        .parse()
                        .map_err(|e| format!("Invalid --allowed-observer-uid: {e}"))?,
                );
                i += 2;
            }
            "--allowed-peer" if i + 1 < args.len() => {
                let peer_id = args[i + 1].clone();
                if allowed_peers.contains(&peer_id) {
                    return Err(format!("Duplicate --allowed-peer identity: {}", peer_id).into());
                }
                allowed_peers.push(peer_id);
                i += 2;
            }
            "--peer-key" if i + 1 < args.len() => {
                let Some((peer_id, key_path)) = args[i + 1].split_once('=') else {
                    return Err(
                        "--peer-key must be supplied as <SPIFFE_ID>=<RAW_ED25519_PUBLIC_KEY_FILE>"
                            .into(),
                    );
                };
                if peer_id.is_empty() || key_path.is_empty() {
                    return Err(
                        "--peer-key requires a non-empty SPIFFE_ID and key file path".into(),
                    );
                }
                if peer_key_paths
                    .iter()
                    .any(|(existing, _)| existing == peer_id)
                {
                    return Err(format!("Duplicate --peer-key identity: {}", peer_id).into());
                }
                peer_key_paths.push((peer_id.to_string(), key_path.to_string()));
                i += 2;
            }
            "--help" | "-h" => {
                eprintln!("Usage: kargus-mesh --allowed-peer <SPIFFE_ID> --peer-key <SPIFFE_ID>=<32-byte-raw-Ed25519-public-key-file> [--listen ADDR] [--spiffe-id ID] [--cert FILE] [--key FILE] [--ca FILE] [--state-dir DIR]");
                return Ok(());
            }
            _ => {
                return Err(format!("Unknown or incomplete argument: {}", args[i]).into());
            }
        }
    }

    if allowed_peers.is_empty() {
        return Err("At least one explicitly enrolled --allowed-peer is required".into());
    }
    if allowed_peers.len() > 64 {
        return Err("At most 64 peers may be enrolled in one gateway instance".into());
    }
    if peer_key_paths.len() != allowed_peers.len()
        || allowed_peers
            .iter()
            .any(|peer| !peer_key_paths.iter().any(|(key_peer, _)| key_peer == peer))
    {
        return Err(
            "Every --allowed-peer must have exactly one matching --peer-key enrollment".into(),
        );
    }

    eprintln!("=================================================================");
    eprintln!(" K-ARGUS Phase ENG-06: Peer Gateway Daemon (kargus-mesh)");
    eprintln!("=================================================================");
    eprintln!("  Listen Addr:     {}", listen_addr);
    eprintln!("  Local SPIFFE ID: {}", local_spiffe_id);
    eprintln!("  Cert File:       {}", cert_path);
    eprintln!("  CA File:         {}", ca_path);
    eprintln!("  State Directory: {}", state_dir);
    eprintln!("  Allowed Peers:   {:?}", allowed_peers);

    use std::fs::OpenOptions;
    use std::io::Read;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
    use zeroize::Zeroize;

    fn read_secure_file(path: &str, is_secret: bool, max_bytes: usize) -> Result<Vec<u8>, String> {
        let mut file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(path)
            .map_err(|e| format!("Failed to securely open file '{}': {}", path, e))?;

        let metadata = file
            .metadata()
            .map_err(|e| format!("Failed to inspect opened file '{}': {}", path, e))?;

        if !metadata.file_type().is_file() {
            return Err(format!("File '{}' is not a regular file", path));
        }

        if is_secret {
            let mode = metadata.permissions().mode() & 0o777;
            let process_uid = unsafe { libc::geteuid() };
            if mode != 0o600 || metadata.uid() != process_uid {
                return Err(format!(
                "Secret file '{}' must be owned by this service and have exact mode 0600 (owner {}, observed owner {}, mode {:o})",
                path, process_uid, metadata.uid(), mode
            ));
            }
        }

        let file_len = metadata.len() as usize;
        if file_len > max_bytes {
            return Err(format!(
                "File '{}' exceeds maximum allowed size ({} > {} bytes)",
                path, file_len, max_bytes
            ));
        }

        let mut buf = Vec::with_capacity(file_len);
        if let Err(e) = Read::by_ref(&mut file)
            .take((max_bytes + 1) as u64)
            .read_to_end(&mut buf)
        {
            if is_secret {
                buf.zeroize();
            }
            return Err(format!("Failed to read file '{}': {}", path, e));
        }

        if buf.len() > max_bytes {
            if is_secret {
                buf.zeroize();
            }
            return Err(format!(
                "File '{}' grew beyond bounded limit during read",
                path
            ));
        }

        Ok(buf)
    }

    let cert_bytes = read_secure_file(&cert_path, false, 65536)?;
    let ca_bytes = read_secure_file(&ca_path, false, 65536)?;
    let mut key_bytes = read_secure_file(&key_path, true, 8192)?;

    let key_der_result = parse_private_key(&key_bytes);
    key_bytes.zeroize();
    let key_der = key_der_result?;

    for (peer_id, peer_key_path) in &peer_key_paths {
        let key_bytes = read_secure_file(peer_key_path, false, 32)?;
        let raw_key: [u8; 32] = key_bytes.as_slice().try_into().map_err(|_| {
            format!(
                "Peer key for {} must be exactly 32 raw Ed25519 bytes",
                peer_id
            )
        })?;
        let verifying_key = VerifyingKey::from_bytes(&raw_key)
            .map_err(|_| format!("Peer key for {} is not a valid Ed25519 public key", peer_id))?;
        peer_pubkeys.insert(peer_id.clone(), verifying_key);
    }

    let ca_der = parse_certificate(&ca_bytes)?;
    let spiffe_verifier = Arc::new(SpiffeVerifier::new(
        "kargus.mesh",
        allowed_peers,
        ca_der.as_ref().to_vec(),
    ));

    let replay_tracker = AntiEquivocationTracker::open_persistent(&state_dir)?;
    eprintln!("  Durable Replay:  ready (64 peer identities maximum)");
    let validator = Arc::new(ReceiverValidator::new_with_tracker(
        local_spiffe_id.clone(),
        peer_pubkeys,
        5_000_000_000,
        replay_tracker,
    ));

    let addr: SocketAddr = listen_addr.parse()?;
    let (server, mut queue_rx) = MeshServer::bind(
        addr,
        &cert_bytes,
        key_der.secret_der(),
        spiffe_verifier,
        validator,
        DEFAULT_MAX_QUEUE_CAPACITY,
    )
    .await?;

    let inbound_outbox_path = std::path::PathBuf::from(&state_dir).join("inbound_assessor.spool");
    let inbound_outbox = std::sync::Arc::new(tokio::sync::Mutex::new(
        kargus_mesh::InboundAssessorOutbox::open(
            &inbound_outbox_path,
            kargus_mesh::DEFAULT_MAX_OUTBOX_BYTES,
        )?,
    ));
    eprintln!(
        "  Inbound Assessor Outbox:  ready ({})",
        inbound_outbox_path.display()
    );

    let outbound_outbox_path = std::path::PathBuf::from(&state_dir).join("outbound_peer.spool");
    let outbound_outbox = std::sync::Arc::new(tokio::sync::Mutex::new(
        kargus_mesh::OutboundPeerOutbox::open(
            &outbound_outbox_path,
            kargus_mesh::DEFAULT_MAX_OUTBOX_BYTES,
        )?,
    ));
    eprintln!(
        "  Outbound Peer Outbox:     ready ({})",
        outbound_outbox_path.display()
    );

    let _local_ingress = if let Some(ref sock_path) = ingress_socket {
        let (ingress, mut ingress_rx) = kargus_mesh::LocalObserverIngress::bind(
            sock_path,
            allowed_observer_uid,
            kargus_mesh::DEFAULT_MAX_INGRESS_QUEUE_CAPACITY,
        )
        .await?;
        eprintln!("  Local Ingress:            ready ({})", sock_path);
        let ingress_outbox = outbound_outbox.clone();
        tokio::spawn(async move {
            while let Some(evidence_frame) = ingress_rx.recv().await {
                let mut ob = ingress_outbox.lock().await;
                if let Err(e) = ob.enqueue(&evidence_frame) {
                    eprintln!("[MESH-INGRESS] Failed to spool local evidence frame to outbox: {e}");
                }
            }
        });
        Some(ingress)
    } else {
        None
    };

    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);

    // Background task consuming admitted evidence from bounded queue
    let outbox_consumer = inbound_outbox.clone();
    let egress_socket_for_drain = egress_socket.clone();
    tokio::spawn(async move {
        let mut persistent_stream: Option<tokio::net::UnixStream> = None;
        while let Some(queued) = queue_rx.recv().await {
            let admitted = queued.evidence();
            eprintln!(
                "[ADMITTED EVIDENCE] msg_id={} sender={} slot={} payload_len={} trust_status={:?} action_authority={}",
                admitted.message_id,
                admitted.sender_spiffe_id,
                admitted.sequence_dot,
                admitted.payload.len(),
                admitted.trust_status,
                admitted.grants_local_action_authority
            );

            if let Some(ref sock_path) = egress_socket {
                let forward_bytes = if !admitted.dsse_envelope.is_empty() {
                    &admitted.dsse_envelope
                } else {
                    &admitted.payload
                };
                use tokio::io::{AsyncReadExt, AsyncWriteExt};
                let len_prefix = (forward_bytes.len() as u32).to_be_bytes();
                let mut delivered = false;

                for attempt in 1..=2 {
                    if persistent_stream.is_none() {
                        match tokio::net::UnixStream::connect(sock_path).await {
                            Ok(stream) => {
                                persistent_stream = Some(stream);
                            }
                            Err(e) => {
                                if attempt == 2 {
                                    eprintln!("[MESH-EGRESS] Warning: Could not connect to Zone 2 egress socket at {}: {e}", sock_path);
                                }
                                tokio::time::sleep(tokio::time::Duration::from_millis(
                                    50 * attempt,
                                ))
                                .await;
                                continue;
                            }
                        }
                    }

                    if let Some(ref mut stream) = persistent_stream {
                        let write_ok = stream.write_all(&len_prefix).await.is_ok()
                            && stream.write_all(forward_bytes).await.is_ok();
                        if write_ok {
                            let mut ack = [0u8; 4];
                            let ack_res = tokio::time::timeout(
                                tokio::time::Duration::from_millis(1000),
                                stream.read_exact(&mut ack),
                            )
                            .await;
                            if ack_res.is_ok() && u32::from_be_bytes(ack) == 0 {
                                eprintln!(
                                    "[MESH-EGRESS] Forwarded and ACKed authenticated DSSE evidence {} ({} bytes) to Zone 2 at {}",
                                    admitted.message_id, forward_bytes.len(), sock_path
                                );
                                delivered = true;
                                break;
                            } else {
                                eprintln!(
                                    "[MESH-EGRESS] Warning: Missing or invalid ACK from Zone 2 egress socket at {} (attempt {})",
                                    sock_path, attempt
                                );
                            }
                        }
                    }
                    persistent_stream = None;
                }

                if !delivered {
                    eprintln!(
                        "[MESH-EGRESS] Immediate delivery failed for message {} to {}; spooling to durable outbox (R-05)",
                        admitted.message_id, sock_path
                    );
                    let mut ob = outbox_consumer.lock().await;
                    if let Err(e) = ob.enqueue(forward_bytes) {
                        eprintln!("[MESH-OUTBOX] Failed to enqueue to durable outbox: {e}");
                    } else {
                        eprintln!("[MESH-OUTBOX] Persisted message {} to outbox spool for background retry", admitted.message_id);
                    }
                }
            }
        }
    });

    // Background drain loop: periodically retries flushing spooled outbox records to Zone 2 UDS
    if let Some(sock_path) = egress_socket_for_drain {
        let drain_outbox = inbound_outbox.clone();
        tokio::spawn(async move {
            let mut backoff_ms = 500u64;
            loop {
                tokio::time::sleep(tokio::time::Duration::from_millis(backoff_ms)).await;
                let mut ob = drain_outbox.lock().await;
                match ob.drain_to_socket(&sock_path).await {
                    Ok(count) => {
                        if count > 0 {
                            eprintln!(
                                "[MESH-OUTBOX] Drained {} spooled evidence records to Zone 2 at {}",
                                count, sock_path
                            );
                            backoff_ms = 500;
                        }
                    }
                    Err(_) => {
                        backoff_ms = std::cmp::min(backoff_ms * 2, 5000);
                    }
                }
            }
        });
    }

    // Background spool compactor: periodically prunes expired records from durable outboxes
    let compact_inbound = inbound_outbox.clone();
    let compact_outbound = outbound_outbox.clone();
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(tokio::time::Duration::from_secs(10)).await;
            let now_ns = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos() as u64)
                .unwrap_or(0);

            if let Ok(mut in_ob) = compact_inbound.try_lock() {
                if let Ok(summary) = in_ob.compact(now_ns) {
                    if summary.expired_dropped_records > 0 {
                        eprintln!(
                            "[MESH-COMPACT] Inbound spool compacted: purged {} expired records, reclaimed {} bytes",
                            summary.expired_dropped_records, summary.reclaimed_bytes
                        );
                    }
                }
            }

            if let Ok(mut out_ob) = compact_outbound.try_lock() {
                if let Ok(summary) = out_ob.compact(now_ns) {
                    if summary.expired_dropped_records > 0 {
                        eprintln!(
                            "[MESH-COMPACT] Outbound spool compacted: purged {} expired records, reclaimed {} bytes",
                            summary.expired_dropped_records, summary.reclaimed_bytes
                        );
                    }
                }
            }
        }
    });

    // Handle OS signals (SIGINT / SIGTERM)
    tokio::spawn(async move {
        tokio::signal::ctrl_c().await.ok();
        eprintln!("\nReceived shutdown signal, terminating server gracefully...");
        shutdown_tx.send(true).ok();
    });

    server.run(shutdown_rx).await;
    Ok(())
}
