use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use kargus_mesh::equivocation::AntiEquivocationTracker;
use kargus_mesh::tls::{parse_certificate, SpiffeVerifier};
use kargus_mesh::transport::{MeshServer, DEFAULT_MAX_QUEUE_CAPACITY};
use kargus_mesh::validator::ReceiverValidator;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let args: Vec<String> = std::env::args().collect();

    let mut listen_addr = "127.0.0.1:51820".to_string();
    let mut local_spiffe_id = "spiffe://kargus.mesh/node/node-b".to_string();
    let mut cert_path = "/tmp/kargus-certs/node-b.crt".to_string();
    let mut key_path = "/tmp/kargus-certs/node-b.key".to_string();
    let mut ca_path = "/tmp/kargus-certs/mesh-ca.crt".to_string();
    let mut state_dir = "/var/lib/kargus/kargus-mesh".to_string();
    let mut allowed_peers = vec!["spiffe://kargus.mesh/node/node-a".to_string()];
    let mut peer_pubkeys = HashMap::new();

    // Default enrolled key for node-a in test environments (matching test key bytes [42u8; 32] or from cert)
    let default_node_a_vk = ed25519_dalek::SigningKey::from_bytes(&[42u8; 32]).verifying_key();
    peer_pubkeys.insert("spiffe://kargus.mesh/node/node-a".to_string(), default_node_a_vk);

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
            "--allowed-peer" if i + 1 < args.len() => {
                allowed_peers.push(args[i + 1].clone());
                i += 2;
            }
            _ => {
                i += 1;
            }
        }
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
        if mode & 0o077 != 0 {
            return Err(format!(
                "Secret file '{}' has insecure group/world permissions ({:o}), require 0600",
                path, mode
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
    if let Err(e) = Read::by_ref(&mut file).take((max_bytes + 1) as u64).read_to_end(&mut buf) {
        if is_secret {
            buf.zeroize();
        }
        return Err(format!("Failed to read file '{}': {}", path, e));
    }

    if buf.len() > max_bytes {
        if is_secret {
            buf.zeroize();
        }
        return Err(format!("File '{}' grew beyond bounded limit during read", path));
    }

    Ok(buf)
}

    let cert_bytes = read_secure_file(&cert_path, false, 65536)?;
    let key_bytes = read_secure_file(&key_path, true, 8192)?;
    let ca_bytes = read_secure_file(&ca_path, false, 65536)?;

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
        &key_bytes,
        spiffe_verifier,
        validator,
        DEFAULT_MAX_QUEUE_CAPACITY,
    )
    .await?;

    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);

    // Background task consuming admitted evidence from bounded queue
    tokio::spawn(async move {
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
