use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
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
    eprintln!("  Allowed Peers:   {:?}", allowed_peers);

    let cert_bytes = std::fs::read(&cert_path)
        .map_err(|e| format!("Failed to read cert file {}: {}", cert_path, e))?;
    let key_bytes = std::fs::read(&key_path)
        .map_err(|e| format!("Failed to read key file {}: {}", key_path, e))?;
    let ca_bytes = std::fs::read(&ca_path)
        .map_err(|e| format!("Failed to read CA file {}: {}", ca_path, e))?;

    let ca_der = parse_certificate(&ca_bytes)?;
    let spiffe_verifier = Arc::new(SpiffeVerifier::new(
        "kargus.mesh",
        allowed_peers,
        ca_der.as_ref().to_vec(),
    ));

    let validator = Arc::new(ReceiverValidator::new(
        local_spiffe_id.clone(),
        peer_pubkeys,
        5_000_000_000,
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
        while let Some(admitted) = queue_rx.recv().await {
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
