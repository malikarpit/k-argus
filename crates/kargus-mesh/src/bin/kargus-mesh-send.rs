use ed25519_dalek::{Signer, SigningKey};
use futures_util::{SinkExt, StreamExt};
use kargus_mesh::codec::MeshLengthPrefixedCodec;
use kargus_mesh::tls::{
    create_client_config, parse_certificate, parse_private_key, SpiffeVerifier,
};
use kargus_mesh::types::proto::{
    EvidenceObject, MeshAckMessage, MeshEvidenceMessage, MeshHeader, MeshStatus, SignatureEntry,
};
use kargus_mesh::validator::compute_dsse_pae;
use prost::Message;
use rustls::pki_types::ServerName;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_util::codec::Framed;

const MAX_MESSAGE_COUNT: usize = 65_536;
const MAX_EVIDENCE_PAYLOAD_BYTES: usize = 65_536;

fn message_id_for_dot(dot: u64) -> String {
    // Preserve existing small-counter IDs and all 64 bits without widening the UUID tail.
    format!(
        "550e{:04x}-e29b-41d4-a716-{:012x}",
        0x8400 ^ (dot >> 48),
        dot & 0xffff_ffff_ffff
    )
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let args: Vec<String> = std::env::args().collect();

    let mut target_addr = "127.0.0.1:51820".to_string();
    let mut sender_spiffe_id = "spiffe://kargus.mesh/node/node-a".to_string();
    let mut recipient_spiffe_id = "spiffe://kargus.mesh/node/node-b".to_string();
    let mut cert_path = "/tmp/kargus-certs/node-a.crt".to_string();
    let mut key_path = "/tmp/kargus-certs/node-a.key".to_string();
    let mut ca_path = "/tmp/kargus-certs/mesh-ca.crt".to_string();
    let mut evidence_paths: Vec<String> = Vec::new();
    let mut evidence_key_path: Option<String> = None;
    let mut custom_payload_type: Option<String> = None;
    let mut requested_count: Option<usize> = None;
    let mut start_dot: u64 = 1;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--count" if i + 1 < args.len() => {
                let count = args[i + 1]
                    .parse::<usize>()
                    .map_err(|_| "--count must be an integer between 1 and 65536")?;
                if !(1..=MAX_MESSAGE_COUNT).contains(&count) {
                    return Err("--count must be an integer between 1 and 65536".into());
                }
                if requested_count.replace(count).is_some() {
                    return Err("--count may be specified only once".into());
                }
                i += 2;
            }
            "--sequence-dot" | "--start-dot" if i + 1 < args.len() => {
                start_dot = args[i + 1].parse::<u64>().map_err(|_| {
                    "--sequence-dot must be an integer between 1 and 18446744073709551615"
                })?;
                if start_dot == 0 {
                    return Err("--sequence-dot must be nonzero".into());
                }
                i += 2;
            }
            "--target" if i + 1 < args.len() => {
                target_addr = args[i + 1].clone();
                i += 2;
            }
            "--spiffe-id" if i + 1 < args.len() => {
                sender_spiffe_id = args[i + 1].clone();
                i += 2;
            }
            "--recipient-id" if i + 1 < args.len() => {
                recipient_spiffe_id = args[i + 1].clone();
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
            "--evidence-file" | "--evidence-fixture" if i + 1 < args.len() => {
                if evidence_paths.len() >= MAX_MESSAGE_COUNT {
                    return Err("explicit input count exceeds 65536".into());
                }
                evidence_paths.push(args[i + 1].clone());
                i += 2;
            }
            "--evidence-key" if i + 1 < args.len() => {
                if evidence_key_path.replace(args[i + 1].clone()).is_some() {
                    return Err("--evidence-key may be specified only once".into());
                }
                i += 2;
            }
            "--payload-type" if i + 1 < args.len() => {
                custom_payload_type = Some(args[i + 1].clone());
                i += 2;
            }
            "--help" | "-h" => {
                eprintln!("Usage: kargus-mesh-send --evidence-file <PATH> [--evidence-file <PATH> ...] --evidence-key <0600-RAW-32-BYTE-ED25519-KEY> [--payload-type TYPE] [--target ADDR] [--spiffe-id ID] [--recipient-id ID] [--cert FILE] [--key FILE] [--ca FILE] [--count 1..65536] [--sequence-dot DOT]");
                return Ok(());
            }
            _ => {
                return Err(format!("Unknown or incomplete argument: {}", args[i]).into());
            }
        }
    }

    if evidence_paths.is_empty() {
        return Err("--evidence-file is required; fixture substitution is disabled".into());
    }
    let message_count = requested_count.unwrap_or(evidence_paths.len());
    if message_count != evidence_paths.len() {
        return Err("--count must match the explicit input count; repeat --evidence-file for distinct observations".into());
    }
    start_dot
        .checked_add((message_count - 1) as u64)
        .ok_or("sequence dot overflow")?;
    let evidence_key_path = evidence_key_path
        .ok_or("--evidence-key is required; built-in signing keys are disabled")?;

    eprintln!("=================================================================");
    eprintln!(" K-ARGUS Phase ENG-06: Peer Evidence Sender (kargus-mesh-send)");
    eprintln!("=================================================================");
    eprintln!("  Target Addr:     {}", target_addr);
    eprintln!("  Sender SPIFFE:   {}", sender_spiffe_id);
    eprintln!("  Recipient SPIFFE:{}", recipient_spiffe_id);
    eprintln!("  Cert File:       {}", cert_path);
    eprintln!("  CA File:         {}", ca_path);
    eprintln!("  Explicit Inputs: {}", evidence_paths.len());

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
                "Secret file '{}' must be owned by this process and have exact mode 0600 (owner {}, observed owner {}, mode {:o})",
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
    let mut payloads = Vec::with_capacity(message_count);
    let mut total_bytes = 0usize;
    for path in &evidence_paths {
        let payload = read_secure_file(path, false, MAX_EVIDENCE_PAYLOAD_BYTES)?;
        total_bytes = total_bytes
            .checked_add(payload.len())
            .ok_or("batch size overflow")?;
        if total_bytes > kargus_mesh::transport::DEFAULT_MAX_QUEUE_BYTES {
            return Err("explicit evidence batch exceeds 16 MiB aggregate payload limit".into());
        }
        payloads.push(payload);
    }
    let mut key_bytes = read_secure_file(&key_path, true, 8192)?;

    let key_der_result = parse_private_key(&key_bytes);
    key_bytes.zeroize();
    let key_der = key_der_result?;

    let mut evidence_key_bytes = read_secure_file(&evidence_key_path, true, 32)?;

    if evidence_key_bytes.len() != 32 {
        evidence_key_bytes.zeroize();
        return Err("Evidence signing key must be exactly 32 raw Ed25519 bytes".into());
    }

    let mut evidence_seed = [0u8; 32];
    evidence_seed.copy_from_slice(&evidence_key_bytes);
    evidence_key_bytes.zeroize();
    let signing_key = SigningKey::from_bytes(&evidence_seed);
    evidence_seed.zeroize();

    let cert_der = parse_certificate(&cert_bytes)?;
    let ca_der = parse_certificate(&ca_bytes)?;

    let spiffe_verifier = Arc::new(SpiffeVerifier::new(
        "kargus.mesh",
        vec![recipient_spiffe_id.clone()],
        ca_der.as_ref().to_vec(),
    ));

    let client_config = create_client_config(cert_der, key_der, spiffe_verifier)?;
    let connector = TlsConnector::from(Arc::new(client_config));

    let addr: SocketAddr = target_addr.parse()?;
    eprintln!("[INFO] Connecting to peer {} over TCP...", addr);
    let tcp_stream = TcpStream::connect(addr).await?;

    let server_name =
        ServerName::try_from("kargus.mesh".to_string()).map_err(|_| "Invalid server name")?;

    eprintln!("[INFO] Performing mutual TLS 1.3 handshake with peer...");
    let tls_stream = connector.connect(server_name, tcp_stream).await?;
    eprintln!("[INFO] mTLS 1.3 handshake established successfully!");

    let mut framed = Framed::new(tls_stream, MeshLengthPrefixedCodec);

    // Compute canonical 32-hex BLAKE3 key ID from Ed25519 public key bytes (matching Assessor & Obs)
    let verifying_key = signing_key.verifying_key();
    let pk_bytes = verifying_key.to_bytes();
    let digest = blake3::hash(&pk_bytes);
    let mut hex_key_id = String::with_capacity(32);
    for b in &digest.as_bytes()[..16] {
        use std::fmt::Write;
        let _ = write!(&mut hex_key_id, "{:02x}", b);
    }

    let mut latencies = Vec::with_capacity(message_count);

    for (index, payload_bytes) in payloads.iter().enumerate() {
        let m_idx = index + 1;
        // Build signed evidence message
        let payload_type = if let Some(ref pt) = custom_payload_type {
            pt.as_str()
        } else if payload_bytes.starts_with(b"{") {
            "application/vnd.kargus.observation.v1+json"
        } else {
            "application/vnd.kargus.observation.v1+proto"
        };
        let pae = compute_dsse_pae(payload_type, payload_bytes);
        let sig = signing_key.sign(&pae);

        let evidence = EvidenceObject {
            payload_type: payload_type.to_string(),
            payload: payload_bytes.clone(),
            signatures: vec![SignatureEntry {
                key_id: hex_key_id.clone(),
                sig: sig.to_vec(),
            }],
        };

        let payload_digest = blake3::hash(payload_bytes).as_bytes().to_vec();

        let now_ns = kargus_common::try_monotonic_now_ns()?;
        let current_dot = start_dot
            .checked_add((m_idx - 1) as u64)
            .ok_or("sequence dot overflow")?;

        let msg_id = message_id_for_dot(current_dot);
        let message = MeshEvidenceMessage {
            header: Some(MeshHeader {
                message_id: msg_id.clone(),
                sender_spiffe_id: sender_spiffe_id.clone(),
                recipient_spiffe_id: recipient_spiffe_id.clone(),
                sequence_dot: current_dot,
                sender_incarnation: 1,
                send_timestamp_ns: now_ns,
            }),
            evidence: Some(evidence.clone()),
            payload_digest: payload_digest.clone(),
            trace_id: format!("trace-mesh-send-{:04}", current_dot),
        };

        let mut frame_bytes = Vec::new();
        message.encode(&mut frame_bytes)?;

        let t_start = Instant::now();
        framed.send(frame_bytes).await?;

        let ack_bytes = framed
            .next()
            .await
            .ok_or("Connection closed before acknowledgment")??;
        let l_dist = t_start.elapsed();
        latencies.push(l_dist);

        let ack = MeshAckMessage::decode(ack_bytes.as_slice())?;
        if ack.ack_message_id != msg_id || ack.sequence_dot != current_dot {
            return Err(format!("ACK binding mismatch for message #{}", m_idx).into());
        }
        if ack.status != MeshStatus::Accepted as i32 {
            return Err(format!("Peer rejected message #{}: {}", m_idx, ack.error_detail).into());
        }
    }

    let min_lat = latencies.iter().min().copied().unwrap_or_default();
    let max_lat = latencies.iter().max().copied().unwrap_or_default();
    let avg_micros =
        latencies.iter().map(|d| d.as_micros() as f64).sum::<f64>() / (latencies.len() as f64);

    eprintln!("-----------------------------------------------------------------");
    eprintln!(
        " PEER EXCHANGE SUMMARY: {} messages exchanged",
        message_count
    );
    eprintln!(
        "  Min Latency: {:?} ({:.2} µs)",
        min_lat,
        min_lat.as_micros()
    );
    eprintln!(
        "  Max Latency: {:?} ({:.2} µs)",
        max_lat,
        max_lat.as_micros()
    );
    eprintln!(
        "  Avg Latency: {:.2} µs ({:.3} ms)",
        avg_micros,
        avg_micros / 1000.0
    );
    eprintln!("-----------------------------------------------------------------");

    if avg_micros > 2000.0 {
        eprintln!(
            "[WARN] Average distribution latency budget exceeded: {:.2} µs > 2000 µs",
            avg_micros
        );
    } else {
        eprintln!(
            "[PASS] Single-hop distribution latency budget L_dist <= 2ms satisfied! ({:.2} µs)",
            avg_micros
        );
    }

    println!("Transport accepted {} explicitly supplied signed evidence message(s); assessment and enforcement were not exercised.", message_count);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::message_id_for_dot;

    #[test]
    fn full_width_dots_keep_valid_distinct_uuid_fields() {
        let dots = [1, (1u64 << 48) - 1, 1u64 << 48, u64::MAX];
        let ids: Vec<_> = dots.iter().map(|dot| message_id_for_dot(*dot)).collect();
        assert_eq!(ids[0], "550e8400-e29b-41d4-a716-000000000001");
        for (dot, id) in dots.iter().zip(&ids) {
            let fields: Vec<_> = id.split('-').collect();
            assert_eq!(id.len(), 36);
            assert_eq!(
                fields.iter().map(|s| s.len()).collect::<Vec<_>>(),
                [8, 4, 4, 4, 12]
            );
            assert!(fields
                .iter()
                .all(|s| s.bytes().all(|b| b.is_ascii_hexdigit())));
            assert_eq!(fields[2], "41d4");
            assert_eq!(fields[3], "a716");
            let restored = ((u64::from_str_radix(&fields[0][4..], 16).unwrap() ^ 0x8400) << 48)
                | u64::from_str_radix(fields[4], 16).unwrap();
            assert_eq!(restored, *dot);
        }
        assert_eq!(
            ids.iter().collect::<std::collections::HashSet<_>>().len(),
            dots.len()
        );
    }
}
