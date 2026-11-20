use ed25519_dalek::VerifyingKey;
use kargus_mesh::display_receipts::{DisplayReceipts, ReceiptStage};
use kargus_mesh::equivocation::AntiEquivocationTracker;
use kargus_mesh::tls::{
    create_client_config, parse_certificate, parse_private_key, SpiffeVerifier,
};
use kargus_mesh::transport::{MeshServer, DEFAULT_MAX_QUEUE_CAPACITY};
use kargus_mesh::validator::ReceiverValidator;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;

static TRACE_DEMO_RECEIPTS: AtomicBool = AtomicBool::new(false);
static DEMO_RECEIPTS_CAPTURED: AtomicUsize = AtomicUsize::new(0);

// Public custody receipts only, after the caller authenticates and binds them.
// The process-wide ceiling includes both ingress and outbound worker traces.
fn trace_demo_receipt(direction: &str, identity: &[u8; 32], raw: &[u8]) {
    if !TRACE_DEMO_RECEIPTS.load(Ordering::Relaxed)
        || !matches!(direction, "assessor_rx" | "peer_rx")
        || raw.is_empty()
        || raw.len() > 128
        || DEMO_RECEIPTS_CAPTURED
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |count| {
                (count < 256).then_some(count + 1)
            })
            .is_err()
    {
        return;
    }
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut id = [0; 64];
    let mut bytes = [0; 256];
    for (index, byte) in identity.iter().enumerate() {
        id[2 * index] = HEX[(byte >> 4) as usize];
        id[2 * index + 1] = HEX[(byte & 15) as usize];
    }
    for (index, byte) in raw.iter().enumerate() {
        bytes[2 * index] = HEX[(byte >> 4) as usize];
        bytes[2 * index + 1] = HEX[(byte & 15) as usize];
    }
    eprintln!(
        "component=kargus-mesh event=DEMO_RECEIPT direction={} identity={} raw_hex={}",
        direction,
        std::str::from_utf8(&id).expect("hex is ASCII"),
        std::str::from_utf8(&bytes[..raw.len() * 2]).expect("hex is ASCII"),
    );
}

fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    #[cfg(target_os = "linux")]
    {
        // Sparse journal indexes and allocator arenas can charge a full 2 MiB
        // page on a small write. Set the process policy before Tokio starts
        // so those charges cannot starve cold-code faults under MemoryHigh.
        if unsafe { libc::prctl(libc::PR_SET_THP_DISABLE, 1_u64, 0_u64, 0_u64, 0_u64) } != 0 {
            eprintln!(
                "component=kargus-mesh event=THP_POLICY_UNAVAILABLE error={}",
                std::io::Error::last_os_error()
            );
        }
    }
    run()
}

#[tokio::main]
async fn run() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let args: Vec<String> = std::env::args().collect();

    let mut listen_addr = "127.0.0.1:51820".to_string();
    let mut local_spiffe_id = "spiffe://kargus.mesh/node/node-b".to_string();
    let mut cert_path = "/tmp/kargus-certs/node-b.crt".to_string();
    let mut key_path = "/tmp/kargus-certs/node-b.key".to_string();
    let mut ca_path = "/tmp/kargus-certs/mesh-ca.crt".to_string();
    let mut state_dir = std::env::var("STATE_DIRECTORY")
        .or_else(|_| std::env::var("KARGUS_MESH_STATE_DIR"))
        .unwrap_or_else(|_| "/var/lib/kargus-mesh".to_string());
    let mut allowed_peers: Vec<String> = Vec::new();
    let mut peer_key_paths: Vec<(String, String)> = Vec::new();
    let mut peer_pubkeys = HashMap::new();
    let mut outbound_endpoints: Vec<(String, SocketAddr)> = Vec::new();
    let mut relay_peers: Vec<(String, SocketAddr)> = Vec::new();
    let mut observer_identity: Option<String> = None;
    let mut observer_key_path: Option<String> = None;
    let mut egress_socket: Option<String> = std::env::var("KARGUS_ASSESS_SOCKET").ok();
    let mut assessor_uid: Option<u32> = None;
    let mut ingress_socket: Option<String> = std::env::var("KARGUS_MESH_INGRESS_SOCKET").ok();
    let mut allowed_observer_uid: Option<u32> = std::env::var("KARGUS_OBSERVER_UID")
        .ok()
        .and_then(|s| s.parse().ok());
    let mut max_relay_hops: u32 = kargus_mesh::DEFAULT_MAX_RELAY_HOPS;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--trace-demo-receipts" => {
                TRACE_DEMO_RECEIPTS.store(true, Ordering::Relaxed);
                i += 1;
            }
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
            "--assessor-uid" if i + 1 < args.len() => {
                assessor_uid = Some(
                    args[i + 1]
                        .parse()
                        .map_err(|e| format!("Invalid --assessor-uid: {e}"))?,
                );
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
            "--outbound-peer" if i + 1 < args.len() => {
                let (identity, address) = args[i + 1]
                    .split_once('=')
                    .ok_or("--outbound-peer requires SPIFFE_ID=IP:PORT")?;
                if identity.is_empty()
                    || outbound_endpoints.len() >= kargus_mesh::equivocation::MAX_TRACKED_PEERS
                    || outbound_endpoints.iter().any(|(id, _)| id == identity)
                {
                    return Err("invalid, duplicate or excessive --outbound-peer".into());
                }
                outbound_endpoints.push((
                    identity.into(),
                    address
                        .parse()
                        .map_err(|_| "--outbound-peer requires a numeric IP:PORT")?,
                ));
                i += 2;
            }
            "--relay-peer" if i + 1 < args.len() => {
                let (identity, address) = args[i + 1]
                    .split_once('=')
                    .ok_or("--relay-peer requires SPIFFE_ID=IP:PORT")?;
                if identity.is_empty()
                    || relay_peers.len() >= kargus_mesh::equivocation::MAX_TRACKED_PEERS
                    || relay_peers.iter().any(|(id, _)| id == identity)
                {
                    return Err("invalid, duplicate or excessive --relay-peer".into());
                }
                relay_peers.push((
                    identity.into(),
                    address
                        .parse()
                        .map_err(|_| "--relay-peer requires a numeric IP:PORT")?,
                ));
                i += 2;
            }
            "--max-relay-hops" if i + 1 < args.len() => {
                max_relay_hops = args[i + 1]
                    .parse::<u32>()
                    .map_err(|e| format!("Invalid --max-relay-hops: {e}"))?;
                i += 2;
            }
            "--observer-identity" if i + 1 < args.len() => {
                if observer_identity.replace(args[i + 1].clone()).is_some() {
                    return Err("duplicate --observer-identity".into());
                }
                i += 2;
            }
            "--observer-key" if i + 1 < args.len() => {
                if observer_key_path.replace(args[i + 1].clone()).is_some() {
                    return Err("duplicate --observer-key".into());
                }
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
                eprintln!("--trace-demo-receipts captures up to 256 validated public custody receipts on stderr");
                eprintln!("Usage: kargus-mesh --allowed-peer <SPIFFE_ID> --peer-key <SPIFFE_ID>=<32-byte-raw-Ed25519-public-key-file> [--listen ADDR] [--spiffe-id ID] [--cert FILE] [--key FILE] [--ca FILE] [--state-dir DIR] [--egress-socket PATH] [--assessor-uid UID] [--ingress-socket PATH --allowed-observer-uid UID --observer-identity SPIFFE_ID --observer-key RAW_PUBLIC_KEY --outbound-peer SPIFFE_ID=IP:PORT ...] [--relay-peer SPIFFE_ID=IP:PORT] [--max-relay-hops N]");
                return Ok(());
            }
            _ => {
                return Err(format!("Unknown or incomplete argument: {}", args[i]).into());
            }
        }
    }

    if egress_socket.is_some() && assessor_uid.is_none() {
        return Err("--assessor-uid is required with --egress-socket".into());
    }
    // No destination UID is used when downstream delivery is disabled.
    let assessor_uid = assessor_uid.unwrap_or(0);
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

    let outbound_owner = if ingress_socket.is_some() {
        let uid = allowed_observer_uid.ok_or(
            "durable ingress requires --allowed-observer-uid or a valid KARGUS_OBSERVER_UID",
        )?;
        let identity =
            observer_identity.ok_or("durable ingress requires explicit --observer-identity")?;
        let path = observer_key_path
            .ok_or("durable ingress requires explicit --observer-key raw public key")?;
        if outbound_endpoints.is_empty() {
            return Err("durable ingress requires at least one explicit --outbound-peer".into());
        }
        let key = read_secure_file(&path, false, 32)?;
        let key = VerifyingKey::from_bytes(
            &key.as_slice()
                .try_into()
                .map_err(|_| "observer key must be32 raw public bytes")?,
        )
        .map_err(|_| "invalid observer public key")?;
        let mut peers = Vec::with_capacity(outbound_endpoints.len());
        for (identity, address) in outbound_endpoints {
            if !allowed_peers.contains(&identity) {
                return Err("outbound destination must also be explicitly allowed for mTLS".into());
            }
            let public_key = *peer_pubkeys
                .get(&identity)
                .ok_or("outbound destination missing enrolled public key")?;
            peers.push(kargus_mesh::outbound_work::OutboundPeer {
                identity,
                address,
                public_key,
            });
        }
        let root = std::path::PathBuf::from(&state_dir).join("outbound-work");
        {
            use std::os::unix::fs::DirBuilderExt;
            match std::fs::DirBuilder::new().mode(0o700).create(&root) {
                Ok(()) => std::fs::File::open(&state_dir)?.sync_all()?,
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(error) => return Err(error.into()),
            }
        }
        Some(Arc::new(
            kargus_mesh::outbound_work::OutboundWorkOwner::open_for_delivery(
                &root,
                &local_spiffe_id,
                kargus_mesh::outbound_work::LocalObserverIdentity {
                    identity,
                    uid,
                    public_key: key,
                },
                peers,
                kargus_mesh::clock_sample::current_boot_identity()?,
                kargus_mesh::DEFAULT_MAX_OUTBOX_BYTES,
            )?,
        ))
    } else {
        let retained = std::path::PathBuf::from(&state_dir).join("outbound-work");
        match std::fs::symlink_metadata(&retained) {
            Ok(_)=>return Err("retained outbound state requires its explicit ingress/observer/destination configuration or audited migration".into()),
            Err(error) if error.kind()==std::io::ErrorKind::NotFound=>{},
            Err(error)=>return Err(error.into()),
        }
        if !outbound_endpoints.is_empty()
            || observer_identity.is_some()
            || observer_key_path.is_some()
        {
            return Err("outbound configuration requires --ingress-socket".into());
        }
        None
    };

    let ca_der = parse_certificate(&ca_bytes)?;
    let client_cert_der = parse_certificate(&cert_bytes)?;
    let client_key_der = key_der.clone_key();
    let client_ca_der = ca_der.as_ref().to_vec();
    let spiffe_verifier = Arc::new(SpiffeVerifier::new(
        "kargus.mesh",
        allowed_peers,
        ca_der.as_ref().to_vec(),
    ));

    let replay_tracker = AntiEquivocationTracker::open_persistent(&state_dir)?;
    eprintln!("  Durable Replay:  ready (64 peer identities maximum)");
    let validator = Arc::new(
        ReceiverValidator::new_with_tracker(
            local_spiffe_id.clone(),
            peer_pubkeys,
            5_000_000_000,
            replay_tracker,
        )
        .with_max_relay_hops(max_relay_hops),
    );

    // Recover authoritative ownership before exposing a listener. Existing spool
    // records retain their legacy reader; newly accepted peer work uses this WAL.
    let work_root = std::path::PathBuf::from(&state_dir).join("inbound-work");
    {
        use std::os::unix::fs::DirBuilderExt;
        match std::fs::DirBuilder::new().mode(0o700).create(&work_root) {
            Ok(()) => std::fs::File::open(&state_dir)?.sync_all()?,
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error.into()),
        }
    }
    let inbound_owner = Arc::new(kargus_mesh::inbound_work::InboundWorkOwner::open(
        &work_root,
        &validator,
        egress_socket.as_deref(),
        assessor_uid,
        kargus_mesh::inbound_work::current_boot_identity()?,
    )?);
    let work_counts = inbound_owner.counts()?;
    eprintln!(
        "  Durable Inbound Work: {} pending, {} runnable, {} held without a current-boot proof, {} held for assessor contract migration, {} held for legacy replay recovery; {} legacy peers",
        work_counts.retained_pending,
        work_counts.runnable,
        work_counts.held_without_current_boot_proof,
        work_counts.held_for_assessor_contract,
        work_counts.held_for_legacy_replay,
        validator.held_legacy_replay_peer_count()
    );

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

    let relay_spool_path = std::path::PathBuf::from(&state_dir).join("relay.spool");
    let relay_spool = std::sync::Arc::new(tokio::sync::Mutex::new(
        kargus_mesh::OutboundPeerOutbox::open(
            &relay_spool_path,
            kargus_mesh::DEFAULT_MAX_OUTBOX_BYTES,
        )?,
    ));
    eprintln!(
        "  Relay Peer Outbox:        ready ({})",
        relay_spool_path.display()
    );

    let addr: SocketAddr = listen_addr.parse()?;
    let (server, mut queue_rx) = MeshServer::bind(
        addr,
        &cert_bytes,
        key_der.secret_der(),
        spiffe_verifier,
        validator.clone(),
        DEFAULT_MAX_QUEUE_CAPACITY,
    )
    .await?;
    let display_receipts = DisplayReceipts::start_from_environment().unwrap_or_else(|error| {
        eprintln!("component=kargus-mesh event=DISPLAY_RECEIPTS_UNAVAILABLE error={error}");
        None
    });
    let server = server
        .with_inbound_owner(inbound_owner.clone())
        .with_display_receipts(display_receipts.clone());

    let work_notifier = Arc::new(tokio::sync::Notify::new());

    let _local_ingress = if let Some(ref sock_path) = ingress_socket {
        let owner = outbound_owner
            .as_ref()
            .expect("durable outbound owner initialized before listener")
            .clone();
        let (ingress, mut ingress_rx) = kargus_mesh::LocalObserverIngress::bind_durable(
            sock_path,
            allowed_observer_uid.expect("UID required before listener"),
            kargus_mesh::DEFAULT_MAX_INGRESS_QUEUE_CAPACITY,
            owner.clone(),
        )
        .await?;
        eprintln!(
            "  Local Ingress: durable custody ready ({sock_path}); {} pending outbound work items",
            owner.pending_count()?
        );
        let notify = work_notifier.clone();
        tokio::spawn(async move {
            while let Some(work_id) = ingress_rx.recv().await {
                // Notification only; exact frames/recipients remain in the
                // authoritative owner before local ACK. T11 owns transmission.
                eprintln!(
                    "[MESH-INGRESS] durable outbound work notification id={}",
                    blake3::Hash::from_bytes(work_id).to_hex()
                );
                notify.notify_waiters();
            }
        });
        Some(ingress)
    } else {
        None
    };

    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);

    // Spawn dedicated outbound delivery worker per enrolled peer
    if let Some(ref owner) = outbound_owner {
        if let Ok(unresolved) = owner.lowest_unresolved_dots_per_peer() {
            for (peer_id, min_dot) in unresolved {
                eprintln!(
                    "  Outbound Recovery: peer {} lowest unresolved dot={}",
                    peer_id, min_dot
                );
            }
        }

        for peer in owner.peers() {
            let verifier = Arc::new(SpiffeVerifier::new(
                "kargus.mesh",
                vec![peer.identity.clone()],
                client_ca_der.clone(),
            ));
            let client_config = create_client_config(
                client_cert_der.clone(),
                client_key_der.clone_key(),
                verifier,
            )?;
            let connector = tokio_rustls::TlsConnector::from(Arc::new(client_config));

            let peer_clone = peer.clone();
            let owner_clone = owner.clone();
            let notifier_clone = work_notifier.clone();
            let shutdown_clone = shutdown_rx.clone();
            let receipts = display_receipts.clone();

            tokio::spawn(async move {
                run_outbound_peer_worker(
                    peer_clone,
                    owner_clone,
                    connector,
                    notifier_clone,
                    shutdown_clone,
                    receipts,
                )
                .await;
            });
        }
    }

    let dot_allocator = if let Some(ref owner) = outbound_owner {
        PeerDotAllocator::OutboundOwner(owner.clone())
    } else {
        PeerDotAllocator::Shared(Arc::new(tokio::sync::Mutex::new(HashMap::new())))
    };

    let mut relay_channels: Vec<(
        String,
        tokio::sync::mpsc::Sender<(kargus_mesh::types::AdmittedEvidence, u32)>,
    )> = Vec::new();

    for (peer_identity, peer_addr) in relay_peers {
        let verifier = Arc::new(SpiffeVerifier::new(
            "kargus.mesh",
            vec![peer_identity.clone()],
            client_ca_der.clone(),
        ));
        let client_config = create_client_config(
            client_cert_der.clone(),
            client_key_der.clone_key(),
            verifier,
        )?;
        let connector = tokio_rustls::TlsConnector::from(Arc::new(client_config));

        let (relay_tx, relay_rx) = tokio::sync::mpsc::channel(128);
        relay_channels.push((peer_identity.clone(), relay_tx));

        let local_spiffe_clone = local_spiffe_id.clone();
        let shutdown_clone = shutdown_rx.clone();
        let dot_allocator_clone = dot_allocator.clone();
        let relay_owner = inbound_owner.clone();
        let relay_validator = validator.clone();

        tokio::spawn(async move {
            run_relay_peer_worker(
                peer_identity,
                peer_addr,
                local_spiffe_clone,
                connector,
                relay_rx,
                shutdown_clone,
                RelayDeliveryContext {
                    dot_allocator: dot_allocator_clone,
                    origin_owner: relay_owner,
                    origin_validator: relay_validator,
                },
            )
            .await;
        });
    }

    let relay_channels = Arc::new(relay_channels);
    let relay_channels_for_queue = relay_channels.clone();
    let local_spiffe_id_for_queue = local_spiffe_id.clone();
    let relay_spool_for_queue = relay_spool.clone();

    // Background task consuming admitted evidence from bounded queue
    // This queue is a notification only: the journal owns the work before ACK.
    let egress_socket_for_drain = egress_socket.clone();
    tokio::spawn(async move {
        while let Some(queued) = queue_rx.recv().await {
            let admitted = queued.evidence();
            eprintln!(
                "[ADMITTED EVIDENCE] msg_id={} sender={} slot={} payload_len={} trust_status={:?} action_authority={}",
                admitted.message_id, admitted.sender_spiffe_id, admitted.sequence_dot,
                admitted.payload.len(), admitted.trust_status, admitted.grants_local_action_authority
            );

            // Forward to eligible relay peer channels:
            // Route loop, self-relay, and hop-budget prevention:
            // 1. Do NOT relay back to immediate transport sender (admitted.transport_sender_spiffe_id)
            // 2. Do NOT relay back to original observer (admitted.original_observer_id)
            // 3. Do NOT relay to self (local_spiffe_id)
            // 4. Do NOT exceed configured --max-relay-hops budget
            let incoming_hops = queued.relay_hops();
            if incoming_hops >= max_relay_hops {
                if !relay_channels_for_queue.is_empty() {
                    eprintln!(
                        "[RELAY-DISPATCH] Relay hop budget exhausted for msg_id={} (hops={}, max_relay_hops={}); stopping relay",
                        admitted.message_id, incoming_hops, max_relay_hops
                    );
                }
                continue;
            }
            let next_hop = incoming_hops.saturating_add(1);
            for (peer_id, tx) in relay_channels_for_queue.iter() {
                if peer_id != &admitted.transport_sender_spiffe_id
                    && peer_id != &admitted.original_observer_id
                    && peer_id != &local_spiffe_id_for_queue
                {
                    match tokio::time::timeout(
                        std::time::Duration::from_millis(50),
                        tx.send((admitted.clone(), next_hop)),
                    )
                    .await
                    {
                        Ok(Ok(())) => {}
                        Ok(Err(_)) => {
                            eprintln!(
                                "[RELAY-DISPATCH] ERROR: Relay worker channel closed for peer {}",
                                peer_id
                            );
                        }
                        Err(_) => {
                            eprintln!(
                                "[RELAY-DISPATCH] WARNING: Relay queue saturated for peer {}; frame spooled to disk under backpressure",
                                peer_id
                            );
                            if let Ok(mut spool) = relay_spool_for_queue.try_lock() {
                                let _ = spool.enqueue(&admitted.dsse_envelope);
                            }
                        }
                    }
                }
            }
        }
    });

    // The independently recovered journal is the delivery source, so queue loss,
    // assessor outage and process death cannot discard accepted evidence.
    if let Some(sock_path) = egress_socket {
        let owner = inbound_owner.clone();
        let validator = validator.clone();
        tokio::spawn(async move {
            loop {
                let read_owner = owner.clone();
                let read_validator = validator.clone();
                let work = match tokio::task::spawn_blocking(move || {
                    read_owner.next_delivery(&read_validator)
                })
                .await
                {
                    Ok(Ok(Some(work))) => work,
                    Ok(Ok(None)) => {
                        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                        continue;
                    }
                    result => {
                        eprintln!("[MESH-WORK] Pending work retained; read/revalidation failed: {result:?}");
                        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
                        continue;
                    }
                };
                let io_start = tokio::time::Instant::now();
                let now = match if work.origin_delivery_deadline_boottime_ns.is_some() {
                    kargus_common::try_boottime_now_ns()
                } else {
                    kargus_common::try_monotonic_now_ns()
                } {
                    Ok(now) => now,
                    Err(error) => {
                        eprintln!("[MESH-WORK] Clock unavailable; work retained: {error}");
                        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
                        continue;
                    }
                };
                // Transport retention uses the receiver's persisted arrival, never
                // an unrelated sender clock. Delivery is remote-only historical
                // custody; live origin freshness remains a separate proof.
                let delivery_deadline = work
                    .origin_delivery_deadline_boottime_ns
                    .or(work.receiver_delivery_deadline_ns);
                let io_budget = std::time::Duration::from_nanos(
                    delivery_deadline
                        .map_or(1_000_000_000, |deadline| deadline.saturating_sub(now)),
                )
                .min(std::time::Duration::from_secs(1));
                let disposition = if delivery_deadline.is_some_and(|deadline| now >= deadline) {
                    Some(kargus_mesh::admission_work::Disposition::Expired)
                } else {
                    use std::os::fd::AsRawFd;
                    use tokio::io::{AsyncReadExt, AsyncWriteExt};
                    let delivered = tokio::time::timeout_at(io_start + io_budget, async {
                        let mut stream = tokio::net::UnixStream::connect(&sock_path).await?;
                        kargus_common::verify_socket_peer_credentials(
                            stream.as_raw_fd(),
                            assessor_uid,
                        )?;
                        // Resample real quality after connect, before release
                        // of any selected live bytes. No arrival-based lifetime.
                        let selected_deadline = retained_origin_io_deadline(
                            owner.clone(),
                            validator.clone(),
                            work.envelope.clone(),
                            std::time::Duration::from_secs(1),
                        )
                        .await?
                        .unwrap_or(io_start + io_budget);
                        tokio::time::timeout_at(selected_deadline, async {
                            stream
                                .write_all(&(work.assessor_request.len() as u32).to_be_bytes())
                                .await?;
                            stream.write_all(&work.assessor_request).await?;
                            let mut ack = [0; kargus_mesh::assessor_ingress::RECEIPT_BYTES];
                            stream.read_exact(&mut ack).await?;
                            let receipt = kargus_mesh::assessor_ingress::MeshReceipt::decode(&ack)
                                .map_err(std::io::Error::other)?;
                            let request = kargus_mesh::assessor_ingress::MeshIngress::decode(
                                &work.assessor_request,
                            )
                            .map_err(std::io::Error::other)?;
                            if !receipt.confirms_custody(
                                &request,
                                blake3::hash(&work.assessor_request).as_bytes(),
                            ) {
                                return Err(std::io::Error::other(
                                    "assessor did not confirm exact retained custody",
                                ));
                            }
                            trace_demo_receipt("assessor_rx", &work.identity, &ack);
                            if let Some(receipts) = &display_receipts {
                                receipts.observe(
                                    ReceiptStage::AssessorReceipt,
                                    request.original_mesh_frame,
                                );
                            }
                            Ok::<_, std::io::Error>(())
                        })
                        .await
                        .map_err(|_| {
                            std::io::Error::new(
                                std::io::ErrorKind::TimedOut,
                                "original evidence deadline elapsed during assessor I/O",
                            )
                        })??;
                        retained_origin_io_deadline(
                            owner.clone(),
                            validator.clone(),
                            work.envelope.clone(),
                            std::time::Duration::from_secs(1),
                        )
                        .await?;
                        Ok::<_, std::io::Error>(())
                    })
                    .await;
                    matches!(delivered, Ok(Ok(())))
                        .then_some(kargus_mesh::admission_work::Disposition::DownstreamOwned)
                };
                if let Some(disposition) = disposition {
                    let complete_owner = owner.clone();
                    match tokio::task::spawn_blocking(move || {
                        complete_owner.retire(work.identity, disposition)
                    })
                    .await
                    {
                        Ok(Ok(())) => continue,
                        result => eprintln!(
                            "[MESH-WORK] Completion uncertain; original work retained: {result:?}"
                        ),
                    }
                }
                tokio::time::sleep(std::time::Duration::from_millis(500)).await;
            }
        });
    }

    // Background drain loop: periodically retries flushing spooled outbox records to Zone 2 UDS
    if let Some(sock_path) = egress_socket_for_drain {
        let drain_outbox = inbound_outbox.clone();
        tokio::spawn(async move {
            let mut backoff_ms = 500u64;
            loop {
                tokio::time::sleep(tokio::time::Duration::from_millis(backoff_ms)).await;
                let mut ob = drain_outbox.lock().await;
                let now_mono = kargus_common::try_monotonic_now_ns().unwrap_or(0);
                match ob.drain_to_socket_with_time(&sock_path, now_mono).await {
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
    let compact_relay = relay_spool.clone();
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(tokio::time::Duration::from_secs(10)).await;
            let now_ns = kargus_common::try_monotonic_now_ns().unwrap_or(0);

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

            if let Ok(mut rel_ob) = compact_relay.try_lock() {
                if let Ok(summary) = rel_ob.compact(now_ns) {
                    if summary.expired_dropped_records > 0 {
                        eprintln!(
                            "[MESH-COMPACT] Relay spool compacted: purged {} expired records, reclaimed {} bytes",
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

// Selected V2 is released only under the durably selected origin lease.
// Legacy payloads retain their existing compatibility branch; its magnitude
// heuristic is not origin-clock proof and is never used for selected V2.
fn outbound_send_deadline(
    owner: &kargus_mesh::outbound_work::OutboundWorkOwner,
    attempt: &kargus_mesh::outbound_attempt::OutboundAttempt,
    maximum_io: std::time::Duration,
) -> std::io::Result<Option<tokio::time::Instant>> {
    use prost::Message;
    let message =
        kargus_mesh::types::proto::MeshEvidenceMessage::decode(attempt.frame_bytes.as_slice())
            .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidData, error))?;
    let evidence = message.evidence.ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "retained outbound attempt has no evidence",
        )
    })?;
    // Selected V2 uses only its authenticated persisted origin lease. A
    // failed actual clock sample never falls through to legacy heuristics.
    let timer = tokio::time::Instant::now();
    let selected = owner
        .check_attempt_freshness(attempt)
        .map_err(std::io::Error::other)?;
    match selected {
        kargus_mesh::outbound_work::OutboundFreshness::Legacy => {}
        kargus_mesh::outbound_work::OutboundFreshness::Live {
            deadline_boottime_ns,
        } => {
            let now = kargus_common::try_boottime_now_ns()?;
            if let Some(remaining) = deadline_boottime_ns.checked_sub(now).filter(|n| *n > 0) {
                return Ok(Some(
                    timer + std::time::Duration::from_nanos(remaining).min(maximum_io),
                ));
            }
            owner
                .record_attempt_expired(
                    &attempt.recipient_identity,
                    &attempt.message_id,
                    attempt.sequence_dot,
                )
                .map_err(std::io::Error::other)?;
            return Ok(None);
        }
        kargus_mesh::outbound_work::OutboundFreshness::Expired => {
            owner
                .record_attempt_expired(
                    &attempt.recipient_identity,
                    &attempt.message_id,
                    attempt.sequence_dot,
                )
                .map_err(std::io::Error::other)?;
            return Ok(None);
        }
    }
    let validity = kargus_mesh::validator::extract_payload_validity_ns(&evidence.payload);
    if validity == 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "outbound deadline unavailable; retained work held",
        ));
    }
    // Sampling the timer first is conservative if this thread is delayed.
    let timer = tokio::time::Instant::now();
    const UNIX_EPOCH_THRESHOLD_NS: u64 = 1_000_000_000_000_000_000;
    let (is_expired, remaining_ns) = if validity >= UNIX_EPOCH_THRESHOLD_NS {
        let now_wall = kargus_common::try_wall_clock_now_ns()?;
        (now_wall >= validity, validity.saturating_sub(now_wall))
    } else {
        let now_mono = kargus_common::try_monotonic_now_ns()?;
        let now_boot = kargus_common::try_boottime_now_ns().unwrap_or(now_mono);
        let now = now_mono.max(now_boot);
        (now >= validity, validity.saturating_sub(now))
    };

    if is_expired || remaining_ns == 0 {
        owner
            .record_attempt_expired(
                &attempt.recipient_identity,
                &attempt.message_id,
                attempt.sequence_dot,
            )
            .map_err(std::io::Error::other)?;
        eprintln!(
            "[OUTBOUND-WORKER] Dropping expired attempt for peer {} dot={} (validity {} expired)",
            attempt.recipient_identity, attempt.sequence_dot, validity
        );
        return Ok(None);
    }
    let budget = std::time::Duration::from_nanos(remaining_ns).min(maximum_io);
    Ok(Some(timer + budget))
}

async fn run_outbound_peer_worker(
    peer: kargus_mesh::outbound_work::OutboundPeer,
    owner: Arc<kargus_mesh::outbound_work::OutboundWorkOwner>,
    connector: tokio_rustls::TlsConnector,
    work_notifier: Arc<tokio::sync::Notify>,
    mut shutdown_rx: tokio::sync::watch::Receiver<bool>,
    display_receipts: Option<Arc<DisplayReceipts>>,
) {
    use futures_util::{SinkExt, StreamExt};
    use kargus_mesh::codec::MeshLengthPrefixedCodec;
    use kargus_mesh::outbound_attempt::AckOutcome;
    use kargus_mesh::types::proto::{MeshAckMessage, MeshStatus};
    use prost::Message;
    use rustls::pki_types::ServerName;
    use std::time::Duration;
    use tokio::net::TcpStream;
    use tokio_util::codec::Framed;

    const CONNECT_TIMEOUT: Duration = Duration::from_secs(2);
    const SEND_TIMEOUT: Duration = Duration::from_secs(2);
    const ACK_TIMEOUT: Duration = Duration::from_secs(2);
    const INITIAL_BACKOFF: Duration = Duration::from_millis(100);
    const MAX_BACKOFF: Duration = Duration::from_secs(5);

    let peer_addr = peer.address;
    let peer_identity = peer.identity.clone();
    let server_name = match ServerName::try_from("kargus.mesh".to_string()) {
        Ok(name) => name,
        Err(e) => {
            eprintln!(
                "[OUTBOUND-WORKER] Invalid server name for {}: {}",
                peer_identity, e
            );
            return;
        }
    };

    let mut framed: Option<
        Framed<tokio_rustls::client::TlsStream<TcpStream>, MeshLengthPrefixedCodec>,
    > = None;
    let mut current_backoff = INITIAL_BACKOFF;

    loop {
        if *shutdown_rx.borrow() {
            break;
        }

        // 1. Fetch next pending attempt (releases Mutex before any await)
        let attempt = match owner.next_pending_attempt_for_peer(&peer_identity) {
            Ok(Some(att)) => att,
            Ok(None) => {
                tokio::select! {
                    _ = work_notifier.notified() => continue,
                    _ = tokio::time::sleep(Duration::from_millis(500)) => continue,
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            break;
                        }
                        continue;
                    }
                }
            }
            Err(e) => {
                eprintln!(
                    "[OUTBOUND-WORKER] Error reading attempt for peer {}: {}",
                    peer_identity, e
                );
                tokio::select! {
                    _ = tokio::time::sleep(current_backoff) => {},
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            break;
                        }
                    }
                }
                current_backoff = (current_backoff * 2).min(MAX_BACKOFF);
                continue;
            }
        };

        // Refuse unknown timing/storage state and commit expiry before moving on.
        match outbound_send_deadline(&owner, &attempt, SEND_TIMEOUT) {
            Ok(Some(_)) => {}
            Ok(None) => {
                framed = None;
                continue;
            }
            Err(error) => {
                eprintln!("[OUTBOUND-WORKER] error_code=DEPENDENCY_UNAVAILABLE peer={} freshness check unavailable: {}", peer_identity, error);
                framed = None;
                tokio::select! {
                    _ = tokio::time::sleep(current_backoff) => {},
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() { break; }
                    }
                }
                current_backoff = (current_backoff * 2).min(MAX_BACKOFF);
                continue;
            }
        }

        // 3. Ensure active mTLS connection
        if framed.is_none() {
            let connect_result = async {
                let tcp = tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(peer_addr))
                    .await
                    .map_err(|_| "TCP connect timeout (2s)".to_string())?
                    .map_err(|e| format!("TCP connect failed: {e}"))?;
                let tls = tokio::time::timeout(
                    CONNECT_TIMEOUT,
                    connector.connect(server_name.clone(), tcp),
                )
                .await
                .map_err(|_| "TLS handshake timeout (2s)".to_string())?
                .map_err(|e| format!("TLS handshake failed: {e}"))?;
                Ok::<_, String>(Framed::new(tls, MeshLengthPrefixedCodec))
            }
            .await;

            match connect_result {
                Ok(stream) => {
                    eprintln!(
                        "[OUTBOUND-WORKER] Connected to peer {} at {}",
                        peer_identity, peer_addr
                    );
                    framed = Some(stream);
                }
                Err(err) => {
                    eprintln!(
                        "[OUTBOUND-WORKER] Connect to {} ({}) failed: {}; backing off {:?}",
                        peer_identity, peer_addr, err, current_backoff
                    );
                    tokio::select! {
                        _ = tokio::time::sleep(current_backoff) => {},
                        _ = shutdown_rx.changed() => {
                            if *shutdown_rx.borrow() {
                                break;
                            }
                        }
                    }
                    current_backoff = (current_backoff * 2).min(MAX_BACKOFF);
                    continue;
                }
            }
        }

        // Connection/handshake waits may consume the entire original lifetime.
        let send_deadline = match outbound_send_deadline(&owner, &attempt, SEND_TIMEOUT) {
            Ok(Some(deadline)) => deadline,
            Ok(None) => {
                framed = None;
                continue;
            }
            Err(error) => {
                eprintln!("[OUTBOUND-WORKER] error_code=DEPENDENCY_UNAVAILABLE peer={} pre-send freshness check unavailable: {}", peer_identity, error);
                framed = None;
                tokio::select! {
                    _ = tokio::time::sleep(current_backoff) => {},
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() { break; }
                    }
                }
                current_backoff = (current_backoff * 2).min(MAX_BACKOFF);
                continue;
            }
        };
        // 3. Send frame. Recheck before polling: an executor stall must not
        // let an already-expired timeout poll the send future first.
        let stream = framed.as_mut().unwrap();
        let send_result = {
            let send = stream.send(attempt.frame_bytes.clone());
            tokio::pin!(send);
            tokio::time::timeout_at(
                send_deadline,
                std::future::poll_fn(|cx| {
                    if tokio::time::Instant::now() >= send_deadline {
                        std::task::Poll::Ready(Err(std::io::Error::new(
                            std::io::ErrorKind::TimedOut,
                            "outbound send validity budget elapsed",
                        )))
                    } else {
                        std::future::Future::poll(send.as_mut(), cx)
                            .map(|result| result.map_err(std::io::Error::other))
                    }
                }),
            )
            .await
        };
        if let Err(err) = send_result
            .map_err(|_| "send timeout (validity budget elapsed)".to_string())
            .and_then(|r| r.map_err(|e| e.to_string()))
        {
            eprintln!(
                "[OUTBOUND-WORKER] Send to peer {} failed: {}; resetting connection, backing off {:?}",
                peer_identity, err, current_backoff
            );
            // If the failure was due to send deadline expiration, record as expired immediately
            if tokio::time::Instant::now() >= send_deadline {
                let _ = owner.record_attempt_expired(
                    &attempt.recipient_identity,
                    &attempt.message_id,
                    attempt.sequence_dot,
                );
            }
            framed = None;
            tokio::select! {
                _ = tokio::time::sleep(current_backoff) => {},
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                }
            }
            current_backoff = (current_backoff * 2).min(MAX_BACKOFF);
            continue;
        }

        // 4. Await ACK
        let ack_bytes = match tokio::time::timeout(ACK_TIMEOUT, stream.next()).await {
            Ok(Some(Ok(bytes))) => bytes,
            Ok(Some(Err(e))) => {
                eprintln!(
                    "[OUTBOUND-WORKER] Codec error reading ACK from {}: {}",
                    peer_identity, e
                );
                framed = None;
                tokio::select! {
                    _ = tokio::time::sleep(current_backoff) => {},
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            break;
                        }
                    }
                }
                current_backoff = (current_backoff * 2).min(MAX_BACKOFF);
                continue;
            }
            Ok(None) => {
                eprintln!(
                    "[OUTBOUND-WORKER] Connection closed by peer {} before ACK",
                    peer_identity
                );
                framed = None;
                tokio::select! {
                    _ = tokio::time::sleep(current_backoff) => {},
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            break;
                        }
                    }
                }
                current_backoff = (current_backoff * 2).min(MAX_BACKOFF);
                continue;
            }
            Err(_) => {
                eprintln!(
                    "[OUTBOUND-WORKER] ACK timeout (2s) from peer {}",
                    peer_identity
                );
                framed = None;
                tokio::select! {
                    _ = tokio::time::sleep(current_backoff) => {},
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            break;
                        }
                    }
                }
                current_backoff = (current_backoff * 2).min(MAX_BACKOFF);
                continue;
            }
        };

        // 5. Decode & validate ACK
        let ack = match MeshAckMessage::decode(ack_bytes.as_slice()) {
            Ok(msg) => msg,
            Err(e) => {
                eprintln!(
                    "[OUTBOUND-WORKER] Malformed ACK protobuf from {}: {}",
                    peer_identity, e
                );
                framed = None;
                tokio::select! {
                    _ = tokio::time::sleep(current_backoff) => {},
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            break;
                        }
                    }
                }
                current_backoff = (current_backoff * 2).min(MAX_BACKOFF);
                continue;
            }
        };

        if ack.ack_message_id != attempt.message_id || ack.sequence_dot != attempt.sequence_dot {
            eprintln!(
                "[OUTBOUND-WORKER] ACK binding mismatch from {}: expected msg={}, dot={}; received msg={}, dot={}",
                peer_identity, attempt.message_id, attempt.sequence_dot, ack.ack_message_id, ack.sequence_dot
            );
            framed = None;
            tokio::select! {
                _ = tokio::time::sleep(current_backoff) => {},
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                }
            }
            current_backoff = (current_backoff * 2).min(MAX_BACKOFF);
            continue;
        }

        if ack.status != MeshStatus::Accepted as i32 {
            eprintln!(
                "[OUTBOUND-WORKER] Peer {} rejected message {} dot {}: status={}, error={}",
                peer_identity,
                attempt.message_id,
                attempt.sequence_dot,
                ack.status,
                ack.error_detail
            );
            framed = None;
            tokio::select! {
                _ = tokio::time::sleep(current_backoff) => {},
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                }
            }
            current_backoff = (current_backoff * 2).min(MAX_BACKOFF);
            continue;
        }

        // 6. Record Authenticated ACK (releases Mutex immediately)
        match owner.record_authenticated_ack(
            &peer_identity,
            &attempt.message_id,
            attempt.sequence_dot,
            ack.status,
        ) {
            Ok(AckOutcome::Recorded) => {
                if let Some(receipts) = &display_receipts {
                    receipts.observe(ReceiptStage::PeerAck, &attempt.frame_bytes);
                }
                // Canonical accepted ACKs contain public identifiers only.
                // Unknown fields or diagnostic strings stay out of capture.
                if TRACE_DEMO_RECEIPTS.load(Ordering::Relaxed)
                    && DEMO_RECEIPTS_CAPTURED.load(Ordering::Relaxed) < 256
                    && ack.error_detail.is_empty()
                    && ack_bytes.len() <= 128
                    && ack.encode_to_vec() == ack_bytes
                {
                    trace_demo_receipt(
                        "peer_rx",
                        blake3::hash(&attempt.frame_bytes).as_bytes(),
                        &ack_bytes,
                    );
                }
                eprintln!(
                    "[OUTBOUND-WORKER] Successfully delivered and journaled ACK for peer {} dot={}",
                    peer_identity, attempt.sequence_dot
                );
                current_backoff = INITIAL_BACKOFF;
            }
            Ok(AckOutcome::AlreadyRecorded) => {
                eprintln!(
                    "[OUTBOUND-WORKER] Duplicate ACK already recorded for peer {} dot={}",
                    peer_identity, attempt.sequence_dot
                );
                current_backoff = INITIAL_BACKOFF;
            }
            Err(e) => {
                eprintln!(
                    "[OUTBOUND-WORKER] Failed to journal ACK for peer {}: {}",
                    peer_identity, e
                );
                framed = None;
                tokio::select! {
                    _ = tokio::time::sleep(current_backoff) => {},
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            break;
                        }
                    }
                }
                current_backoff = (current_backoff * 2).min(MAX_BACKOFF);
            }
        }
    }
}

#[derive(Clone)]
enum PeerDotAllocator {
    OutboundOwner(Arc<kargus_mesh::outbound_work::OutboundWorkOwner>),
    Shared(Arc<tokio::sync::Mutex<HashMap<String, u64>>>),
}

impl PeerDotAllocator {
    pub async fn next_dot(&self, peer_id: &str) -> u64 {
        match self {
            PeerDotAllocator::OutboundOwner(owner) => owner
                .allocate_sequence_dot(peer_id)
                .unwrap_or_else(|_| owner.current_recipient_dot(peer_id).saturating_add(1)),
            PeerDotAllocator::Shared(map) => {
                let mut guard = map.lock().await;
                let dot = guard.entry(peer_id.to_string()).or_insert(0);
                *dot = dot.saturating_add(1);
                *dot
            }
        }
    }
}

async fn retained_origin_io_deadline(
    owner: Arc<kargus_mesh::inbound_work::InboundWorkOwner>,
    validator: Arc<kargus_mesh::validator::ReceiverValidator>,
    raw: Vec<u8>,
    maximum_io: std::time::Duration,
) -> std::io::Result<Option<tokio::time::Instant>> {
    let timer = tokio::time::Instant::now();
    let deadline = tokio::task::spawn_blocking(move || {
        owner.check_retained_origin_freshness(&raw, &validator)
    })
    .await
    .map_err(std::io::Error::other)??;
    let Some(deadline) = deadline else {
        return Ok(None);
    };
    let now = kargus_common::try_boottime_now_ns()?;
    let remaining = deadline
        .checked_sub(now)
        .filter(|n| *n > 0)
        .ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "selected original evidence expired; history retained",
            )
        })?;
    Ok(Some(
        timer + std::time::Duration::from_nanos(remaining).min(maximum_io),
    ))
}

struct RelayDeliveryContext {
    dot_allocator: PeerDotAllocator,
    origin_owner: Arc<kargus_mesh::inbound_work::InboundWorkOwner>,
    origin_validator: Arc<kargus_mesh::validator::ReceiverValidator>,
}

async fn run_relay_peer_worker(
    peer_identity: String,
    peer_addr: SocketAddr,
    local_spiffe_id: String,
    connector: tokio_rustls::TlsConnector,
    mut relay_rx: tokio::sync::mpsc::Receiver<(kargus_mesh::types::AdmittedEvidence, u32)>,
    mut shutdown_rx: tokio::sync::watch::Receiver<bool>,
    delivery: RelayDeliveryContext,
) {
    let RelayDeliveryContext {
        dot_allocator,
        origin_owner,
        origin_validator,
    } = delivery;
    use futures_util::{SinkExt, StreamExt};
    use kargus_mesh::codec::MeshLengthPrefixedCodec;
    use kargus_mesh::types::proto::{
        EvidenceObject, MeshAckMessage, MeshEvidenceMessage, MeshHeader, MeshStatus,
    };
    use prost::Message;
    use rustls::pki_types::ServerName;
    use std::time::Duration;
    use tokio::net::TcpStream;
    use tokio_util::codec::Framed;

    const CONNECT_TIMEOUT: Duration = Duration::from_secs(2);
    const SEND_TIMEOUT: Duration = Duration::from_secs(2);
    const ACK_TIMEOUT: Duration = Duration::from_secs(2);
    const INITIAL_BACKOFF: Duration = Duration::from_millis(100);
    const MAX_BACKOFF: Duration = Duration::from_secs(5);

    let server_name = match ServerName::try_from("kargus.mesh".to_string()) {
        Ok(name) => name,
        Err(e) => {
            eprintln!(
                "[RELAY-WORKER] Invalid server name for {}: {}",
                peer_identity, e
            );
            return;
        }
    };

    let mut framed: Option<
        Framed<tokio_rustls::client::TlsStream<TcpStream>, MeshLengthPrefixedCodec>,
    > = None;
    let local_incarnation = kargus_mesh::outbound_attempt::incarnation().unwrap_or(1);
    let mut current_backoff = INITIAL_BACKOFF;

    loop {
        if *shutdown_rx.borrow() {
            break;
        }

        let (admitted, hop_count) = tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
                continue;
            }
            item = relay_rx.recv() => {
                match item {
                    Some(item) => item,
                    None => break,
                }
            }
        };

        // 2. Decode original DSSE evidence envelope to relay IMMUTABLY (without re-signing)
        let orig_evidence = match EvidenceObject::decode(admitted.dsse_envelope.as_slice()) {
            Ok(ev) => ev,
            Err(e) => {
                eprintln!("[RELAY-WORKER] Failed to decode original DSSE envelope: {e}");
                continue;
            }
        };

        let origin_v2 = orig_evidence.payload_type == kargus_mesh::observation_v2::PAYLOAD_TYPE;
        if origin_v2 {
            if let Err(error) = retained_origin_io_deadline(
                origin_owner.clone(),
                origin_validator.clone(),
                admitted.dsse_envelope.clone(),
                SEND_TIMEOUT,
            )
            .await
            {
                eprintln!("[RELAY-WORKER] Selected origin freshness unavailable; retained work held: {error}");
                continue;
            }
        }

        // 1. Check if evidence has expired before transmission.
        // For forwarded evidence, compute expiry against the local arrival timestamp (t_r)
        // using the payload's declared TTL, avoiding illegal cross-host monotonic clock subtraction.
        let now = match kargus_common::try_monotonic_now_ns() {
            Ok(t) if t > 0 => t,
            _ => {
                eprintln!(
                    "[RELAY-WORKER] Monotonic clock unavailable; failing closed for relay peer {}",
                    peer_identity
                );
                continue;
            }
        };

        let is_expired = if origin_v2 {
            false
        } else if admitted.receiver_arrival_timestamp_ns > 0 {
            if let Some(ttl) = kargus_mesh::validator::extract_payload_ttl_ns(&admitted.payload) {
                let relay_deadline = admitted.receiver_arrival_timestamp_ns.saturating_add(ttl);
                now >= relay_deadline
            } else {
                false
            }
        } else if admitted.original_observer_id == local_spiffe_id {
            let validity = kargus_mesh::validator::extract_payload_validity_ns(&admitted.payload);
            validity > 0 && now >= validity
        } else {
            false
        };

        if is_expired {
            eprintln!(
                "[RELAY-WORKER] Dropping expired evidence for relay peer {} (now {})",
                peer_identity, now
            );
            continue;
        }

        let current_dot = dot_allocator.next_dot(&peer_identity).await;
        let now_ns = match kargus_common::try_monotonic_now_ns() {
            Ok(t) if t > 0 => t,
            _ => {
                eprintln!(
                    "[RELAY-WORKER] Monotonic clock unavailable; failing closed for relay peer {}",
                    peer_identity
                );
                continue;
            }
        };
        let msg = MeshEvidenceMessage {
            header: Some(MeshHeader {
                message_id: admitted.message_id.clone(),
                sender_spiffe_id: local_spiffe_id.clone(),
                recipient_spiffe_id: peer_identity.clone(),
                sequence_dot: current_dot,
                sender_incarnation: local_incarnation,
                send_timestamp_ns: now_ns,
            }),
            evidence: Some(orig_evidence),
            payload_digest: admitted.payload_digest.to_vec(),
            trace_id: kargus_mesh::format_relay_trace_id(&admitted.message_id, hop_count),
        };

        let mut frame_bytes = Vec::with_capacity(msg.encoded_len());
        if let Err(e) = msg.encode(&mut frame_bytes) {
            eprintln!("[RELAY-WORKER] Failed to encode relay frame: {e}");
            continue;
        }

        // 3. Connect or reuse persistent mTLS connection
        loop {
            if *shutdown_rx.borrow() {
                return;
            }

            if origin_v2 {
                if let Err(error) = retained_origin_io_deadline(
                    origin_owner.clone(),
                    origin_validator.clone(),
                    admitted.dsse_envelope.clone(),
                    SEND_TIMEOUT,
                )
                .await
                {
                    eprintln!("[RELAY-WORKER] Original lease refused during retry; history retained: {error}");
                    break;
                }
            }
            // Check if attempt has expired during reconnection backoff
            let now = match kargus_common::try_monotonic_now_ns() {
                Ok(t) if t > 0 => t,
                _ => {
                    eprintln!(
                        "[RELAY-WORKER] Monotonic clock unavailable during retry; aborting attempt for {}",
                        peer_identity
                    );
                    break;
                }
            };
            let is_expired = if origin_v2 {
                false
            } else if admitted.receiver_arrival_timestamp_ns > 0 {
                if let Some(ttl) = kargus_mesh::validator::extract_payload_ttl_ns(&admitted.payload)
                {
                    let relay_deadline = admitted.receiver_arrival_timestamp_ns.saturating_add(ttl);
                    now >= relay_deadline
                } else {
                    false
                }
            } else if admitted.original_observer_id == local_spiffe_id {
                let validity =
                    kargus_mesh::validator::extract_payload_validity_ns(&admitted.payload);
                validity > 0 && now >= validity
            } else {
                false
            };
            if is_expired {
                eprintln!(
                    "[RELAY-WORKER] Dropping expired evidence for relay peer {} during reconnection",
                    peer_identity
                );
                break;
            }

            if framed.is_none() {
                match tokio::time::timeout(CONNECT_TIMEOUT, async {
                    let tcp = TcpStream::connect(peer_addr).await?;
                    let tls = connector.connect(server_name.clone(), tcp).await?;
                    Ok::<_, std::io::Error>(Framed::new(tls, MeshLengthPrefixedCodec))
                })
                .await
                {
                    Ok(Ok(transport)) => {
                        framed = Some(transport);
                        current_backoff = INITIAL_BACKOFF;
                    }
                    Ok(Err(e)) => {
                        eprintln!(
                            "[RELAY-WORKER] Connection to {} ({}) failed: {}. Retrying in {:?}...",
                            peer_identity, peer_addr, e, current_backoff
                        );
                        tokio::select! {
                            _ = tokio::time::sleep(current_backoff) => {},
                            _ = shutdown_rx.changed() => {
                                if *shutdown_rx.borrow() { break; }
                            }
                        }
                        current_backoff = (current_backoff * 2).min(MAX_BACKOFF);
                        continue;
                    }
                    Err(_) => {
                        eprintln!(
                            "[RELAY-WORKER] Connection to {} ({}) timed out. Retrying in {:?}...",
                            peer_identity, peer_addr, current_backoff
                        );
                        tokio::select! {
                            _ = tokio::time::sleep(current_backoff) => {},
                            _ = shutdown_rx.changed() => {
                                if *shutdown_rx.borrow() { break; }
                            }
                        }
                        current_backoff = (current_backoff * 2).min(MAX_BACKOFF);
                        continue;
                    }
                }
            }

            let transport = framed.as_mut().unwrap();

            // Re-verify deadline immediately post-connect before transmission
            let now_post_conn = match kargus_common::try_monotonic_now_ns() {
                Ok(t) if t > 0 => t,
                _ => {
                    eprintln!(
                        "[RELAY-WORKER] Monotonic clock unavailable post-connect; aborting send to {}",
                        peer_identity
                    );
                    break;
                }
            };
            let is_expired_post_conn = if origin_v2 {
                false
            } else if admitted.receiver_arrival_timestamp_ns > 0 {
                if let Some(ttl) = kargus_mesh::validator::extract_payload_ttl_ns(&admitted.payload)
                {
                    let relay_deadline = admitted.receiver_arrival_timestamp_ns.saturating_add(ttl);
                    now_post_conn >= relay_deadline
                } else {
                    false
                }
            } else if admitted.original_observer_id == local_spiffe_id {
                let validity =
                    kargus_mesh::validator::extract_payload_validity_ns(&admitted.payload);
                validity > 0 && now_post_conn >= validity
            } else {
                false
            };
            if is_expired_post_conn {
                eprintln!(
                    "[RELAY-WORKER] Evidence expired during connection handshake to {}; dropping frame",
                    peer_identity
                );
                break;
            }

            let selected_deadline = match retained_origin_io_deadline(
                origin_owner.clone(),
                origin_validator.clone(),
                admitted.dsse_envelope.clone(),
                SEND_TIMEOUT,
            )
            .await
            {
                Ok(deadline) => deadline,
                Err(error) => {
                    eprintln!("[RELAY-WORKER] Original freshness refused before send: {error}");
                    break;
                }
            };
            let send_deadline =
                selected_deadline.unwrap_or_else(|| tokio::time::Instant::now() + SEND_TIMEOUT);
            // 4. Transmit frame under the unchanged original expiry.
            match tokio::time::timeout_at(send_deadline, transport.send(frame_bytes.clone())).await
            {
                Ok(Ok(())) => {}
                Ok(Err(e)) => {
                    eprintln!(
                        "[RELAY-WORKER] Send to {} failed: {}. Reconnecting...",
                        peer_identity, e
                    );
                    framed = None;
                    tokio::select! {
                        _ = tokio::time::sleep(current_backoff) => {},
                        _ = shutdown_rx.changed() => {
                            if *shutdown_rx.borrow() { break; }
                        }
                    }
                    current_backoff = (current_backoff * 2).min(MAX_BACKOFF);
                    continue;
                }
                Err(_) => {
                    eprintln!(
                        "[RELAY-WORKER] Send to {} timed out. Reconnecting...",
                        peer_identity
                    );
                    framed = None;
                    tokio::select! {
                        _ = tokio::time::sleep(current_backoff) => {},
                        _ = shutdown_rx.changed() => {
                            if *shutdown_rx.borrow() { break; }
                        }
                    }
                    current_backoff = (current_backoff * 2).min(MAX_BACKOFF);
                    continue;
                }
            }

            // 5. Read ACK
            let ack_deadline = selected_deadline.map_or_else(
                || tokio::time::Instant::now() + ACK_TIMEOUT,
                |deadline| deadline.min(tokio::time::Instant::now() + ACK_TIMEOUT),
            );
            match tokio::time::timeout_at(ack_deadline, transport.next()).await {
                Ok(Some(Ok(ack_bytes))) => match MeshAckMessage::decode(ack_bytes.as_slice()) {
                    Ok(ack) => {
                        if ack.ack_message_id != admitted.message_id {
                            eprintln!(
                                "[RELAY-WORKER] ACK message_id mismatch from {}: expected {}, got {}. Discarding stale ACK and retrying...",
                                peer_identity, admitted.message_id, ack.ack_message_id
                            );
                            framed = None;
                            continue;
                        }
                        if ack.sequence_dot != current_dot {
                            eprintln!(
                                "[RELAY-WORKER] ACK sequence_dot mismatch from {}: expected {}, got {}. Discarding stale ACK and retrying...",
                                peer_identity, current_dot, ack.sequence_dot
                            );
                            framed = None;
                            continue;
                        }
                        if ack.status == MeshStatus::Accepted as i32 {
                            if let Err(error) = retained_origin_io_deadline(
                                origin_owner.clone(),
                                origin_validator.clone(),
                                admitted.dsse_envelope.clone(),
                                ACK_TIMEOUT,
                            )
                            .await
                            {
                                eprintln!("[RELAY-WORKER] Original freshness unavailable at receipt: {error}");
                                break;
                            }
                            eprintln!(
                                "[RELAY-WORKER] Successfully relayed msg_id={} origin={} to peer {} (dot={})",
                                admitted.message_id, admitted.original_observer_id, peer_identity, current_dot
                            );
                            // Monotonic dot advanced via dot_allocator
                            break;
                        } else {
                            eprintln!(
                                "[RELAY-WORKER] Peer {} rejected relay msg_id={}: status={} ({})",
                                peer_identity, admitted.message_id, ack.status, ack.error_detail
                            );
                            break;
                        }
                    }
                    Err(e) => {
                        eprintln!(
                            "[RELAY-WORKER] Failed to decode ACK from {}: {}. Reconnecting...",
                            peer_identity, e
                        );
                        framed = None;
                    }
                },
                Ok(Some(Err(e))) => {
                    eprintln!(
                        "[RELAY-WORKER] Transport error reading ACK from {}: {}. Reconnecting...",
                        peer_identity, e
                    );
                    framed = None;
                }
                Ok(None) => {
                    eprintln!(
                        "[RELAY-WORKER] Connection closed by {} while awaiting ACK. Reconnecting...",
                        peer_identity
                    );
                    framed = None;
                }
                Err(_) => {
                    eprintln!(
                        "[RELAY-WORKER] Timeout awaiting ACK from {}. Reconnecting...",
                        peer_identity
                    );
                    framed = None;
                }
            }
            tokio::select! {
                _ = tokio::time::sleep(current_backoff) => {},
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() { break; }
                }
            }
            current_backoff = (current_backoff * 2).min(MAX_BACKOFF);
        }
    }
}
