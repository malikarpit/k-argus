// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
// Copyright (c) 2026 Arpit. All rights reserved.

//! # kargus-auth
//! Zone 3A: Capability Authority Minter Daemon (UID 10002).
//! Conforms to ADR-0004, ADR-0005, ADR-0007, Problem 5, and Invariants INV-AUTH-01..25.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::io::AsRawFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use zeroize::Zeroize;

use ed25519_dalek::SigningKey;
use kargus_auth::{
    presenter, CapabilityMinter, InMemoryCertificateStore, InMemoryEvidenceTrustStore,
    InMemoryTargetRegistry, PersistentTargetSequenceStore, PolicyEngine, PolicyRuleSet,
};
use kargus_common::{try_wall_clock_now_ns, ActionProposalObject};
use prost::Message;

fn print_help() {
    println!("K-ARGUS Zone 3A Capability Authority (UID 10002)");
    println!("Engineering Benchmark: Zero Ambient Authority & Cryptographic Capability Minting\n");
    println!("USAGE:");
    println!("  kargus-auth [OPTIONS]\n");
    println!("OPTIONS:");
    println!("  -h, --help               Print this help menu and exit");
    println!("  --key-file <PATH>        Path to 32-byte Ed25519 signing key seed file (0600 permissions)");
    println!("  --socket-path <PATH>     Unix domain socket path (default: /run/kargus/kargus-auth.sock)");
    println!("  --state-dir <PATH>       Private durable sequence state directory (default: /var/lib/kargus/kargus-auth)");
    println!("  --allowed-client-uid <UID>  Required daemon-mode SO_PEERCRED allow-list entry");
    println!("  --presenter-id <SPIFFE_ID>  Required daemon-mode client identity binding");
    println!(
        "  --presenter-pubkey <HEX>   Required daemon-mode 32-byte presenter verification key"
    );
    println!("  --pep-socket <PATH>       Target PEP Unix domain socket for autonomous presentation (e.g. /run/kargus/kargus-pep.sock)");
    println!("  --presenter-key-file <PATH> Path to 32-byte Ed25519 presenter private key for autonomous DPoP presentation");
    println!(
        "  --daemon                 Run continuous IPC server listening on Unix Domain Socket"
    );
    println!("  --authority-id <ID>      Authority SPIFFE ID (default: spiffe://kargus.mesh/authority/zone3a)");
    println!("\nSECURITY PROPERTIES (ADR-0004, ADR-0005, ADR-0007):");
    println!(
        "  - Zone 3A Isolation: Independent process boundary with zero ambient execution privilege"
    );
    println!(
        "  - DSSE Envelopes: Tamper-evident Ed25519 + BLAKE3 signatures conforming to in-toto spec"
    );
    println!(
        "  - Non-Delegation: Tokens bind presenter public key hash, defeating bearer theft (Phi_2)"
    );
    println!(
        "  - Temporal Ceilings: Hard lease limits (max 10s) prevent indefinite authority (Phi_5)"
    );
}

fn decode_hex_32(s: &str) -> Option<[u8; 32]> {
    let s = s.trim();
    if s.len() != 64 {
        return None;
    }
    let mut bytes = [0u8; 32];
    for i in 0..32 {
        bytes[i] = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(bytes)
}

fn load_key(key_file: &Path) -> io::Result<[u8; 32]> {
    // Open once with O_NOFOLLOW, then validate that exact opened inode. A
    // metadata-then-open sequence would allow a key-substitution race.
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(key_file)?;
    let metadata = file.metadata()?;
    if !metadata.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "authority key must be a regular file",
        ));
    }
    if metadata.uid() != unsafe { libc::geteuid() } || metadata.nlink() != 1 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "authority key must be owner-controlled and have exactly one hard link",
        ));
    }
    let mode = metadata.permissions().mode() & 0o777;
    if mode & 0o077 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "refusing authority key with group/world permissions ({:o})",
                mode
            ),
        ));
    }
    let content_len = usize::try_from(metadata.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "authority key length overflow"))?;
    if content_len != 32 && content_len != 64 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "authority key must contain exactly 32 raw bytes or 64 hexadecimal characters",
        ));
    }

    // Keep reads bounded even if the file grows after fstat. A final one-byte
    // read detects growth; neither path allocates based on attacker-controlled
    // file size.
    let mut content = [0u8; 64];
    if let Err(error) = file.read_exact(&mut content[..content_len]) {
        content.zeroize();
        return Err(error);
    }
    let mut trailing = [0u8; 1];
    match file.read(&mut trailing) {
        Ok(0) => {}
        Ok(_) => {
            content.zeroize();
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "authority key changed or contains trailing bytes",
            ));
        }
        Err(error) => {
            content.zeroize();
            return Err(error);
        }
    }

    let mut key = [0u8; 32];
    if content_len == 32 {
        key.copy_from_slice(&content[..32]);
        content.zeroize();
        println!(
            "[KEY] Loaded 32-byte binary Ed25519 seed from {}",
            key_file.display()
        );
        return Ok(key);
    }

    fn hex_nibble(value: u8) -> Option<u8> {
        match value {
            b'0'..=b'9' => Some(value - b'0'),
            b'a'..=b'f' => Some(value - b'a' + 10),
            b'A'..=b'F' => Some(value - b'A' + 10),
            _ => None,
        }
    }
    for index in 0..32 {
        let Some(high) = hex_nibble(content[index * 2]) else {
            key.zeroize();
            content.zeroize();
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "authority key hex encoding is invalid",
            ));
        };
        let Some(low) = hex_nibble(content[index * 2 + 1]) else {
            key.zeroize();
            content.zeroize();
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "authority key hex encoding is invalid",
            ));
        };
        key[index] = (high << 4) | low;
    }
    content.zeroize();
    println!(
        "[KEY] Loaded 64-character hex Ed25519 seed from {}",
        key_file.display()
    );
    Ok(key)
}

fn verify_peer_uid(stream: &UnixStream, allowed_uid: u32) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    {
        let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
        let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        let result = unsafe {
            libc::getsockopt(
                stream.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                &mut cred as *mut libc::ucred as *mut libc::c_void,
                &mut len,
            )
        };
        if result != 0 || len as usize != std::mem::size_of::<libc::ucred>() {
            return Err(io::Error::last_os_error());
        }
        if cred.uid != allowed_uid {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "UDS peer UID is not authorized",
            ));
        }
        Ok(())
    }
    #[cfg(any(target_os = "macos", target_os = "freebsd", target_os = "openbsd"))]
    {
        let mut euid: libc::uid_t = 0;
        let mut egid: libc::gid_t = 0;
        let result = unsafe { libc::getpeereid(stream.as_raw_fd(), &mut euid, &mut egid) };
        if result != 0 {
            return Err(io::Error::last_os_error());
        }
        if euid != allowed_uid {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "UDS peer UID is not authorized",
            ));
        }
        Ok(())
    }
    #[cfg(not(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd"
    )))]
    {
        let _ = (stream, allowed_uid);
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "secure peer credential validation is required",
        ))
    }
}

fn resolve_user_uid(user_name: &str) -> io::Result<u32> {
    let c_user = std::ffi::CString::new(user_name)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "Invalid username"))?;
    unsafe {
        let pwd = libc::getpwnam(c_user.as_ptr());
        if pwd.is_null() {
            Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("User '{}' not found on system", user_name),
            ))
        } else {
            Ok((*pwd).pw_uid)
        }
    }
}

fn generate_nonce() -> io::Result<String> {
    let mut bytes = [0u8; 16];
    File::open("/dev/urandom")?.read_exact(&mut bytes)?;
    Ok(format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        bytes[0], bytes[1], bytes[2], bytes[3],
        bytes[4], bytes[5],
        bytes[6], bytes[7],
        bytes[8], bytes[9],
        bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15]
    ))
}

// Borrowed presenter inputs travel together; private grouping does not alter mint APIs.
struct PresenterBinding<'a> {
    presenter_id: &'a str,
    presenter_pubkey: &'a [u8; 32],
    presenter_signing_key: Option<&'a SigningKey>,
}

fn handle_client(
    mut stream: UnixStream,
    minter: &CapabilityMinter,
    sequence_store: &mut PersistentTargetSequenceStore,
    allowed_uid: u32,
    presenter: PresenterBinding<'_>,
    pep_socket: Option<&Path>,
) -> io::Result<()> {
    let PresenterBinding {
        presenter_id,
        presenter_pubkey,
        presenter_signing_key,
    } = presenter;
    // Bound time spent serving a connected peer, including a partial frame or
    // a client that stops reading the signed response.
    stream.set_read_timeout(Some(Duration::from_secs(2)))?;
    stream.set_write_timeout(Some(Duration::from_secs(2)))?;
    verify_peer_uid(&stream, allowed_uid)?;
    // Read 4-byte length prefix
    let mut len_buf = [0u8; 4];
    if stream.read_exact(&mut len_buf).is_err() {
        return Ok(());
    }
    let msg_len = u32::from_be_bytes(len_buf) as usize;
    if msg_len == 0 || msg_len > 1_048_576 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Proposal payload exceeds maximum allowed size (1 MB)",
        ));
    }

    let mut payload = vec![0u8; msg_len];
    stream.read_exact(&mut payload)?;

    let proposal = ActionProposalObject::decode(&payload[..]).map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("Protobuf decode error: {}", e),
        )
    })?;

    let now_unix_ns = try_wall_clock_now_ns()?;

    let nonce = generate_nonce()?;

    let mut proposal = proposal;
    if proposal.target_challenge_nonce.is_empty() {
        if let Some(pep_path) = pep_socket {
            match presenter::request_target_challenge(pep_path) {
                Ok(nonce) => {
                    println!(
                        "[AUTH] Acquired fresh 16-byte target challenge nonce from PEP for proposal {}",
                        proposal.proposal_id
                    );
                    proposal.target_challenge_nonce = nonce.to_vec();
                    proposal.consequence_certificate_hash =
                        kargus_auth::compute_consequence_certificate_hash(&proposal);
                }
                Err(e) => {
                    eprintln!("[AUTH] Failed to acquire target challenge from PEP: {}", e);
                    return Err(io::Error::new(
                        io::ErrorKind::ConnectionRefused,
                        format!("Failed to acquire target challenge from PEP: {}", e),
                    ));
                }
            }
        }
    }

    match minter.mint_capability_with_persistent_sequence(
        &proposal,
        presenter_id,
        presenter_pubkey,
        sequence_store,
        &nonce,
        now_unix_ns,
        5000,
    ) {
        Ok((_token, envelope)) => {
            if let (Some(pep_path), Some(pres_sk)) = (pep_socket, presenter_signing_key) {
                let now_mono_ns = kargus_common::try_monotonic_now_ns().unwrap_or(0);
                let req =
                    presenter::build_execution_request(envelope.clone(), pres_sk, now_mono_ns);
                match presenter::present_capability_to_pep(pep_path, &req) {
                    Ok((outcome, conf, latency)) => {
                        println!(
                            "[AUTH->PEP] Autonomous presenter forwarded capability to PEP: Outcome={:?}, Confirmation={:?}, Latency={}ns",
                            outcome, conf, latency
                        );
                    }
                    Err(e) => {
                        eprintln!(
                            "[AUTH->PEP] Autonomous presenter dispatch to PEP failed: {}",
                            e
                        );
                    }
                }
            }

            let mut out_bytes = Vec::new();
            envelope
                .encode(&mut out_bytes)
                .map_err(|e| io::Error::other(format!("Protobuf encode error: {}", e)))?;

            let out_len = (out_bytes.len() as u32).to_be_bytes();
            stream.write_all(&out_len)?;
            stream.write_all(&out_bytes)?;
            stream.flush()?;
            Ok(())
        }
        Err(e) => {
            eprintln!("[AUTH] Policy rejection during minting: {}", e);
            Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                e.to_string(),
            ))
        }
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().collect();

    let mut key_file: Option<PathBuf> = None;
    let mut socket_path = PathBuf::from("/run/kargus/kargus-auth.sock");
    let mut state_dir = PathBuf::from("/var/lib/kargus/kargus-auth");
    let mut daemon_mode = false;
    let mut authority_id = "spiffe://kargus.mesh/authority/zone3a".to_string();
    let mut allowed_client_uid: Option<u32> = None;
    let mut allowed_client_user: Option<String> = None;
    let mut presenter_id: Option<String> = None;
    let mut presenter_pubkey: Option<[u8; 32]> = None;
    let mut pep_socket: Option<PathBuf> = None;
    let mut presenter_key_file: Option<PathBuf> = None;
    let mut enforce_strict_certificate_binding: Option<bool> = None;
    let mut enforce_independent_basis_validation: Option<bool> = None;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                print_help();
                return Ok(());
            }
            "--key-file" => {
                if i + 1 < args.len() {
                    key_file = Some(PathBuf::from(&args[i + 1]));
                    i += 1;
                }
            }
            "--socket-path" => {
                if i + 1 < args.len() {
                    socket_path = PathBuf::from(&args[i + 1]);
                    i += 1;
                }
            }
            "--state-dir" => {
                if i + 1 < args.len() {
                    state_dir = PathBuf::from(&args[i + 1]);
                    i += 1;
                }
            }
            "--authority-id" => {
                if i + 1 < args.len() {
                    authority_id = args[i + 1].clone();
                    i += 1;
                }
            }
            "--daemon" => {
                daemon_mode = true;
            }
            "--allowed-client-uid" if i + 1 < args.len() => {
                allowed_client_uid = args[i + 1].parse().ok();
                i += 1;
            }
            "--allowed-client-user" if i + 1 < args.len() => {
                allowed_client_user = Some(args[i + 1].clone());
                i += 1;
            }
            "--presenter-id" if i + 1 < args.len() => {
                presenter_id = Some(args[i + 1].clone());
                i += 1;
            }
            "--presenter-pubkey" if i + 1 < args.len() => {
                presenter_pubkey = decode_hex_32(&args[i + 1]);
                i += 1;
            }
            "--pep-socket" if i + 1 < args.len() => {
                pep_socket = Some(PathBuf::from(&args[i + 1]));
                i += 1;
            }
            "--presenter-key-file" if i + 1 < args.len() => {
                presenter_key_file = Some(PathBuf::from(&args[i + 1]));
                i += 1;
            }
            "--enforce-strict-certificate-binding" => {
                enforce_strict_certificate_binding = Some(true);
            }
            "--disallow-strict-certificate-binding" => {
                enforce_strict_certificate_binding = Some(false);
            }
            "--enforce-independent-basis-validation" => {
                enforce_independent_basis_validation = Some(true);
            }
            "--disallow-independent-basis-validation" => {
                enforce_independent_basis_validation = Some(false);
            }
            unknown => {
                eprintln!("[ERROR] Unknown option: {}", unknown);
                print_help();
                std::process::exit(1);
            }
        }
        i += 1;
    }

    println!("======================================================================");
    println!("  K-ARGUS Zone 3A Capability Authority Daemon (v1.0.0-CANONICAL)");
    println!("  Authority ID: {}", authority_id);
    println!("  Governing ADRs: ADR-0004, ADR-0005, ADR-0007, ADR-0016");
    println!("======================================================================");

    // Fallback to environment variables if not passed via CLI (R-01)
    if key_file.is_none() {
        if let Ok(v) = std::env::var("KARGUS_AUTH_KEY_FILE") {
            let trimmed = v.trim();
            if !trimmed.is_empty() {
                key_file = Some(PathBuf::from(trimmed));
            }
        }
    }
    if allowed_client_user.is_none() {
        if let Ok(v) = std::env::var("KARGUS_ASSESS_USER") {
            let trimmed = v.trim();
            if !trimmed.is_empty() {
                allowed_client_user = Some(trimmed.to_string());
            }
        }
    }
    if allowed_client_uid.is_none() {
        if let Some(ref username) = allowed_client_user {
            match resolve_user_uid(username) {
                Ok(uid) => {
                    println!(
                        "[AUTH] Resolved allowed client user '{}' -> UID {}",
                        username, uid
                    );
                    allowed_client_uid = Some(uid);
                }
                Err(e) => {
                    eprintln!(
                        "[AUTH] Dynamic user resolution for '{}' ({}); checking UID fallback",
                        username, e
                    );
                }
            }
        }
    }
    if allowed_client_uid.is_none() {
        if let Ok(v) = std::env::var("KARGUS_ASSESS_UID") {
            if let Ok(uid) = v.trim().parse() {
                allowed_client_uid = Some(uid);
            }
        }
    }
    if presenter_id.is_none() {
        if let Ok(v) = std::env::var("KARGUS_PRESENTER_ID") {
            let trimmed = v.trim();
            if !trimmed.is_empty() {
                presenter_id = Some(trimmed.to_string());
            }
        }
    }
    if presenter_pubkey.is_none() {
        if let Ok(v) = std::env::var("KARGUS_PRESENTER_PUBKEY") {
            presenter_pubkey = decode_hex_32(&v);
        }
    }
    if pep_socket.is_none() {
        if let Ok(v) = std::env::var("KARGUS_PEP_SOCKET") {
            let trimmed = v.trim();
            if !trimmed.is_empty() {
                pep_socket = Some(PathBuf::from(trimmed));
            }
        }
    }
    if presenter_key_file.is_none() {
        if let Ok(v) = std::env::var("KARGUS_PRESENTER_KEY_FILE") {
            let trimmed = v.trim();
            if !trimmed.is_empty() {
                presenter_key_file = Some(PathBuf::from(trimmed));
            }
        }
    }
    if enforce_strict_certificate_binding.is_none() {
        if let Ok(v) = std::env::var("KARGUS_ENFORCE_STRICT_CERTIFICATE_BINDING") {
            enforce_strict_certificate_binding = Some(v == "1" || v.eq_ignore_ascii_case("true"));
        }
    }
    if enforce_independent_basis_validation.is_none() {
        if let Ok(v) = std::env::var("KARGUS_ENFORCE_INDEPENDENT_BASIS_VALIDATION") {
            enforce_independent_basis_validation = Some(v == "1" || v.eq_ignore_ascii_case("true"));
        }
    }

    let key_file = key_file
        .as_deref()
        .ok_or("--key-file is required; ephemeral authority identities are forbidden")?;
    let mut key_bytes = load_key(key_file)?;
    let mut policy_rules = PolicyRuleSet::default();
    if daemon_mode || enforce_strict_certificate_binding.unwrap_or(false) {
        policy_rules.enforce_strict_certificate_binding = true;
    }
    let should_enforce_basis = daemon_mode || enforce_independent_basis_validation.unwrap_or(false);
    if should_enforce_basis {
        policy_rules.enforce_independent_basis_validation = true;
    }
    let mut policy_engine = PolicyEngine::new(policy_rules);
    if should_enforce_basis {
        let mut evidence_store = InMemoryEvidenceTrustStore::new();
        evidence_store.enroll_signer("key-zone1-broker-01");
        let target_registry = InMemoryTargetRegistry::new();
        let cert_store = InMemoryCertificateStore::new();

        policy_engine = policy_engine
            .with_evidence_store(Arc::new(evidence_store))
            .with_target_registry(Arc::new(target_registry))
            .with_certificate_store(Arc::new(cert_store));
    }
    let minter = CapabilityMinter::new(
        authority_id,
        &key_bytes,
        "key-2026-v1".to_string(),
        policy_engine,
    );
    key_bytes.zeroize();

    let pubkey_bytes = minter.authority_public_key_bytes();
    let hex_pubkey: String = pubkey_bytes.iter().map(|b| format!("{:02x}", b)).collect();
    println!("[AUTH] Verifying Public Key: {}", hex_pubkey);

    if !daemon_mode {
        println!("[AUTH] Initialization sanity check passed. To start server, use --daemon");
        return Ok(());
    }

    let presenter_signing_key = if let Some(ref pk_file) = presenter_key_file {
        let mut pk_bytes = load_key(pk_file)?;
        let sk = SigningKey::from_bytes(&pk_bytes);
        pk_bytes.zeroize();
        let derived_pub = sk.verifying_key().to_bytes();
        if let Some(explicit_pub) = presenter_pubkey {
            if explicit_pub != derived_pub {
                return Err(
                    "Explicit --presenter-pubkey does not match --presenter-key-file verifying key"
                        .into(),
                );
            }
        } else {
            presenter_pubkey = Some(derived_pub);
        }
        println!(
            "[PRESENTER] Loaded presenter signing key from {}",
            pk_file.display()
        );
        Some(sk)
    } else {
        None
    };

    let allowed_client_uid =
        allowed_client_uid.ok_or("--allowed-client-uid is required in daemon mode")?;
    let presenter_id = presenter_id.ok_or("--presenter-id is required in daemon mode")?;
    let presenter_pubkey = presenter_pubkey.ok_or(
        "--presenter-pubkey or valid --presenter-key-file must be provided in daemon mode",
    )?;

    let mut sequence_store = PersistentTargetSequenceStore::open(&state_dir)?;
    println!(
        "[AUTH] Durable per-target sequence state opened at {}",
        state_dir.display()
    );

    // Prepare Unix Domain Socket
    let parent = socket_path.parent().ok_or("socket path has no parent")?;
    fs::create_dir_all(parent)?;
    let parent_meta = fs::symlink_metadata(parent)?;
    if parent_meta.file_type().is_symlink()
        || parent_meta.uid() != unsafe { libc::geteuid() }
        || parent_meta.permissions().mode() & 0o022 != 0
    {
        return Err("refusing unsafe authority socket directory".into());
    }
    if socket_path.exists() {
        if !fs::symlink_metadata(&socket_path)?.file_type().is_socket() {
            return Err("refusing to unlink non-socket authority path".into());
        }
        let _ = fs::remove_file(&socket_path);
    }

    let listener = UnixListener::bind(&socket_path)?;
    fs::set_permissions(&socket_path, fs::Permissions::from_mode(0o660))?;
    println!(
        "[IPC] Zone 3A UDS listener bound on: {}",
        socket_path.display()
    );

    AUTH_RUNNING.store(true, Ordering::SeqCst);
    install_signal_handlers();

    listener.set_nonblocking(true)?;

    while AUTH_RUNNING.load(Ordering::SeqCst) {
        match listener.accept() {
            Ok((stream, _addr)) => {
                let _ = stream.set_nonblocking(false);
                if let Err(error) = handle_client(
                    stream,
                    &minter,
                    &mut sequence_store,
                    allowed_client_uid,
                    PresenterBinding {
                        presenter_id: &presenter_id,
                        presenter_pubkey: &presenter_pubkey,
                        presenter_signing_key: presenter_signing_key.as_ref(),
                    },
                    pep_socket.as_deref(),
                ) {
                    eprintln!("[AUTH] rejected local authority request: {}", error);
                }
            }
            Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(e) => {
                eprintln!("[IPC] Accept error: {}", e);
            }
        }
    }

    println!("\n[AUTH] Shutting down Zone 3A Capability Authority daemon cleanly...");
    if socket_path.exists() {
        let _ = fs::remove_file(&socket_path);
    }
    println!("[AUTH] Socket unlinked. Terminated.");
    Ok(())
}

static AUTH_RUNNING: AtomicBool = AtomicBool::new(true);

extern "C" fn auth_signal_handler(_sig: libc::c_int) {
    AUTH_RUNNING.store(false, Ordering::SeqCst);
}

fn install_signal_handlers() {
    unsafe {
        libc::signal(libc::SIGINT, auth_signal_handler as *const () as usize);
        libc::signal(libc::SIGTERM, auth_signal_handler as *const () as usize);
    }
}

#[cfg(test)]
mod peer_credential_tests {
    use super::*;

    #[test]
    fn kernel_peer_uid_accepts_only_the_allowed_identity() {
        let (server, _client) = UnixStream::pair().expect("local credential oracle socket");
        let actual_uid = unsafe { libc::geteuid() };
        verify_peer_uid(&server, actual_uid).expect("kernel peer must match effective UID");
        let error = verify_peer_uid(&server, actual_uid ^ 1)
            .expect_err("different allowed UID must fail closed");
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    }
}
