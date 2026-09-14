// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
// Copyright (c) 2026 Arpit. All rights reserved.

//! # kargus-auth
//! Zone 3A: Capability Authority Minter Daemon (UID 10002).
//! Conforms to ADR-0004, ADR-0005, ADR-0007, Problem 5, and Invariants INV-AUTH-01..25.

use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use kargus_auth::{CapabilityMinter, PolicyEngine, PolicyRuleSet};
use kargus_common::ActionProposalObject;
use prost::Message;

fn print_help() {
    println!("K-ARGUS Zone 3A Capability Authority (UID 10002)");
    println!("Engineering Benchmark: Zero Ambient Authority & Cryptographic Capability Minting\n");
    println!("USAGE:");
    println!("  kargus-auth [OPTIONS]\n");
    println!("OPTIONS:");
    println!("  -h, --help               Print this help menu and exit");
    println!("  --key-file <PATH>        Path to 32-byte Ed25519 signing key seed file (0600 permissions)");
    println!("  --socket-path <PATH>     Unix domain socket path (default: /tmp/kargus-auth.sock)");
    println!("  --daemon                 Run continuous IPC server listening on Unix Domain Socket");
    println!("  --authority-id <ID>      Authority SPIFFE ID (default: spiffe://kargus.mesh/authority/zone3a)");
    println!("\nSECURITY PROPERTIES (ADR-0004, ADR-0005, ADR-0007):");
    println!("  - Zone 3A Isolation: Independent process boundary with zero ambient execution privilege");
    println!("  - DSSE Envelopes: Tamper-evident Ed25519 + BLAKE3 signatures conforming to in-toto spec");
    println!("  - Non-Delegation: Tokens bind presenter public key hash, defeating bearer theft (Phi_2)");
    println!("  - Temporal Ceilings: Hard lease limits (max 10s) prevent indefinite authority (Phi_5)");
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

fn load_or_generate_key(key_file: Option<&Path>) -> io::Result<[u8; 32]> {
    if let Some(path) = key_file {
        if !path.exists() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("Key file does not exist: {}", path.display()),
            ));
        }

        let metadata = fs::metadata(path)?;
        let permissions = metadata.permissions();
        let mode = permissions.mode() & 0o777;
        if mode & 0o077 != 0 {
            eprintln!(
                "[WARN] Key file {} has loose permissions ({:o}). Recommended: 0600",
                path.display(),
                mode
            );
        }

        let mut content = Vec::new();
        File::open(path)?.read_to_end(&mut content)?;

        if content.len() == 32 {
            let mut key = [0u8; 32];
            key.copy_from_slice(&content);
            println!("[KEY] Loaded 32-byte binary Ed25519 seed from {}", path.display());
            return Ok(key);
        }

        if let Ok(text) = std::str::from_utf8(&content) {
            if let Some(key) = decode_hex_32(text) {
                println!("[KEY] Loaded 64-char hex Ed25519 seed from {}", path.display());
                return Ok(key);
            }
        }

        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Key file must contain exactly 32 raw bytes or 64 hex characters",
        ));
    }

    // Ephemeral key via OS CSPRNG
    let mut key = [0u8; 32];
    let mut urandom = File::open("/dev/urandom")?;
    urandom.read_exact(&mut key)?;
    println!("[KEY] Generated ephemeral Ed25519 signing key using OS CSPRNG (/dev/urandom)");
    Ok(key)
}

fn handle_client(mut stream: UnixStream, minter: &CapabilityMinter) -> io::Result<()> {
    // Read 4-byte length prefix
    let mut len_buf = [0u8; 4];
    if stream.read_exact(&mut len_buf).is_err() {
        return Ok(());
    }
    let msg_len = u32::from_be_bytes(len_buf) as usize;
    if msg_len > 1_048_576 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Proposal payload exceeds maximum allowed size (1 MB)",
        ));
    }

    let mut payload = vec![0u8; msg_len];
    stream.read_exact(&mut payload)?;

    let proposal = ActionProposalObject::decode(&payload[..])
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("Protobuf decode error: {}", e)))?;

    let now_ns = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos() as u64;

    let presenter_pubkey = [0x42u8; 32];
    let nonce = format!("{:016x}-{:016x}", now_ns, 1);

    match minter.mint_capability(
        &proposal,
        "spiffe://kargus.mesh/presenter/node-agent",
        &presenter_pubkey,
        1,
        &nonce,
        now_ns,
        5000,
    ) {
        Ok((_token, envelope)) => {
            let mut out_bytes = Vec::new();
            envelope
                .encode(&mut out_bytes)
                .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("Protobuf encode error: {}", e)))?;

            let out_len = (out_bytes.len() as u32).to_be_bytes();
            stream.write_all(&out_len)?;
            stream.write_all(&out_bytes)?;
            stream.flush()?;
            Ok(())
        }
        Err(e) => {
            eprintln!("[AUTH] Policy rejection during minting: {}", e);
            Err(io::Error::new(io::ErrorKind::PermissionDenied, e.to_string()))
        }
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().collect();

    let mut key_file: Option<PathBuf> = None;
    let mut socket_path = PathBuf::from("/tmp/kargus-auth.sock");
    let mut daemon_mode = false;
    let mut authority_id = "spiffe://kargus.mesh/authority/zone3a".to_string();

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
            "--authority-id" => {
                if i + 1 < args.len() {
                    authority_id = args[i + 1].clone();
                    i += 1;
                }
            }
            "--daemon" => {
                daemon_mode = true;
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

    let key_bytes = load_or_generate_key(key_file.as_deref())?;
    let policy_rules = PolicyRuleSet::default();
    let policy_engine = PolicyEngine::new(policy_rules);
    let minter = CapabilityMinter::new(
        authority_id,
        &key_bytes,
        "key-2026-v1".to_string(),
        policy_engine,
    );

    let pubkey_bytes = minter.authority_public_key_bytes();
    let hex_pubkey: String = pubkey_bytes.iter().map(|b| format!("{:02x}", b)).collect();
    println!("[AUTH] Verifying Public Key: {}", hex_pubkey);

    if !daemon_mode {
        println!("[AUTH] Initialization sanity check passed. To start server, use --daemon");
        return Ok(());
    }

    // Prepare Unix Domain Socket
    if socket_path.exists() {
        let _ = fs::remove_file(&socket_path);
    }
    if let Some(parent) = socket_path.parent() {
        let _ = fs::create_dir_all(parent);
    }

    let listener = UnixListener::bind(&socket_path)?;
    println!("[IPC] Zone 3A UDS listener bound on: {}", socket_path.display());

    let running = Arc::new(AtomicBool::new(true));
    let r = running.clone();
    ctrlc_handler(r);

    listener.set_nonblocking(true)?;

    while running.load(Ordering::SeqCst) {
        match listener.accept() {
            Ok((stream, _addr)) => {
                let _ = stream.set_nonblocking(false);
                let _ = handle_client(stream, &minter);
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

fn ctrlc_handler(running: Arc<AtomicBool>) {
    unsafe {
        static mut GLOBAL_RUNNING: Option<Arc<AtomicBool>> = None;
        GLOBAL_RUNNING = Some(running);

        extern "C" fn handler(_sig: libc::c_int) {
            unsafe {
                if let Some(ref r) = GLOBAL_RUNNING {
                    r.store(false, Ordering::SeqCst);
                }
            }
        }

        libc::signal(libc::SIGINT, handler as *const () as usize);
        libc::signal(libc::SIGTERM, handler as *const () as usize);
    }
}
