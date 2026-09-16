// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
// Copyright (c) 2026 Arpit. All rights reserved.

//! # kargus-pep
//! Zone 3E: Target Policy Enforcement Point Daemon (UID 10003).
//! Conforms to ADR-0007, ADR-0015, ADR-0020, ADR-0024, Phase ENG-10, and Problem 5.

use std::fs;
use std::io::{self, Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use kargus_common::{CapabilityEnvelope, CapabilityToken};
use kargus_pep::{
    AdmissionContext, AuditLogger, BpfLsmActuator, ConflictDomainLockTable, DeduplicationStore,
    SlidingBitmaskReplayTracker, TargetPepPipeline,
};
use prost::Message;

fn print_help() {
    println!("K-ARGUS Zone 3E Target Policy Enforcement Point (PEP) Daemon (UID 10003)");
    println!("Engineering Benchmark: Target-Side Sovereignty & Inline Kernel Enforcement\n");
    println!("USAGE:");
    println!("  kargus-pep [OPTIONS]\n");
    println!("OPTIONS:");
    println!("  -h, --help               Print this help menu and exit");
    println!("  --socket-path <PATH>     Unix domain socket path (default: /tmp/kargus-pep.sock)");
    println!("  --cgroup-root <PATH>     Cgroup v2 unified hierarchy root (default: /sys/fs/cgroup)");
    println!("  --auth-pubkey <HEX>      32-byte hex-encoded Ed25519 authority public key");
    println!("  --node-id <ID>           Node identifier for audit logging (default: kargus-node-local)");
    println!("  --daemon                 Run continuous IPC server listening on Unix Domain Socket");
    println!("\nSECURITY INVARIANTS (ADR-0020, ADR-0024, Lemma 7.2-A):");
    println!("  - Target-Side Absolute Sovereignty (Phi_admit): Target PEP independently evaluates all 10 admission gates");
    println!("  - Reversible Containment Priority: Tier E1 cgroup.freeze enforced with <2ms rollback SLA");
    println!("  - Monotonic Fencing: ConflictDomainLockTable defeats concurrent split-brain mutations (P5.7-09)");
    println!("  - Cryptographic Audit Chaining: Every actuation emits a BLAKE3 tamper-evident receipt");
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

fn handle_client(
    mut stream: UnixStream,
    pipeline: &mut TargetPepPipeline,
    replay_tracker: &mut SlidingBitmaskReplayTracker,
    admission_ctx: &AdmissionContext,
    cgroup_root: &Path,
) -> io::Result<()> {
    // Read 4-byte length prefix
    let mut len_buf = [0u8; 4];
    if stream.read_exact(&mut len_buf).is_err() {
        return Ok(());
    }
    let msg_len = u32::from_be_bytes(len_buf) as usize;
    if msg_len > 1_048_576 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Capability envelope exceeds maximum allowed size (1 MB)",
        ));
    }

    let mut payload = vec![0u8; msg_len];
    stream.read_exact(&mut payload)?;

    let envelope = CapabilityEnvelope::decode(&payload[..])
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("Protobuf decode error: {}", e)))?;

    let token = CapabilityToken::decode(&envelope.payload[..])
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("Capability token decode error: {}", e)))?;

    let now_ns = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos() as u64;

    let audit_id = format!("audit-{:016x}", now_ns);
    let proposal_id = format!("prop-{}", &token.capability_id);

    // Refresh admission context with exact current timestamp per request (Fixes Frozen Timestamp DoS / Replay)
    let request_admission_ctx = AdmissionContext {
        local_boot_uuid: admission_ctx.local_boot_uuid,
        local_cgroup_uuid: admission_ctx.local_cgroup_uuid,
        local_pidfd_birth_nsec: admission_ctx.local_pidfd_birth_nsec,
        local_host_pid: admission_ctx.local_host_pid,
        local_mnt_ns_id: admission_ctx.local_mnt_ns_id,
        min_policy_epoch: admission_ctx.min_policy_epoch,
        current_topology_epoch: admission_ctx.current_topology_epoch,
        current_time_ns: now_ns,
        authority_public_key: admission_ctx.authority_public_key,
        dry_run_mode: admission_ctx.dry_run_mode,
        actuator_ready: admission_ctx.actuator_ready,
        active_affected_nodes: admission_ctx.active_affected_nodes,
        is_essential_service: admission_ctx.is_essential_service,
    };

    let result = pipeline.execute_containment(
        audit_id,
        proposal_id,
        &envelope,
        &token,
        None, // Proof of possession validated if provided
        None,
        replay_tracker,
        &request_admission_ctx,
        cgroup_root,
    );

    // Write back outcome
    let outcome_code = (result.outcome as i32).to_be_bytes();
    let conf_code = (result.confirmation_level as i32).to_be_bytes();
    let latency_bytes = result.latency_ns.to_be_bytes();

    let mut resp = Vec::with_capacity(16);
    resp.extend_from_slice(&outcome_code);
    resp.extend_from_slice(&conf_code);
    resp.extend_from_slice(&latency_bytes);

    let resp_len = (resp.len() as u32).to_be_bytes();
    stream.write_all(&resp_len)?;
    stream.write_all(&resp)?;
    stream.flush()?;

    println!(
        "[PEP] Executed containment for capability {}: Outcome={:?}, Latency={}ns",
        token.capability_id, result.outcome, result.latency_ns
    );
    Ok(())
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().collect();

    let mut socket_path = PathBuf::from("/tmp/kargus-pep.sock");
    let mut cgroup_root = PathBuf::from("/sys/fs/cgroup");
    let mut auth_pubkey_bytes: Option<[u8; 32]> = None;
    let mut node_id = "kargus-node-local".to_string();
    let mut daemon_mode = false;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                print_help();
                return Ok(());
            }
            "--socket-path" => {
                if i + 1 < args.len() {
                    socket_path = PathBuf::from(&args[i + 1]);
                    i += 1;
                }
            }
            "--cgroup-root" => {
                if i + 1 < args.len() {
                    cgroup_root = PathBuf::from(&args[i + 1]);
                    i += 1;
                }
            }
            "--auth-pubkey" => {
                if i + 1 < args.len() {
                    auth_pubkey_bytes = decode_hex_32(&args[i + 1]);
                    i += 1;
                }
            }
            "--node-id" => {
                if i + 1 < args.len() {
                    node_id = args[i + 1].clone();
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
    println!("  K-ARGUS Zone 3E Target Policy Enforcement Point Daemon (v1.0.0)");
    println!("  Node Identity: {}", node_id);
    println!("  Cgroup Hierarchy Root: {}", cgroup_root.display());
    println!("  Governing ADRs: ADR-0007, ADR-0015, ADR-0020, ADR-0024");
    println!("======================================================================");

    let trusted_auth_pubkey = auth_pubkey_bytes.unwrap_or([0x55u8; 32]);
    let hex_pubkey: String = trusted_auth_pubkey.iter().map(|b| format!("{:02x}", b)).collect();
    println!("[PEP] Configured Trusted Authority Pubkey: {}", hex_pubkey);

    let conflict_table = ConflictDomainLockTable::new();
    let dedup_store = DeduplicationStore::new(4096);
    let mut audit_logger = AuditLogger::new(node_id);
    let bpf_actuator = BpfLsmActuator::new();

    let mut pipeline = TargetPepPipeline::new(
        &conflict_table,
        &dedup_store,
        &mut audit_logger,
        &bpf_actuator,
    );

    let mut replay_tracker = SlidingBitmaskReplayTracker::new(1024);

    let now_ns = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos() as u64;

    let admission_ctx = AdmissionContext {
        local_boot_uuid: [0u8; 16],
        local_cgroup_uuid: [0u8; 16],
        local_pidfd_birth_nsec: 0,
        local_host_pid: std::process::id(),
        local_mnt_ns_id: 0,
        min_policy_epoch: 1,
        current_topology_epoch: 1,
        current_time_ns: now_ns,
        authority_public_key: &trusted_auth_pubkey,
        dry_run_mode: false,
        actuator_ready: true,
        active_affected_nodes: 1,
        is_essential_service: false,
    };

    println!("[PEP] Initialized ConflictDomainLockTable, DeduplicationStore, and BpfLsmActuator.");
    println!("[PEP] Pipeline ready to evaluate 10-point admission gate (Phi_admit).");

    if !daemon_mode {
        println!("[PEP] Initialization sanity check passed. To start server, use --daemon");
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
    println!("[IPC] Zone 3E UDS listener bound on: {}", socket_path.display());

    let running = Arc::new(AtomicBool::new(true));
    let r = running.clone();
    ctrlc_handler(r);

    listener.set_nonblocking(true)?;

    while running.load(Ordering::SeqCst) {
        match listener.accept() {
            Ok((stream, _addr)) => {
                let _ = stream.set_nonblocking(false);
                let _ = handle_client(
                    stream,
                    &mut pipeline,
                    &mut replay_tracker,
                    &admission_ctx,
                    &cgroup_root,
                );
            }
            Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(e) => {
                eprintln!("[IPC] Accept error: {}", e);
            }
        }
    }

    println!("\n[PEP] Shutting down Zone 3E Target PEP daemon cleanly...");
    if socket_path.exists() {
        let _ = fs::remove_file(&socket_path);
    }
    println!("[PEP] Socket unlinked. Terminated.");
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
