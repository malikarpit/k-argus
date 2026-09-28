// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
// Copyright (c) 2026 Arpit. All rights reserved.

//! # kargus-pep
//! Zone 3E: Target Policy Enforcement Point Daemon (UID 10003).
//! Conforms to ADR-0007, ADR-0015, ADR-0020, ADR-0024, Phase ENG-10, and Problem 5.

use std::fs;
use std::io::{self, Read, Write};
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::os::unix::io::AsRawFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use kargus_common::{
    try_monotonic_now_ns, try_wall_clock_now_ns, CapabilityEnvelope, CapabilityToken,
    ContainmentExecutionRequest,
};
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
    println!("  --socket-path <PATH>     Unix domain socket path (default: /run/kargus/kargus-pep.sock)");
    println!("  --cgroup-root <PATH>     Cgroup v2 unified hierarchy root (default: /sys/fs/cgroup)");
    println!("  --auth-pubkey <HEX>      32-byte hex-encoded Ed25519 authority public key");
    println!("  --allowed-client-uid <UID>  Required daemon-mode SO_PEERCRED allow-list entry");
    println!("  --node-id <ID>           Node identifier for audit logging (default: kargus-node-local)");
    println!("  --daemon                 Run continuous IPC server listening on Unix Domain Socket");
    println!("\nSECURITY INVARIANTS (ADR-0020, ADR-0024, Lemma 7.2-A):");
    println!("  - Target-Side Absolute Sovereignty (Phi_admit): Target PEP independently evaluates all 10 admission gates");
    println!("  - Cgroup freeze/thaw remains disabled until descriptor-pinned cgroup resolution is available");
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
    allowed_uid: u32,
) -> io::Result<()> {
    // A connected local peer must not hold the single-threaded reference
    // monitor indefinitely by sending a partial frame or refusing to read.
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
            "Capability envelope exceeds maximum allowed size (1 MB)",
        ));
    }

    let mut payload = vec![0u8; msg_len];
    stream.read_exact(&mut payload)?;

    let (envelope, presenter_pubkey, proof_of_possession_sig, presenter_execution_time_ns) = if let Ok(req) = ContainmentExecutionRequest::decode(&payload[..]) {
        if let Some(env) = req.envelope {
            let pk = if req.presenter_public_key.is_empty() { None } else { Some(req.presenter_public_key) };
            let pop = if req.proof_of_possession_sig.is_empty() { None } else { Some(req.proof_of_possession_sig) };
            (env, pk, pop, Some(req.execution_time_ns))
        } else {
            let env = CapabilityEnvelope::decode(&payload[..])
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("Protobuf decode error: {}", e)))?;
            (env, None, None, None)
        }
    } else {
        let env = CapabilityEnvelope::decode(&payload[..])
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("Protobuf decode error: {}", e)))?;
        (env, None, None, None)
    };

    let token = CapabilityToken::decode(&envelope.payload[..])
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("Capability token decode error: {}", e)))?;

    let now_ns = try_monotonic_now_ns()?;
    let now_wall_unix_ns = try_wall_clock_now_ns()?;
    let key_lifecycle_time_unix_sec = now_wall_unix_ns / 1_000_000_000;

    let audit_id = format!("audit-{:016x}", now_ns);
    let proposal_id = format!("prop-{}", &token.capability_id);

    // Refresh admission context with exact current timestamp per request (Fixes Frozen Timestamp DoS / Replay)
    let mut request_admission_ctx = admission_ctx.clone();
    request_admission_ctx.current_time_ns = now_ns;
    request_admission_ctx.presenter_execution_time_ns = presenter_execution_time_ns;
    request_admission_ctx.current_wall_time_unix_ns = now_wall_unix_ns;
    request_admission_ctx.key_lifecycle_time_unix_sec = key_lifecycle_time_unix_sec;

    let result = pipeline.execute_containment(
        audit_id,
        proposal_id,
        &envelope,
        &token,
        proof_of_possession_sig.as_deref(),
        presenter_pubkey.as_deref(),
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

fn verify_peer_uid(stream: &UnixStream, allowed_uid: u32) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    {
        let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
        let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        let result = unsafe {
            libc::getsockopt(
                stream.as_raw_fd(), libc::SOL_SOCKET, libc::SO_PEERCRED,
                &mut cred as *mut libc::ucred as *mut libc::c_void,
                &mut len,
            )
        };
        if result != 0 || len as usize != std::mem::size_of::<libc::ucred>() {
            return Err(io::Error::last_os_error());
        }
        if cred.uid != allowed_uid {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, "UDS peer UID is not authorized"));
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (stream, allowed_uid);
        return Err(io::Error::new(io::ErrorKind::Unsupported, "secure peer credential validation is required"));
    }
    Ok(())
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().collect();

    let mut socket_path = PathBuf::from("/run/kargus/kargus-pep.sock");
    let mut cgroup_root = PathBuf::from("/sys/fs/cgroup");
    let mut auth_pubkey_bytes: Option<[u8; 32]> = None;
    let mut node_id = "kargus-node-local".to_string();
    let mut daemon_mode = false;
    let mut allowed_client_uid: Option<u32> = None;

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
            "--allowed-client-uid" if i + 1 < args.len() => {
                allowed_client_uid = args[i + 1].parse().ok();
                i += 1;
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

    let trusted_auth_pubkey = auth_pubkey_bytes.ok_or("--auth-pubkey is required; built-in authority keys are forbidden")?;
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

    // Process-local replay state is not restart-safe. Keep the PEP actuator
    // gate disabled until a durable, crash-consistent replay store is wired.
    let mut replay_tracker = SlidingBitmaskReplayTracker::new(1024);

    let now_ns = try_monotonic_now_ns()?;
    let now_wall_unix_ns = try_wall_clock_now_ns()?;

    let admission_ctx = AdmissionContext {
        local_boot_uuid: [0u8; 16],
        local_cgroup_uuid: [0u8; 16],
        local_pidfd_birth_nsec: 0,
        local_host_pid: std::process::id(),
        local_mnt_ns_id: 0,
        min_policy_epoch: 1,
        current_topology_epoch: 1,
        current_time_ns: now_ns,
        presenter_execution_time_ns: None,
        current_wall_time_unix_ns: now_wall_unix_ns,
        key_lifecycle_time_unix_sec: now_wall_unix_ns / 1_000_000_000,
        authority_public_key: &trusted_auth_pubkey,
        key_ring: None,
        dry_run_mode: false,
        // No live BPF/XDP/cgroup backend is wired into this PEP build.
        actuator_ready: false,
        active_affected_nodes: 1,
        is_essential_service: false,
    };

    println!("[PEP] Initialized local admission and audit state.");
    println!("[PEP] PEP IPC requires presenter proof-of-possession; missing or invalid proof is rejected. Kernel actuators remain unavailable until verified backends are wired.");

    if !daemon_mode {
        println!("[PEP] Initialization sanity check passed. To start server, use --daemon");
        return Ok(());
    }

    let allowed_client_uid = allowed_client_uid.ok_or("--allowed-client-uid is required in daemon mode")?;

    // Prepare Unix Domain Socket
    let parent = socket_path.parent().ok_or("socket path has no parent")?;
    fs::create_dir_all(parent)?;
    let parent_meta = fs::symlink_metadata(parent)?;
    if parent_meta.file_type().is_symlink()
        || parent_meta.uid() != unsafe { libc::geteuid() }
        || parent_meta.permissions().mode() & 0o022 != 0
    {
        return Err("refusing unsafe PEP socket directory".into());
    }
    if socket_path.exists() {
        if !fs::symlink_metadata(&socket_path)?.file_type().is_socket() {
            return Err("refusing to unlink non-socket PEP path".into());
        }
        fs::remove_file(&socket_path)?;
    }

    let listener = UnixListener::bind(&socket_path)?;
    fs::set_permissions(&socket_path, fs::Permissions::from_mode(0o660))?;
    println!("[IPC] Zone 3E UDS listener bound on: {}", socket_path.display());

    PEP_RUNNING.store(true, Ordering::SeqCst);
    install_signal_handlers();

    listener.set_nonblocking(true)?;

    while PEP_RUNNING.load(Ordering::SeqCst) {
        match listener.accept() {
            Ok((stream, _addr)) => {
                let _ = stream.set_nonblocking(false);
                let _ = handle_client(
                    stream,
                    &mut pipeline,
                    &mut replay_tracker,
                    &admission_ctx,
                    &cgroup_root,
                    allowed_client_uid,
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

static PEP_RUNNING: AtomicBool = AtomicBool::new(true);

extern "C" fn pep_signal_handler(_sig: libc::c_int) {
    PEP_RUNNING.store(false, Ordering::SeqCst);
}

fn install_signal_handlers() {
    unsafe {
        libc::signal(libc::SIGINT, pep_signal_handler as *const () as usize);
        libc::signal(libc::SIGTERM, pep_signal_handler as *const () as usize);
    }
}
