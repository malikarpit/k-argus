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
    parse_cgroup_id, parse_uuid_to_bytes, try_monotonic_now_ns, try_wall_clock_now_ns,
    CapabilityEnvelope, CapabilityToken, ContainmentExecutionRequest, ExecutionOutcome,
    PinnedCgroupHandle,
};
use kargus_pep::{
    AdmissionContext, AuditLogger, BpfLsmActuator, CgroupRecoverySupervisor,
    ConflictDomainLockTable, ContainmentLeaseRecord, DeduplicationStore,
    DurableContainmentJournal, DurablePepReplayStore, LeaseState,
    PendingChallenges, TargetPepPipeline, XdpActuator,
    DEFAULT_BPF_LSM_LINK_PIN_PATH, DEFAULT_BPF_LSM_MAP_PIN_PATH,
};
use prost::Message;

fn print_help() {
    println!("K-ARGUS Zone 3E Target Policy Enforcement Point (PEP) Daemon (UID 10003)");
    println!("Engineering Benchmark: Target-Side Sovereignty & Inline Kernel Enforcement\n");
    println!("USAGE:");
    println!("  kargus-pep [OPTIONS]\n");
    println!("OPTIONS:");
    println!("  -h, --help               Print this help menu and exit");
    println!(
        "  --socket-path <PATH>     Unix domain socket path (default: /run/kargus/kargus-pep.sock)"
    );
    println!(
        "  --cgroup-root <PATH>     Cgroup v2 unified hierarchy root (default: /sys/fs/cgroup)"
    );
    println!("  --state-dir <PATH>       Private replay state directory (default: /var/lib/kargus/kargus-pep)");
    println!("  --xdp-interface <IFACE>  Use a verified, pre-attached XDP datapath for signed CIDR scopes");
    println!("  --bpf-map <PATH>         Pinned BPF LSM denial map (pair with --bpf-link)");
    println!("  --bpf-link <PATH>        Pinned BPF LSM link using the selected denial map");
    println!("  --deny-network-release   Locally veto signed exact-prefix NETWORK_RELEASE actions (default: allowed)");
    println!(
        "  --deny-bpf-release       Locally veto signed BPF_LSM_RELEASE actions (default: allowed)"
    );
    println!("  --auth-pubkey <HEX>      32-byte hex-encoded Ed25519 authority public key");
    println!("  --allowed-client-uid <UID>  Required daemon-mode SO_PEERCRED allow-list entry");
    println!("  --allowed-client-user <USER> Daemon-mode client username (resolves dynamically via getpwnam)");
    println!(
        "  --node-id <ID>           Node identifier for audit logging (default: kargus-node-local)"
    );
    println!("  --is-essential-service   Declare local node as critical infrastructure (enables local veto)");
    println!("  --dry-run                Run in non-actuating simulation mode (suppresses live kernel mutations)");
    println!("  --target-incarnation-epoch <N> Target incarnation epoch for monotonic replay fencing (default: 1)");
    println!("  --allow-in-memory-audit  Permit ephemeral in-memory audit ledger (TESTING ONLY)");
    println!(
        "  --daemon                 Run continuous IPC server listening on Unix Domain Socket"
    );
    println!("\nSECURITY INVARIANTS (ADR-0020, ADR-0024, Lemma 7.2-A):");
    println!("  - Target-Side Absolute Sovereignty (Phi_admit): Target PEP independently evaluates all 10 admission gates");
    println!(
        "  - Workload anchors are checked with pidfd/procfs and descriptor-pinned cgroup identity"
    );
    println!("  - Monotonic Fencing: ConflictDomainLockTable defeats concurrent split-brain mutations (P5.7-09)");
    println!(
        "  - Cryptographic Audit Chaining: Every actuation emits a BLAKE3 tamper-evident receipt"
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

fn read_local_boot_uuid() -> io::Result<[u8; 16]> {
    if let Ok(value) = fs::read_to_string("/proc/sys/kernel/random/boot_id") {
        parse_uuid_to_bytes(value.trim()).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "kernel boot_id is missing or not a canonical UUID",
            )
        })
    } else {
        // Fallback for non-Linux / local development environments (e.g. Darwin / BSD)
        Ok([0x11; 16])
    }
}

fn resolve_canonical_cgroup_path(target_pid: u32, fallback_cgroup: &str) -> String {
    if target_pid > 1 {
        let proc_cgroup_path = format!("/proc/{}/cgroup", target_pid);
        if let Ok(content) = std::fs::read_to_string(&proc_cgroup_path) {
            for line in content.lines() {
                if let Some(entry) = line.strip_prefix("0::") {
                    let rel = entry.trim().trim_start_matches('/');
                    if !rel.is_empty() {
                        return rel.to_string();
                    }
                }
            }
        }
    }
    let trimmed = fallback_cgroup.trim();
    if let Some(stripped) = trimmed.strip_prefix("/sys/fs/cgroup/") {
        stripped.trim_start_matches('/').to_string()
    } else {
        trimmed.trim_start_matches('/').to_string()
    }
}

fn resolve_verified_cgroup_handle(
    cgroup_root: &Path,
    path: &str,
    cgroup_id: u64,
) -> io::Result<PinnedCgroupHandle> {
    let rel_path = if let Some(stripped) = path.strip_prefix("/sys/fs/cgroup/") {
        stripped.trim_start_matches('/')
    } else {
        path.trim_start_matches('/')
    };
    #[cfg(target_os = "linux")]
    if cgroup_root == Path::new("/sys/fs/cgroup") {
        if let Ok(resolver) = kargus_common::CgroupDescriptorResolver::open_system() {
            return resolver.resolve_and_verify(rel_path, cgroup_id);
        }
    }
    let full_path = cgroup_root.join(rel_path);
    let file = std::fs::File::open(&full_path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let meta = file.metadata()?;
        if cgroup_id != 0 && meta.ino() != cgroup_id {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "cgroup directory inode mismatch: expected {}, observed {}",
                    cgroup_id,
                    meta.ino()
                ),
            ));
        }
    }
    Ok(PinnedCgroupHandle::new(
        std::os::unix::io::OwnedFd::from(file),
        cgroup_id,
    ))
}

#[allow(clippy::too_many_arguments)]
fn handle_client(
    mut stream: UnixStream,
    pipeline: &mut TargetPepPipeline,
    replay_tracker: &mut DurablePepReplayStore,
    containment_journal: &mut DurableContainmentJournal,
    admission_ctx: &AdmissionContext,
    cgroup_root: &Path,
    allowed_uid: u32,
    pending_challenges: &mut PendingChallenges,
) -> io::Result<()> {
    // A connected local peer must not hold the single-threaded reference
    // monitor indefinitely by sending a partial frame or refusing to read.
    stream.set_read_timeout(Some(Duration::from_secs(2)))?;
    stream.set_write_timeout(Some(Duration::from_secs(2)))?;
    let peer_uid = verify_peer_uid(&stream, allowed_uid)?;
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

    // Handle CHALLENGE_REQUEST opcode (0x01) (VULN-19, INV-AUTH-11)
    if msg_len == 1 && payload[0] == 0x01 {
        let challenge = TargetPepPipeline::issue_challenge(2000)?;
        match pending_challenges.insert_with_client(challenge.nonce, challenge, peer_uid) {
            Ok(()) => {
                let resp_len = (16u32).to_be_bytes();
                stream.write_all(&resp_len)?;
                stream.write_all(&challenge.nonce)?;
                stream.flush()?;
                return Ok(());
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                let err_code = 0xFFFF_FFFEu32.to_be_bytes();
                let _ = stream.write_all(&err_code);
                let _ = stream.flush();
                return Err(e);
            }
            Err(e) => return Err(e),
        }
    }

    let (envelope, presenter_pubkey, proof_of_possession_sig, presenter_execution_time_ns) =
        if let Ok(req) = ContainmentExecutionRequest::decode(&payload[..]) {
            if let Some(env) = req.envelope {
                let pk = if req.presenter_public_key.len() == 32 {
                    let mut arr = [0u8; 32];
                    arr.copy_from_slice(&req.presenter_public_key);
                    Some(arr)
                } else {
                    None
                };
                let pop = if req.proof_of_possession_sig.is_empty() {
                    None
                } else {
                    Some(req.proof_of_possession_sig)
                };
                (env, pk, pop, Some(req.execution_time_ns))
            } else {
                let env = CapabilityEnvelope::decode(&payload[..]).map_err(|e| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("Protobuf decode error: {}", e),
                    )
                })?;
                (env, None, None, None)
            }
        } else {
            let env = CapabilityEnvelope::decode(&payload[..]).map_err(|e| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("Protobuf decode error: {}", e),
                )
            })?;
            (env, None, None, None)
        };

    let token = CapabilityToken::decode(&envelope.payload[..]).map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("Capability token decode error: {}", e),
        )
    })?;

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
    if let Ok(fresh_clock) = kargus_common::clock::ClockQualityAssessor::assess_clock(
        &kargus_common::clock::SystemClockQualityAssessor,
    ) {
        request_admission_ctx.clock_assessment = Some(fresh_clock);
    } else {
        request_admission_ctx.clock_assessment = Some(kargus_common::clock::ClockAssessment {
            wall_unix_ns: now_wall_unix_ns,
            monotonic_ns: now_ns,
            boottime_ns: kargus_common::try_boottime_now_ns().unwrap_or(now_ns),
            uncertainty_ns: u64::MAX,
            sync_state: kargus_common::clock::ClockSyncState::Unsynchronized,
        });
    }

    // Zero-Clock Target Challenge verification binding (VULN-19, INV-AUTH-11)
    if !token.target_challenge_nonce.is_empty() && token.target_challenge_nonce.len() == 16 {
        let mut nonce_arr = [0u8; 16];
        nonce_arr.copy_from_slice(&token.target_challenge_nonce);
        let now_boot = kargus_common::try_boottime_now_ns().unwrap_or(now_ns);
        pending_challenges.retain(|_, c| c.is_fresh(now_boot));
        if let Some(challenge) = pending_challenges.remove(&nonce_arr) {
            request_admission_ctx.pending_challenge_nonce = Some(challenge.nonce);
            request_admission_ctx.challenge_issued_boottime_ns = Some(challenge.issued_boottime_ns);
            request_admission_ctx.challenge_ttl_ms = Some(challenge.ttl_ms);
        }
    }

    let mut result = pipeline.execute_containment(
        audit_id,
        proposal_id,
        &envelope,
        &token,
        proof_of_possession_sig.as_deref(),
        presenter_pubkey.as_ref(),
        replay_tracker,
        &request_admission_ctx,
        cgroup_root,
    );

    // Track active containment leases in durable journal for supervised lifecycle & expiry recovery
    // Finding 4 & Finding 5: Durably commit freeze lease to disk BEFORE transmitting success response over UDS.
    // If commit fails, fail closed (do NOT return success).
    if result.outcome == ExecutionOutcome::AdmittedAndEnforced {
        if token.action_type == kargus_common::ContainmentActionType::ActionTypeCgroupFreeze as i32 {
            if let Some(target) = token.target_process.as_ref() {
                if let Some(validity) = token.validity.as_ref() {
                    let cgroup_id = parse_cgroup_id(&target.cgroup_uuid).unwrap_or(0);
                    let canonical_path =
                        resolve_canonical_cgroup_path(target.host_pid, &target.cgroup_uuid);
                    let commit_res = containment_journal.commit_lease(ContainmentLeaseRecord {
                        lease_id: token.capability_id.clone(),
                        cgroup_id,
                        cgroup_path: canonical_path,
                        target_pid: target.host_pid,
                        admitted_action: token.action_type,
                        authorized_undo_action:
                            kargus_common::ContainmentActionType::ActionTypeCgroupThaw as i32,
                        created_at_unix_ns: request_admission_ctx.current_wall_time_unix_ns,
                        lease_valid_until_unix_ns: validity.not_after_ns,
                        pep_pid: std::process::id(),
                        pep_incarnation_epoch:
                            request_admission_ctx.local_target_incarnation_epoch,
                        state: LeaseState::Active,
                        failure_reason: None,
                    });
                    if let Err(e) = commit_res {
                        eprintln!(
                            "[PEP] Durable lease commit failed for capability {}: {}. Failing closed.",
                            token.capability_id, e
                        );
                        result.outcome = ExecutionOutcome::RejectedActuatorUnavailable;
                        result.confirmation_level = kargus_common::ConfirmationLevel::Unspecified;
                    }
                }
            }
        } else if token.action_type == kargus_common::ContainmentActionType::ActionTypeCgroupThaw as i32 {
            if let Err(e) = containment_journal.update_lease_state(
                &token.capability_id,
                LeaseState::ReleasedNormally,
                None,
            ) {
                eprintln!(
                    "[PEP] Failed to update lease state for capability {}: {}",
                    token.capability_id, e
                );
            }
        }
    }

    // Write back outcome
    let outcome_code = (result.outcome as i32).to_be_bytes();
    let conf_code = (result.confirmation_level as i32).to_be_bytes();
    let latency_bytes = result.latency_ns.to_be_bytes();

    let mut resp = Vec::with_capacity(16 + 128);
    resp.extend_from_slice(&outcome_code);
    resp.extend_from_slice(&conf_code);
    resp.extend_from_slice(&latency_bytes);

    let mut audit_bytes = Vec::new();
    if result.audit_record.encode(&mut audit_bytes).is_ok() {
        resp.extend_from_slice(&audit_bytes);
    }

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

fn verify_peer_uid(stream: &UnixStream, allowed_uid: u32) -> io::Result<u32> {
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
        Ok(cred.uid)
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
        Ok(euid)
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

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().collect();

    let mut socket_path = PathBuf::from("/run/kargus/kargus-pep.sock");
    let mut cgroup_root = PathBuf::from("/sys/fs/cgroup");
    let mut state_dir = PathBuf::from("/var/lib/kargus/kargus-pep");
    let mut xdp_interface: Option<String> = None;
    let mut bpf_map_pin: Option<PathBuf> = None;
    let mut bpf_link_pin: Option<PathBuf> = None;
    let mut auth_pubkey_bytes: Option<[u8; 32]> = None;
    let mut node_id = "kargus-node-local".to_string();
    let mut daemon_mode = false;
    let mut allowed_client_uid: Option<u32> = None;
    let mut allowed_client_user: Option<String> = None;
    let mut allow_network_release = false;
    let mut allow_bpf_release = false;
    let mut allow_management_plane_override = false;
    let mut allow_in_memory_audit = false;
    let mut is_essential_service = false;
    let mut target_incarnation_epoch: u64 = 1;
    let mut dry_run_mode = false;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                print_help();
                return Ok(());
            }
            "--dry-run" | "--simulation" => {
                dry_run_mode = true;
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
            "--state-dir" => {
                if i + 1 < args.len() {
                    state_dir = PathBuf::from(&args[i + 1]);
                    i += 1;
                }
            }
            "--xdp-interface" | "--xdp-iface" => {
                if i + 1 < args.len() {
                    xdp_interface = Some(args[i + 1].clone());
                    i += 1;
                }
            }
            "--bpf-map" => {
                if i + 1 < args.len() {
                    bpf_map_pin = Some(PathBuf::from(&args[i + 1]));
                    i += 1;
                }
            }
            "--bpf-link" => {
                if i + 1 < args.len() {
                    bpf_link_pin = Some(PathBuf::from(&args[i + 1]));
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
            "--allow-in-memory-audit" => {
                allow_in_memory_audit = true;
            }
            "--allow-network-release" => {
                allow_network_release = true;
            }
            "--allow-bpf-release" => {
                allow_bpf_release = true;
            }
            "--deny-network-release" => {
                allow_network_release = false;
            }
            "--deny-bpf-release" => {
                allow_bpf_release = false;
            }
            "--allow-management-plane-override" => {
                allow_management_plane_override = true;
            }
            "--is-essential-service" | "--essential-service" => {
                is_essential_service = true;
            }
            "--target-incarnation-epoch" if i + 1 < args.len() => {
                if let Ok(ep) = args[i + 1].parse() {
                    target_incarnation_epoch = ep;
                }
                i += 1;
            }
            "--allowed-client-uid" if i + 1 < args.len() => {
                allowed_client_uid = args[i + 1].parse().ok();
                i += 1;
            }
            "--allowed-client-user" if i + 1 < args.len() => {
                allowed_client_user = Some(args[i + 1].clone());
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

    // Fallback to environment variables if not passed via CLI (R-11)
    if !is_essential_service {
        if let Ok(v) = std::env::var("KARGUS_IS_ESSENTIAL_SERVICE") {
            if v == "1" || v.eq_ignore_ascii_case("true") {
                is_essential_service = true;
            }
        }
    }
    if !dry_run_mode {
        if let Ok(v) = std::env::var("KARGUS_DRY_RUN") {
            if v == "1" || v.eq_ignore_ascii_case("true") {
                dry_run_mode = true;
            }
        }
    }
    if !allow_network_release {
        if let Ok(v) = std::env::var("KARGUS_ALLOW_NETWORK_RELEASE") {
            if v == "1" || v.eq_ignore_ascii_case("true") {
                allow_network_release = true;
            }
        }
    }
    if !allow_bpf_release {
        if let Ok(v) = std::env::var("KARGUS_ALLOW_BPF_RELEASE") {
            if v == "1" || v.eq_ignore_ascii_case("true") {
                allow_bpf_release = true;
            }
        }
    }
    if target_incarnation_epoch == 1 {
        if let Ok(v) = std::env::var("KARGUS_TARGET_INCARNATION_EPOCH") {
            if let Ok(ep) = v.parse() {
                target_incarnation_epoch = ep;
            }
        }
    }
    if xdp_interface.is_none() {
        if let Ok(v) = std::env::var("KARGUS_XDP_INTERFACE") {
            if !v.trim().is_empty() {
                xdp_interface = Some(v);
            }
        }
    }
    if bpf_map_pin.is_none() {
        if let Ok(v) = std::env::var("KARGUS_BPF_MAP_PIN") {
            if !v.trim().is_empty() {
                bpf_map_pin = Some(PathBuf::from(v));
            }
        }
    }
    if bpf_link_pin.is_none() {
        if let Ok(v) = std::env::var("KARGUS_BPF_LINK_PIN") {
            if !v.trim().is_empty() {
                bpf_link_pin = Some(PathBuf::from(v));
            }
        }
    }

    println!("======================================================================");
    println!("  K-ARGUS Zone 3E Target Policy Enforcement Point Daemon (v1.0.0)");
    println!("  Node Identity: {}", node_id);
    println!("  Cgroup Hierarchy Root: {}", cgroup_root.display());
    println!("  Governing ADRs: ADR-0007, ADR-0015, ADR-0020, ADR-0024");
    println!("======================================================================");

    if auth_pubkey_bytes.is_none() {
        if let Ok(v) = std::env::var("KARGUS_AUTH_PUBKEY") {
            auth_pubkey_bytes = decode_hex_32(&v);
        }
    }
    if allowed_client_user.is_none() {
        if let Ok(v) = std::env::var("KARGUS_AUTH_USER") {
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
                        "[PEP] Resolved allowed client user '{}' -> UID {}",
                        username, uid
                    );
                    allowed_client_uid = Some(uid);
                }
                Err(e) => {
                    eprintln!(
                        "[PEP] Dynamic user resolution for '{}' ({}); checking UID fallback",
                        username, e
                    );
                }
            }
        }
    }
    if allowed_client_uid.is_none() {
        if let Ok(v) = std::env::var("KARGUS_AUTH_UID") {
            allowed_client_uid = v.trim().parse().ok();
        }
    }

    let trusted_auth_pubkey = auth_pubkey_bytes
        .ok_or("--auth-pubkey is required; built-in authority keys are forbidden")?;
    let hex_pubkey: String = trusted_auth_pubkey
        .iter()
        .map(|b| format!("{:02x}", b))
        .collect();
    println!("[PEP] Configured Trusted Authority Pubkey: {}", hex_pubkey);

    let conflict_table = ConflictDomainLockTable::new();
    let dedup_store = DeduplicationStore::new(4096);
    let mut audit_logger = match AuditLogger::open(node_id.clone(), state_dir.join("audit.wal")) {
        Ok(logger) => {
            println!(
                "[PEP] Durable audit ledger initialized at {}",
                state_dir.join("audit.wal").display()
            );
            logger
        }
        Err(e) => {
            if allow_in_memory_audit {
                eprintln!("[PEP] Warning: could not initialize durable audit ledger at {}: {}. Falling back to in-memory logger (--allow-in-memory-audit enabled).", state_dir.join("audit.wal").display(), e);
                AuditLogger::new(node_id)
            } else {
                return Err(format!(
                    "FATAL: Failed to open durable audit ledger at {}: {}. Refusing to start in fail-open audit state. (Specify --allow-in-memory-audit only in synthetic testing environments)",
                    state_dir.join("audit.wal").display(),
                    e
                ).into());
            }
        }
    };
    let bpf_map_pin = bpf_map_pin.or_else(|| {
        std::env::var("KARGUS_BPF_MAP_PIN")
            .ok()
            .map(std::path::PathBuf::from)
    });
    let bpf_link_pin = bpf_link_pin.or_else(|| {
        std::env::var("KARGUS_BPF_LINK_PIN")
            .ok()
            .map(std::path::PathBuf::from)
    });

    let bpf_actuator = match (bpf_map_pin, bpf_link_pin) {
        (Some(map), Some(link)) => BpfLsmActuator::open_pinned(map, link)?,
        (Some(_), None) | (None, Some(_)) => {
            return Err("--bpf-map and --bpf-link must be supplied together".into());
        }
        (None, None) => {
            let map = Path::new(DEFAULT_BPF_LSM_MAP_PIN_PATH);
            let link = Path::new(DEFAULT_BPF_LSM_LINK_PIN_PATH);
            if map.exists() && link.exists() {
                BpfLsmActuator::open_pinned(map, link)?
            } else {
                if map.exists() != link.exists() {
                    eprintln!("[PEP] Incomplete default BPF LSM pin pair; BPF actions will report actuator unavailable");
                }
                BpfLsmActuator::new()
            }
        }
    };
    let local_boot_uuid = read_local_boot_uuid()?;

    let xdp_actuator = if let Some(interface) = xdp_interface {
        let actuator = XdpActuator::new(&interface)?;
        actuator.attach()?;
        println!("[PEP] Verified XDP backend attached to interface: {interface}");
        Some(actuator)
    } else {
        None
    };

    let mut pipeline = TargetPepPipeline::new(
        &conflict_table,
        &dedup_store,
        &mut audit_logger,
        &bpf_actuator,
    );
    if let Some(ref actuator) = xdp_actuator {
        pipeline = pipeline.with_xdp_actuator(actuator);
    }

    let now_ns = try_monotonic_now_ns()?;
    let now_wall_unix_ns = try_wall_clock_now_ns()?;

    let clock_assessment = match kargus_common::clock::ClockQualityAssessor::assess_clock(
        &kargus_common::clock::SystemClockQualityAssessor,
    ) {
        Ok(assessment) => Some(assessment),
        Err(e) => {
            eprintln!("[PEP] Warning: System clock quality assessment failed: {}. Defaulting to unsynchronized state (fail-closed under uncertainty).", e);
            Some(kargus_common::clock::ClockAssessment {
                wall_unix_ns: now_wall_unix_ns,
                monotonic_ns: now_ns,
                boottime_ns: kargus_common::try_boottime_now_ns().unwrap_or(now_ns),
                uncertainty_ns: u64::MAX,
                sync_state: kargus_common::clock::ClockSyncState::Unsynchronized,
            })
        }
    };

    let admission_ctx = AdmissionContext {
        local_boot_uuid,
        local_cgroup_uuid: [0u8; 16],
        local_pidfd_birth_nsec: 0,
        // The node PEP is not the workload process. Stage 3 validates each
        // signed process anchor through pidfd/procfs and a pinned cgroup handle.
        local_host_pid: 0,
        local_mnt_ns_id: 0,
        min_policy_epoch: 1,
        current_topology_epoch: 1,
        current_time_ns: now_ns,
        presenter_execution_time_ns: None,
        current_wall_time_unix_ns: now_wall_unix_ns,
        key_lifecycle_time_unix_sec: now_wall_unix_ns / 1_000_000_000,
        authority_public_key: &trusted_auth_pubkey,
        key_ring: None,
        dry_run_mode,
        // Durable replay alone does not prove an actuator is active and
        // authorized; readiness is independently established by its backend.
        // In production (dry_run_mode == false), KARGUS_ACTUATOR_READY is strictly
        // ignored; readiness requires verified kernel attachment (R-11, R-16).
        actuator_ready: bpf_actuator.verify_attachment()
            || (dry_run_mode
                && std::env::var("KARGUS_ACTUATOR_READY")
                    .map(|v| v == "1")
                    .unwrap_or(false)),
        active_affected_nodes: 0,
        is_essential_service,
        allow_network_release,
        allow_bpf_release,
        allow_management_plane_override,
        clock_assessment,
        pending_challenge_nonce: None,
        challenge_issued_boottime_ns: None,
        challenge_ttl_ms: None,
        local_target_incarnation_epoch: target_incarnation_epoch,
        expected_consequence_cert_hash: None,
        require_consequence_certificate: false,
    };

    println!("[PEP] Initialized local admission and audit state.");
    println!("[PEP] PEP IPC requires presenter proof-of-possession. Kernel mutations remain gated on a verified runtime actuator.");

    if !daemon_mode {
        println!("[PEP] Initialization sanity check passed. To start server, use --daemon");
        return Ok(());
    }

    let mut replay_tracker = DurablePepReplayStore::open(&state_dir)?;
    println!(
        "[PEP] Durable replay opened at {} with {} target records",
        state_dir.display(),
        replay_tracker.tracked_targets()
    );

    let journal_path = state_dir.join("containment_journal.wal");
    let mut containment_journal = DurableContainmentJournal::open(&journal_path)?;
    println!(
        "[PEP] Durable containment journal opened at {} with {} active leases",
        journal_path.display(),
        containment_journal.active_leases().len()
    );

    // Initial crash-recovery sweep for expired leases and crashed PEP instances on daemon startup
    if let Ok(now_wall) = try_wall_clock_now_ns() {
        let results = CgroupRecoverySupervisor::recover_expired_leases(
            &mut containment_journal,
            now_wall,
            |path, cgroup_id| resolve_verified_cgroup_handle(&cgroup_root, path, cgroup_id),
            Duration::from_millis(50),
        );
        for (lease_id, outcome) in results {
            println!(
                "[PEP-RECOVERY] Recovered lease {} on startup: {:?}",
                lease_id, outcome
            );
        }

        let crash_results = CgroupRecoverySupervisor::recover_pep_crash(
            &mut containment_journal,
            std::process::id(),
            |path, cgroup_id| resolve_verified_cgroup_handle(&cgroup_root, path, cgroup_id),
            Duration::from_millis(50),
        );
        for (lease_id, outcome) in crash_results {
            println!(
                "[PEP-RECOVERY] Recovered crashed lease {} on startup: {:?}",
                lease_id, outcome
            );
        }
    }

    let allowed_client_uid =
        allowed_client_uid.ok_or("--allowed-client-uid is required in daemon mode")?;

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
    println!(
        "[IPC] Zone 3E UDS listener bound on: {}",
        socket_path.display()
    );

    PEP_RUNNING.store(true, Ordering::SeqCst);
    install_signal_handlers();

    listener.set_nonblocking(true)?;
    let mut pending_challenges = PendingChallenges::new(1024);
    let mut last_recovery_check = std::time::Instant::now();

    while PEP_RUNNING.load(Ordering::SeqCst) {
        if let Ok(now_boot) = kargus_common::try_boottime_now_ns() {
            pending_challenges.prune_stale(now_boot);
        }

        // Periodic recovery sweep for expired containment leases
        if last_recovery_check.elapsed() >= Duration::from_millis(100) {
            last_recovery_check = std::time::Instant::now();
            if let Ok(now_wall) = try_wall_clock_now_ns() {
                let results = CgroupRecoverySupervisor::recover_expired_leases(
                    &mut containment_journal,
                    now_wall,
                    |path, cgroup_id| resolve_verified_cgroup_handle(&cgroup_root, path, cgroup_id),
                    Duration::from_millis(50),
                );
                for (lease_id, outcome) in results {
                    println!(
                        "[PEP-RECOVERY] Supervised restoration for expired lease {}: {:?}",
                        lease_id, outcome
                    );
                }
            }
        }

        match listener.accept() {
            Ok((stream, _addr)) => {
                let _ = stream.set_nonblocking(false);
                let _ = handle_client(
                    stream,
                    &mut pipeline,
                    &mut replay_tracker,
                    &mut containment_journal,
                    &admission_ctx,
                    &cgroup_root,
                    allowed_client_uid,
                    &mut pending_challenges,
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
