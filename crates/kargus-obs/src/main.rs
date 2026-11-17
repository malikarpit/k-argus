//! # kargus-obs
//! Zone 1: Ingress Observation Broker Daemon.
//! Bridges the Linux kernel eBPF LSM probe with userspace, normalizing in-kernel
//! 640-byte records into typed Protobuf events, validating invariants, deduplicating replays,
//! and signing with in-toto DSSE Ed25519 envelopes with zero dynamic heap allocations.
//! Conforms to ADR-0003, ADR-0004, ADR-0005, ADR-0006, ADR-0007, ADR-0010, ADR-0015, ADR-0016, and ADR-0017.

use kargus_common::{
    try_boottime_now_ns, CanonicalProcessAnchor, KargusEventRecord, PersistentEpochStore,
    KARGUS_EVENT_EXEC, KARGUS_EVENT_MAGIC,
};
use kargus_ebpf::BpfObserver;
use kargus_obs::backpressure::KernelDropCursor;
use kargus_obs::egress::{
    connect_authenticated, send_legacy, DrainDeadline, LegacyDelivery, LOCAL_V2_BATCH_SIZE,
};
use kargus_obs::evidence::{
    EvidenceObject, EvidenceSigner, ShardedReplayCache, DSSE_PAYLOAD_TYPE_JSON,
    DSSE_PAYLOAD_TYPE_PROTO,
};
use kargus_obs::frame_pool::{
    enqueue, enqueue_bound_until, EnqueueError, FrameLease, FramePool, LOCAL_FRAME_SLOTS,
    MESH_FRAME_SLOTS,
};
use kargus_obs::normalizer::{AsyncHashEnricher, ReusableNormalizer};
use kargus_obs::validator::ObservationValidator;
use kargus_obs::LossAccountingLedger;
use prost::Message;
use std::env;
use std::fs::OpenOptions;
use std::io::Read;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::sync_channel;
use std::sync::Arc;
use std::time::{Duration, Instant};
use zeroize::Zeroize;

static RUNNING: AtomicBool = AtomicBool::new(true);
static QUIESCE_REQUESTED: AtomicBool = AtomicBool::new(false);
static QUIESCE_COMPLETED: AtomicBool = AtomicBool::new(false);
static EGRESS_STOP: DrainDeadline = DrainDeadline::new();
static EGRESS_DROPS: AtomicU64 = AtomicU64::new(0);

extern "C" fn sig_handler(_sig: std::os::raw::c_int) {
    EGRESS_STOP.request();
    RUNNING.store(false, Ordering::SeqCst);
}

extern "C" fn quiesce_sig_handler(_sig: std::os::raw::c_int) {
    QUIESCE_REQUESTED.store(true, Ordering::SeqCst);
}

fn setup_signal_handlers() {
    unsafe {
        libc::signal(libc::SIGINT, sig_handler as *const () as usize);
        libc::signal(libc::SIGTERM, sig_handler as *const () as usize);
        libc::signal(libc::SIGUSR1, quiesce_sig_handler as *const () as usize);
        libc::signal(libc::SIGPIPE, libc::SIG_IGN);
    }
}

fn legacy_event_id(key_id: &str, epoch: u64, event_id: &str) -> String {
    format!("ev1-{}-{}-{}", key_id, epoch, event_id)
}

fn rejection_context(
    record: &KargusEventRecord,
    obs: &kargus_obs::normalizer::proto::ObservationEvent,
) -> String {
    let mut context = format!(
        "raw_event_type={} source_pid={} raw_ppid={} raw_birth_ns={} cgroup_id={} mount_ns_id={} uid={} gid={} event_id={}",
        record.event_type,
        record.anchor.host_pid,
        record.ppid,
        record.anchor.pidfd_birth_nsec,
        record.anchor.cgroup_id(),
        record.anchor.mnt_ns_id,
        record.uid,
        record.gid,
        obs.event_id
    );
    if let Some(kargus_obs::normalizer::proto::ObservationPayload::Lifecycle(lifecycle)) =
        obs.payload.as_ref()
    {
        if let Some(child_anchor) = lifecycle.child_anchor.as_ref() {
            context.push_str(&format!(
                " normalized_lifecycle_child_pid={} normalized_lifecycle_child_birth_ns={}",
                lifecycle.child_pid, child_anchor.pidfd_birth_nsec
            ));
        }
    }
    context
}

fn resolve_user_uid(user_name: &str) -> std::io::Result<u32> {
    if let Ok(uid) = user_name.parse::<u32>() {
        return Ok(uid);
    }
    let c_user = std::ffi::CString::new(user_name)
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "Invalid username"))?;
    unsafe {
        let pwd = libc::getpwnam(c_user.as_ptr());
        if !pwd.is_null() {
            return Ok((*pwd).pw_uid);
        }
        // Resilient fallback: try unprefixed name if prefixed with '_'
        let fallback = user_name.strip_prefix('_').unwrap_or("");
        if !fallback.is_empty() {
            if let Ok(c_fb) = std::ffi::CString::new(fallback) {
                let pwd_fb = libc::getpwnam(c_fb.as_ptr());
                if !pwd_fb.is_null() {
                    return Ok((*pwd_fb).pw_uid);
                }
            }
        }
        Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            format!(
                "System user '{}' could not be resolved via getpwnam",
                user_name
            ),
        ))
    }
}

struct DaemonConfig {
    bpf_obj_path: String,
    timeout_ms: i32,
    max_count: usize,
    json_output: bool,
    dsse_mode: bool,
    quiet: bool,
    canonical_json: bool,
    local_ipc_version: u16,
    origin_timing_v2: bool,
    observation_uid: Option<u32>,
    socket_path: Option<String>,
    socket_peer_uid: Option<u32>,
    socket_peer_user: Option<String>,
    mesh_socket_path: Option<String>,
    mesh_socket_peer_uid: Option<u32>,
    mesh_socket_peer_user: Option<String>,
    node_route_manifest: Option<String>,
    mock_mode: bool,
    key_file: Option<String>,
    epoch_file: Option<String>,
    allow_direct_bpf_load: bool,
    consume_mode: bool,
}

impl DaemonConfig {
    fn from_args() -> Self {
        let args: Vec<String> = env::args().collect();
        let mut bpf_obj_path = "kernel/bpf/kargus_lsm_exec.bpf.o".to_string();
        let mut timeout_ms = 100;
        let mut max_count = 0;
        let mut json_output = false;
        let mut dsse_mode = false;
        let mut quiet = false;
        let mut canonical_json = false;
        let mut local_ipc_version = 1;
        let mut origin_timing_v2 = false;
        let mut observation_uid = None;
        let mut socket_path = None;
        let mut socket_peer_uid = None;
        let mut socket_peer_user: Option<String> = env::var("KARGUS_SOCKET_PEER_USER").ok();
        let mut mesh_socket_path = None;
        let mut mesh_socket_peer_uid = None;
        let mut mesh_socket_peer_user: Option<String> =
            env::var("KARGUS_MESH_SOCKET_PEER_USER").ok();
        let mut node_route_manifest = None;
        let mut mock_mode = false;
        let mut key_file = None;
        let mut epoch_file = None;
        let mut allow_direct_bpf_load = false;
        let mut consume_mode = false;

        let mut i = 1;
        while i < args.len() {
            match args[i].as_str() {
                "--bpf-obj" if i + 1 < args.len() => {
                    bpf_obj_path = args[i + 1].clone();
                    i += 1;
                }
                "--bpf-obj" => {
                    eprintln!("[FATAL] --bpf-obj requires a path.");
                    std::process::exit(2);
                }
                "--timeout-ms" if i + 1 < args.len() => {
                    timeout_ms = args[i + 1].parse().unwrap_or_else(|_| {
                        eprintln!("[FATAL] --timeout-ms must be a positive integer.");
                        std::process::exit(2);
                    });
                    if timeout_ms <= 0 {
                        eprintln!("[FATAL] --timeout-ms must be a positive integer.");
                        std::process::exit(2);
                    }
                    i += 1;
                }
                "--timeout-ms" => {
                    eprintln!("[FATAL] --timeout-ms requires a value.");
                    std::process::exit(2);
                }
                "--count" if i + 1 < args.len() => {
                    max_count = args[i + 1].parse().unwrap_or_else(|_| {
                        eprintln!("[FATAL] --count must be a non-negative integer.");
                        std::process::exit(2);
                    });
                    i += 1;
                }
                "--count" => {
                    eprintln!("[FATAL] --count requires a value.");
                    std::process::exit(2);
                }
                "--json" => {
                    json_output = true;
                }
                "--quiet" => quiet = true,
                "--canonical-json" => {
                    canonical_json = true;
                    json_output = true;
                    dsse_mode = true;
                }
                "--dsse" => {
                    dsse_mode = true;
                }
                "--socket-out" if i + 1 < args.len() => {
                    socket_path = Some(args[i + 1].clone());
                    i += 1;
                }
                "--socket-out" => {
                    eprintln!("[FATAL] --socket-out requires a path.");
                    std::process::exit(2);
                }
                "--socket-peer-uid" if i + 1 < args.len() => {
                    socket_peer_uid = Some(args[i + 1].parse().unwrap_or_else(|_| {
                        eprintln!("[FATAL] --socket-peer-uid must be a numeric UID.");
                        std::process::exit(2);
                    }));
                    i += 1;
                }
                "--socket-peer-uid" => {
                    eprintln!("[FATAL] --socket-peer-uid requires a UID.");
                    std::process::exit(2);
                }
                "--socket-peer-user" if i + 1 < args.len() => {
                    socket_peer_user = Some(args[i + 1].clone());
                    i += 1;
                }
                "--socket-peer-user" => {
                    eprintln!("[FATAL] --socket-peer-user requires a username.");
                    std::process::exit(2);
                }
                "--mesh-socket-out" if i + 1 < args.len() => {
                    mesh_socket_path = Some(args[i + 1].clone());
                    i += 1;
                }
                "--mesh-socket-out" => {
                    eprintln!("[FATAL] --mesh-socket-out requires a path.");
                    std::process::exit(2);
                }
                "--mesh-socket-peer-uid" if i + 1 < args.len() => {
                    mesh_socket_peer_uid = Some(args[i + 1].parse().unwrap_or_else(|_| {
                        eprintln!("[FATAL] --mesh-socket-peer-uid must be a numeric UID.");
                        std::process::exit(2);
                    }));
                    i += 1;
                }
                "--mesh-socket-peer-uid" => {
                    eprintln!("[FATAL] --mesh-socket-peer-uid requires a UID.");
                    std::process::exit(2);
                }
                "--mesh-socket-peer-user" if i + 1 < args.len() => {
                    mesh_socket_peer_user = Some(args[i + 1].clone());
                    i += 1;
                }
                "--node-route-manifest" if i + 1 < args.len() => {
                    node_route_manifest = Some(args[i + 1].clone());
                    i += 1;
                }
                "--node-route-manifest" => {
                    eprintln!("[FATAL] --node-route-manifest requires a path.");
                    std::process::exit(2);
                }
                "--mesh-socket-peer-user" => {
                    eprintln!("[FATAL] --mesh-socket-peer-user requires a username.");
                    std::process::exit(2);
                }
                "--local-ipc-version" if i + 1 < args.len() => {
                    local_ipc_version = match args[i + 1].as_str() {
                        "1" => 1,
                        "2" => 2,
                        _ => {
                            eprintln!("[FATAL] --local-ipc-version requires 1 or 2");
                            std::process::exit(2);
                        }
                    };
                    i += 1;
                }
                "--origin-timing-v2" => {
                    origin_timing_v2 = true;
                }
                "--observation-uid" => {
                    let uid = args.get(i + 1).and_then(|value| value.parse::<u32>().ok());
                    match uid {
                        Some(uid) if uid != 0 && observation_uid.is_none() => {
                            observation_uid = Some(uid);
                            i += 1;
                        }
                        _ => {
                            eprintln!("[FATAL] --observation-uid requires one nonzero UID");
                            std::process::exit(2);
                        }
                    }
                }
                "--mock" => {
                    mock_mode = true;
                }
                "--key-file" if i + 1 < args.len() => {
                    key_file = Some(args[i + 1].clone());
                    i += 1;
                }
                "--key-file" => {
                    eprintln!("[FATAL] --key-file requires a path.");
                    std::process::exit(2);
                }
                "--epoch-file" => {
                    if i + 1 < args.len() {
                        epoch_file = Some(args[i + 1].clone());
                        i += 1;
                    } else {
                        eprintln!("[FATAL] --epoch-file requires a path.");
                        std::process::exit(2);
                    }
                }
                "--allow-direct-bpf-load" => {
                    allow_direct_bpf_load = true;
                }
                "--consume" => {
                    consume_mode = true;
                }
                "--help" | "-h" => {
                    println!("K-ARGUS Zone 1 Ingress Observation Broker Daemon");
                    println!("Usage: kargus-obs [OPTIONS]");
                    println!("Options:");
                    println!("  --bpf-obj <PATH>          Path to compiled BPF object (default: kernel/bpf/kargus_lsm_exec.bpf.o)");
                    println!("  --timeout-ms <MS>         Ring buffer poll timeout (default: 100)");
                    println!("  --count <N>               Exit after processing N events (default: 0 for continuous)");
                    println!("  --consume                 Drain via zero-syscall ring_buffer__consume (hybrid/fast-path)");
                    println!("  --json                    Emit structured JSON to stdout");
                    println!("  --canonical-json          Mirror the same signed protobuf envelope as IPC");
                    println!("  --quiet                   Disable per-event diagnostic output");
                    println!("  --dsse                    Emit in-toto DSSE signed evidence envelopes in JSON mode");
                    println!("  --socket-out <PATH>       Stream 4-byte length-delimited DSSE Protobuf to UDS stream socket");
                    println!("  --socket-peer-uid <N>     Required peer UID when --socket-out is configured");
                    println!("  --socket-peer-user <NAME> Required peer user when --socket-out is configured (resolves dynamically via getpwnam)");
                    println!("  --local-ipc-version <1|2> Explicit local protocol; v1 default, no downgrade");
                    println!("  --origin-timing-v2        Bind actual Linux origin clock to one signed v2 envelope on both outputs");
                    println!("  --observation-uid <N>     Limit evidence creation to the specified nonzero workload UID");
                    println!("  --mesh-socket-out <PATH>  Stream framed DSSE Protobuf to mesh gateway UDS socket");
                    println!("  --mesh-socket-peer-uid <N> Required peer UID when --mesh-socket-out is configured");
                    println!("  --mesh-socket-peer-user <NAME> Required peer user when --mesh-socket-out is configured (resolves dynamically via getpwnam)");
                    println!("  --node-route-manifest <PATH> Opt-in root-owned live cgroup-to-node endpoint inventory (Linux only)");
                    println!("  --key-file <PATH>         Path to 32-byte Ed25519 signing key seed file (ADR-0005/0016)");
                    println!("  --epoch-file <PATH>       Private persistent monotonic epoch state (required outside --mock)");
                    println!("  --allow-direct-bpf-load   Allow direct BPF probe loading without pre-pinned loader maps (R-03)");
                    println!("  --mock                    Run in mock mode without attaching kernel probe");
                    println!("  --help, -h                Print this help message");
                    std::process::exit(0);
                }
                unknown => {
                    eprintln!("[FATAL] Unknown option: {}", unknown);
                    std::process::exit(2);
                }
            }
            i += 1;
        }

        if socket_peer_uid.is_none() {
            if let Some(ref user) = socket_peer_user {
                socket_peer_uid = Some(resolve_user_uid(user).unwrap_or_else(|e| {
                    eprintln!(
                        "[FATAL] Could not resolve --socket-peer-user '{}': {}",
                        user, e
                    );
                    std::process::exit(1);
                }));
            }
        }
        if mesh_socket_peer_uid.is_none() {
            if let Some(ref user) = mesh_socket_peer_user {
                mesh_socket_peer_uid = Some(resolve_user_uid(user).unwrap_or_else(|e| {
                    eprintln!(
                        "[FATAL] Could not resolve --mesh-socket-peer-user '{}': {}",
                        user, e
                    );
                    std::process::exit(1);
                }));
            }
        }

        let allow_direct_bpf_load = allow_direct_bpf_load
            || env::var("KARGUS_ALLOW_DIRECT_BPF_LOAD")
                .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
                .unwrap_or(false);

        Self {
            bpf_obj_path,
            timeout_ms,
            max_count,
            json_output,
            dsse_mode,
            quiet,
            canonical_json,
            local_ipc_version,
            origin_timing_v2,
            observation_uid,
            socket_path,
            socket_peer_uid,
            socket_peer_user,
            mesh_socket_path,
            mesh_socket_peer_uid,
            mesh_socket_peer_user,
            node_route_manifest,
            mock_mode,
            key_file,
            epoch_file,
            allow_direct_bpf_load,
            consume_mode,
        }
    }
}

#[cfg(target_os = "linux")]
fn verify_socket_peer_uid(stream: &UnixStream, expected_uid: u32) -> std::io::Result<()> {
    use std::os::unix::io::AsRawFd;
    let mut credentials = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut length = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    let result = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            &mut credentials as *mut libc::ucred as *mut libc::c_void,
            &mut length,
        )
    };
    if result != 0 {
        return Err(std::io::Error::last_os_error());
    }
    if length as usize != std::mem::size_of::<libc::ucred>() || credentials.uid != expected_uid {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "observation socket peer UID mismatch",
        ));
    }
    Ok(())
}

#[cfg(any(target_os = "macos", target_os = "freebsd", target_os = "openbsd"))]
fn verify_socket_peer_uid(stream: &UnixStream, expected_uid: u32) -> std::io::Result<()> {
    use std::os::unix::io::AsRawFd;
    let mut euid: libc::uid_t = 0;
    let mut egid: libc::gid_t = 0;
    let result = unsafe { libc::getpeereid(stream.as_raw_fd(), &mut euid, &mut egid) };
    if result != 0 {
        return Err(std::io::Error::last_os_error());
    }
    if euid != expected_uid {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "observation socket peer UID mismatch",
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
fn verify_socket_peer_uid(_stream: &UnixStream, _expected_uid: u32) -> std::io::Result<()> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "secure socket peer UID verification is required",
    ))
}

fn main() -> std::process::ExitCode {
    setup_signal_handlers();
    let config = DaemonConfig::from_args();
    // Refuse unsupported timing before signer, epoch or native collector effects.
    let origin_clock = if config.origin_timing_v2 {
        if config.mock_mode || !cfg!(target_os = "linux") {
            eprintln!("[FATAL] origin timing v2 requires actual Linux observation");
            return std::process::ExitCode::FAILURE;
        }
        match kargus_protocol::clock_sample::SystemClockSampler::new().and_then(|sampler| {
            sampler.capture().map_err(std::io::Error::other)?;
            Ok(sampler)
        }) {
            Ok(sampler) => Some(sampler),
            Err(error) => {
                eprintln!("[FATAL] Origin timing clock unavailable: {}", error);
                return std::process::ExitCode::FAILURE;
            }
        }
    } else {
        None
    };
    if config.local_ipc_version == 2
        && (config.socket_path.is_none()
            || (config.mesh_socket_path.is_some() && !config.origin_timing_v2))
    {
        eprintln!("[FATAL] Local IPC v2 requires local output and separate mesh compatibility qualification");
        return std::process::ExitCode::FAILURE;
    }

    let node_router = if let Some(path) = config.node_route_manifest.as_deref() {
        if config.mock_mode || config.mesh_socket_path.is_some() {
            eprintln!("[FATAL] --node-route-manifest requires live Linux observation and cannot be combined with --mesh-socket-out");
            return std::process::ExitCode::FAILURE;
        }
        match kargus_obs::node_route::NodeRouter::load(Path::new(path)) {
            Ok(router) => Some(router),
            Err(error) => {
                eprintln!("[FATAL] component=kargus-obs error_code=REFUSED_NODE_ROUTE_INVENTORY detail={error}");
                return std::process::ExitCode::FAILURE;
            }
        }
    } else {
        None
    };

    // D03/M2: refuse a second native consumer before signing, epoch or BPF effects.
    // Hold the descriptor for this entire process; mock fixtures keep their scope.
    let mut collector_owner = if !config.mock_mode && cfg!(target_os = "linux") {
        match kargus_obs::collector_owner::CollectorOwner::acquire(Path::new(
            "/run/kargus-obs/collector.lock",
        )) {
            Ok(owner) => Some(owner),
            Err(error) => {
                let code = if error.kind() == std::io::ErrorKind::WouldBlock {
                    "REFUSED_DUPLICATE_COLLECTOR"
                } else {
                    "REFUSED_COLLECTOR_OWNERSHIP"
                };
                eprintln!(
                    "[FATAL] component=kargus-obs error_code={} detail={}",
                    code, error
                );
                return std::process::ExitCode::FAILURE;
            }
        }
    } else {
        None
    };

    // Initialize cryptographic signer with secure key hierarchy (ADR-0005, ADR-0016)
    let signer = if let Some(ref path) = config.key_file {
        // Bind validation to the opened inode. Reject symlinks and non-regular
        // files so a mutable path cannot substitute the signing identity.
        let mut key_file = match OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(path)
        {
            Ok(file) => file,
            Err(e) => {
                eprintln!(
                    "[FATAL] Failed to securely open key file '{}': {}. Failing closed.",
                    path, e
                );
                std::process::exit(1);
            }
        };
        let metadata = match key_file.metadata() {
            Ok(metadata) => metadata,
            Err(e) => {
                eprintln!(
                    "[FATAL] Failed to inspect opened key file '{}': {}. Failing closed.",
                    path, e
                );
                std::process::exit(1);
            }
        };
        let mode = metadata.permissions().mode() & 0o777;
        if !metadata.file_type().is_file()
            || metadata.uid() != unsafe { libc::geteuid() }
            || mode & 0o077 != 0
            || metadata.len() != 32
        {
            eprintln!("[FATAL] Refusing observation key '{}': require an owner-controlled regular file, exact 32-byte length, and private permissions (observed mode {:o}, length {}).", path, mode, metadata.len());
            std::process::exit(1);
        }
        let mut seed = [0u8; 32];
        if let Err(error) = key_file.read_exact(&mut seed) {
            seed.zeroize();
            eprintln!(
                "[FATAL] Failed to read exact observation key '{}': {}. Failing closed.",
                path, error
            );
            std::process::exit(1);
        }
        // Stat+read is bound to this already-open inode. Detect growth after the
        // metadata check without an unbounded read or allocation.
        let mut trailing = [0u8; 1];
        match key_file.read(&mut trailing) {
            Ok(0) => {}
            Ok(_) => {
                seed.zeroize();
                eprintln!(
                    "[FATAL] Observation key '{}' changed or contains trailing bytes.",
                    path
                );
                std::process::exit(1);
            }
            Err(error) => {
                seed.zeroize();
                eprintln!(
                    "[FATAL] Failed to verify observation key length '{}': {}.",
                    path, error
                );
                std::process::exit(1);
            }
        }
        let signer = EvidenceSigner::from_bytes(&seed);
        seed.zeroize();
        signer
    } else if config.mock_mode {
        // Deterministic synthetic key seed for unprivileged and mock test verification
        EvidenceSigner::from_bytes(&[0x42u8; 32])
    } else {
        eprintln!("[FATAL] Persistent observation signer key is required outside --mock; pass --key-file.");
        std::process::exit(1);
    };

    // Sequence epochs must advance durably across daemon restarts. A wall clock
    // timestamp is not an epoch: clock rollback can resurrect stale evidence,
    // while a forward jump can poison downstream high-water marks.
    let epoch_store = if config.mock_mode {
        None
    } else {
        let Some(path) = config.epoch_file.as_deref() else {
            eprintln!("[FATAL] Persistent monotonic epoch state is required outside --mock; pass --epoch-file.");
            std::process::exit(1);
        };
        match PersistentEpochStore::initialize(path) {
            Ok(store) => Some(store),
            Err(error) => {
                eprintln!(
                    "[FATAL] Cannot safely initialize persistent epoch store '{}': {}.",
                    path, error
                );
                std::process::exit(1);
            }
        }
    };
    let session_epoch = epoch_store
        .as_ref()
        .map_or(1, PersistentEpochStore::current_epoch);
    let replay_cache = ShardedReplayCache::new();

    eprintln!("=== K-ARGUS Zone 1 Ingress Observation Broker ===");
    eprintln!("  BPF Object: {}", config.bpf_obj_path);
    eprintln!("  Poll Timeout: {} ms", config.timeout_ms);
    eprintln!(
        "  Max Events: {}",
        if config.max_count == 0 {
            "unlimited".to_string()
        } else {
            config.max_count.to_string()
        }
    );
    eprintln!("  JSON Output: {}", config.json_output);
    eprintln!("  DSSE Mode: {}", config.dsse_mode);
    eprintln!("  Session Epoch: {}", session_epoch);
    eprintln!("  Signer KeyID: {}", signer.key_id());
    if let Some(uid) = config.observation_uid {
        eprintln!("  Observation Scope: workload UID {uid}");
    }
    eprintln!("  Socket Output: {:?}", config.socket_path);
    eprintln!("  Socket Peer User: {:?}", config.socket_peer_user);
    if config.mesh_socket_path.is_some() {
        eprintln!("  Mesh Socket Output: {:?}", config.mesh_socket_path);
        eprintln!(
            "  Mesh Socket Peer User: {:?}",
            config.mesh_socket_peer_user
        );
    }
    if let Some(path) = config.node_route_manifest.as_deref() {
        eprintln!("  Node Route Inventory: {path}");
    }

    let mut observer = if config.mock_mode {
        eprintln!("  Mode: MOCK (Synthetic verification)");
        let mut obs = BpfObserver::new_mock();
        // Inject 3 canary events for automated verification
        for seq in 1..=3 {
            let mut rec = KargusEventRecord {
                magic: KARGUS_EVENT_MAGIC,
                event_type: KARGUS_EVENT_EXEC,
                timestamp_ns: 1_000_000 * seq,
                sequence: seq,
                uid: 1000,
                gid: 1000,
                anchor: CanonicalProcessAnchor {
                    host_boot_uuid: [0x11; 16],
                    cgroup_uuid: [0x22; 16],
                    pidfd_birth_nsec: 10_000,
                    host_pid: 1000 + seq as u32,
                    reserved0: 0,
                    mnt_ns_id: 4026531840,
                },
                ..Default::default()
            };
            let canary_path = match seq {
                1 => b"/bin/date\0".as_slice(),
                2 => b"/bin/echo\0".as_slice(),
                _ => b"/bin/uname\0".as_slice(),
            };
            rec.payload[..canary_path.len()].copy_from_slice(canary_path);
            rec.payload_len = canary_path.len() as u32;
            obs.inject_mock_event(rec);
        }
        obs
    } else {
        let pin_dir = std::env::var("KARGUS_BPF_PIN_DIR")
            .unwrap_or_else(|_| "/sys/fs/bpf/kargus".to_string());
        let pin_path = std::path::Path::new(&pin_dir);
        // Mandatory loader trust boundary check (R-03):
        // On Linux, the privileged kargus-loader service must first initialize and pin maps.
        // Direct probe loading by the unprivileged observer daemon is prohibited unless explicitly allowed.
        if !config.allow_direct_bpf_load
            && std::path::Path::new("/sys/fs/bpf").exists()
            && !pin_path.exists()
        {
            eprintln!("[FATAL] Mandatory loader boundary violation (R-03): Pinned BPF maps missing in {}.", pin_dir);
            eprintln!(
                "        kargus-loader.service must execute first to load and pin BPF programs."
            );
            eprintln!("        To bypass this boundary for testing, specify --allow-direct-bpf-load or KARGUS_ALLOW_DIRECT_BPF_LOAD=1.");
            std::process::exit(1);
        }

        // Cryptographic Bytecode Attestation (REQ-KERN-001, Finding 3):
        // Validate probe bytecode digest against immutable manifest before attaching to kernel.
        let probe_path = std::path::Path::new(&config.bpf_obj_path);
        let probe_bytes = match std::fs::read(probe_path) {
            Ok(bytes) => bytes,
            Err(e) => {
                eprintln!(
                    "[FATAL] Failed to read BPF object file {}: {}",
                    config.bpf_obj_path, e
                );
                std::process::exit(1);
            }
        };

        let manifest = kargus_loader::BpfProbeManifest::from_env_or_default();
        if let Err(e) = kargus_loader::BpfProbeManifest::validate_probe_digest(
            &probe_bytes,
            manifest.expected_lsm_digest(),
        ) {
            eprintln!(
                "[FATAL] BPF object digest verification failed for {}: {}",
                config.bpf_obj_path, e
            );
            eprintln!(
                "Refusing to attach unverified bytecode to kernel LSM (REQ-KERN-001, Finding 3)."
            );
            std::process::exit(1);
        }
        eprintln!(
            "  [LOADER] BPF object digest verified successfully for {}",
            config.bpf_obj_path
        );

        if let Some(owner) = collector_owner.as_mut() {
            let identity = (|| -> std::io::Result<String> {
                let boot = std::fs::read_to_string("/proc/sys/kernel/random/boot_id")?;
                let stat = std::fs::read_to_string("/proc/self/stat")?;
                let fields = stat
                    .rsplit_once(") ")
                    .ok_or_else(|| std::io::Error::other("process start identity unavailable"))?
                    .1;
                let ticks = fields
                    .split_whitespace()
                    .nth(19)
                    .and_then(|value| value.parse::<u64>().ok())
                    .ok_or_else(|| std::io::Error::other("invalid process start ticks"))?;
                owner.begin_native(boot.trim(), ticks)
            })();
            match identity {
                Ok(receipt) => eprintln!(
                    "component=kargus-obs event=COLLECTOR_ACQUIRED receipt={}",
                    receipt
                ),
                Err(error) => {
                    eprintln!("[FATAL] Collector owner receipt unavailable: {}", error);
                    return std::process::ExitCode::FAILURE;
                }
            }
        }

        match BpfObserver::load_and_attach_with_pins(&config.bpf_obj_path, Some(&pin_dir)) {
            Ok(obs) => {
                eprintln!("  Mode: NATIVE KERNEL BPF (Attached all LSM hooks and pinned maps successfully)");
                obs
            }
            Err(e) => {
                eprintln!("[FATAL] Failed to load/attach BPF probe: {}", e);
                eprintln!("Failing closed under uncertainty (ADR-0016). Pass --mock explicitly for synthetic testing.");
                std::process::exit(1);
            }
        }
    };

    // Standard AsyncHashEnricher::new() pool configured with audit enrichment logging callback
    let hash_enricher = Arc::new(AsyncHashEnricher::with_callback(Arc::new(
        |event_id: &str, binary_path: &str, hash: &[u8]| {
            eprintln!(
                "[OBS-HASH-ENRICH] Asynchronously enriched event {} with binary digest for {} ({} bytes)",
                event_id, binary_path, hash.len()
            );
        },
    )));
    let normalizer = ReusableNormalizer::with_hash_store(hash_enricher.hash_store())
        .with_enricher(Arc::clone(&hash_enricher));
    let mut ipc_stream: Option<UnixStream> = None;

    if config.socket_path.is_some() && config.socket_peer_uid.is_none() {
        eprintln!("[FATAL] --socket-peer-uid or --socket-peer-user is required with --socket-out.");
        return std::process::ExitCode::FAILURE;
    }

    if let Some(ref path) = config.socket_path {
        match connect_authenticated(
            Path::new(path),
            config.socket_peer_uid.unwrap(),
            Instant::now() + Duration::from_secs(1),
            &EGRESS_STOP,
        ) {
            Ok(stream) => {
                if let Err(error) = verify_socket_peer_uid(&stream, config.socket_peer_uid.unwrap())
                {
                    eprintln!(
                        "[FATAL] Refusing unauthenticated Zone 2 socket peer: {}",
                        error
                    );
                    return std::process::ExitCode::FAILURE;
                }
                eprintln!("  Connected to Zone 2 UDS socket: {}", path);
                ipc_stream = Some(stream);
            }
            Err(e) => {
                eprintln!(
                    "[FATAL] Could not connect to configured Zone 2 socket {}: {}",
                    path, e
                );
                return std::process::ExitCode::FAILURE;
            }
        }
    }

    eprintln!(
        "  Local IPC Version: {} (v1 ACK is transport only)",
        config.local_ipc_version
    );
    let loss_ledger = Arc::new(LossAccountingLedger::new());
    let normalizer = normalizer.with_loss_ledger(Arc::clone(&loss_ledger));
    // Pools count queued AND worker-held frames, with no per-message payload clone.
    // Independent mesh storage cannot retain all local delivery slots.
    let local_frame_pool = config
        .socket_path
        .as_ref()
        .map(|_| FramePool::new(LOCAL_FRAME_SLOTS));
    let mesh_frame_pool = config
        .mesh_socket_path
        .as_ref()
        .map(|_| FramePool::new(MESH_FRAME_SLOTS));
    let mut node_egress = Vec::new();
    let mut node_egress_threads = Vec::new();
    if let Some(router) = node_router.as_ref() {
        if let Err(error) = router.validate_live() {
            eprintln!("[FATAL] component=kargus-obs error_code=REFUSED_NODE_ROUTE_LIVENESS detail={error}");
            return std::process::ExitCode::FAILURE;
        }
        // Each logical node receives through its own bounded queue and authenticated
        // endpoint worker, while all events retain the one observer signer.
        let routes = router.targets();
        for target in routes {
            let pool = FramePool::new(LOCAL_FRAME_SLOTS);
            let (sender, receiver) = sync_channel::<FrameLease>(LOCAL_FRAME_SLOTS);
            let endpoint = target.endpoint.clone();
            let peer_uid = target.expected_peer_uid;
            let node_id = target.node_id;
            let ledger = Arc::clone(&loss_ledger);
            node_egress_threads.push(
                std::thread::Builder::new()
                    .name(format!("kargus-obs-node-{node_id}-egress"))
                    .spawn(move || {
                        let mut stream: Option<UnixStream> = None;
                        while let Ok(frame) = receiver.recv() {
                            match send_legacy(
                                &mut stream,
                                &endpoint,
                                peer_uid,
                                frame.bytes(),
                                &EGRESS_STOP,
                            ) {
                                LegacyDelivery::TransportAcknowledged => {
                                    ledger.record_mesh_egress_success()
                                }
                                LegacyDelivery::Rejected => ledger.record_mesh_egress_drop(),
                                LegacyDelivery::Abandoned => ledger.record_mesh_egress_abandoned(),
                                LegacyDelivery::Unknown => ledger.record_mesh_egress_unknown(),
                            }
                        }
                    })
                    .expect("Failed to spawn node egress worker"),
            );
            node_egress.push((node_id, pool, sender));
        }
    }
    let (egress_tx, egress_rx) = sync_channel::<FrameLease>(LOCAL_FRAME_SLOTS);
    let egress_thread = if let Some(stream) = ipc_stream {
        let sock_path = config.socket_path.clone();
        let peer_uid = config.socket_peer_uid;
        let egress_ledger = Arc::clone(&loss_ledger);
        let local_ipc_version = config.local_ipc_version;
        Some(
            std::thread::Builder::new()
                .name("kargus-obs-egress".to_string())
                .spawn(move || {
                    let mut current_stream = Some(stream);
                    let mut v2_negotiated = false;
                    while let Ok(first_frame) = egress_rx.recv() {
                        if local_ipc_version == 2 {
                            use kargus_obs::egress::{send_local_v2_batch, V2Delivery};
                            let mut leases: [Option<FrameLease>; LOCAL_V2_BATCH_SIZE] =
                                std::array::from_fn(|_| None);
                            leases[0] = Some(first_frame);
                            let mut count = 1;
                            while count < LOCAL_V2_BATCH_SIZE {
                                let oldest_deadline = leases[0]
                                    .as_ref()
                                    .map(FrameLease::delivery_deadline)
                                    .unwrap_or_else(Instant::now);
                                let coalesce = Duration::from_millis(1)
                                    .min(oldest_deadline.saturating_duration_since(Instant::now()));
                                if coalesce.is_zero() {
                                    break;
                                }
                                match egress_rx.recv_timeout(coalesce) {
                                    Ok(frame) => {
                                        leases[count] = Some(frame);
                                        count += 1;
                                    }
                                    Err(_) => break,
                                }
                            }

                            let empty_binding = kargus_obs::local_v2::Binding {
                                epoch: 0,
                                sequence: 0,
                                signer: [0; 32],
                                payload: [0; 32],
                            };
                            let mut frames =
                                [(&[][..], empty_binding, Instant::now()); LOCAL_V2_BATCH_SIZE];
                            let mut packed = 0;
                            for lease in leases.iter().take(count).flatten() {
                                if let Some(binding) = lease.binding() {
                                    frames[packed] =
                                        (lease.bytes(), binding, lease.delivery_deadline());
                                    packed += 1;
                                } else {
                                    egress_ledger.record_egress_abandoned();
                                }
                            }
                            let mut outcomes = [V2Delivery::Abandoned; LOCAL_V2_BATCH_SIZE];
                            let delivered = send_local_v2_batch(
                                &mut current_stream,
                                &mut v2_negotiated,
                                Path::new(sock_path.as_ref().unwrap()),
                                peer_uid.unwrap(),
                                &frames[..packed],
                                &mut outcomes,
                                &EGRESS_STOP,
                            );
                            for outcome in outcomes.iter().take(delivered) {
                                match outcome {
                                    V2Delivery::Admitted | V2Delivery::AlreadyCommitted => {
                                        egress_ledger.record_egress_success()
                                    }
                                    V2Delivery::Rejected(_) => {
                                        egress_ledger
                                            .egress_rejected
                                            .fetch_add(1, Ordering::Relaxed);
                                    }
                                    V2Delivery::Unknown => egress_ledger.record_egress_unknown(),
                                    V2Delivery::Abandoned => {
                                        egress_ledger.record_egress_abandoned()
                                    }
                                }
                            }
                            continue;
                        }
                        let frame = first_frame;
                        let outcome = send_legacy(
                            &mut current_stream,
                            Path::new(sock_path.as_ref().unwrap()),
                            peer_uid.unwrap(),
                            frame.bytes(),
                            &EGRESS_STOP,
                        );
                        match outcome {
                            LegacyDelivery::TransportAcknowledged => {
                                egress_ledger.record_egress_success()
                            }
                            LegacyDelivery::Rejected => {
                                egress_ledger
                                    .egress_rejected
                                    .fetch_add(1, Ordering::Relaxed);
                            }
                            LegacyDelivery::Abandoned => {
                                EGRESS_DROPS.fetch_add(1, Ordering::Relaxed);
                                egress_ledger.record_egress_abandoned();
                            }
                            LegacyDelivery::Unknown => {
                                EGRESS_DROPS.fetch_add(1, Ordering::Relaxed);
                                egress_ledger.record_egress_unknown();
                            }
                        }
                    }
                })
                .expect("Failed to spawn egress worker thread"),
        )
    } else {
        None
    };

    if config.mesh_socket_path.is_some() && config.mesh_socket_peer_uid.is_none() {
        eprintln!("[FATAL] --mesh-socket-peer-uid or --mesh-socket-peer-user is required with --mesh-socket-out.");
        return std::process::ExitCode::FAILURE;
    }

    let (mesh_egress_tx, mesh_egress_rx) = sync_channel::<FrameLease>(MESH_FRAME_SLOTS);
    let mesh_egress_thread = if let Some(ref m_path) = config.mesh_socket_path {
        let m_sock_path = m_path.clone();
        let m_peer_uid = config.mesh_socket_peer_uid.unwrap();
        let mesh_ledger = Arc::clone(&loss_ledger);
        eprintln!(
            "  Configured Mesh Gateway fanout UDS socket: {}",
            m_sock_path
        );
        Some(
            std::thread::Builder::new()
                .name("kargus-obs-mesh-egress".to_string())
                .spawn(move || {
                    let mut current_stream: Option<UnixStream> = None;
                    while let Ok(frame) = mesh_egress_rx.recv() {
                        match send_legacy(
                            &mut current_stream,
                            Path::new(&m_sock_path),
                            m_peer_uid,
                            frame.bytes(),
                            &EGRESS_STOP,
                        ) {
                            LegacyDelivery::TransportAcknowledged => {
                                mesh_ledger.record_mesh_egress_success()
                            }
                            LegacyDelivery::Rejected => mesh_ledger.record_mesh_egress_drop(),
                            LegacyDelivery::Abandoned => mesh_ledger.record_mesh_egress_abandoned(),
                            LegacyDelivery::Unknown => mesh_ledger.record_mesh_egress_unknown(),
                        }
                    }
                })
                .expect("Failed to spawn mesh egress worker thread"),
        )
    } else {
        None
    };

    let diagnostic_output = match kargus_obs::diagnostic::DiagnosticOutput::start(&EGRESS_STOP) {
        Ok(output) => output,
        Err(error) => {
            eprintln!("[FATAL] Diagnostic output initialization failed: {}", error);
            return std::process::ExitCode::FAILURE;
        }
    };
    let mut total_processed = 0;
    let mut ingestion_failed = false;
    let mut total_rejected = 0;
    let kernel_drop_baseline = match observer.query_drop_count() {
        Ok(count) => count,
        Err(error) => {
            EGRESS_STOP.request();
            eprintln!(
                "[FATAL] Initial kernel drop measurement unavailable: {}",
                error
            );
            return std::process::ExitCode::FAILURE;
        }
    };
    let mut kernel_drop_cursor = KernelDropCursor::new(kernel_drop_baseline);
    let mut last_drop_sample = Instant::now();
    let mut proto_encode_buf = Vec::with_capacity(65536);
    let mut v2_encode_buf = Vec::with_capacity(if config.local_ipc_version == 2 {
        65536
    } else {
        0
    });
    let mut origin_encode_buf = Vec::with_capacity(if config.origin_timing_v2 { 65536 } else { 0 });
    eprintln!("Starting observation loop (Press Ctrl+C to terminate)...");

    while RUNNING.load(Ordering::SeqCst) {
        if QUIESCE_REQUESTED.swap(false, Ordering::SeqCst)
            && !QUIESCE_COMPLETED.load(Ordering::SeqCst)
        {
            match observer.quiesce() {
                Ok(()) => {
                    QUIESCE_COMPLETED.store(true, Ordering::SeqCst);
                    eprintln!("[OBS_QUIESCED] owned_links=6");
                }
                Err(error) => {
                    eprintln!("[FATAL] Observer quiesce failed: {}", error);
                    ingestion_failed = true;
                    break;
                }
            }
        }
        let mut callback_cancelled = false;
        let mut event_handler = |record: &KargusEventRecord| -> Result<(), ()> {
            if !RUNNING.load(Ordering::SeqCst) {
                callback_cancelled = true;
                return Err(());
            }
            // Per-record snapshots belong to individual CPUs and may truncate
            // at 32 bits. Full-width per-CPU map aggregation is measured outside
            // this callback; snapshots are never treated as a global sequence.
            loss_ledger.record_kernel_batch(1, 0);

            // Kernel hooks and enforcement remain active. The scoped broker
            // avoids signing its own pipeline's file and socket activity.
            if config.observation_uid.is_some_and(|uid| uid != record.uid) {
                loss_ledger
                    .observation_scope_excluded
                    .fetch_add(1, Ordering::Relaxed);
                return Ok(());
            }

            let routed_node = if let Some(router) = node_router.as_ref() {
                match router.route(record) {
                    Ok(target) => Some(target.node_id),
                    Err(error) => {
                        eprintln!("[REJECT D03/M3] error_code=REFUSED_UNMAPPED_NODE_EVENT detail={error:?}");
                        loss_ledger.record_validation_rejected();
                        total_rejected += 1;
                        return Ok(());
                    }
                }
            } else {
                None
            };

            // Stamp each callback when the broker actually receives this event;
            // sampling before poll would let an empty wait age every event in
            // the next batch and manufacture stale receive coordinates.
            let receive_ns = match try_boottime_now_ns() {
                Ok(timestamp) => timestamp,
                Err(error) => {
                    eprintln!(
                        "[FATAL] Boottime clock unavailable on observation path: {}",
                        error
                    );
                    return Err(());
                }
            };
            let mut obs = match normalizer.normalize(record, receive_ns) {
                Ok(obs) => obs,
                Err(error) => {
                    eprintln!(
                        "[FATAL] Monotonic clock unavailable during normalization: {}",
                        error
                    );
                    return Err(());
                }
            };

            if config.local_ipc_version == 2 {
                obs.event_id =
                    format!("ev2-{}-{}-{}", signer.key_id(), session_epoch, obs.event_id);
            }
            // 1. Ingress Semantic Validation (Phase ENG-04-B01, INV-E07)
            if let Err(e) = ObservationValidator::validate(&obs, receive_ns) {
                eprintln!(
                    "[REJECT INV-E07] Observation validation failed: {}; {}",
                    e,
                    rejection_context(record, &obs)
                );
                loss_ledger.record_validation_rejected();
                total_rejected += 1;
                return Ok(());
            }

            // 2. Epoch-Monotonic Sequence Check (P6.1, INV-E07)
            let sensor_id = "kargus-node-local";
            if let Err(e) =
                replay_cache.check_sequence(sensor_id, session_epoch, obs.kernel_sequence)
            {
                eprintln!(
                    "[REJECT INV-E07] Sequence check failed: {}; {}",
                    e,
                    rejection_context(record, &obs)
                );
                loss_ledger.record_validation_rejected();
                total_rejected += 1;
                return Ok(());
            }

            loss_ledger.record_validation_admitted();
            // V1 replay identity must remain unique when a persistent process
            // survives an observer restart and its kernel sequence starts over.
            // The enrolled signer and existing durable epoch add scope without
            // changing replay admission, freshness checks or signed-byte rules.
            if config.local_ipc_version == 1 {
                obs.event_id = legacy_event_id(signer.key_id(), session_epoch, &obs.event_id);
            }

            // 3. Serialize payload bytes for deduplication & DSSE envelope (Zero heap allocation arena)
            proto_encode_buf.clear();
            if let Err(e) = obs.encode(&mut proto_encode_buf) {
                eprintln!("[ERROR] Protobuf encoding failed: {}", e);
                loss_ledger
                    .payload_encoding_rejected
                    .fetch_add(1, Ordering::Relaxed);
                total_rejected += 1;
                return Ok(());
            }

            // 4. Sharded Anti-Replay Ring Deduplication (INV-E06)
            let digest: [u8; 32] = blake3::hash(&proto_encode_buf).into();
            if !replay_cache.check_and_insert(&digest) {
                eprintln!(
                    "[REJECT INV-E06] Replay attack detected for event {} (duplicate digest)",
                    obs.event_id
                );
                loss_ledger.record_dedup_duplicate();
                total_rejected += 1;
                return Ok(());
            }

            // 5. Wrap in in-toto DSSE Signed EvidenceObject (Phase ENG-04-B03)
            if config.local_ipc_version == 2 {
                kargus_obs::local_v2::encode_observation(&obs, session_epoch, &mut v2_encode_buf);
            }
            let evidence = if let Some(clock) = origin_clock.as_ref() {
                // Every original sample follows normalization in BOOTTIME. No
                // origin expiry is rebased to arrival, retry or receiver time.
                let signed = (|| {
                    let sample = clock.capture().map_err(|error| error.to_string())?;
                    let validity = obs
                        .temporal
                        .as_ref()
                        .ok_or("missing observation temporal coordinate")?
                        .validity_time_ns;
                    let timing = sample
                        .origin_binding(
                            kargus_protocol::freshness::OriginClockDomain::Boottime,
                            validity,
                        )
                        .map_err(|error| error.to_string())?;
                    let (encoding, inner) = if config.local_ipc_version == 2 {
                        (
                            kargus_protocol::observation_v2::ObservationEncoding::LocalV2Proto,
                            v2_encode_buf.as_slice(),
                        )
                    } else {
                        (
                            kargus_protocol::observation_v2::ObservationEncoding::V1Proto,
                            proto_encode_buf.as_slice(),
                        )
                    };
                    kargus_obs::origin_timing::sign_encoded(
                        &signer,
                        encoding,
                        inner,
                        &timing,
                        &mut origin_encode_buf,
                    )
                    .map_err(|error| error.to_string())
                })();
                match signed {
                    Ok(evidence) => evidence,
                    Err(error) => {
                        loss_ledger
                            .payload_encoding_rejected
                            .fetch_add(1, Ordering::Relaxed);
                        total_rejected += 1;
                        eprintln!(
                            "[FATAL] Origin timing unavailable; no evidence emitted: {}",
                            error
                        );
                        return Err(());
                    }
                }
            } else if config.local_ipc_version == 2 {
                EvidenceObject::create_signed(
                    &signer,
                    kargus_obs::local_v2::PAYLOAD_TYPE,
                    v2_encode_buf.clone(),
                )
            } else {
                EvidenceObject::create_signed(
                    &signer,
                    DSSE_PAYLOAD_TYPE_PROTO,
                    proto_encode_buf.clone(),
                )
            };

            loss_ledger.signed_events.fetch_add(1, Ordering::Relaxed);

            // 6. Decoupled asynchronous IPC streaming to UDS (Option A, ADR-0006, VULN-06, C06-B02)
            if let Some(pool) = local_frame_pool.as_ref() {
                loss_ledger.egress_attempted.fetch_add(1, Ordering::Relaxed);
                let binding = if config.local_ipc_version == 2 {
                    Some(kargus_obs::local_v2::Binding {
                        epoch: session_epoch,
                        sequence: obs.kernel_sequence,
                        signer: blake3::hash(signer.key_id().as_bytes()).into(),
                        payload: blake3::hash(&evidence.payload).into(),
                    })
                } else {
                    None
                };
                match enqueue_bound_until(
                    &evidence,
                    pool,
                    &egress_tx,
                    binding,
                    Instant::now() + Duration::from_secs(2),
                    &EGRESS_STOP,
                ) {
                    Ok(()) => {
                        loss_ledger.egress_enqueued.fetch_add(1, Ordering::Relaxed);
                    }
                    Err(EnqueueError::Encoding) => {
                        loss_ledger
                            .egress_encoding_rejected
                            .fetch_add(1, Ordering::Relaxed);
                    }
                    Err(EnqueueError::Capacity | EnqueueError::Disconnected) => {
                        EGRESS_DROPS.fetch_add(1, Ordering::Relaxed);
                        loss_ledger.record_broker_queue_drop();
                    }
                }
            }
            if let Some(pool) = mesh_frame_pool.as_ref() {
                loss_ledger
                    .mesh_egress_attempted
                    .fetch_add(1, Ordering::Relaxed);
                match enqueue(&evidence, pool, &mesh_egress_tx) {
                    Ok(()) => {
                        loss_ledger
                            .mesh_egress_enqueued
                            .fetch_add(1, Ordering::Relaxed);
                    }
                    Err(EnqueueError::Encoding) => {
                        loss_ledger
                            .mesh_egress_encoding_rejected
                            .fetch_add(1, Ordering::Relaxed);
                    }
                    Err(EnqueueError::Capacity | EnqueueError::Disconnected) => {
                        loss_ledger.record_mesh_egress_drop()
                    }
                }
            }
            if let Some(node_id) = routed_node {
                if let Some((_, pool, sender)) = node_egress
                    .iter()
                    .find(|(configured_node, _, _)| *configured_node == node_id)
                {
                    loss_ledger
                        .mesh_egress_attempted
                        .fetch_add(1, Ordering::Relaxed);
                    match enqueue(&evidence, pool, sender) {
                        Ok(()) => {
                            loss_ledger
                                .mesh_egress_enqueued
                                .fetch_add(1, Ordering::Relaxed);
                        }
                        Err(EnqueueError::Encoding) => {
                            loss_ledger
                                .mesh_egress_encoding_rejected
                                .fetch_add(1, Ordering::Relaxed);
                        }
                        Err(EnqueueError::Capacity | EnqueueError::Disconnected) => {
                            loss_ledger.record_mesh_egress_drop()
                        }
                    }
                } else {
                    eprintln!("[FATAL] component=kargus-obs error_code=REFUSED_MISSING_NODE_EGRESS node_id={node_id}");
                    return Err(());
                }
            }

            // 7. Structured JSON or Human-Readable Output
            if !config.quiet && config.json_output {
                if config.canonical_json || config.origin_timing_v2 {
                    if let Ok(json_str) = serde_json::to_string(&evidence) {
                        diagnostic_output.try_emit(json_str);
                    }
                } else if config.dsse_mode {
                    let json_payload = serde_json::to_vec(&obs).unwrap_or_default();
                    let dsse_json_obj = EvidenceObject::create_signed(
                        &signer,
                        DSSE_PAYLOAD_TYPE_JSON,
                        json_payload,
                    );
                    if let Ok(json_str) = serde_json::to_string(&dsse_json_obj) {
                        diagnostic_output.try_emit(json_str);
                    }
                } else if let Ok(json_str) = serde_json::to_string(&obs) {
                    diagnostic_output.try_emit(json_str);
                }
            } else if !config.quiet {
                let path = record.path_str().unwrap_or("unknown");
                let comm = std::str::from_utf8(&record.comm)
                    .unwrap_or("unknown")
                    .trim_matches('\0');
                diagnostic_output.try_emit(format!(
                    "[OBS-EVENT] seq={} pid={} comm={} path={} dsse_key={}",
                    record.sequence,
                    record.anchor.host_pid,
                    comm,
                    path,
                    signer.key_id()
                ));
            }

            total_processed += 1;
            Ok(())
        };

        let poll_res = if config.consume_mode {
            let res = observer.consume_events(&mut event_handler);
            if res.as_ref().map(|&n| n == 0).unwrap_or(false) {
                std::thread::sleep(Duration::from_millis(1));
            }
            res
        } else {
            // Adaptive hybrid ingestion:
            // First busy-drain active memory-mapped ring buffer pages with 0 syscalls
            // up to a bounded burst limit (MAX_CONSUME_BURST = 128).
            // When ring buffer is empty (0 consumed), fall back to bounded epoll wait
            // on the kernel wait queue.
            const MAX_CONSUME_BURST: usize = 128;
            let mut burst_consumed = 0;

            let loop_res = loop {
                match observer.consume_events(&mut event_handler) {
                    Ok(n) if n > 0 => {
                        burst_consumed += n;
                        if burst_consumed >= MAX_CONSUME_BURST || !RUNNING.load(Ordering::SeqCst) {
                            break Ok(burst_consumed);
                        }
                    }
                    Ok(_) => {
                        break Ok(burst_consumed);
                    }
                    Err(e) => {
                        break Err(e);
                    }
                }
            };

            if burst_consumed == 0 && loop_res.is_ok() && RUNNING.load(Ordering::SeqCst) {
                observer.poll_events(config.timeout_ms.min(50), &mut event_handler)
            } else if loop_res.is_ok() {
                Ok(burst_consumed)
            } else {
                loop_res
            }
        };

        if let Err(e) = poll_res {
            // An interrupted wait is an ordinary stop only after our signal
            // handler requested shutdown. Other read/callback errors still fail.
            if !RUNNING.load(Ordering::SeqCst)
                && (callback_cancelled
                    || matches!(e, kargus_ebpf::BpfObserverError::PollInterrupted))
            {
                break;
            }
            eprintln!("[ERROR] Observer polling error: {}", e);
            ingestion_failed = true;
            break;
        }

        if last_drop_sample.elapsed() >= Duration::from_millis(100) {
            match observer
                .query_drop_count()
                .map_err(std::io::Error::other)
                .and_then(|count| kernel_drop_cursor.record_sample(count, &loss_ledger))
            {
                Ok(_) => {}
                Err(error) => {
                    eprintln!(
                        "[ERROR] Kernel drop measurement unavailable or regressed: {}",
                        error
                    );
                    ingestion_failed = true;
                    break;
                }
            }
            last_drop_sample = Instant::now();
        }

        if config.max_count > 0 && total_processed >= config.max_count {
            eprintln!(
                "Reached requested event count ({} events). Exiting.",
                config.max_count
            );
            break;
        }

        // In mock mode without continuous feeding, break when queue is drained
        if config.mock_mode && loss_ledger.kernel_received.load(Ordering::Relaxed) >= 3 {
            break;
        }
    }

    // Stop the native producer before final accounting and owner-lock release.
    if !config.mock_mode && !QUIESCE_COMPLETED.load(Ordering::SeqCst) {
        match observer.quiesce() {
            Ok(()) => {
                QUIESCE_COMPLETED.store(true, Ordering::SeqCst);
                eprintln!("component=kargus-obs outcome=QUIESCED scope=owned-links");
            }
            Err(error) => {
                ingestion_failed = true;
                eprintln!("[ERROR] Native observer cleanup incomplete: {}", error);
            }
        }
    }

    if !config.mock_mode && QUIESCE_COMPLETED.load(Ordering::SeqCst) {
        if let Some(owner) = collector_owner.as_mut() {
            match owner.finish_clean() {
                Ok(receipt) => eprintln!(
                    "component=kargus-obs event=COLLECTOR_CLEAN receipt={}",
                    receipt
                ),
                Err(error) => {
                    ingestion_failed = true;
                    eprintln!("[ERROR] Collector cleanup receipt unavailable: {}", error);
                }
            }
        }
    }

    EGRESS_STOP.request();
    drop(egress_tx);
    drop(mesh_egress_tx);
    drop(node_egress);
    if let Some(handle) = egress_thread {
        let _ = handle.join();
    }

    if let Some(handle) = mesh_egress_thread {
        let _ = handle.join();
    }
    for handle in node_egress_threads {
        let _ = handle.join();
    }

    hash_enricher.shutdown(&EGRESS_STOP);

    let diagnostic_drops = diagnostic_output.finish();
    eprintln!("  Diagnostic Output Drops: {}", diagnostic_drops);
    let drop_count = observer
        .query_drop_count()
        .map_err(std::io::Error::other)
        .and_then(|count| kernel_drop_cursor.record_sample(count, &loss_ledger));
    let accounting_complete = !ingestion_failed && drop_count.is_ok();
    let egress_drops = EGRESS_DROPS.load(Ordering::Relaxed);
    if accounting_complete {
        eprintln!("=== K-ARGUS Observation Broker Terminated Cleanly ===");
    } else {
        eprintln!("=== K-ARGUS Observation Broker Terminated With Incomplete Ingestion ===");
    }
    eprintln!("  Total Events Processed: {}", total_processed);
    eprintln!("  Total Rejected Invalid: {}", total_rejected);
    match &drop_count {
        Ok(count) => eprintln!("  Total Dropped Records: {}", count),
        Err(error) => eprintln!("  Total Dropped Records: UNKNOWN ({})", error),
    }
    eprintln!("  Kernel Drop Scope: broker aggregate-sampling interval (pinned-probe lifetime NOT QUALIFIED)");
    if egress_drops > 0 {
        eprintln!("  Total Egress Drops (Saturated IPC): {}", egress_drops);
    }
    eprintln!("=== Loss Accounting Ledger ===");
    eprintln!(
        "component=kargus-obs metric=kernel_drop_snapshot_records value={} diagnostic=true",
        loss_ledger
            .kernel_drop_snapshot_records
            .load(Ordering::Relaxed)
    );
    eprintln!(
        "  Kernel Received: {}",
        loss_ledger.kernel_received.load(Ordering::Relaxed)
    );
    if accounting_complete {
        eprintln!(
            "  Kernel Drops: {}",
            loss_ledger.kernel_drops.load(Ordering::Relaxed)
        );
    } else {
        eprintln!(
            "  Kernel Drops: UNKNOWN (observed minimum {})",
            loss_ledger.kernel_drops.load(Ordering::Relaxed)
        );
    }
    eprintln!(
        "  Broker Validated: {}",
        loss_ledger.broker_validated.load(Ordering::Relaxed)
    );
    eprintln!(
        "  Broker Rejected: {}",
        loss_ledger.broker_rejected.load(Ordering::Relaxed)
    );
    eprintln!(
        "  Observation Scope Excluded: {}",
        loss_ledger
            .observation_scope_excluded
            .load(Ordering::Relaxed)
    );
    eprintln!(
        "  Dedup Duplicates: {}",
        loss_ledger.dedup_duplicates.load(Ordering::Relaxed)
    );
    eprintln!(
        "  Egress Sent: {}",
        loss_ledger.egress_sent.load(Ordering::Relaxed)
    );
    eprintln!(
        "  Egress Drops: {}",
        loss_ledger.egress_drops.load(Ordering::Relaxed)
    );
    eprintln!(
        "  Broker Queue Drops: {}",
        loss_ledger.broker_queue_drops.load(Ordering::Relaxed)
    );
    eprintln!(
        "  Egress Abandoned: {}",
        loss_ledger.egress_abandoned.load(Ordering::Relaxed)
    );
    eprintln!(
        "  Egress Rejected: {}",
        loss_ledger.egress_rejected.load(Ordering::Relaxed)
    );
    eprintln!(
        "  Egress Unknown: {}",
        loss_ledger.egress_unknown.load(Ordering::Relaxed)
    );
    eprintln!(
        "  Mesh Egress Abandoned: {}",
        loss_ledger.mesh_egress_abandoned.load(Ordering::Relaxed)
    );
    eprintln!(
        "  Mesh Egress Unknown: {}",
        loss_ledger.mesh_egress_unknown.load(Ordering::Relaxed)
    );
    if accounting_complete {
        eprintln!("  Total Telemetry Loss: {}", loss_ledger.total_loss());
    } else {
        eprintln!(
            "  Total Telemetry Loss: UNKNOWN (observed minimum {})",
            loss_ledger.total_loss()
        );
    }
    eprintln!(
        "  Broker Accounting Closed: {}",
        accounting_complete && loss_ledger.is_broker_stage_accounting_closed()
    );

    if let Ok(drop_count) = drop_count {
        if drop_count > 0 {
            eprintln!(
                "[WARN INV-E06] Observable drop threshold breached: {} drops detected!",
                drop_count
            );
        }
    }
    eprintln!(
        "  Local Egress Accounting Closed: {}",
        loss_ledger.is_local_egress_accounting_closed()
    );
    eprintln!(
        "  Mesh Egress Accounting Closed: {}",
        loss_ledger.is_mesh_egress_accounting_closed()
    );
    eprintln!(
        "  Local Frame Storage Bytes: {}",
        local_frame_pool
            .as_ref()
            .map_or(0, |pool| pool.storage_bytes())
    );
    eprintln!(
        "  Mesh Frame Storage Bytes: {}",
        mesh_frame_pool
            .as_ref()
            .map_or(0, |pool| pool.storage_bytes())
    );
    // Returning runs observer/resource destructors; do not bypass Drop on failure.
    if accounting_complete {
        std::process::ExitCode::SUCCESS
    } else {
        std::process::ExitCode::FAILURE
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_observer_restarts_cannot_reuse_a_persistent_process_event_id() {
        let first = legacy_event_id("enrolled-a", 17, "ev-1782-292");
        let restarted = legacy_event_id("enrolled-a", 18, "ev-1782-292");
        let other_signer = legacy_event_id("enrolled-b", 17, "ev-1782-292");
        assert_ne!(first, restarted);
        assert_ne!(first, other_signer);
        assert_eq!(first, legacy_event_id("enrolled-a", 17, "ev-1782-292"));
    }

    #[test]
    fn rejection_context_includes_raw_and_normalized_identity_scalars() {
        let mut cgroup_uuid = [0; 16];
        cgroup_uuid[..8].copy_from_slice(&88u64.to_ne_bytes());
        let record = KargusEventRecord {
            event_type: 17,
            ppid: 98,
            uid: 1001,
            gid: 1002,
            anchor: CanonicalProcessAnchor {
                host_pid: 1234,
                pidfd_birth_nsec: 5678,
                mnt_ns_id: 4026532001,
                cgroup_uuid,
                ..Default::default()
            },
            ..Default::default()
        };

        let obs = kargus_obs::normalizer::proto::ObservationEvent {
            event_id: "evt-context-test".to_string(),
            temporal: None,
            syscall_type: 0,
            kernel_sequence: 1,
            payload: Some(
                kargus_obs::normalizer::proto::ObservationPayload::Lifecycle(
                    kargus_obs::normalizer::proto::ProcessLifecycleEvent {
                        child_pid: 4321,
                        child_anchor: Some(kargus_obs::normalizer::proto::ProcessAnchor {
                            pidfd_birth_nsec: 8765,
                            ..Default::default()
                        }),
                        ..Default::default()
                    },
                ),
            ),
        };

        let context = rejection_context(&record, &obs);
        for field in [
            "raw_event_type=17",
            "source_pid=1234",
            "raw_ppid=98",
            "raw_birth_ns=5678",
            "cgroup_id=88",
            "mount_ns_id=4026532001",
            "uid=1001",
            "gid=1002",
            "event_id=evt-context-test",
            "normalized_lifecycle_child_pid=4321",
            "normalized_lifecycle_child_birth_ns=8765",
        ] {
            assert!(context.contains(field), "missing {field}: {context}");
        }
    }

    #[test]
    fn test_resolve_user_uid_numeric() {
        assert_eq!(resolve_user_uid("1000").unwrap(), 1000);
        assert_eq!(resolve_user_uid("0").unwrap(), 0);
        assert_eq!(resolve_user_uid("65534").unwrap(), 65534);
    }

    #[test]
    fn test_resolve_user_uid_system_nobody() {
        // "nobody" exists on Unix systems (Darwin, Linux)
        let uid = resolve_user_uid("nobody").expect("nobody user should exist");
        assert!(uid != u32::MAX);
    }

    #[test]
    fn test_resolve_user_uid_nonexistent() {
        let err = resolve_user_uid("nonexistent_kargus_test_user_xyz_9999");
        assert!(err.is_err());
        assert_eq!(err.unwrap_err().kind(), std::io::ErrorKind::NotFound);
    }

    #[test]
    fn test_bpf_probe_digest_attestation_validation() {
        use sha2::{Digest, Sha256};
        let probe_sample = b"fake_bpf_elf_bytecode_payload_for_testing";
        let mut hasher = Sha256::new();
        hasher.update(probe_sample);
        let correct_digest: [u8; 32] = hasher.finalize().into();

        // Matching digest succeeds
        assert!(kargus_loader::BpfProbeManifest::validate_probe_digest(
            probe_sample,
            &correct_digest
        )
        .is_ok());

        // Mismatched digest fails with InvalidData
        let bad_digest = [0xFFu8; 32];
        let err = kargus_loader::BpfProbeManifest::validate_probe_digest(probe_sample, &bad_digest);
        assert!(err.is_err());
        assert_eq!(err.unwrap_err().kind(), std::io::ErrorKind::InvalidData);
    }
}
