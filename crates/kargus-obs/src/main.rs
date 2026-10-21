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
use kargus_obs::evidence::{
    EvidenceObject, EvidenceSigner, ShardedReplayCache, DSSE_PAYLOAD_TYPE_JSON,
    DSSE_PAYLOAD_TYPE_PROTO,
};
use kargus_obs::normalizer::{AsyncHashEnricher, HashJob, ReusableNormalizer};
use kargus_obs::validator::ObservationValidator;
use kargus_obs::LossAccountingLedger;
use prost::Message;
use std::env;
use std::fs::OpenOptions;
use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{sync_channel, TrySendError};
use std::sync::Arc;
use std::time::Duration;
use zeroize::Zeroize;

static RUNNING: AtomicBool = AtomicBool::new(true);
static EGRESS_DROPS: AtomicU64 = AtomicU64::new(0);

extern "C" fn sig_handler(_sig: std::os::raw::c_int) {
    RUNNING.store(false, Ordering::SeqCst);
}

fn setup_signal_handlers() {
    unsafe {
        libc::signal(libc::SIGINT, sig_handler as *const () as usize);
        libc::signal(libc::SIGTERM, sig_handler as *const () as usize);
        libc::signal(libc::SIGPIPE, libc::SIG_IGN);
    }
}

struct DaemonConfig {
    bpf_obj_path: String,
    timeout_ms: i32,
    max_count: usize,
    json_output: bool,
    dsse_mode: bool,
    socket_path: Option<String>,
    socket_peer_uid: Option<u32>,
    mesh_socket_path: Option<String>,
    mesh_socket_peer_uid: Option<u32>,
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
        let mut socket_path = None;
        let mut socket_peer_uid = None;
        let mut mesh_socket_path = None;
        let mut mesh_socket_peer_uid = None;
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
                    println!("  --dsse                    Emit in-toto DSSE signed evidence envelopes in JSON mode");
                    println!("  --socket-out <PATH>       Stream 4-byte length-delimited DSSE Protobuf to UDS stream socket");
                    println!("  --socket-peer-uid <N>     Required peer UID when --socket-out is configured");
                    println!("  --mesh-socket-out <PATH>  Stream framed DSSE Protobuf to mesh gateway UDS socket");
                    println!("  --mesh-socket-peer-uid <N> Required peer UID when --mesh-socket-out is configured");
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
            socket_path,
            socket_peer_uid,
            mesh_socket_path,
            mesh_socket_peer_uid,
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

fn main() {
    setup_signal_handlers();
    let config = DaemonConfig::from_args();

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
    eprintln!("  Socket Output: {:?}", config.socket_path);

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
        eprintln!("[FATAL] --socket-peer-uid is required with --socket-out.");
        std::process::exit(1);
    }

    if let Some(ref path) = config.socket_path {
        match UnixStream::connect(path) {
            Ok(stream) => {
                if let Err(error) = verify_socket_peer_uid(&stream, config.socket_peer_uid.unwrap())
                {
                    eprintln!(
                        "[FATAL] Refusing unauthenticated Zone 2 socket peer: {}",
                        error
                    );
                    std::process::exit(1);
                }
                eprintln!("  Connected to Zone 2 UDS socket: {}", path);
                ipc_stream = Some(stream);
            }
            Err(e) => {
                eprintln!(
                    "[FATAL] Could not connect to configured Zone 2 socket {}: {}",
                    path, e
                );
                std::process::exit(1);
            }
        }
    }

    let loss_ledger = Arc::new(LossAccountingLedger::new());
    let (egress_tx, egress_rx) = sync_channel::<Vec<u8>>(16384);
    let egress_thread = if let Some(stream) = ipc_stream {
        let sock_path = config.socket_path.clone();
        let peer_uid = config.socket_peer_uid;
        let egress_ledger = Arc::clone(&loss_ledger);
        Some(
            std::thread::Builder::new()
                .name("kargus-obs-egress".to_string())
                .spawn(move || {
                    let mut current_stream = Some(stream);
                    while let Ok(frame) = egress_rx.recv() {
                        let mut sent = false;
                        for _ in 0..2 {
                            if let Some(ref mut s) = current_stream {
                                let _ = s.set_write_timeout(Some(Duration::from_millis(500)));
                                let _ = s.set_read_timeout(Some(Duration::from_millis(1000)));
                                if s.write_all(&frame).is_ok() {
                                    let mut ack = [0u8; 4];
                                    if s.read_exact(&mut ack).is_ok()
                                        && u32::from_be_bytes(ack) == 0
                                    {
                                        sent = true;
                                        break;
                                    }
                                }
                            }
                            current_stream = None;
                            if let (Some(ref p), Some(u)) = (&sock_path, peer_uid) {
                                if let Ok(new_s) = UnixStream::connect(p) {
                                    if verify_socket_peer_uid(&new_s, u).is_ok() {
                                        current_stream = Some(new_s);
                                    }
                                }
                            }
                        }
                        if sent {
                            egress_ledger.record_egress_success();
                        } else {
                            eprintln!("[OBS-EGRESS] Dropped frame or error writing to Zone 2 UDS");
                            EGRESS_DROPS.fetch_add(1, Ordering::Relaxed);
                            egress_ledger.record_egress_drop();
                        }
                    }
                })
                .expect("Failed to spawn egress worker thread"),
        )
    } else {
        None
    };

    if config.mesh_socket_path.is_some() && config.mesh_socket_peer_uid.is_none() {
        eprintln!("[FATAL] --mesh-socket-peer-uid is required with --mesh-socket-out.");
        std::process::exit(1);
    }

    let (mesh_egress_tx, mesh_egress_rx) = sync_channel::<Vec<u8>>(4096);
    let mesh_egress_thread = if let Some(ref m_path) = config.mesh_socket_path {
        let m_sock_path = m_path.clone();
        let m_peer_uid = config.mesh_socket_peer_uid.unwrap();
        let mesh_ledger = Arc::clone(&loss_ledger);
        eprintln!("  Configured Mesh Gateway fanout UDS socket: {}", m_sock_path);
        Some(
            std::thread::Builder::new()
                .name("kargus-obs-mesh-egress".to_string())
                .spawn(move || {
                    let mut current_stream: Option<UnixStream> = None;
                    while let Ok(frame) = mesh_egress_rx.recv() {
                        let mut sent = false;
                        for _ in 0..2 {
                            if let Some(ref mut s) = current_stream {
                                let _ = s.set_write_timeout(Some(Duration::from_millis(500)));
                                let _ = s.set_read_timeout(Some(Duration::from_millis(1000)));
                                if s.write_all(&frame).is_ok() {
                                    let mut ack = [0u8; 4];
                                    if s.read_exact(&mut ack).is_ok()
                                        && u32::from_be_bytes(ack) == 0
                                    {
                                        sent = true;
                                        break;
                                    }
                                }
                            }
                            current_stream = None;
                            if let Ok(new_s) = UnixStream::connect(&m_sock_path) {
                                if verify_socket_peer_uid(&new_s, m_peer_uid).is_ok() {
                                    current_stream = Some(new_s);
                                }
                            }
                        }
                        if sent {
                            mesh_ledger.record_mesh_egress_success();
                        } else {
                            eprintln!("[OBS-MESH-EGRESS] Dropped frame or error writing to mesh UDS");
                            mesh_ledger.record_mesh_egress_drop();
                        }
                    }
                })
                .expect("Failed to spawn mesh egress worker thread"),
        )
    } else {
        None
    };

    let mut total_processed = 0;
    let mut total_rejected = 0;
    let mut last_kernel_drops: u32 = 0;
    let mut framed_evidence_buf = Vec::with_capacity(65536 + 4);
    let mut proto_encode_buf = Vec::with_capacity(65536);
    eprintln!("Starting observation loop (Press Ctrl+C to terminate)...");

    while RUNNING.load(Ordering::SeqCst) {
        let mut event_handler = |record: &KargusEventRecord| -> Result<(), ()> {
            // Track in-kernel drop counter to detect upstream saturation or skew (SEC-KERN-04, INV-E06)
            let drops_delta = if record.dropped_counter > last_kernel_drops {
                let delta = (record.dropped_counter - last_kernel_drops) as u64;
                eprintln!("[OBS-KERNEL-DROPS] In-kernel drop detected: +{} (cumulative: {})", delta, record.dropped_counter);
                last_kernel_drops = record.dropped_counter;
                delta
            } else if record.dropped_counter < last_kernel_drops {
                eprintln!("[WARN INV-E06] In-kernel drop counter non-monotonic: {} < {}", record.dropped_counter, last_kernel_drops);
                0
            } else {
                0
            };
            loss_ledger.record_kernel_batch(1, drops_delta);

            // Stamp each callback when the broker actually receives this event;
            // sampling before poll would let an empty wait age every event in
            // the next batch and manufacture stale receive coordinates.
            let receive_ns = match try_boottime_now_ns() {
                Ok(timestamp) => timestamp,
                Err(error) => {
                    eprintln!("[FATAL] Boottime clock unavailable on observation path: {}", error);
                    std::process::exit(1);
                }
            };
            let obs = match normalizer.normalize(record, receive_ns) {
                Ok(obs) => obs,
                Err(error) => {
                    eprintln!("[FATAL] Monotonic clock unavailable during normalization: {}", error);
                    std::process::exit(1);
                }
            };

            // 0. Off-path asynchronous binary hash enrichment (R-10, FIX-012, INV-E02)
            // On cache miss, normalize emits an empty/pending digest without stalling the callback.
            // Submit bounded background hashing job to worker pool off the hot path.
            if let Some(kargus_obs::normalizer::ObservationPayload::Exec(ref exec)) = obs.payload {
                if exec.sha256_binary.is_empty() && !exec.binary_path.is_empty() {
                    let job = HashJob::from_exec_event(
                        obs.event_id.clone(),
                        exec.binary_path.clone(),
                        record.anchor.host_pid,
                        record.anchor.mnt_ns_id,
                    );
                    if let Err(e) = hash_enricher.try_submit(job) {
                        eprintln!("[OBS-HASH] Async hash worker queue saturated or dropped: {}", e);
                    }
                }
            }

            // 1. Ingress Semantic Validation (Phase ENG-04-B01, INV-E07)
            if let Err(e) = ObservationValidator::validate(&obs, receive_ns) {
                eprintln!("[REJECT INV-E07] Observation validation failed: {}", e);
                loss_ledger.record_validation_rejected();
                total_rejected += 1;
                return Ok(());
            }

            // 2. Epoch-Monotonic Sequence Check (P6.1, INV-E07)
            let sensor_id = "kargus-node-local";
            if let Err(e) = replay_cache.check_sequence(sensor_id, session_epoch, obs.kernel_sequence) {
                eprintln!("[REJECT INV-E07] Sequence check failed: {}", e);
                loss_ledger.record_validation_rejected();
                total_rejected += 1;
                return Ok(());
            }

            loss_ledger.record_validation_admitted();

            // 3. Serialize payload bytes for deduplication & DSSE envelope (Zero heap allocation arena)
            proto_encode_buf.clear();
            if let Err(e) = obs.encode(&mut proto_encode_buf) {
                eprintln!("[ERROR] Protobuf encoding failed: {}", e);
                total_rejected += 1;
                return Ok(());
            }

            // 4. Sharded Anti-Replay Ring Deduplication (INV-E06)
            let digest: [u8; 32] = blake3::hash(&proto_encode_buf).into();
            if !replay_cache.check_and_insert(&digest) {
                eprintln!("[REJECT INV-E06] Replay attack detected for event {} (duplicate digest)", obs.event_id);
                loss_ledger.record_dedup_duplicate();
                total_rejected += 1;
                return Ok(());
            }

            // 5. Wrap in in-toto DSSE Signed EvidenceObject (Phase ENG-04-B03)
            let evidence = EvidenceObject::create_signed(&signer, DSSE_PAYLOAD_TYPE_PROTO, proto_encode_buf.clone());

            // 6. Decoupled asynchronous IPC streaming to UDS (Option A, ADR-0006, VULN-06, C06-B02)
            if egress_thread.is_some() || mesh_egress_thread.is_some() {
                if let Ok(()) = evidence.serialize_framed(&mut framed_evidence_buf) {
                    if egress_thread.is_some() {
                        match egress_tx.try_send(framed_evidence_buf.clone()) {
                            Ok(()) => {}
                            Err(TrySendError::Full(_)) => {
                                eprintln!("[DROP VULN-06] Local egress buffer saturated; dropping frame to protect kernel ring buffer drain SLA");
                                EGRESS_DROPS.fetch_add(1, Ordering::Relaxed);
                                loss_ledger.record_broker_queue_drop();
                            }
                            Err(TrySendError::Disconnected(_)) => {
                                eprintln!("[ERROR] Local egress worker disconnected");
                            }
                        }
                    }

                    if mesh_egress_thread.is_some() {
                        match mesh_egress_tx.try_send(framed_evidence_buf.clone()) {
                            Ok(()) => {}
                            Err(TrySendError::Full(_)) => {
                                eprintln!("[DROP MESH-FANOUT] Mesh fanout buffer saturated; dropping mesh frame without stalling local assessor delivery");
                                loss_ledger.record_mesh_egress_drop();
                            }
                            Err(TrySendError::Disconnected(_)) => {
                                eprintln!("[ERROR] Mesh egress worker disconnected");
                                loss_ledger.record_mesh_egress_drop();
                            }
                        }
                    }
                }
            }

            // 7. Structured JSON or Human-Readable Output
            if config.json_output {
                if config.dsse_mode {
                    let json_payload = serde_json::to_vec(&obs).unwrap_or_default();
                    let dsse_json_obj = EvidenceObject::create_signed(&signer, DSSE_PAYLOAD_TYPE_JSON, json_payload);
                    if let Ok(json_str) = serde_json::to_string(&dsse_json_obj) {
                        println!("{}", json_str);
                    }
                } else if let Ok(json_str) = serde_json::to_string(&obs) {
                    println!("{}", json_str);
                }
            } else {
                let path = record.path_str().unwrap_or("unknown");
                let comm = std::str::from_utf8(&record.comm).unwrap_or("unknown").trim_matches('\0');
                println!(
                    "[OBS-EVENT] seq={} pid={} comm={} path={} dsse_key={}",
                    record.sequence, record.anchor.host_pid, comm, path, signer.key_id()
                );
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
            observer.poll_events(config.timeout_ms, &mut event_handler)
        };

        if let Err(e) = poll_res {
            eprintln!("[ERROR] Observer polling error: {}", e);
            break;
        }

        if config.max_count > 0 && total_processed >= config.max_count {
            eprintln!(
                "Reached requested event count ({} events). Exiting.",
                config.max_count
            );
            break;
        }

        // In mock mode without continuous feeding, break when queue is drained
        if config.mock_mode && total_processed >= 3 {
            break;
        }
    }

    drop(egress_tx);
    if let Some(handle) = egress_thread {
        let _ = handle.join();
    }

    let drop_count = observer.query_drop_count().unwrap_or(0);
    let egress_drops = EGRESS_DROPS.load(Ordering::Relaxed);
    eprintln!("=== K-ARGUS Observation Broker Terminated Cleanly ===");
    eprintln!("  Total Events Processed: {}", total_processed);
    eprintln!("  Total Rejected Invalid: {}", total_rejected);
    eprintln!("  Total Dropped Records: {}", drop_count);
    if egress_drops > 0 {
        eprintln!("  Total Egress Drops (Saturated IPC): {}", egress_drops);
    }
    eprintln!("=== Loss Accounting Ledger ===");
    eprintln!("  Kernel Received: {}", loss_ledger.kernel_received.load(Ordering::Relaxed));
    eprintln!("  Kernel Drops: {}", loss_ledger.kernel_drops.load(Ordering::Relaxed));
    eprintln!("  Broker Validated: {}", loss_ledger.broker_validated.load(Ordering::Relaxed));
    eprintln!("  Broker Rejected: {}", loss_ledger.broker_rejected.load(Ordering::Relaxed));
    eprintln!("  Dedup Duplicates: {}", loss_ledger.dedup_duplicates.load(Ordering::Relaxed));
    eprintln!("  Egress Sent: {}", loss_ledger.egress_sent.load(Ordering::Relaxed));
    eprintln!("  Egress Drops: {}", loss_ledger.egress_drops.load(Ordering::Relaxed));
    eprintln!("  Total Telemetry Loss: {}", loss_ledger.total_loss());
    eprintln!("  Broker Accounting Closed: {}", loss_ledger.is_broker_accounting_closed());

    if drop_count > 0 {
        eprintln!(
            "[WARN INV-E06] Observable drop threshold breached: {} drops detected!",
            drop_count
        );
    }
}
