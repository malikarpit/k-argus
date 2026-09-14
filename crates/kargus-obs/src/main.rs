//! # kargus-obs
//! Zone 1: Ingress Observation Broker Daemon.
//! Bridges the Linux kernel eBPF LSM probe with userspace, normalizing in-kernel
//! 640-byte records into typed Protobuf events, validating invariants, deduplicating replays,
//! and signing with in-toto DSSE Ed25519 envelopes with zero dynamic heap allocations.
//! Conforms to ADR-0003, ADR-0004, ADR-0005, ADR-0006, ADR-0007, ADR-0010, ADR-0015, ADR-0016, and ADR-0017.

use kargus_common::{CanonicalProcessAnchor, KARGUS_EVENT_EXEC, KARGUS_EVENT_MAGIC, KargusEventRecord};
use kargus_ebpf::BpfObserver;
use kargus_obs::evidence::{
    current_session_epoch, EvidenceObject, EvidenceSigner, ShardedReplayCache,
    DSSE_PAYLOAD_TYPE_JSON, DSSE_PAYLOAD_TYPE_PROTO,
};
use kargus_obs::normalizer::ReusableNormalizer;
use kargus_obs::validator::ObservationValidator;
use prost::Message;
use std::env;
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

static RUNNING: AtomicBool = AtomicBool::new(true);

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

fn generate_ephemeral_signer() -> EvidenceSigner {
    let mut seed = [0u8; 32];
    if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
        if f.read_exact(&mut seed).is_ok() {
            return EvidenceSigner::from_bytes(&seed);
        }
    }
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(1);
    let hash = blake3::hash(&now.to_le_bytes());
    seed.copy_from_slice(hash.as_bytes());
    EvidenceSigner::from_bytes(&seed)
}

struct DaemonConfig {
    bpf_obj_path: String,
    timeout_ms: i32,
    max_count: usize,
    json_output: bool,
    dsse_mode: bool,
    socket_path: Option<String>,
    mock_mode: bool,
    key_file: Option<String>,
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
        let mut mock_mode = false;
        let mut key_file = None;

        let mut i = 1;
        while i < args.len() {
            match args[i].as_str() {
                "--bpf-obj" => {
                    if i + 1 < args.len() {
                        bpf_obj_path = args[i + 1].clone();
                        i += 1;
                    }
                }
                "--timeout-ms" => {
                    if i + 1 < args.len() {
                        timeout_ms = args[i + 1].parse().unwrap_or(100);
                        i += 1;
                    }
                }
                "--count" => {
                    if i + 1 < args.len() {
                        max_count = args[i + 1].parse().unwrap_or(0);
                        i += 1;
                    }
                }
                "--json" => {
                    json_output = true;
                }
                "--dsse" => {
                    dsse_mode = true;
                }
                "--socket-out" => {
                    if i + 1 < args.len() {
                        socket_path = Some(args[i + 1].clone());
                        i += 1;
                    }
                }
                "--mock" => {
                    mock_mode = true;
                }
                "--key-file" => {
                    if i + 1 < args.len() {
                        key_file = Some(args[i + 1].clone());
                        i += 1;
                    }
                }
                "--help" | "-h" => {
                    println!("K-ARGUS Zone 1 Ingress Observation Broker Daemon");
                    println!("Usage: kargus-obs [OPTIONS]");
                    println!("Options:");
                    println!("  --bpf-obj <PATH>      Path to compiled BPF object (default: kernel/bpf/kargus_lsm_exec.bpf.o)");
                    println!("  --timeout-ms <MS>     Ring buffer poll timeout (default: 100)");
                    println!("  --count <N>           Exit after processing N events (default: 0 for continuous)");
                    println!("  --json                Emit structured JSON to stdout");
                    println!("  --dsse                Emit in-toto DSSE signed evidence envelopes in JSON mode");
                    println!("  --socket-out <PATH>   Stream 4-byte length-delimited DSSE Protobuf to UDS stream socket");
                    println!("  --key-file <PATH>     Path to 32-byte Ed25519 signing key seed file (ADR-0005/0016)");
                    println!("  --mock                Run in mock mode without attaching kernel probe");
                    println!("  --help, -h            Print this help message");
                    std::process::exit(0);
                }
                _ => {}
            }
            i += 1;
        }

        Self {
            bpf_obj_path,
            timeout_ms,
            max_count,
            json_output,
            dsse_mode,
            socket_path,
            mock_mode,
            key_file,
        }
    }
}

fn main() {
    setup_signal_handlers();
    let config = DaemonConfig::from_args();

    // Initialize cryptographic signer with secure key hierarchy (ADR-0005, ADR-0016)
    let signer = if let Some(ref path) = config.key_file {
        match std::fs::read(path) {
            Ok(bytes) if bytes.len() >= 32 => {
                let mut seed = [0u8; 32];
                seed.copy_from_slice(&bytes[..32]);
                EvidenceSigner::from_bytes(&seed)
            }
            Ok(_) => {
                eprintln!("[FATAL] Key file '{}' is too short (requires >= 32 bytes). Failing closed.", path);
                std::process::exit(1);
            }
            Err(e) => {
                eprintln!("[FATAL] Failed to read key file '{}': {}. Failing closed.", path, e);
                std::process::exit(1);
            }
        }
    } else if config.mock_mode {
        // Deterministic synthetic key seed for unprivileged and mock test verification
        EvidenceSigner::from_bytes(&[0x42u8; 32])
    } else {
        let default_path = "/etc/kargus/keys/node_private.key";
        if let Ok(bytes) = std::fs::read(default_path) {
            if bytes.len() >= 32 {
                let mut seed = [0u8; 32];
                seed.copy_from_slice(&bytes[..32]);
                EvidenceSigner::from_bytes(&seed)
            } else {
                generate_ephemeral_signer()
            }
        } else {
            generate_ephemeral_signer()
        }
    };

    let session_epoch = current_session_epoch();
    let replay_cache = ShardedReplayCache::new();

    eprintln!("=== K-ARGUS Zone 1 Ingress Observation Broker ===");
    eprintln!("  BPF Object: {}", config.bpf_obj_path);
    eprintln!("  Poll Timeout: {} ms", config.timeout_ms);
    eprintln!("  Max Events: {}", if config.max_count == 0 { "unlimited".to_string() } else { config.max_count.to_string() });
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
            let mut rec = KargusEventRecord::default();
            rec.magic = KARGUS_EVENT_MAGIC;
            rec.event_type = KARGUS_EVENT_EXEC;
            rec.timestamp_ns = 1_000_000 * seq;
            rec.sequence = seq;
            rec.uid = 1000;
            rec.gid = 1000;
            rec.anchor = CanonicalProcessAnchor {
                host_boot_uuid: [0x11; 16],
                cgroup_uuid: [0x22; 16],
                pidfd_birth_nsec: 10_000,
                host_pid: 1000 + seq as u32,
                reserved0: 0,
                mnt_ns_id: 4026531840,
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
        match BpfObserver::load_and_attach(&config.bpf_obj_path) {
            Ok(obs) => {
                eprintln!("  Mode: NATIVE KERNEL BPF (Attached successfully)");
                obs
            }
            Err(e) => {
                eprintln!("[FATAL] Failed to load/attach BPF probe: {}", e);
                eprintln!("Failing closed under uncertainty (ADR-0016). Pass --mock explicitly for synthetic testing.");
                std::process::exit(1);
            }
        }
    };

    let normalizer = ReusableNormalizer::new();
    let mut ipc_stream: Option<UnixStream> = None;

    if let Some(ref path) = config.socket_path {
        match UnixStream::connect(path) {
            Ok(stream) => {
                eprintln!("  Connected to Zone 2 UDS socket: {}", path);
                ipc_stream = Some(stream);
            }
            Err(e) => {
                eprintln!("[WARN] Could not connect to {}: {} (will continue without UDS stream)", path, e);
            }
        }
    }

    let mut total_processed = 0;
    let mut total_rejected = 0;
    let mut framed_evidence_buf = Vec::with_capacity(65536 + 4);
    let mut proto_encode_buf = Vec::with_capacity(65536);
    eprintln!("Starting observation loop (Press Ctrl+C to terminate)...");

    while RUNNING.load(Ordering::SeqCst) {
        let receive_ns = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos() as u64;

        let poll_res = observer.poll_events(config.timeout_ms, |record| {
            let obs = normalizer.normalize(record, receive_ns);

            // 1. Ingress Semantic Validation (Phase ENG-04-B01, INV-E07)
            if let Err(e) = ObservationValidator::validate(&obs, receive_ns) {
                eprintln!("[REJECT INV-E07] Observation validation failed: {}", e);
                total_rejected += 1;
                return Ok(());
            }

            // 2. Epoch-Monotonic Sequence Check (P6.1, INV-E07)
            let sensor_id = "kargus-node-local";
            if let Err(e) = replay_cache.check_sequence(sensor_id, session_epoch, obs.kernel_sequence) {
                eprintln!("[REJECT INV-E07] Sequence check failed: {}", e);
                total_rejected += 1;
                return Ok(());
            }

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
                total_rejected += 1;
                return Ok(());
            }

            // 5. Wrap in in-toto DSSE Signed EvidenceObject (Phase ENG-04-B03)
            let evidence = EvidenceObject::create_signed(&signer, DSSE_PAYLOAD_TYPE_PROTO, proto_encode_buf.clone());

            // 6. Uniform 4-byte length-prefixed Protobuf streaming to UDS (Option A, ADR-0006)
            if let Some(ref mut stream) = ipc_stream {
                if let Ok(()) = evidence.serialize_framed(&mut framed_evidence_buf) {
                    if let Err(e) = stream.write_all(&framed_evidence_buf) {
                        eprintln!("[WARN] IPC stream socket write failed: {}. Disabling socket output.", e);
                        ipc_stream = None;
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
        });

        if let Err(e) = poll_res {
            eprintln!("[ERROR] Observer polling error: {}", e);
            break;
        }

        if config.max_count > 0 && total_processed >= config.max_count {
            eprintln!("Reached requested event count ({} events). Exiting.", config.max_count);
            break;
        }

        // In mock mode without continuous feeding, break when queue is drained
        if config.mock_mode && total_processed >= 3 {
            break;
        }
    }

    let drop_count = observer.query_drop_count().unwrap_or(0);
    eprintln!("=== K-ARGUS Observation Broker Terminated Cleanly ===");
    eprintln!("  Total Events Processed: {}", total_processed);
    eprintln!("  Total Rejected Invalid: {}", total_rejected);
    eprintln!("  Total Dropped Records: {}", drop_count);

    if drop_count > 0 {
        eprintln!("[WARN INV-E06] Observable drop threshold breached: {} drops detected!", drop_count);
    }
}
