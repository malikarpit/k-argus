//! # kargus-obs
//! Zone 1: Ingress Observation Broker Daemon.
//! Bridges the Linux kernel eBPF LSM probe with userspace, normalizing in-kernel
//! 640-byte records into typed Protobuf events with zero dynamic heap allocations.
//! Conforms to ADR-0003, ADR-0004, ADR-0006, ADR-0007, ADR-0010, ADR-0015, and ADR-0017.

use kargus_common::{CanonicalProcessAnchor, KARGUS_EVENT_EXEC, KARGUS_EVENT_MAGIC, KargusEventRecord};
use kargus_ebpf::BpfObserver;
use kargus_obs::normalizer::ReusableNormalizer;
use std::env;
use std::io::Write;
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

struct DaemonConfig {
    bpf_obj_path: String,
    timeout_ms: i32,
    max_count: usize,
    json_output: bool,
    socket_path: Option<String>,
    mock_mode: bool,
}

impl DaemonConfig {
    fn from_args() -> Self {
        let args: Vec<String> = env::args().collect();
        let mut bpf_obj_path = "kernel/bpf/kargus_lsm_exec.bpf.o".to_string();
        let mut timeout_ms = 100;
        let mut max_count = 0;
        let mut json_output = false;
        let mut socket_path = None;
        let mut mock_mode = false;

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
                "--socket-out" => {
                    if i + 1 < args.len() {
                        socket_path = Some(args[i + 1].clone());
                        i += 1;
                    }
                }
                "--mock" => {
                    mock_mode = true;
                }
                "--help" | "-h" => {
                    println!("K-ARGUS Zone 1 Ingress Observation Broker Daemon");
                    println!("Usage: kargus-obs [OPTIONS]");
                    println!("Options:");
                    println!("  --bpf-obj <PATH>      Path to compiled BPF object (default: kernel/bpf/kargus_lsm_exec.bpf.o)");
                    println!("  --timeout-ms <MS>     Ring buffer poll timeout (default: 100)");
                    println!("  --count <N>           Exit after processing N events (default: 0 for continuous)");
                    println!("  --json                Emit structured JSON to stdout");
                    println!("  --socket-out <PATH>   Stream 4-byte length-delimited Protobuf to UDS stream socket");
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
            socket_path,
            mock_mode,
        }
    }
}

fn main() {
    setup_signal_handlers();
    let config = DaemonConfig::from_args();

    eprintln!("=== K-ARGUS Zone 1 Ingress Observation Broker ===");
    eprintln!("  BPF Object: {}", config.bpf_obj_path);
    eprintln!("  Poll Timeout: {} ms", config.timeout_ms);
    eprintln!("  Max Events: {}", if config.max_count == 0 { "unlimited".to_string() } else { config.max_count.to_string() });
    eprintln!("  JSON Output: {}", config.json_output);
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
                eprintln!("[ERROR] Failed to load/attach BPF probe: {}", e);
                eprintln!("Falling back to mock mode for unprivileged verification...");
                BpfObserver::new_mock()
            }
        }
    };

    let mut normalizer = ReusableNormalizer::new();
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
    eprintln!("Starting observation loop (Press Ctrl+C to terminate)...");

    while RUNNING.load(Ordering::SeqCst) {
        let receive_ns = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos() as u64;

        let poll_res = observer.poll_events(config.timeout_ms, |record| {
            let obs = normalizer.normalize(record, receive_ns);

            // 1. Uniform 4-byte length-prefixed Protobuf serialization (Option A)
            if let Ok(framed_bytes) = normalizer.serialize_framed(&obs) {
                if let Some(ref mut stream) = ipc_stream {
                    if let Err(e) = stream.write_all(framed_bytes) {
                        eprintln!("[WARN] IPC stream socket write failed: {}. Disabling socket output.", e);
                        ipc_stream = None;
                    }
                }
            }

            // 2. Structured JSON emission
            if config.json_output {
                if let Ok(json_str) = serde_json::to_string(&obs) {
                    println!("{}", json_str);
                }
            } else {
                let path = record.path_str().unwrap_or("unknown");
                let comm = std::str::from_utf8(&record.comm).unwrap_or("unknown").trim_matches('\0');
                println!(
                    "[OBS-EVENT] seq={} pid={} comm={} path={}",
                    record.sequence, record.anchor.host_pid, comm, path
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
    eprintln!("  Total Dropped Records: {}", drop_count);

    if drop_count > 0 {
        eprintln!("[WARN INV-E06] Observable drop threshold breached: {} drops detected!", drop_count);
    }
}
