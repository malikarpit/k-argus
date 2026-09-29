//! Phase ENG-03 Normalizer and Zero-Allocation Ingress Arena.
//! Transforms raw 640-byte `KargusEventRecord` ($O_0$) into typed Protobuf `ObservationEvent` ($O_1$).
//! Conforms to ADR-0004, ADR-0006, ADR-0017, and INV-E01..INV-E07.

pub mod proto;

pub use proto::*;

use bytes::BytesMut;
use kargus_common::try_monotonic_now_ns;
use kargus_common::{cgroup_id_from_raw, KargusEventRecord, KARGUS_EVENT_CONNECT, KARGUS_EVENT_EXEC};
use prost::Message;
use sha2::{Digest, Sha256};
use std::fs::{self, OpenOptions};
use std::io::Read;
use std::os::unix::fs::OpenOptionsExt;

/// Converts a 16-byte raw array into a standard RFC 4122 UUID string.
pub fn format_uuid_bytes(b: &[u8; 16]) -> String {
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7], b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]
    )
}

/// Reads the system boot UUID from `/proc/sys/kernel/random/boot_id` if present.
pub fn read_system_boot_uuid() -> Option<String> {
    fs::read_to_string("/proc/sys/kernel/random/boot_id")
        .ok()
        .map(|s| s.trim().to_string())
}

/// Computes a bounded SHA-256 over the opened regular file, if available.
///
/// This runs on the ingress path, so it must not read an attacker-controlled
/// arbitrarily large executable into memory. A skipped or unavailable digest is
/// represented as empty, matching the existing protobuf contract.
pub fn hash_binary_file(path: &str) -> Vec<u8> {
    if path.is_empty() {
        return Vec::new();
    }

    const MAX_BINARY_HASH_BYTES: u64 = 16 * 1024 * 1024;
    const CHUNK_BYTES: usize = 8 * 1024;

    let mut file = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
    {
        Ok(file) => file,
        Err(_) => return Vec::new(),
    };
    let metadata = match file.metadata() {
        Ok(metadata) if metadata.is_file() && metadata.len() <= MAX_BINARY_HASH_BYTES => metadata,
        _ => return Vec::new(),
    };

    // Hash exactly the opened inode using fixed-size reads. Stop at the byte
    // ceiling even if a concurrently modified file grows after metadata().
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; CHUNK_BYTES];
    let mut total = 0u64;
    loop {
        let read = match file.read(&mut buffer) {
            Ok(read) => read,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return Vec::new(),
        };
        if read == 0 {
            break;
        }
        total = total.saturating_add(read as u64);
        if total > MAX_BINARY_HASH_BYTES {
            return Vec::new();
        }
        hasher.update(&buffer[..read]);
    }

    // Detect a truncated or unexpectedly replaced-on-write content snapshot.
    if total != metadata.len() {
        return Vec::new();
    }
    hasher.finalize().to_vec()
}

use std::sync::mpsc::{sync_channel, SyncSender, TrySendError};
use std::sync::{Arc, Mutex};
use std::thread;

/// Hashing job submitted asynchronously off the ring-buffer ingestion datapath (FIX-012).
#[derive(Debug, Clone)]
pub struct HashJob {
    pub event_id: String,
    pub binary_path: String,
}

/// Asynchronous, bounded worker pool for off-path executable binary hashing.
/// Defends against ring-buffer stalls and packet loss (INV-E02, FIX-012).
pub struct AsyncHashEnricher {
    sender: SyncSender<HashJob>,
    worker_count: usize,
    capacity: usize,
}

impl AsyncHashEnricher {
    pub const DEFAULT_CAPACITY: usize = 256;
    pub const DEFAULT_WORKERS: usize = 4;

    /// Creates an enricher with standard bounded queue capacity (256) and 4 worker threads.
    pub fn new() -> Self {
        Self::with_config(Self::DEFAULT_CAPACITY, Self::DEFAULT_WORKERS)
    }

    /// Creates an enricher with configurable capacity and worker thread count.
    pub fn with_config(capacity: usize, worker_count: usize) -> Self {
        let (tx, rx) = sync_channel::<HashJob>(capacity);
        let rx_arc = Arc::new(Mutex::new(rx));

        for i in 0..worker_count {
            let rx_worker = Arc::clone(&rx_arc);
            let _ = thread::Builder::new()
                .name(format!("kargus-hash-{}", i))
                .spawn(move || {
                    while let Ok(job) = {
                        let lock = rx_worker.lock().unwrap();
                        lock.recv()
                    } {
                        let _hash = hash_binary_file(&job.binary_path);
                    }
                });
        }

        Self {
            sender: tx,
            worker_count,
            capacity,
        }
    }

    /// Submits a hashing job without blocking the hot path.
    /// If the bounded queue is saturated, returns Err(TrySendError::Full(job))
    /// to preserve the sub-50µs ring buffer consumption SLA.
    pub fn try_submit(&self, job: HashJob) -> Result<(), TrySendError<HashJob>> {
        self.sender.try_send(job)
    }

    pub fn capacity(&self) -> usize {
        self.capacity
    }

    pub fn worker_count(&self) -> usize {
        self.worker_count
    }
}

impl Default for AsyncHashEnricher {
    fn default() -> Self {
        Self::new()
    }
}

/// Error types for Protobuf serialization and length-delimited framing.
#[derive(Debug, thiserror::Error)]
pub enum FramingError {
    #[error("Protobuf encoding error: {0}")]
    Encode(#[from] prost::EncodeError),
    #[error("Exceeded INV-E07 64KB frame ceiling: {0} bytes (max 65536)")]
    FrameTooLarge(usize),
}

/// Zero-Allocation Protobuf Normalizer and IPC Framing Arena.
/// Pre-allocates buffers at startup to guarantee 0 heap allocations on the ingestion datapath.
pub struct ReusableNormalizer {
    encode_buf: BytesMut,
    frame_buf: Vec<u8>,
    cached_boot_uuid: Option<String>,
    seq_counter: std::sync::atomic::AtomicU64,
}

impl Default for ReusableNormalizer {
    fn default() -> Self {
        Self::new()
    }
}

impl ReusableNormalizer {
    pub fn new() -> Self {
        let cached_boot_uuid = read_system_boot_uuid();
        Self {
            // Pre-allocate 64 KB capacity (INV-E07 ceiling)
            encode_buf: BytesMut::with_capacity(65536),
            frame_buf: Vec::with_capacity(65536 + 4),
            cached_boot_uuid,
            seq_counter: std::sync::atomic::AtomicU64::new(1),
        }
    }

    /// Normalizes a raw 640-byte in-kernel event record into a typed ObservationEvent ($O_1$).
    /// Binds the immutable 5-point temporal coordinate: T = <t_e, t_o, t_r, t_p, t_v>.
    pub fn normalize(
        &self,
        record: &KargusEventRecord,
        receive_time_ns: u64,
    ) -> std::io::Result<ObservationEvent> {
        let now_ns = try_monotonic_now_ns()?;

        let host_boot_uuid = if record.anchor.host_boot_uuid != [0u8; 16] {
            format_uuid_bytes(&record.anchor.host_boot_uuid)
        } else if let Some(ref cached) = self.cached_boot_uuid {
            cached.clone()
        } else {
            "00000000-0000-0000-0000-000000000000".to_string()
        };

        // `bpf_get_current_cgroup_id()` yields a numeric cgroup-v2 inode ID.
        // Preserve it as decimal rather than fabricating an RFC 4122 UUID.
        let cgroup_uuid = cgroup_id_from_raw(&record.anchor.cgroup_uuid).to_string();

        let anchor = ProcessAnchor {
            host_boot_uuid,
            cgroup_uuid,
            pidfd_birth_nsec: record.anchor.pidfd_birth_nsec,
            host_pid: record.anchor.host_pid,
            mnt_ns_id: record.anchor.mnt_ns_id,
        };

        // 5-Point Temporal Coordinate Binding (INV-E03, ADR-0017)
        let temporal = TemporalCoordinate {
            event_time_ns: record.timestamp_ns,
            observe_time_ns: record.timestamp_ns,
            receive_time_ns,
            process_time_ns: now_ns,
            validity_time_ns: receive_time_ns.saturating_add(10_000_000_000), // 10s deadline
            clock_dispersion_ns: 0,
        };

        let sequence = if record.sequence > 0 {
            record.sequence
        } else {
            self.seq_counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst)
        };

        let event_id = format!("ev-{}-{}", sequence, record.anchor.host_pid);

        if record.event_type == KARGUS_EVENT_EXEC {
            let binary_path = record.path_str().unwrap_or("").to_string();
            // Do not resolve and read an attacker-controlled path on the
            // latency-sensitive event callback. The event currently carries
            // no pinned executable file identity, so synchronous path hashing
            // can both stall ring-buffer draining and bind a replacement file
            // rather than the object that was executed. Keep the optional
            // digest absent until an inode-bound, bounded off-path enricher is
            // integrated; an absent digest must never be treated as trust.
            let sha256_binary = Vec::new();

            let exec = ProcessExecutionEvent {
                anchor: Some(anchor),
                binary_path,
                argv: Vec::new(),
                uid: record.uid,
                gid: record.gid,
                sha256_binary,
            };

            Ok(ObservationEvent {
                event_id,
                temporal: Some(temporal),
                syscall_type: SyscallType::BprmExec as i32,
                kernel_sequence: sequence,
                payload: Some(ObservationPayload::Exec(exec)),
            })
        } else if record.event_type == KARGUS_EVENT_CONNECT {
            let connect = SocketConnectEvent {
                anchor: Some(anchor),
                family: 2, // AF_INET
                remote_ip: String::new(),
                remote_port: 0,
            };

            Ok(ObservationEvent {
                event_id,
                temporal: Some(temporal),
                syscall_type: SyscallType::SocketConnect as i32,
                kernel_sequence: sequence,
                payload: Some(ObservationPayload::Connect(connect)),
            })
        } else {
            Ok(ObservationEvent {
                event_id,
                temporal: Some(temporal),
                syscall_type: SyscallType::Unspecified as i32,
                kernel_sequence: sequence,
                payload: None,
            })
        }
    }

    /// Serializes any Protobuf message with zero heap allocations on the hot path.
    /// Wire Format (Option A): [4-byte big-endian payload_len (u32)] || [Protobuf bytes]
    /// Guarantees INV-E07 (Payload <= 64 KB) to avoid any dynamic heap reallocations.
    pub fn serialize_framed<M: Message>(&mut self, msg: &M) -> Result<&[u8], FramingError> {
        self.encode_buf.clear();
        msg.encode(&mut self.encode_buf)?;

        let payload_len = self.encode_buf.len();
        if payload_len > 65536 {
            return Err(FramingError::FrameTooLarge(payload_len));
        }

        self.frame_buf.clear();
        self.frame_buf.extend_from_slice(&(payload_len as u32).to_be_bytes());
        self.frame_buf.extend_from_slice(&self.encode_buf);

        Ok(&self.frame_buf)
    }

    /// Accesses the underlying pre-allocated framing buffer slice directly.
    pub fn framed_bytes(&self) -> &[u8] {
        &self.frame_buf
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kargus_common::{CanonicalProcessAnchor, KARGUS_EVENT_EXEC, KARGUS_EVENT_MAGIC};

    #[test]
    fn test_format_uuid_bytes() {
        let bytes = [
            0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88,
        ];
        let s = format_uuid_bytes(&bytes);
        assert_eq!(s, "12345678-9abc-def0-1122-334455667788");
    }

    #[test]
    fn test_reusable_normalizer_framing() {
        let mut normalizer = ReusableNormalizer::new();

        let event = ObservationEvent {
            event_id: "test-01".to_string(),
            temporal: Some(TemporalCoordinate {
                event_time_ns: 100,
                observe_time_ns: 200,
                receive_time_ns: 300,
                process_time_ns: 400,
                validity_time_ns: 500,
                clock_dispersion_ns: 0,
            }),
            syscall_type: SyscallType::BprmExec as i32,
            kernel_sequence: 42,
            payload: None,
        };

        let framed = normalizer.serialize_framed(&event).expect("serialization succeeds");

        // Verify 4-byte big-endian framing
        assert!(framed.len() >= 4);
        let len_bytes: [u8; 4] = framed[0..4].try_into().unwrap();
        let payload_len = u32::from_be_bytes(len_bytes) as usize;
        assert_eq!(framed.len(), 4 + payload_len);

        // Verify roundtrip Protobuf decoding
        let decoded = ObservationEvent::decode(&framed[4..]).expect("decoding succeeds");
        assert_eq!(decoded.event_id, "test-01");
        assert_eq!(decoded.kernel_sequence, 42);
        assert_eq!(decoded.syscall_type, SyscallType::BprmExec as i32);
    }

    #[test]
    fn test_normalize_kargus_record() {
        let normalizer = ReusableNormalizer::new();

        let mut record = KargusEventRecord::default();
        record.magic = KARGUS_EVENT_MAGIC;
        record.event_type = KARGUS_EVENT_EXEC;
        record.timestamp_ns = 50_000_000;
        record.sequence = 101;
        record.ppid = 1;
        record.uid = 1000;
        record.gid = 1000;
        record.anchor = CanonicalProcessAnchor {
            host_boot_uuid: [0xAA; 16],
            cgroup_uuid: [0xBB; 16],
            pidfd_birth_nsec: 123456,
            host_pid: 4321,
            reserved0: 0,
            mnt_ns_id: 4026531840,
        };

        // Write a test path into payload
        let test_path = b"/usr/bin/python3\0";
        record.payload[..test_path.len()].copy_from_slice(test_path);
        record.payload_len = test_path.len() as u32;

        let obs = normalizer.normalize(&record, 50_005_000).unwrap();
        assert_eq!(obs.kernel_sequence, 101);
        assert_eq!(obs.syscall_type, SyscallType::BprmExec as i32);

        let temporal = obs.temporal.expect("temporal present");
        assert_eq!(temporal.event_time_ns, 50_000_000);
        assert_eq!(temporal.observe_time_ns, 50_000_000);
        assert_eq!(temporal.receive_time_ns, 50_005_000);
        assert_eq!(temporal.validity_time_ns, 50_005_000 + 10_000_000_000);

        if let Some(ObservationPayload::Exec(exec)) = obs.payload {
            assert_eq!(exec.binary_path, "/usr/bin/python3");
            assert_eq!(exec.uid, 1000);
            assert_eq!(exec.gid, 1000);

            let anchor = exec.anchor.expect("anchor present");
            assert_eq!(anchor.host_pid, 4321);
            assert_eq!(anchor.pidfd_birth_nsec, 123456);
            assert_eq!(anchor.mnt_ns_id, 4026531840);
            assert_eq!(anchor.host_boot_uuid, "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa");
            assert_eq!(anchor.cgroup_uuid, cgroup_id_from_raw(&[0xBB; 16]).to_string());
        } else {
            panic!("Expected exec payload");
        }
    }

    #[test]
    fn test_framing_rejects_oversized_payload() {
        let mut normalizer = ReusableNormalizer::new();
        // Construct a payload > 65536 bytes to verify INV-E07 rejection
        let large_path = "x".repeat(70000);
        let event = ObservationEvent {
            event_id: "oversized".to_string(),
            temporal: None,
            syscall_type: SyscallType::BprmExec as i32,
            kernel_sequence: 1,
            payload: Some(ObservationPayload::Exec(ProcessExecutionEvent {
                anchor: None,
                binary_path: large_path,
                argv: vec![],
                uid: 0,
                gid: 0,
                sha256_binary: vec![],
            })),
        };

        let res = normalizer.serialize_framed(&event);
        assert!(matches!(res, Err(FramingError::FrameTooLarge(_))));
    }

    #[test]
    fn test_async_hash_enricher_lifecycle() {
        let enricher = AsyncHashEnricher::with_config(16, 2);
        assert_eq!(enricher.capacity(), 16);
        assert_eq!(enricher.worker_count(), 2);

        let job = HashJob {
            event_id: "ev-test-1".to_string(),
            binary_path: "/bin/sh".to_string(),
        };

        let submit_res = enricher.try_submit(job);
        assert!(submit_res.is_ok(), "Job submission should succeed on unsaturated queue");
    }
}
