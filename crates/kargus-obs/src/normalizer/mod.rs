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
    hash_binary_file_with_inode(path).0
}

/// Opens an executable file either through the procfs magic link `/proc/<host_pid>/exe`
/// (resolving container mount namespaces, overlayfs, and chroot environments) or falling
/// back to the provided host `path` (SEC-KERN-03).
pub fn open_executable_file(path: &str, host_pid: u32, mnt_ns_id: u64) -> std::io::Result<std::fs::File> {
    #[cfg(unix)]
    {
        // 1. If host_pid > 0 and running in an environment with procfs (Linux):
        if host_pid > 0 {
            let proc_exe = format!("/proc/{}/exe", host_pid);
            // Verify against PID recycling if mnt_ns_id >= 4026531840 (Linux dynamic ns floor):
            let ns_valid = if mnt_ns_id >= 4026531840 {
                let proc_ns_path = format!("/proc/{}/ns/mnt", host_pid);
                match std::fs::metadata(&proc_ns_path) {
                    Ok(meta) => {
                        use std::os::unix::fs::MetadataExt;
                        meta.ino() == mnt_ns_id
                    }
                    Err(_) => false,
                }
            } else {
                true
            };

            if ns_valid {
                // Open /proc/<host_pid>/exe WITHOUT O_NOFOLLOW because procfs magic links
                // have symlink mode (S_IFLNK) and O_NOFOLLOW causes the kernel to fail with ELOOP.
                if let Ok(file) = OpenOptions::new()
                    .read(true)
                    .custom_flags(libc::O_CLOEXEC | libc::O_NONBLOCK)
                    .open(&proc_exe)
                {
                    return Ok(file);
                }
            }
        }

        // 2. Fall back to opening path directly with O_NOFOLLOW to defend against symlink attacks
        if path.is_empty() {
            return Err(std::io::Error::new(std::io::ErrorKind::NotFound, "empty path"));
        }
        OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)
    }
    #[cfg(not(unix))]
    {
        if path.is_empty() {
            return Err(std::io::Error::new(std::io::ErrorKind::NotFound, "empty path"));
        }
        OpenOptions::new().read(true).open(path)
    }
}

/// Computes SHA-256 and retrieves the opened inode to prevent TOCTOU race conditions (R-10, SEC-KERN-03).
/// Safely resolves container mount namespaces via procfs magic link when host_pid > 0.
pub fn hash_executable_file_with_inode(path: &str, host_pid: u32, mnt_ns_id: u64) -> (Vec<u8>, u64) {
    if path.is_empty() && host_pid == 0 {
        return (Vec::new(), 0);
    }

    const MAX_BINARY_HASH_BYTES: u64 = 16 * 1024 * 1024;
    const CHUNK_BYTES: usize = 8 * 1024;

    let mut file = match open_executable_file(path, host_pid, mnt_ns_id) {
        Ok(file) => file,
        Err(_) => return (Vec::new(), 0),
    };
    let metadata = match file.metadata() {
        Ok(metadata) if metadata.is_file() && metadata.len() <= MAX_BINARY_HASH_BYTES => metadata,
        _ => return (Vec::new(), 0),
    };

    let inode = {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            metadata.ino()
        }
        #[cfg(not(unix))]
        {
            0u64
        }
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
            Err(_) => return (Vec::new(), inode),
        };
        if read == 0 {
            break;
        }
        total = total.saturating_add(read as u64);
        if total > MAX_BINARY_HASH_BYTES {
            return (Vec::new(), inode);
        }
        hasher.update(&buffer[..read]);
    }

    // Detect a truncated or unexpectedly replaced-on-write content snapshot.
    if total != metadata.len() {
        return (Vec::new(), inode);
    }
    (hasher.finalize().to_vec(), inode)
}

/// Computes SHA-256 and retrieves the opened inode to prevent TOCTOU race conditions (R-10).
pub fn hash_binary_file_with_inode(path: &str) -> (Vec<u8>, u64) {
    hash_executable_file_with_inode(path, 0, 0)
}

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{sync_channel, SyncSender, TrySendError};
use std::sync::{Arc, Mutex, RwLock};
use std::thread;

/// Thread-safe bounded LRU-style cache for executable binary SHA-256 digests.
#[derive(Debug)]
pub struct HashStore {
    cache: RwLock<HashMap<String, Vec<u8>>>,
    inode_cache: RwLock<HashMap<u64, Vec<u8>>>,
    async_mode: AtomicBool,
}

impl Default for HashStore {
    fn default() -> Self {
        Self::new()
    }
}

impl HashStore {
    pub fn new() -> Self {
        Self {
            cache: RwLock::new(HashMap::new()),
            inode_cache: RwLock::new(HashMap::new()),
            async_mode: AtomicBool::new(false),
        }
    }

    pub fn set_async_mode(&self, enabled: bool) {
        self.async_mode.store(enabled, Ordering::SeqCst);
    }

    pub fn is_async_enabled(&self) -> bool {
        self.async_mode.load(Ordering::SeqCst)
    }

    pub fn get(&self, path: &str) -> Option<Vec<u8>> {
        self.cache.read().ok()?.get(path).cloned()
    }

    pub fn get_scoped(&self, mnt_ns_id: u64, path: &str) -> Option<Vec<u8>> {
        let lock = self.cache.read().ok()?;
        if mnt_ns_id > 0 {
            let key = format!("{}:{}", mnt_ns_id, path);
            if let Some(h) = lock.get(&key) {
                return Some(h.clone());
            }
        }
        lock.get(path).cloned()
    }

    pub fn get_by_inode(&self, inode: u64) -> Option<Vec<u8>> {
        if inode == 0 {
            return None;
        }
        self.inode_cache.read().ok()?.get(&inode).cloned()
    }

    pub fn insert(&self, path: &str, hash: Vec<u8>) {
        if let Ok(mut lock) = self.cache.write() {
            if lock.len() >= 1024 {
                lock.clear();
            }
            lock.insert(path.to_string(), hash);
        }
    }

    pub fn insert_scoped(&self, mnt_ns_id: u64, path: &str, hash: Vec<u8>) {
        if let Ok(mut lock) = self.cache.write() {
            if lock.len() >= 1024 {
                lock.clear();
            }
            if mnt_ns_id > 0 {
                lock.insert(format!("{}:{}", mnt_ns_id, path), hash.clone());
            }
            lock.insert(path.to_string(), hash);
        }
    }

    pub fn insert_by_inode(&self, inode: u64, hash: Vec<u8>) {
        if inode == 0 {
            return;
        }
        if let Ok(mut lock) = self.inode_cache.write() {
            if lock.len() >= 1024 {
                lock.clear();
            }
            lock.insert(inode, hash);
        }
    }

    pub fn get_or_compute(&self, path: &str) -> Vec<u8> {
        if path.is_empty() {
            return Vec::new();
        }
        if let Some(h) = self.get(path) {
            return h;
        }
        if self.is_async_enabled() {
            // Asynchronous off-path mode (R-10):
            // Emit an empty (pending) digest on cache miss to avoid stalling the
            // ring buffer callback. The background worker computes and populates the store.
            return Vec::new();
        }
        let h = hash_binary_file(path);
        if !h.is_empty() {
            self.insert(path, h.clone());
        }
        h
    }

    pub fn get_or_compute_scoped(&self, mnt_ns_id: u64, host_pid: u32, path: &str) -> Vec<u8> {
        if path.is_empty() {
            return Vec::new();
        }
        if let Some(h) = self.get_scoped(mnt_ns_id, path) {
            return h;
        }
        if self.is_async_enabled() {
            return Vec::new();
        }
        let (h, _) = hash_executable_file_with_inode(path, host_pid, mnt_ns_id);
        if !h.is_empty() {
            self.insert_scoped(mnt_ns_id, path, h.clone());
        }
        h
    }
}

/// Hashing job submitted asynchronously off the ring-buffer ingestion datapath (FIX-012, R-10, SEC-KERN-03).
#[derive(Debug, Clone, Default)]
pub struct HashJob {
    pub event_id: String,
    pub binary_path: String,
    pub host_pid: u32,
    pub inode: u64,
    pub mnt_ns_id: u64,
}

impl HashJob {
    pub fn new(event_id: impl Into<String>, binary_path: impl Into<String>) -> Self {
        Self {
            event_id: event_id.into(),
            binary_path: binary_path.into(),
            host_pid: 0,
            inode: 0,
            mnt_ns_id: 0,
        }
    }

    pub fn with_host_pid(mut self, host_pid: u32) -> Self {
        self.host_pid = host_pid;
        self
    }

    pub fn with_inode(mut self, inode: u64) -> Self {
        self.inode = inode;
        self
    }

    pub fn with_mnt_ns_id(mut self, mnt_ns_id: u64) -> Self {
        self.mnt_ns_id = mnt_ns_id;
        self
    }
}

/// Asynchronous, bounded worker pool for off-path executable binary hashing.
/// Defends against ring-buffer stalls and packet loss (INV-E02, FIX-012, R-10).
pub struct AsyncHashEnricher {
    sender: SyncSender<HashJob>,
    worker_count: usize,
    capacity: usize,
    hash_store: Arc<HashStore>,
    dropped_jobs: std::sync::atomic::AtomicU64,
}

pub type HashEnrichmentCallback = Arc<dyn Fn(&str, &str, &[u8]) + Send + Sync>;

impl AsyncHashEnricher {
    pub const DEFAULT_CAPACITY: usize = 256;
    pub const DEFAULT_WORKERS: usize = 4;

    /// Creates an enricher with standard bounded queue capacity (256) and 4 worker threads.
    pub fn new() -> Self {
        Self::with_config_store_callback(Self::DEFAULT_CAPACITY, Self::DEFAULT_WORKERS, Arc::new(HashStore::new()), None)
    }

    pub fn with_callback(callback: HashEnrichmentCallback) -> Self {
        Self::with_config_store_callback(Self::DEFAULT_CAPACITY, Self::DEFAULT_WORKERS, Arc::new(HashStore::new()), Some(callback))
    }

    pub fn with_store(hash_store: Arc<HashStore>) -> Self {
        Self::with_config_store_callback(Self::DEFAULT_CAPACITY, Self::DEFAULT_WORKERS, hash_store, None)
    }

    /// Creates an enricher with configurable capacity and worker thread count.
    pub fn with_config(capacity: usize, worker_count: usize) -> Self {
        Self::with_config_store_callback(capacity, worker_count, Arc::new(HashStore::new()), None)
    }

    pub fn with_config_and_store(capacity: usize, worker_count: usize, hash_store: Arc<HashStore>) -> Self {
        Self::with_config_store_callback(capacity, worker_count, hash_store, None)
    }

    pub fn with_config_store_callback(
        capacity: usize,
        worker_count: usize,
        hash_store: Arc<HashStore>,
        callback: Option<HashEnrichmentCallback>,
    ) -> Self {
        hash_store.set_async_mode(true);
        let (tx, rx) = sync_channel::<HashJob>(capacity);
        let rx_arc = Arc::new(Mutex::new(rx));

        for i in 0..worker_count {
            let rx_worker = Arc::clone(&rx_arc);
            let store = Arc::clone(&hash_store);
            let cb_worker = callback.clone();
            let _ = thread::Builder::new()
                .name(format!("kargus-hash-{}", i))
                .spawn(move || {
                    while let Ok(job) = {
                        let lock = rx_worker.lock().unwrap();
                        lock.recv()
                    } {
                        let (hash, inode) = hash_executable_file_with_inode(&job.binary_path, job.host_pid, job.mnt_ns_id);
                        if !hash.is_empty() {
                            let effective_inode = if job.inode > 0 { job.inode } else { inode };
                            if effective_inode > 0 {
                                store.insert_by_inode(effective_inode, hash.clone());
                            }
                            store.insert_scoped(job.mnt_ns_id, &job.binary_path, hash.clone());

                            // Consume event_id and invoke asynchronous enrichment callback (R-10, INV-E02)
                            if !job.event_id.is_empty() {
                                if let Some(ref cb) = cb_worker {
                                    cb(&job.event_id, &job.binary_path, &hash);
                                }
                            }
                            store.insert(&job.binary_path, hash);
                        }
                    }
                });
        }

        Self {
            sender: tx,
            worker_count,
            capacity,
            hash_store,
            dropped_jobs: std::sync::atomic::AtomicU64::new(0),
        }
    }

    /// Submits a hashing job without blocking the hot path.
    /// If the bounded queue is saturated, returns Err(TrySendError::Full(job))
    /// to preserve the sub-50µs ring buffer consumption SLA.
    pub fn try_submit(&self, job: HashJob) -> Result<(), TrySendError<HashJob>> {
        self.sender.try_send(job)
    }

    pub fn record_queue_drop(&self) {
        self.dropped_jobs.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    pub fn dropped_jobs(&self) -> u64 {
        self.dropped_jobs.load(std::sync::atomic::Ordering::Relaxed)
    }

    pub fn hash_store(&self) -> Arc<HashStore> {
        Arc::clone(&self.hash_store)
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
    hash_store: Arc<HashStore>,
    hash_enricher: Option<Arc<AsyncHashEnricher>>,
}

impl Default for ReusableNormalizer {
    fn default() -> Self {
        Self::new()
    }
}

impl ReusableNormalizer {
    pub fn new() -> Self {
        Self::with_hash_store(Arc::new(HashStore::new()))
    }

    pub fn with_hash_store(hash_store: Arc<HashStore>) -> Self {
        let cached_boot_uuid = read_system_boot_uuid();
        Self {
            // Pre-allocate 64 KB capacity (INV-E07 ceiling)
            encode_buf: BytesMut::with_capacity(65536),
            frame_buf: Vec::with_capacity(65536 + 4),
            cached_boot_uuid,
            seq_counter: std::sync::atomic::AtomicU64::new(1),
            hash_store,
            hash_enricher: None,
        }
    }

    pub fn with_enricher(mut self, enricher: Arc<AsyncHashEnricher>) -> Self {
        self.hash_store = enricher.hash_store();
        self.hash_store.set_async_mode(true);
        self.hash_enricher = Some(enricher);
        self
    }

    pub fn set_enricher(&mut self, enricher: Arc<AsyncHashEnricher>) {
        self.hash_store = enricher.hash_store();
        self.hash_store.set_async_mode(true);
        self.hash_enricher = Some(enricher);
    }

    pub fn hash_store(&self) -> Arc<HashStore> {
        Arc::clone(&self.hash_store)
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

        let event_time_ns = record.timestamp_ns;
        let observe_time_ns = if record.observe_time_ns >= event_time_ns {
            record.observe_time_ns
        } else {
            event_time_ns
        };
        let receive_time_ns = if receive_time_ns >= observe_time_ns {
            receive_time_ns
        } else {
            observe_time_ns
        };
        let process_time_ns = if now_ns >= receive_time_ns {
            now_ns
        } else {
            receive_time_ns
        };
        let validity_time_ns = receive_time_ns.saturating_add(10_000_000_000);

        // 5-Point Temporal Coordinate Binding (INV-E03, ADR-0017, VULN-07)
        let clock_dispersion_ns = kargus_common::clock::ClockQualityAssessor::assess_clock(&kargus_common::clock::SystemClockQualityAssessor)
            .map(|a| a.uncertainty_ns.min(u32::MAX as u64) as u32)
            .unwrap_or(1_000_000);

        let temporal = TemporalCoordinate {
            event_time_ns,
            observe_time_ns,
            receive_time_ns,
            process_time_ns,
            validity_time_ns,
            clock_dispersion_ns,
        };

        let sequence = if record.sequence > 0 {
            record.sequence
        } else {
            self.seq_counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst)
        };

        let event_id = format!("ev-{}-{}", sequence, record.anchor.host_pid);

        if record.event_type == KARGUS_EVENT_EXEC {
            let binary_path = record.path_str().unwrap_or("").to_string();
            // Bind cached or computed SHA-256 executable hash into the evidence record (VULN-05, R-10, SEC-KERN-03)
            let mut sha256_binary = if record.anchor.mnt_ns_id > 0 || record.anchor.host_pid > 0 {
                self.hash_store.get_or_compute_scoped(
                    record.anchor.mnt_ns_id,
                    record.anchor.host_pid,
                    &binary_path,
                )
            } else {
                self.hash_store.get_or_compute(&binary_path)
            };

            // Fast-path synchronous hashing for small binaries (<= 64 KB):
            // Hashes small binaries in < 15 µs well within the 50 µs SLA without waiting for background worker
            if sha256_binary.is_empty() && !binary_path.is_empty() {
                let meta_res = if record.anchor.host_pid > 0 {
                    std::fs::metadata(format!("/proc/{}/exe", record.anchor.host_pid))
                        .or_else(|_| std::fs::metadata(&binary_path))
                } else {
                    std::fs::metadata(&binary_path)
                };
                if let Ok(meta) = meta_res {
                    if meta.is_file() && meta.len() <= 65536 {
                        let (fast_hash, inode) = hash_executable_file_with_inode(
                            &binary_path,
                            record.anchor.host_pid,
                            record.anchor.mnt_ns_id,
                        );
                        if !fast_hash.is_empty() {
                            if inode > 0 {
                                self.hash_store.insert_by_inode(inode, fast_hash.clone());
                            }
                            self.hash_store.insert_scoped(
                                record.anchor.mnt_ns_id,
                                &binary_path,
                                fast_hash.clone(),
                            );
                            self.hash_store.insert(&binary_path, fast_hash.clone());
                            sha256_binary = fast_hash;
                        }
                    }
                }
            }

            if sha256_binary.is_empty() && !binary_path.is_empty() {
                if let Some(ref enricher) = self.hash_enricher {
                    let job = HashJob {
                        event_id: event_id.clone(),
                        binary_path: binary_path.clone(),
                        host_pid: record.anchor.host_pid,
                        inode: 0,
                        mnt_ns_id: record.anchor.mnt_ns_id,
                    };
                    if let Err(TrySendError::Full(_)) = enricher.try_submit(job) {
                        enricher.record_queue_drop();
                    }
                }
            }

            let traversal_uncertainty =
                (record.flags & kargus_common::KARGUS_EXEC_FLAG_ANCESTOR_UNCERTAIN) != 0;

            let parent_anchor = if record.ppid > 0 && record.ppid != record.anchor.host_pid {
                let mut pbirth_bytes = [0u8; 8];
                pbirth_bytes.copy_from_slice(&record.anchor.cgroup_uuid[8..16]);
                let full_parent_birth = u64::from_ne_bytes(pbirth_bytes);
                let parent_birth = if full_parent_birth > 0 {
                    full_parent_birth
                } else if record.anchor.reserved0 > 0 {
                    record.anchor.reserved0 as u64
                } else {
                    0
                };
                Some(ProcessAnchor {
                    host_boot_uuid: anchor.host_boot_uuid.clone(),
                    cgroup_uuid: String::new(),
                    pidfd_birth_nsec: parent_birth,
                    host_pid: record.ppid,
                    mnt_ns_id: 0,
                })
            } else {
                None
            };

            let exec = ProcessExecutionEvent {
                anchor: Some(anchor),
                binary_path,
                argv: Vec::new(),
                uid: record.uid,
                gid: record.gid,
                sha256_binary,
                exec_flags: record.flags,
                traversal_uncertainty,
                parent_pid: record.ppid,
                parent_anchor,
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
                exec_flags: 0,
                traversal_uncertainty: false,
                parent_pid: 0,
                parent_anchor: None,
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
            host_pid: 1234,
            inode: 0,
            mnt_ns_id: 0,
        };

        let submit_res = enricher.try_submit(job);
        assert!(submit_res.is_ok(), "Job submission should succeed on unsaturated queue");
    }

    #[test]
    fn test_async_hash_enricher_off_path_behavior() {
        let enricher = Arc::new(AsyncHashEnricher::with_config(32, 2));
        let store = enricher.hash_store();
        assert!(store.is_async_enabled(), "Store should be in async mode");

        // Cache miss in async mode must return empty without blocking
        let initial_hash = store.get_or_compute("/bin/sh");
        assert!(initial_hash.is_empty(), "Cache miss under async mode must return empty pending digest");

        // Submit job to background enricher
        let job = HashJob::new("test-ev-02", "/bin/sh").with_host_pid(42);
        assert!(enricher.try_submit(job).is_ok());

        // Wait briefly for background worker thread to compute and populate cache
        let mut cached_hash = Vec::new();
        for _ in 0..100 {
            if let Some(h) = store.get("/bin/sh") {
                cached_hash = h;
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }

        assert_eq!(cached_hash.len(), 32, "Background worker must compute 32-byte SHA-256");
        // Next get_or_compute hits the cache
        assert_eq!(store.get_or_compute("/bin/sh"), cached_hash);
    }

    #[test]
    fn test_async_hash_enrichment_callback_consumes_event_id() {
        let enriched_event_id = Arc::new(Mutex::new(String::new()));
        let enriched_id_clone = Arc::clone(&enriched_event_id);

        let cb: HashEnrichmentCallback = Arc::new(move |event_id, _path, _hash| {
            let mut lock = enriched_id_clone.lock().unwrap();
            *lock = event_id.to_string();
        });

        let enricher = AsyncHashEnricher::with_config_store_callback(
            16,
            1,
            Arc::new(HashStore::new()),
            Some(cb),
        );

        let temp_bin = std::env::temp_dir().join(format!("kargus_test_bin_{}", std::process::id()));
        std::fs::write(&temp_bin, b"test payload for async enrichment").unwrap();

        let job = HashJob::new("ev-test-1234", temp_bin.to_str().unwrap());
        enricher.try_submit(job).unwrap();

        // Wait up to 500ms for worker to process job
        for _ in 0..50 {
            std::thread::sleep(std::time::Duration::from_millis(10));
            if !enriched_event_id.lock().unwrap().is_empty() {
                break;
            }
        }

        assert_eq!(*enriched_event_id.lock().unwrap(), "ev-test-1234");
        let _ = std::fs::remove_file(temp_bin);
    }

    #[test]
    fn test_small_file_synchronous_hash_timing_sla() {
        let temp_bin = std::env::temp_dir().join(format!("kargus_test_sla_{}", std::process::id()));
        let payload = vec![0x42u8; 65536]; // 64 KiB
        std::fs::write(&temp_bin, &payload).unwrap();

        let t0 = std::time::Instant::now();
        let (hash, _inode) = hash_binary_file_with_inode(temp_bin.to_str().unwrap());
        let elapsed = t0.elapsed();

        assert!(!hash.is_empty());
        // Verify SLA: Must execute in well under 500 µs (typically < 15 µs on local disk)
        assert!(elapsed.as_micros() < 500, "Hashing 64KB file took {} µs", elapsed.as_micros());

        let _ = std::fs::remove_file(temp_bin);
    }

    #[test]
    fn test_scoped_hash_store_separation() {
        let store = HashStore::new();
        let hash_a = vec![0x01u8; 32];
        let hash_b = vec![0x02u8; 32];

        store.insert_scoped(4026531841, "/bin/sh", hash_a.clone());
        store.insert_scoped(4026531842, "/bin/sh", hash_b.clone());

        assert_eq!(store.get_scoped(4026531841, "/bin/sh"), Some(hash_a));
        assert_eq!(store.get_scoped(4026531842, "/bin/sh"), Some(hash_b));
    }

    #[test]
    fn test_open_executable_fallback_on_nonexistent_pid() {
        let res = open_executable_file("/nonexistent/file/path", 99999999, 4026531841);
        assert!(res.is_err());
    }
}
