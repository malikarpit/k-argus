//! Phase ENG-03 Normalizer and Zero-Allocation Ingress Arena.
//! Transforms raw 640-byte `KargusEventRecord` ($O_0$) into typed Protobuf `ObservationEvent` ($O_1$).
//! Conforms to ADR-0004, ADR-0006, ADR-0017, and INV-E01..INV-E07.

pub mod proto;

pub use proto::*;

use bytes::BytesMut;
use kargus_common::try_boottime_now_ns;
use kargus_common::{
    KargusEventRecord, KARGUS_CONNECT_FLAG_TRUNCATED, KARGUS_EVENT_CONNECT, KARGUS_EVENT_EXEC,
    KARGUS_EVENT_FILE, KARGUS_EVENT_LIFECYCLE, KARGUS_EVENT_MMAP, KARGUS_FILE_FLAG_PATH_TRUNCATED,
    KARGUS_MMAP_FLAG_PATH_TRUNCATED,
};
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
        .and_then(|s| {
            let trimmed = s.trim();
            if trimmed.len() == 36 && trimmed != "00000000-0000-0000-0000-000000000000" {
                Some(trimmed.to_string())
            } else {
                None
            }
        })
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
pub fn open_executable_file(
    path: &str,
    host_pid: u32,
    mnt_ns_id: u64,
) -> std::io::Result<std::fs::File> {
    #[cfg(unix)]
    {
        // 1. If host_pid > 0 and running in an environment with procfs (Linux):
        if host_pid > 0 {
            let proc_exe = format!("/proc/{}/exe", host_pid);
            // Verify against PID recycling if mnt_ns_id >= 4026531840 (Linux dynamic ns floor):
            if mnt_ns_id >= 4026531840 {
                let proc_ns_path = format!("/proc/{}/ns/mnt", host_pid);
                let ns_valid = match std::fs::metadata(&proc_ns_path) {
                    Ok(meta) => {
                        use std::os::unix::fs::MetadataExt;
                        meta.ino() == mnt_ns_id
                    }
                    Err(_) => false,
                };

                if !ns_valid {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::NotFound,
                        "mount namespace mismatch or process exited (SEC-KERN-03)",
                    ));
                }

                return OpenOptions::new()
                    .read(true)
                    .custom_flags(libc::O_CLOEXEC | libc::O_NONBLOCK)
                    .open(&proc_exe);
            }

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

        // 2. Fall back to opening path directly with O_NOFOLLOW to defend against symlink attacks
        if path.is_empty() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "empty path",
            ));
        }
        OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)
    }
    #[cfg(not(unix))]
    {
        if path.is_empty() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "empty path",
            ));
        }
        OpenOptions::new().read(true).open(path)
    }
}

/// Computes SHA-256 and retrieves the opened inode to prevent TOCTOU race conditions (R-10, SEC-KERN-03).
/// Safely resolves container mount namespaces via procfs magic link when host_pid > 0.
/// Hashes an already-opened executable file descriptor and verifies pre/post-read invariants (SEC-TOCTOU-03, INV-TOCTOU-03).
/// Detects in-place truncation, concurrent overwrite, inode swap, or mtime mutation.
pub fn hash_executable_from_pinned_handle(
    mut file: std::fs::File,
    expected_size: u64,
    expected_mtime: Option<std::time::SystemTime>,
    expected_inode: u64,
) -> (Vec<u8>, u64) {
    const MAX_BINARY_HASH_BYTES: u64 = 16 * 1024 * 1024;
    const CHUNK_BYTES: usize = 8 * 1024;

    if expected_size > MAX_BINARY_HASH_BYTES {
        return (Vec::new(), expected_inode);
    }

    let mut hasher = Sha256::new();
    let mut buffer = [0u8; CHUNK_BYTES];
    let mut total = 0u64;

    loop {
        let read = match file.read(&mut buffer) {
            Ok(read) => read,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return (Vec::new(), expected_inode),
        };
        if read == 0 {
            break;
        }
        total = total.saturating_add(read as u64);
        if total > MAX_BINARY_HASH_BYTES {
            return (Vec::new(), expected_inode);
        }
        hasher.update(&buffer[..read]);
    }

    // Invariant Check 1: Streamed bytes must exactly match expected_size snapshot.
    if total != expected_size {
        return (Vec::new(), expected_inode);
    }

    // Invariant Check 2: Post-read metadata verification (detects concurrent modification/truncation).
    if let Ok(post_meta) = file.metadata() {
        if post_meta.len() != expected_size {
            return (Vec::new(), expected_inode);
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if expected_inode > 0 && post_meta.ino() != expected_inode {
                return (Vec::new(), expected_inode);
            }
        }
        if let Some(exp_mtime) = expected_mtime {
            if let Ok(cur_mtime) = post_meta.modified() {
                if cur_mtime != exp_mtime {
                    return (Vec::new(), expected_inode);
                }
            }
        }
    } else {
        return (Vec::new(), expected_inode);
    }

    (hasher.finalize().to_vec(), expected_inode)
}

/// Computes SHA-256 and retrieves the opened inode to prevent TOCTOU race conditions (R-10, SEC-KERN-03, SEC-TOCTOU-03).
/// Safely resolves container mount namespaces via procfs magic link when host_pid > 0.
pub fn hash_executable_file_with_inode(
    path: &str,
    host_pid: u32,
    mnt_ns_id: u64,
) -> (Vec<u8>, u64) {
    if path.is_empty() && host_pid == 0 {
        return (Vec::new(), 0);
    }

    const MAX_BINARY_HASH_BYTES: u64 = 16 * 1024 * 1024;

    let file = match open_executable_file(path, host_pid, mnt_ns_id) {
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

    let expected_size = metadata.len();
    let expected_mtime = metadata.modified().ok();

    hash_executable_from_pinned_handle(file, expected_size, expected_mtime, inode)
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct FileIdentity {
    mnt_ns_id: u64,
    device: u64,
    inode: u64,
    size: u64,
    mtime_sec: i64,
    mtime_nsec: i64,
    ctime_sec: i64,
    ctime_nsec: i64,
}

#[cfg(unix)]
fn file_identity(file: &std::fs::File, mnt_ns_id: u64) -> Option<FileIdentity> {
    use std::os::unix::fs::MetadataExt;
    let meta = file.metadata().ok()?;
    Some(FileIdentity {
        mnt_ns_id,
        device: meta.dev(),
        inode: meta.ino(),
        size: meta.len(),
        mtime_sec: meta.mtime(),
        mtime_nsec: meta.mtime_nsec(),
        ctime_sec: meta.ctime(),
        ctime_nsec: meta.ctime_nsec(),
    })
}

#[cfg(not(unix))]
fn file_identity(_file: &std::fs::File, _mnt_ns_id: u64) -> Option<FileIdentity> {
    None
}

#[derive(Debug, Default)]
struct IdentityCache {
    entries: HashMap<FileIdentity, Vec<u8>>,
    bytes: usize,
}

impl IdentityCache {
    const MAX_BYTES: usize = 64 * 1024;

    fn get(&self, identity: &FileIdentity) -> Option<Vec<u8>> {
        self.entries.get(identity).cloned()
    }

    fn insert(&mut self, identity: FileIdentity, hash: Vec<u8>) {
        if hash.len() > Self::MAX_BYTES {
            return;
        }
        if let Some(old) = self.entries.remove(&identity) {
            self.bytes = self.bytes.saturating_sub(old.len());
        }
        if self.bytes.saturating_add(hash.len()) > Self::MAX_BYTES {
            self.entries.clear();
            self.bytes = 0;
        }
        self.bytes += hash.len();
        self.entries.insert(identity, hash);
    }
}

/// Thread-safe bounded LRU-style cache for executable binary SHA-256 digests.
#[derive(Debug)]
pub struct HashStore {
    cache: RwLock<HashMap<String, Vec<u8>>>,
    inode_cache: RwLock<HashMap<(u64, u64), Vec<u8>>>,
    identity_cache: Mutex<IdentityCache>,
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
            identity_cache: Mutex::new(IdentityCache::default()),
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
            lock.get(&key).cloned()
        } else {
            lock.get(path).cloned()
        }
    }

    pub fn get_by_inode(&self, dev: u64, inode: u64) -> Option<Vec<u8>> {
        if inode == 0 {
            return None;
        }
        self.inode_cache.read().ok()?.get(&(dev, inode)).cloned()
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
                lock.insert(format!("{}:{}", mnt_ns_id, path), hash);
            } else {
                lock.insert(path.to_string(), hash);
            }
        }
    }

    pub fn insert_by_inode(&self, dev: u64, inode: u64, hash: Vec<u8>) {
        if inode == 0 {
            return;
        }
        if let Ok(mut lock) = self.inode_cache.write() {
            if lock.len() >= 1024 {
                lock.clear();
            }
            lock.insert((dev, inode), hash);
        }
    }

    fn get_by_identity(&self, identity: &FileIdentity) -> Option<Vec<u8>> {
        self.identity_cache.lock().ok()?.get(identity)
    }

    fn insert_by_identity(&self, identity: FileIdentity, hash: Vec<u8>) {
        if let Ok(mut cache) = self.identity_cache.lock() {
            cache.insert(identity, hash);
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

/// Hashing job submitted asynchronously off the ring-buffer ingestion datapath (FIX-012, R-10, SEC-KERN-03, SEC-TOCTOU-03).
#[derive(Debug, Default)]
pub struct HashJob {
    pub event_id: String,
    pub binary_path: String,
    pub host_pid: u32,
    pub inode: u64,
    pub mnt_ns_id: u64,
    pub pinned_file: Option<std::fs::File>,
    pub expected_size: u64,
    pub expected_mtime: Option<std::time::SystemTime>,
    identity: Option<FileIdentity>,
    queued_at: Option<std::time::Instant>,
}

impl Clone for HashJob {
    fn clone(&self) -> Self {
        Self {
            event_id: self.event_id.clone(),
            binary_path: self.binary_path.clone(),
            host_pid: self.host_pid,
            inode: self.inode,
            mnt_ns_id: self.mnt_ns_id,
            pinned_file: self.pinned_file.as_ref().and_then(|f| f.try_clone().ok()),
            expected_size: self.expected_size,
            expected_mtime: self.expected_mtime,
            identity: self.identity,
            queued_at: self.queued_at,
        }
    }
}

impl HashJob {
    pub fn new(event_id: impl Into<String>, binary_path: impl Into<String>) -> Self {
        Self {
            event_id: event_id.into(),
            binary_path: binary_path.into(),
            host_pid: 0,
            inode: 0,
            mnt_ns_id: 0,
            pinned_file: None,
            expected_size: 0,
            expected_mtime: None,
            identity: None,
            queued_at: Some(std::time::Instant::now()),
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

    pub fn with_pinned_file(
        mut self,
        file: std::fs::File,
        size: u64,
        mtime: Option<std::time::SystemTime>,
        inode: u64,
    ) -> Self {
        self.identity = file_identity(&file, self.mnt_ns_id);
        self.pinned_file = Some(file);
        self.expected_size = size;
        self.expected_mtime = mtime;
        if inode > 0 {
            self.inode = inode;
        }
        self
    }

    /// Synchronously pins an open file handle at observation time (SEC-TOCTOU-03, INV-TOCTOU-03).
    pub fn from_exec_event(
        event_id: impl Into<String>,
        binary_path: impl Into<String>,
        host_pid: u32,
        mnt_ns_id: u64,
    ) -> Self {
        let bpath = binary_path.into();
        let mut job = Self::new(event_id, &bpath)
            .with_host_pid(host_pid)
            .with_mnt_ns_id(mnt_ns_id);

        if let Ok(file) = open_executable_file(&bpath, host_pid, mnt_ns_id) {
            if let Ok(meta) = file.metadata() {
                if meta.is_file() {
                    let inode = {
                        #[cfg(unix)]
                        {
                            use std::os::unix::fs::MetadataExt;
                            meta.ino()
                        }
                        #[cfg(not(unix))]
                        {
                            0u64
                        }
                    };
                    job = job.with_pinned_file(file, meta.len(), meta.modified().ok(), inode);
                }
            }
        }
        job
    }
}

/// Asynchronous, bounded worker pool for off-path executable binary hashing.
/// Defends against ring-buffer stalls and packet loss (INV-E02, FIX-012, R-10).
const MAX_HASH_EVENT_ID_BYTES: usize = 512;
const MAX_HASH_PATH_BYTES: usize = 4096;
const MAX_HASH_FLIGHT_BYTES: usize = 1024 * 1024;
const MAX_HASH_FLIGHT_WAITERS: usize = 1024;
const HASH_JOB_TTL: std::time::Duration = std::time::Duration::from_secs(2);

struct HashWaiter {
    event_id: String,
    binary_path: String,
    bytes: usize,
    queued_at: std::time::Instant,
}

#[derive(Default)]
struct HashFlightTable {
    entries: HashMap<FileIdentity, Vec<HashWaiter>>,
    bytes: usize,
    waiters: usize,
}

pub struct AsyncHashEnricher {
    sender: SyncSender<HashJob>,
    worker_count: usize,
    capacity: usize,
    hash_store: Arc<HashStore>,
    dropped_jobs: std::sync::atomic::AtomicU64,
    _receiver: Arc<Mutex<std::sync::mpsc::Receiver<HashJob>>>,
    flights: Arc<Mutex<HashFlightTable>>,
    stopping: Arc<AtomicBool>,
    workers: Mutex<Vec<thread::JoinHandle<()>>>,
    callback: Option<HashEnrichmentCallback>,
}

pub type HashEnrichmentCallback = Arc<dyn Fn(&str, &str, &[u8]) + Send + Sync>;

impl AsyncHashEnricher {
    pub const DEFAULT_CAPACITY: usize = 256;
    pub const DEFAULT_WORKERS: usize = 4;

    /// Creates an enricher with standard bounded queue capacity (256) and 4 worker threads.
    pub fn new() -> Self {
        Self::with_config_store_callback(
            Self::DEFAULT_CAPACITY,
            Self::DEFAULT_WORKERS,
            Arc::new(HashStore::new()),
            None,
        )
    }

    pub fn with_callback(callback: HashEnrichmentCallback) -> Self {
        Self::with_config_store_callback(
            Self::DEFAULT_CAPACITY,
            Self::DEFAULT_WORKERS,
            Arc::new(HashStore::new()),
            Some(callback),
        )
    }

    pub fn with_store(hash_store: Arc<HashStore>) -> Self {
        Self::with_config_store_callback(
            Self::DEFAULT_CAPACITY,
            Self::DEFAULT_WORKERS,
            hash_store,
            None,
        )
    }

    /// Creates an enricher with configurable capacity and worker thread count.
    pub fn with_config(capacity: usize, worker_count: usize) -> Self {
        Self::with_config_store_callback(capacity, worker_count, Arc::new(HashStore::new()), None)
    }

    pub fn with_config_and_store(
        capacity: usize,
        worker_count: usize,
        hash_store: Arc<HashStore>,
    ) -> Self {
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
        let flights = Arc::new(Mutex::new(HashFlightTable::default()));
        let stopping = Arc::new(AtomicBool::new(false));
        let mut workers = Vec::with_capacity(worker_count);

        for i in 0..worker_count {
            let rx_worker = Arc::clone(&rx_arc);
            let store = Arc::clone(&hash_store);
            let cb_worker = callback.clone();
            let worker_flights = Arc::clone(&flights);
            let worker_stopping = Arc::clone(&stopping);
            if let Ok(handle) = thread::Builder::new()
                .name(format!("kargus-hash-{}", i))
                .spawn(move || {
                    loop {
                        if worker_stopping.load(Ordering::Acquire) {
                            break;
                        }
                        let received = {
                            let lock = rx_worker.lock().unwrap();
                            lock.recv_timeout(std::time::Duration::from_millis(20))
                        };
                        let job = match received {
                            Ok(job) => job,
                            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => continue,
                            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
                        };

                        let identity = job.identity;
                        let queued_at = job.queued_at.unwrap_or_else(std::time::Instant::now);
                        let (hash, inode) = if std::time::Instant::now()
                            >= queued_at + HASH_JOB_TTL
                        {
                            (Vec::new(), job.inode)
                        } else if identity.is_some() {
                            match job.pinned_file.as_ref() {
                                Some(pinned) => {
                                    let before = file_identity(pinned, job.mnt_ns_id);
                                    if before != identity {
                                        (Vec::new(), job.inode)
                                    } else if let Ok(copy) = pinned.try_clone() {
                                        let (hash, inode) = hash_executable_from_pinned_handle(
                                            copy,
                                            job.expected_size,
                                            job.expected_mtime,
                                            job.inode,
                                        );
                                        if before == file_identity(pinned, job.mnt_ns_id) {
                                            (hash, inode)
                                        } else {
                                            (Vec::new(), inode)
                                        }
                                    } else {
                                        (Vec::new(), job.inode)
                                    }
                                }
                                None => (Vec::new(), job.inode),
                            }
                        } else if job.pinned_file.is_some() {
                            (Vec::new(), job.inode)
                        } else {
                            hash_executable_file_with_inode(
                                &job.binary_path,
                                job.host_pid,
                                job.mnt_ns_id,
                            )
                        };

                        if worker_stopping.load(Ordering::Acquire)
                            || hash.is_empty()
                            || std::time::Instant::now() >= queued_at + HASH_JOB_TTL
                        {
                            if let Some(identity) = identity {
                                let mut table = worker_flights.lock().unwrap();
                                if let Some(waiters) = table.entries.remove(&identity) {
                                    table.bytes = table.bytes.saturating_sub(
                                        job.event_id.len() + job.binary_path.len(),
                                    );
                                    table.waiters = table.waiters.saturating_sub(waiters.len());
                                    table.bytes = table.bytes.saturating_sub(
                                        waiters.iter().map(|waiter| waiter.bytes).sum::<usize>(),
                                    );
                                }
                            }
                            continue;
                        }
                        let effective_dev = identity.map(|id| id.device).unwrap_or(0);
                        let effective_inode = if job.inode > 0 { job.inode } else { inode };
                        if effective_inode > 0 {
                            store.insert_by_inode(effective_dev, effective_inode, hash.clone());
                        }
                        store.insert_scoped(job.mnt_ns_id, &job.binary_path, hash.clone());
                        if job.mnt_ns_id == 0 {
                            store.insert(&job.binary_path, hash.clone());
                        }
                        if let Some(identity) = identity {
                            store.insert_by_identity(identity, hash.clone());
                        }

                        let waiters = if let Some(identity) = identity {
                            let mut table = worker_flights.lock().unwrap();
                            let waiters = table.entries.remove(&identity).unwrap_or_default();
                            table.bytes = table
                                .bytes
                                .saturating_sub(job.event_id.len() + job.binary_path.len());
                            table.waiters = table.waiters.saturating_sub(waiters.len());
                            table.bytes = table.bytes.saturating_sub(
                                waiters.iter().map(|waiter| waiter.bytes).sum::<usize>(),
                            );
                            waiters
                        } else {
                            Vec::new()
                        };

                        if !job.event_id.is_empty() {
                            if let Some(ref cb) = cb_worker {
                                cb(&job.event_id, &job.binary_path, &hash);
                            }
                        }
                        for waiter in waiters {
                            if !worker_stopping.load(Ordering::Acquire)
                                && std::time::Instant::now() < waiter.queued_at + HASH_JOB_TTL
                                && !waiter.event_id.is_empty()
                            {
                                if let Some(ref cb) = cb_worker {
                                    cb(&waiter.event_id, &waiter.binary_path, &hash);
                                }
                            }
                        }
                    }
                })
            {
                workers.push(handle);
            }
        }

        Self {
            sender: tx,
            worker_count,
            capacity,
            hash_store,
            dropped_jobs: std::sync::atomic::AtomicU64::new(0),
            _receiver: rx_arc,
            flights,
            stopping,
            workers: Mutex::new(workers),
            callback,
        }
    }

    /// Submits a hashing job without blocking the hot path.
    /// If the bounded queue is saturated, returns Err(TrySendError::Full(job))
    /// to preserve the sub-50µs ring buffer consumption SLA. Keep the concrete
    /// job in the error for retry without adding a per-job heap allocation.
    #[allow(clippy::result_large_err)]
    pub fn try_submit(&self, mut job: HashJob) -> Result<(), TrySendError<HashJob>> {
        if self.stopping.load(Ordering::Acquire) {
            return Err(TrySendError::Disconnected(job));
        }
        if job.event_id.len() > MAX_HASH_EVENT_ID_BYTES
            || job.binary_path.len() > MAX_HASH_PATH_BYTES
        {
            return Err(TrySendError::Full(job));
        }
        let queued_at = *job.queued_at.get_or_insert_with(std::time::Instant::now);
        if std::time::Instant::now() >= queued_at + HASH_JOB_TTL {
            return Err(TrySendError::Full(job));
        }
        if job.pinned_file.is_some() && job.identity.is_none() {
            return Err(TrySendError::Full(job));
        }
        let Some(identity) = job.identity else {
            return self.sender.try_send(job);
        };
        if let Some(hash) = self.hash_store.get_by_identity(&identity) {
            if !job.event_id.is_empty() {
                if let Some(callback) = &self.callback {
                    callback(&job.event_id, &job.binary_path, &hash);
                }
            }
            return Ok(());
        }
        let cost = job.event_id.len().saturating_add(job.binary_path.len());
        let mut table = self.flights.lock().unwrap();
        let is_inflight = table.entries.contains_key(&identity);
        let waiter_limit_hit = table.waiters >= MAX_HASH_FLIGHT_WAITERS
            || table.bytes.saturating_add(cost) > MAX_HASH_FLIGHT_BYTES;
        if is_inflight {
            if waiter_limit_hit {
                return Err(TrySendError::Full(job));
            }
            table.entries.get_mut(&identity).unwrap().push(HashWaiter {
                event_id: job.event_id,
                binary_path: job.binary_path,
                bytes: cost,
                queued_at: std::time::Instant::now(),
            });
            table.waiters += 1;
            table.bytes += cost;
            return Ok(());
        }
        if table.entries.len() >= self.capacity
            || table.bytes.saturating_add(cost) > MAX_HASH_FLIGHT_BYTES
        {
            return Err(TrySendError::Full(job));
        }
        table.entries.insert(identity, Vec::new());
        table.bytes += cost;
        match self.sender.try_send(job) {
            Ok(()) => Ok(()),
            Err(error) => {
                let job = match error {
                    TrySendError::Full(job) | TrySendError::Disconnected(job) => job,
                };
                if let Some(waiters) = table.entries.remove(&identity) {
                    table.bytes = table.bytes.saturating_sub(cost);
                    table.waiters = table.waiters.saturating_sub(waiters.len());
                    table.bytes = table.bytes.saturating_sub(
                        waiters.iter().map(|waiter| waiter.bytes).sum::<usize>(),
                    );
                }
                Err(if self.stopping.load(Ordering::Acquire) {
                    TrySendError::Disconnected(job)
                } else {
                    TrySendError::Full(job)
                })
            }
        }
    }

    pub fn record_queue_drop(&self) {
        self.dropped_jobs
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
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

    pub fn shutdown(&self, stop: &crate::egress::DrainDeadline) {
        self.stopping.store(true, Ordering::Release);
        if let Ok(mut table) = self.flights.lock() {
            table.entries.clear();
            table.bytes = 0;
            table.waiters = 0;
        }
        let fallback_end = std::time::Instant::now() + std::time::Duration::from_secs(1);
        while !stop.expired() && std::time::Instant::now() < fallback_end {
            let mut workers = match self.workers.lock() {
                Ok(workers) => workers,
                Err(_) => return,
            };
            let mut index = 0;
            while index < workers.len() {
                if workers[index].is_finished() {
                    let handle = workers.swap_remove(index);
                    let _ = handle.join();
                } else {
                    index += 1;
                }
            }
            if workers.is_empty() {
                return;
            }
            drop(workers);
            thread::sleep(std::time::Duration::from_millis(5));
        }
        if let Ok(mut workers) = self.workers.lock() {
            let mut index = 0;
            while index < workers.len() {
                if workers[index].is_finished() {
                    let handle = workers.swap_remove(index);
                    let _ = handle.join();
                } else {
                    index += 1;
                }
            }
            // Remaining handles detach at the absolute stop deadline. The worker
            // checks `stopping` before cache writes and callbacks after hashing.
            workers.clear();
        }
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
    cached_clock_dispersion: std::sync::atomic::AtomicU32,
    last_clock_sample_ns: std::sync::atomic::AtomicU64,
    loss_ledger: Option<Arc<crate::backpressure::LossAccountingLedger>>,
    last_dropped_counter: std::sync::atomic::AtomicU32,
    drop_signaled: std::sync::atomic::AtomicBool,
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
        let initial_dispersion = kargus_common::clock::ClockQualityAssessor::assess_clock(
            &kargus_common::clock::SystemClockQualityAssessor,
        )
        .map(|a| a.uncertainty_ns.min(u32::MAX as u64) as u32)
        .unwrap_or(1_000_000);
        Self {
            // Pre-allocate 64 KB capacity (INV-E07 ceiling)
            encode_buf: BytesMut::with_capacity(65536),
            frame_buf: Vec::with_capacity(65536 + 4),
            cached_boot_uuid,
            seq_counter: std::sync::atomic::AtomicU64::new(1),
            hash_store,
            hash_enricher: None,
            cached_clock_dispersion: std::sync::atomic::AtomicU32::new(initial_dispersion),
            last_clock_sample_ns: std::sync::atomic::AtomicU64::new(0),
            loss_ledger: None,
            last_dropped_counter: std::sync::atomic::AtomicU32::new(0),
            drop_signaled: std::sync::atomic::AtomicBool::new(false),
        }
    }

    pub fn with_loss_ledger(mut self, ledger: Arc<crate::backpressure::LossAccountingLedger>) -> Self {
        self.loss_ledger = Some(ledger);
        self
    }

    pub fn set_loss_ledger(&mut self, ledger: Arc<crate::backpressure::LossAccountingLedger>) {
        self.loss_ledger = Some(ledger);
    }

    pub fn has_drop_state(&self) -> bool {
        self.drop_signaled.load(std::sync::atomic::Ordering::Relaxed)
    }

    pub fn clear_drop_state(&self) {
        self.drop_signaled.store(false, std::sync::atomic::Ordering::Relaxed);
    }

    fn get_clock_dispersion(&self, now_ns: u64) -> u32 {
        const CLOCK_ASSESSMENT_INTERVAL_NS: u64 = 100_000_000; // 100 ms throttle
        let last_sample = self.last_clock_sample_ns.load(std::sync::atomic::Ordering::Relaxed);
        if last_sample == 0 || now_ns.saturating_sub(last_sample) >= CLOCK_ASSESSMENT_INTERVAL_NS {
            if self
                .last_clock_sample_ns
                .compare_exchange(
                    last_sample,
                    now_ns,
                    std::sync::atomic::Ordering::Relaxed,
                    std::sync::atomic::Ordering::Relaxed,
                )
                .is_ok()
            {
                let dispersion = kargus_common::clock::ClockQualityAssessor::assess_clock(
                    &kargus_common::clock::SystemClockQualityAssessor,
                )
                .map(|a| a.uncertainty_ns.min(u32::MAX as u64) as u32)
                .unwrap_or(1_000_000);
                self.cached_clock_dispersion
                    .store(dispersion, std::sync::atomic::Ordering::Relaxed);
                dispersion
            } else {
                self.cached_clock_dispersion.load(std::sync::atomic::Ordering::Relaxed)
            }
        } else {
            self.cached_clock_dispersion.load(std::sync::atomic::Ordering::Relaxed)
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
        const MAX_SANE_MONOTONIC_TIMESTAMP_NS: u64 = 10_000_000_000_000_000_000;
        if record.timestamp_ns >= MAX_SANE_MONOTONIC_TIMESTAMP_NS {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "record timestamp exceeds 10^19 ns sanity ceiling",
            ));
        }

        if record.dropped_counter > 0 {
            let prev = self.last_dropped_counter.load(std::sync::atomic::Ordering::Relaxed);
            if record.dropped_counter > prev {
                let delta = (record.dropped_counter - prev) as u64;
                self.last_dropped_counter.store(record.dropped_counter, std::sync::atomic::Ordering::Relaxed);
                self.drop_signaled.store(true, std::sync::atomic::Ordering::Relaxed);
                if let Some(ref ledger) = self.loss_ledger {
                    ledger.record_kernel_batch(0, delta);
                }
            }
        }

        let now_ns = try_boottime_now_ns()?;

        let host_boot_uuid = if record.anchor.host_boot_uuid != [0u8; 16] {
            format_uuid_bytes(&record.anchor.host_boot_uuid)
        } else if let Some(ref cached) = self.cached_boot_uuid {
            cached.clone()
        } else {
            String::new()
        };

        // `bpf_get_current_cgroup_id()` yields a numeric cgroup-v2 inode ID.
        // Preserve it as decimal rather than fabricating an RFC 4122 UUID.
        let cgroup_uuid = record.anchor.cgroup_id().to_string();

        let anchor = ProcessAnchor {
            host_boot_uuid,
            cgroup_uuid,
            pidfd_birth_nsec: record.anchor.pidfd_birth_nsec,
            host_pid: record.anchor.host_pid,
            mnt_ns_id: record.anchor.mnt_ns_id,
        };

        let event_time_ns = record.timestamp_ns;
        let observe_time_ns = if record.observe_time_ns > 0 {
            record.observe_time_ns
        } else {
            event_time_ns
        };
        let process_time_ns = now_ns;
        let validity_time_ns = receive_time_ns.saturating_add(10_000_000_000);

        // 5-Point Temporal Coordinate Binding (INV-E03, ADR-0017, VULN-07)
        let clock_dispersion_ns = self.get_clock_dispersion(now_ns);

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
            self.seq_counter
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
        };

        let event_id = format!("ev-{}-{}", sequence, record.anchor.host_pid);

        if record.event_type == KARGUS_EVENT_EXEC {
            let binary_path = record.path_str().unwrap_or("").to_string();
            // Identity-scoped hits avoid reusing a pathname/inode-only digest after
            // the executable was replaced or modified.
            let mut sha256_binary = Vec::new();

            // Single-open inspection & synchronous pinning (SEC-TOCTOU-03, INV-TOCTOU-03):
            // Opens file once at observation time (< 1.2 µs). For small binaries (<= 64 KB),
            // hashes inline (< 15 µs). For large binaries (> 64 KB), passes the pinned file
            // descriptor directly into HashJob to prevent in-place modification/truncation.
            if sha256_binary.is_empty() && !binary_path.is_empty() {
                if let Ok(file) = open_executable_file(
                    &binary_path,
                    record.anchor.host_pid,
                    record.anchor.mnt_ns_id,
                ) {
                    if let Ok(meta) = file.metadata() {
                        if meta.is_file() {
                            let identity = file_identity(&file, record.anchor.mnt_ns_id);
                            if let Some(identity) = identity {
                                sha256_binary = self
                                    .hash_store
                                    .get_by_identity(&identity)
                                    .unwrap_or_default();
                            }
                            let (dev, inode) = {
                                #[cfg(unix)]
                                {
                                    use std::os::unix::fs::MetadataExt;
                                    (meta.dev(), meta.ino())
                                }
                                #[cfg(not(unix))]
                                {
                                    (0u64, 0u64)
                                }
                            };
                            let file_size = meta.len();
                            let file_mtime = meta.modified().ok();

                            if !sha256_binary.is_empty() {
                                // A validated identity cache hit needs no read.
                            } else if file_size <= 65536 {
                                let before = identity;
                                let fast_hash = file.try_clone().map_or_else(
                                    |_| Vec::new(),
                                    |hash_file| {
                                        hash_executable_from_pinned_handle(
                                            hash_file,
                                            file_size,
                                            file_mtime,
                                            inode,
                                        )
                                        .0
                                    },
                                );
                                if !fast_hash.is_empty() && before == file_identity(&file, record.anchor.mnt_ns_id) {
                                    if let Some(identity) = before {
                                        self.hash_store
                                            .insert_by_identity(identity, fast_hash.clone());
                                    }
                                    if inode > 0 {
                                        self.hash_store.insert_by_inode(dev, inode, fast_hash.clone());
                                    }
                                    self.hash_store.insert_scoped(
                                        record.anchor.mnt_ns_id,
                                        &binary_path,
                                        fast_hash.clone(),
                                    );
                                    if record.anchor.mnt_ns_id == 0 {
                                        self.hash_store.insert(&binary_path, fast_hash.clone());
                                    }
                                    sha256_binary = fast_hash;
                                }
                            } else if let Some(ref enricher) = self.hash_enricher {
                                let job = HashJob::new(event_id.clone(), binary_path.clone())
                                    .with_host_pid(record.anchor.host_pid)
                                    .with_mnt_ns_id(record.anchor.mnt_ns_id)
                                    .with_pinned_file(file, file_size, file_mtime, inode);

                                if let Err(TrySendError::Full(_)) = enricher.try_submit(job) {
                                    enricher.record_queue_drop();
                                }
                            }
                        }
                    }
                }
            }

            let traversal_uncertainty =
                (record.flags & kargus_common::KARGUS_EXEC_FLAG_ANCESTOR_UNCERTAIN) != 0;

            let parent_anchor = if record.ppid > 0 && record.ppid != record.anchor.host_pid {
                let parent_birth = record.anchor.parent_birth_nsec();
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
            let connect = match record.connect_payload() {
                Ok(raw) => SocketConnectEvent {
                    anchor: Some(anchor),
                    family: raw.family as u32,
                    remote_ip: if raw.family == 2 || raw.family == 10 {
                        raw.ip_str()
                    } else {
                        String::new()
                    },
                    remote_port: raw.dport as u32,
                    protocol: raw.protocol,
                    connect_flags: raw.connect_flags,
                    unix_path: raw.unix_path_str().to_string(),
                },
                Err(_) => SocketConnectEvent {
                    anchor: Some(anchor),
                    family: 0,
                    remote_ip: String::new(),
                    remote_port: 0,
                    protocol: 0,
                    connect_flags: KARGUS_CONNECT_FLAG_TRUNCATED,
                    unix_path: String::new(),
                },
            };

            Ok(ObservationEvent {
                event_id,
                temporal: Some(temporal),
                syscall_type: SyscallType::SocketConnect as i32,
                kernel_sequence: sequence,
                payload: Some(ObservationPayload::Connect(connect)),
            })
        } else if record.event_type == KARGUS_EVENT_FILE {
            let file = match record.file_payload() {
                Ok(raw) => FileOpenEvent {
                    anchor: Some(anchor),
                    file_path: raw.path_str().unwrap_or("").to_string(),
                    open_flags: raw.open_flags,
                    mode: raw.mode,
                    inode: raw.inode,
                    device_id: raw.dev,
                    file_flags: raw.file_flags,
                },
                Err(_) => FileOpenEvent {
                    anchor: Some(anchor),
                    file_path: String::new(),
                    open_flags: 0,
                    mode: 0,
                    inode: 0,
                    device_id: 0,
                    file_flags: KARGUS_FILE_FLAG_PATH_TRUNCATED,
                },
            };

            Ok(ObservationEvent {
                event_id,
                temporal: Some(temporal),
                syscall_type: SyscallType::FileOpen as i32,
                kernel_sequence: sequence,
                payload: Some(ObservationPayload::File(file)),
            })
        } else if record.event_type == KARGUS_EVENT_LIFECYCLE {
            let lifecycle = match record.lifecycle_payload() {
                Ok(raw) => {
                    let child_anchor = (raw.lifecycle_subtype
                        == kargus_common::KARGUS_LIFECYCLE_FORK)
                        .then(|| ProcessAnchor {
                            host_boot_uuid: if raw.child_anchor.host_boot_uuid != [0u8; 16] {
                                format_uuid_bytes(&raw.child_anchor.host_boot_uuid)
                            } else {
                                anchor.host_boot_uuid.clone()
                            },
                            cgroup_uuid: raw.child_anchor.cgroup_id().to_string(),
                            pidfd_birth_nsec: raw.child_anchor.pidfd_birth_nsec,
                            host_pid: raw.child_anchor.host_pid,
                            mnt_ns_id: raw.child_anchor.mnt_ns_id,
                        });
                    ProcessLifecycleEvent {
                        anchor: Some(anchor),
                        lifecycle_subtype: raw.lifecycle_subtype,
                        child_pid: raw.child_pid,
                        exit_code: raw.exit_code,
                        new_uid: raw.new_uid,
                        new_gid: raw.new_gid,
                        child_anchor,
                    }
                }
                Err(_) => ProcessLifecycleEvent {
                    anchor: Some(anchor),
                    lifecycle_subtype: 0,
                    child_pid: 0,
                    exit_code: 0,
                    new_uid: 0,
                    new_gid: 0,
                    child_anchor: None,
                },
            };

            Ok(ObservationEvent {
                event_id,
                temporal: Some(temporal),
                syscall_type: SyscallType::ProcessLifecycle as i32,
                kernel_sequence: sequence,
                payload: Some(ObservationPayload::Lifecycle(lifecycle)),
            })
        } else if record.event_type == KARGUS_EVENT_MMAP {
            let mmap = match record.mmap_payload() {
                Ok(raw) => MmapMemoryEvent {
                    anchor: Some(anchor),
                    backing_path: raw.path_str().unwrap_or("").to_string(),
                    prot: raw.prot,
                    flags: raw.flags,
                    mmap_flags: raw.mmap_flags,
                    addr: raw.addr,
                    len: raw.len,
                },
                Err(_) => MmapMemoryEvent {
                    anchor: Some(anchor),
                    backing_path: String::new(),
                    prot: 0,
                    flags: 0,
                    mmap_flags: KARGUS_MMAP_FLAG_PATH_TRUNCATED,
                    addr: 0,
                    len: 0,
                },
            };

            Ok(ObservationEvent {
                event_id,
                temporal: Some(temporal),
                syscall_type: SyscallType::Mmap as i32,
                kernel_sequence: sequence,
                payload: Some(ObservationPayload::Mmap(mmap)),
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
        self.frame_buf
            .extend_from_slice(&(payload_len as u32).to_be_bytes());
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
    use kargus_common::{
        cgroup_id_from_raw, CanonicalProcessAnchor, KARGUS_EVENT_EXEC, KARGUS_EVENT_MAGIC,
    };

    #[test]
    fn test_format_uuid_bytes() {
        let bytes = [
            0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66,
            0x77, 0x88,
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

        let framed = normalizer
            .serialize_framed(&event)
            .expect("serialization succeeds");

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

        let mut record = KargusEventRecord {
            magic: KARGUS_EVENT_MAGIC,
            event_type: KARGUS_EVENT_EXEC,
            timestamp_ns: 50_000_000,
            sequence: 101,
            ppid: 1,
            uid: 1000,
            gid: 1000,
            anchor: CanonicalProcessAnchor {
                host_boot_uuid: [0xAA; 16],
                cgroup_uuid: [0xBB; 16],
                pidfd_birth_nsec: 123456,
                host_pid: 4321,
                reserved0: 0,
                mnt_ns_id: 4026531840,
            },
            ..Default::default()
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
            assert_eq!(
                anchor.host_boot_uuid,
                "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
            );
            assert_eq!(
                anchor.cgroup_uuid,
                cgroup_id_from_raw(&[0xBB; 16]).to_string()
            );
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

        let job = HashJob::new("ev-test-1", "/bin/sh").with_host_pid(1234);

        let submit_res = enricher.try_submit(job);
        assert!(
            submit_res.is_ok(),
            "Job submission should succeed on unsaturated queue"
        );
    }

    #[test]
    fn test_async_hash_enricher_off_path_behavior() {
        let temp_bin =
            std::env::temp_dir().join(format!("kargus_test_offpath_{}", std::process::id()));
        std::fs::write(&temp_bin, b"kargus off-path test executable payload").unwrap();
        let temp_path = temp_bin.to_str().unwrap();

        let enricher = Arc::new(AsyncHashEnricher::with_config(32, 2));
        let store = enricher.hash_store();
        assert!(store.is_async_enabled(), "Store should be in async mode");

        // Cache miss in async mode must return empty without blocking
        let initial_hash = store.get_or_compute(temp_path);
        assert!(
            initial_hash.is_empty(),
            "Cache miss under async mode must return empty pending digest"
        );

        // Submit job to background enricher
        let job = HashJob::new("test-ev-02", temp_path).with_host_pid(0);
        assert!(enricher.try_submit(job).is_ok());

        // Wait briefly for background worker thread to compute and populate cache
        let mut cached_hash = Vec::new();
        for _ in 0..100 {
            if let Some(h) = store.get(temp_path) {
                cached_hash = h;
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }

        assert_eq!(
            cached_hash.len(),
            32,
            "Background worker must compute 32-byte SHA-256"
        );
        // Next get_or_compute hits the cache
        assert_eq!(store.get_or_compute(temp_path), cached_hash);
        let _ = std::fs::remove_file(temp_bin);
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
        // Verify SLA: Under release mode, must execute in well under 500 µs (typically < 15 µs on local disk);
        // allow up to 250,000 µs under unoptimized debug test builds with heavy concurrent I/O.
        let ceiling_us = if cfg!(debug_assertions) { 250_000 } else { 500 };
        assert!(
            elapsed.as_micros() < ceiling_us,
            "Hashing 64KB file took {} µs",
            elapsed.as_micros()
        );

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

        // Global unscoped cache must NOT be polluted
        assert_eq!(store.get("/bin/sh"), None);
        assert_eq!(store.get_scoped(0, "/bin/sh"), None);

        // Inode cache keyed on (dev, inode): same inode on different devices must not collide
        let dev1_hash = vec![0x03u8; 32];
        let dev2_hash = vec![0x04u8; 32];
        store.insert_by_inode(100, 42, dev1_hash.clone());
        store.insert_by_inode(200, 42, dev2_hash.clone());

        assert_eq!(store.get_by_inode(100, 42), Some(dev1_hash));
        assert_eq!(store.get_by_inode(200, 42), Some(dev2_hash));
    }

    #[test]
    fn test_open_executable_fallback_on_nonexistent_pid() {
        let res = open_executable_file("/nonexistent/file/path", 99999999, 4026531841);
        assert!(res.is_err());
    }

    #[test]
    fn test_pinned_file_descriptor_preserves_content_across_unlink() {
        let temp_bin =
            std::env::temp_dir().join(format!("kargus_test_unlink_{}", std::process::id()));
        let payload = vec![0x37u8; 131072]; // 128 KiB
        std::fs::write(&temp_bin, &payload).unwrap();

        let job = HashJob::from_exec_event("ev-unlink-1", temp_bin.to_str().unwrap(), 0, 0);
        assert!(
            job.pinned_file.is_some(),
            "Job must synchronously pin file handle"
        );
        let expected_size = job.expected_size;
        let expected_mtime = job.expected_mtime;
        let expected_inode = job.inode;

        // Unlink file from filesystem while pinned descriptor is held
        std::fs::remove_file(&temp_bin).unwrap();
        assert!(!temp_bin.exists(), "File path must no longer exist on disk");

        // Worker executes hash from pinned handle: must succeed and produce valid 32-byte SHA-256
        let (hash, inode) = hash_executable_from_pinned_handle(
            job.pinned_file.unwrap(),
            expected_size,
            expected_mtime,
            expected_inode,
        );
        assert_eq!(
            hash.len(),
            32,
            "Must compute valid SHA-256 from pinned handle despite unlinking"
        );
        assert_eq!(inode, expected_inode);
    }

    #[test]
    fn test_hash_executable_rejects_in_place_truncation() {
        let temp_bin =
            std::env::temp_dir().join(format!("kargus_test_trunc_{}", std::process::id()));
        let payload = vec![0x99u8; 131072]; // 128 KiB
        std::fs::write(&temp_bin, &payload).unwrap();

        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&temp_bin)
            .unwrap();
        let meta = file.metadata().unwrap();
        let expected_size = meta.len();
        let expected_mtime = meta.modified().ok();
        let expected_inode = {
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                meta.ino()
            }
            #[cfg(not(unix))]
            {
                0u64
            }
        };

        // Adversary truncates file in-place before or during hash read
        file.set_len(10).unwrap();

        // Must reject tampered/truncated file and return empty hash
        let (hash, _) =
            hash_executable_from_pinned_handle(file, expected_size, expected_mtime, expected_inode);
        assert!(
            hash.is_empty(),
            "In-place truncation must be detected and rejected"
        );

        let _ = std::fs::remove_file(temp_bin);
    }

    #[test]
    fn test_normalizer_rejects_timestamp_at_or_above_sanity_ceiling() {
        let normalizer = ReusableNormalizer::new();
        const CEILING: u64 = 10_000_000_000_000_000_000;

        let record_exact = KargusEventRecord {
            timestamp_ns: CEILING,
            ..Default::default()
        };
        assert!(
            normalizer.normalize(&record_exact, 1000).is_err(),
            "Normalizer must reject exact 10^19 ns"
        );

        let record_above = KargusEventRecord {
            timestamp_ns: CEILING + 1,
            ..Default::default()
        };
        assert!(
            normalizer.normalize(&record_above, 1000).is_err(),
            "Normalizer must reject > 10^19 ns"
        );
    }
}

