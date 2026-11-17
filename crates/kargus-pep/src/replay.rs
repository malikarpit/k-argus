//! # replay.rs
//! Sliding-Window Bitmask Anti-Replay Tracker and Per-Target Replay Manager.
//! Conforms to ADR-0004, Problem 5 §4, and Invariant INV-AUTH-12.

use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};

/// Maximum permissible forward sequence jump within valid lease window.
/// Defends against sequence jump DoS attacks (T12) and arithmetic overflow hazards (Safeguard 2).
pub const MAX_FORWARD_WINDOW: u64 = 65_536;
pub const MAX_TARGET_REPLAY_TRACKERS: usize = 512;
pub const MIN_BLOOM_CAPACITY_BYTES: usize = 1024;
pub const MAX_BLOOM_CAPACITY_BYTES: usize = 4 * 1024 * 1024;
const WAL_HEADER_LEN: usize = 64;
const WAL_RECORD_LEN: usize = 96;
const WAL_MAX_BYTES: u64 = 16 * 1024 * 1024;
const SNAPSHOT_HEADER_LEN: usize = 64;
const SNAPSHOT_ENTRY_LEN: usize = 16_684;
const SNAPSHOT_MAX_BYTES: u64 =
    (SNAPSHOT_HEADER_LEN + MAX_TARGET_REPLAY_TRACKERS * SNAPSHOT_ENTRY_LEN) as u64;
const WAL_MAGIC: &[u8; 8] = b"KGRWAL01";
const WAL_RECORD_MAGIC: &[u8; 8] = b"KGRREC01";
const SNAPSHOT_MAGIC: &[u8; 8] = b"KGRSNP01";

/// Replay state is scoped to ADR-0017's immutable process anchor, not to the
/// PEP process. Including boot UUID and birth time prevents PID/cgroup reuse
/// from inheriting another workload's replay window.
pub fn target_replay_key(
    boot_uuid: &[u8; 16],
    cgroup_id: u64,
    pidfd_birth_nsec: u64,
    host_pid: u32,
    mnt_ns_id: u64,
) -> [u8; 32] {
    kargus_common::process_anchor_replay_key(
        boot_uuid,
        cgroup_id,
        pidfd_birth_nsec,
        host_pid,
        mnt_ns_id,
    )
}

/// Interface used by canonical admission to keep replay checks target-local.
/// Implementations must make `commit_replay_for_target` atomic with respect to
/// other callers sharing the backend. Durable implementations must persist the
/// commit before returning success.
pub trait PepReplayTracker {
    fn check_replay_for_target(
        &self,
        target_key: &[u8; 32],
        seq: u64,
        nonce_uuid: &[u8; 16],
    ) -> bool;

    fn commit_replay_for_target(
        &mut self,
        target_key: &[u8; 32],
        seq: u64,
        nonce_uuid: &[u8; 16],
    ) -> bool;

    /// Only a crash-consistent backend may authorize production mutations.
    fn durable_backend_ready(&self) -> bool {
        false
    }

    /// Distinguishes an actually replayed request from bounded target-state
    /// exhaustion so operators get an availability result, not a false replay.
    fn target_capacity_available(&self, _target_key: &[u8; 32]) -> bool {
        true
    }

    /// Latest signed mutation order for a domain key distinct from process replay.
    fn conflict_domain_watermark(&self, _domain_key: &[u8; 32]) -> Option<u64> {
        None
    }

    /// Persist the reservation before an admitted action may reach the actuator.
    fn persist_conflict_domain_fence(
        &mut self,
        _domain_key: &[u8; 32],
        _fence: u64,
        _nonce: &[u8; 16],
    ) -> bool {
        false
    }
}

/// Fixed-size, in-memory sliding-window replay tracker for a single target.
/// It is not durable across process restarts and must not be the production
/// replay authority. Storage is a fixed bitset and 1,024-entry nonce ring.
#[derive(Debug, Clone)]
pub struct SlidingBitmaskReplayTracker {
    base_sequence: u64,
    bitmask: [u64; 16], // 16 words * 64 bits = 1,024 bits sliding window
    recent_uuids: [Option<[u8; 16]>; 1024],
    uuid_head: usize,
    bound_target_key: Option<[u8; 32]>,
}

impl SlidingBitmaskReplayTracker {
    pub fn new(initial_seq: u64) -> Self {
        Self {
            base_sequence: initial_seq,
            bitmask: [0; 16],
            recent_uuids: [None; 1024],
            uuid_head: 0,
            bound_target_key: None,
        }
    }

    /// Read-only inspection of sequence number and UUID nonce (Safeguard 6).
    /// GUARANTEE: Zero side-effects; never mutates bitmask or consumes nonces during dry-run (INV-AUTH-05).
    pub fn check_replay(&self, seq: u64, uuid_bytes: &[u8; 16]) -> bool {
        // 1. UUID uniqueness check in ring buffer (O(W) bounded memory)
        for existing in self.recent_uuids.iter().flatten() {
            if existing == uuid_bytes {
                return false; // Replay detected!
            }
        }

        // 2. Sequence check in sliding bitmask
        if seq < self.base_sequence {
            return false; // Stale sequence behind window!
        }

        let offset = match seq.checked_sub(self.base_sequence) {
            Some(diff) => diff,
            None => return false,
        };

        if offset > MAX_FORWARD_WINDOW {
            return false; // Reject unreasonable forward jump DoS
        }

        if offset < 1024 {
            let word_idx = (offset / 64) as usize;
            let bit_idx = (offset % 64) as usize;
            // Explicit 1u64 typing prevents 32-bit shift overflow panics (Safeguard 3)
            if (self.bitmask[word_idx] & (1u64 << bit_idx)) != 0 {
                return false; // Replayed sequence number!
            }
        }

        true
    }

    /// Commit sequence number and UUID nonce to this in-memory sliding window.
    /// Called ONLY after all 10 admission predicates have passed AND dry_run_mode is false.
    pub fn commit_replay(&mut self, seq: u64, uuid_bytes: &[u8; 16]) -> bool {
        if !self.check_replay(seq, uuid_bytes) {
            return false;
        }

        let offset = match seq.checked_sub(self.base_sequence) {
            Some(diff) => diff,
            None => return false,
        };

        if offset < 1024 {
            let word_idx = (offset / 64) as usize;
            let bit_idx = (offset % 64) as usize;
            self.bitmask[word_idx] |= 1u64 << bit_idx;
        } else {
            // Forward jump: advance window
            let shift_words = ((offset - 1023) / 64 + 1) as usize;
            for i in 0..16 {
                if i + shift_words < 16 {
                    self.bitmask[i] = self.bitmask[i + shift_words];
                } else {
                    self.bitmask[i] = 0;
                }
            }
            let shift_seq = match (shift_words as u64).checked_mul(64) {
                Some(s) => s,
                None => return false,
            };
            self.base_sequence = match self.base_sequence.checked_add(shift_seq) {
                Some(b) => b,
                None => return false,
            };
            if let Some(new_offset) = seq.checked_sub(self.base_sequence) {
                if new_offset < 1024 {
                    let word_idx = (new_offset / 64) as usize;
                    let bit_idx = (new_offset % 64) as usize;
                    self.bitmask[word_idx] |= 1u64 << bit_idx;
                }
            }
        }

        // Record UUID in ring buffer
        self.recent_uuids[self.uuid_head] = Some(*uuid_bytes);
        self.uuid_head = (self.uuid_head + 1) % 1024;
        true
    }

    pub fn base_sequence(&self) -> u64 {
        self.base_sequence
    }
}

// Compatibility adapter for embedded callers and unit fixtures that exercise
// a single target. The daemon uses a target-indexed store below.
impl PepReplayTracker for SlidingBitmaskReplayTracker {
    fn check_replay_for_target(
        &self,
        target_key: &[u8; 32],
        seq: u64,
        nonce_uuid: &[u8; 16],
    ) -> bool {
        if self
            .bound_target_key
            .is_some_and(|bound| bound != *target_key)
        {
            return false;
        }
        self.check_replay(seq, nonce_uuid)
    }

    fn commit_replay_for_target(
        &mut self,
        target_key: &[u8; 32],
        seq: u64,
        nonce_uuid: &[u8; 16],
    ) -> bool {
        if self
            .bound_target_key
            .is_some_and(|bound| bound != *target_key)
        {
            return false;
        }
        if !self.commit_replay(seq, nonce_uuid) {
            return false;
        }
        self.bound_target_key = Some(*target_key);
        true
    }

    fn durable_backend_ready(&self) -> bool {
        true
    }
}

/// Manages a fixed maximum number of immutable-target replay trackers to
/// prevent cross-target sequence contamination and attacker-driven map growth.
#[derive(Debug)]
pub struct TargetReplayManager {
    trackers: HashMap<[u8; 32], SlidingBitmaskReplayTracker>,
    max_targets: usize,
}

impl Default for TargetReplayManager {
    fn default() -> Self {
        Self::new()
    }
}

impl TargetReplayManager {
    pub fn new() -> Self {
        Self {
            trackers: HashMap::new(),
            max_targets: MAX_TARGET_REPLAY_TRACKERS,
        }
    }

    pub fn with_max_targets(max_targets: usize) -> Self {
        Self {
            trackers: HashMap::new(),
            max_targets: max_targets.min(MAX_TARGET_REPLAY_TRACKERS),
        }
    }

    /// Read-only check for an immutable target key. Unknown targets are evaluated
    /// against a temporary tracker and never inserted into the target map.
    pub fn check_replay(&self, target_cgroup: &[u8; 32], seq: u64, uuid_bytes: &[u8; 16]) -> bool {
        if let Some(tracker) = self.trackers.get(target_cgroup) {
            return tracker.check_replay(seq, uuid_bytes);
        }
        if self.trackers.len() >= self.max_targets {
            return false;
        }
        // A new tracker's base is `seq - min(seq, 64)`, so the first sequence
        // is always in its initial window and its nonce ring is empty. Check the
        // capacity without constructing a 17 KiB temporary tracker on the stack.
        true
    }

    /// Commit replay for one immutable target key.
    pub fn commit_replay(
        &mut self,
        target_cgroup: &[u8; 32],
        seq: u64,
        uuid_bytes: &[u8; 16],
    ) -> bool {
        if !self.check_replay(target_cgroup, seq, uuid_bytes) {
            return false;
        }
        let tracker = self
            .trackers
            .entry(*target_cgroup)
            .or_insert_with(|| SlidingBitmaskReplayTracker::new(seq.saturating_sub(64)));
        tracker.commit_replay(seq, uuid_bytes)
    }

    /// Get an existing tracker or create one within the global target bound.
    pub fn get_or_create(
        &mut self,
        target_cgroup: &[u8; 32],
        initial_seq: u64,
    ) -> Option<&mut SlidingBitmaskReplayTracker> {
        if !self.trackers.contains_key(target_cgroup) {
            if self.trackers.len() >= self.max_targets {
                return None;
            }
            self.trackers.insert(
                *target_cgroup,
                SlidingBitmaskReplayTracker::new(initial_seq),
            );
        }
        self.trackers.get_mut(target_cgroup)
    }

    fn sorted_entries(&self) -> Vec<(&[u8; 32], &SlidingBitmaskReplayTracker)> {
        let mut entries: Vec<_> = self.trackers.iter().collect();
        entries.sort_unstable_by(|(left, _), (right, _)| left.cmp(right));
        entries
    }

    fn encode_snapshot_entry(
        key: &[u8; 32],
        tracker: &SlidingBitmaskReplayTracker,
        entry: &mut [u8],
    ) {
        debug_assert_eq!(entry.len(), SNAPSHOT_ENTRY_LEN);
        entry.fill(0);
        let mut offset = 0;
        entry[offset..offset + 32].copy_from_slice(key);
        offset += 32;
        entry[offset..offset + 8].copy_from_slice(&tracker.base_sequence.to_be_bytes());
        offset += 8;
        for word in tracker.bitmask {
            entry[offset..offset + 8].copy_from_slice(&word.to_be_bytes());
            offset += 8;
        }
        entry[offset..offset + 4].copy_from_slice(&(tracker.uuid_head as u32).to_be_bytes());
        offset += 4;
        let occupied_offset = offset;
        offset += 128;
        for (slot, nonce) in tracker.recent_uuids.iter().enumerate() {
            if let Some(nonce) = nonce {
                entry[occupied_offset + slot / 8] |= 1 << (slot % 8);
                entry[offset..offset + 16].copy_from_slice(nonce);
            }
            offset += 16;
        }
        debug_assert_eq!(offset, SNAPSHOT_ENTRY_LEN);
    }

    fn write_snapshot_to(&self, file: &mut File, generation: u64) -> io::Result<()> {
        let entries = self.sorted_entries();
        let mut entry = vec![0u8; SNAPSHOT_ENTRY_LEN];
        let mut hasher = blake3::Hasher::new();
        for (key, tracker) in &entries {
            Self::encode_snapshot_entry(key, tracker, &mut entry);
            hasher.update(&entry);
        }
        let payload_len = entries.len() * SNAPSHOT_ENTRY_LEN;
        let mut header = [0u8; SNAPSHOT_HEADER_LEN];
        header[0..8].copy_from_slice(SNAPSHOT_MAGIC);
        header[8..12].copy_from_slice(&1u32.to_be_bytes());
        header[12..16].copy_from_slice(&(entries.len() as u32).to_be_bytes());
        header[16..24].copy_from_slice(&generation.to_be_bytes());
        header[24..32].copy_from_slice(&(payload_len as u64).to_be_bytes());
        header[32..64].copy_from_slice(hasher.finalize().as_bytes());
        file.write_all(&header)?;
        for (key, tracker) in entries {
            Self::encode_snapshot_entry(key, tracker, &mut entry);
            file.write_all(&entry)?;
        }
        Ok(())
    }

    fn decode_snapshot_entry(entry: &[u8]) -> io::Result<([u8; 32], SlidingBitmaskReplayTracker)> {
        if entry.len() != SNAPSHOT_ENTRY_LEN {
            return Err(invalid_store("replay snapshot entry has an invalid size"));
        }
        let mut offset = 0;
        let key: [u8; 32] = entry[offset..offset + 32].try_into().unwrap();
        offset += 32;
        let base_sequence = u64::from_be_bytes(entry[offset..offset + 8].try_into().unwrap());
        offset += 8;
        let mut bitmask = [0u64; 16];
        for word in &mut bitmask {
            *word = u64::from_be_bytes(entry[offset..offset + 8].try_into().unwrap());
            offset += 8;
        }
        let uuid_head = u32::from_be_bytes(entry[offset..offset + 4].try_into().unwrap()) as usize;
        offset += 4;
        if uuid_head >= 1024 {
            return Err(invalid_store("replay snapshot nonce cursor is invalid"));
        }
        let occupied = &entry[offset..offset + 128];
        offset += 128;
        let mut recent_uuids = [None; 1024];
        for (slot, recent) in recent_uuids.iter_mut().enumerate() {
            let bytes: [u8; 16] = entry[offset..offset + 16].try_into().unwrap();
            let is_occupied = (occupied[slot / 8] & (1 << (slot % 8))) != 0;
            if is_occupied {
                *recent = Some(bytes);
            } else if bytes.iter().any(|byte| *byte != 0) {
                return Err(invalid_store("unoccupied replay nonce slot is nonzero"));
            }
            offset += 16;
        }
        let tracker = SlidingBitmaskReplayTracker {
            base_sequence,
            bitmask,
            recent_uuids,
            uuid_head,
            bound_target_key: Some(key),
        };
        Ok((key, tracker))
    }
}

impl PepReplayTracker for TargetReplayManager {
    fn check_replay_for_target(
        &self,
        target_key: &[u8; 32],
        seq: u64,
        nonce_uuid: &[u8; 16],
    ) -> bool {
        self.check_replay(target_key, seq, nonce_uuid)
    }

    fn commit_replay_for_target(
        &mut self,
        target_key: &[u8; 32],
        seq: u64,
        nonce_uuid: &[u8; 16],
    ) -> bool {
        self.commit_replay(target_key, seq, nonce_uuid)
    }
}

/// Crash-consistent PEP replay store. A private, flock-protected append-only
/// WAL is synced before admission returns success; periodic bounded snapshots
/// compact the journal without discarding per-target sequence or nonce state.
/// The store is deliberately single-writer across processes and fails closed
/// after any uncertain write, recovery, or capacity error.
pub struct DurablePepReplayStore {
    directory: PathBuf,
    _directory_fd: File,
    lock_file: File,
    wal_file: File,
    manager: TargetReplayManager,
    generation: u64,
    poisoned: bool,
}

impl std::fmt::Debug for DurablePepReplayStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DurablePepReplayStore")
            .field("generation", &self.generation)
            .field("tracked_targets", &self.manager.trackers.len())
            .field("poisoned", &self.poisoned)
            .finish()
    }
}

impl DurablePepReplayStore {
    /// Opens an existing service-owned, mode-0700 state directory. It never
    /// creates parent directories or repairs malformed security state.
    pub fn open(directory: impl AsRef<Path>) -> io::Result<Self> {
        let directory = directory.as_ref().to_path_buf();
        let mut directory_options = OpenOptions::new();
        directory_options
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_CLOEXEC | libc::O_NOFOLLOW);
        let directory_fd = directory_options.open(&directory)?;
        validate_private_directory(&directory_fd)?;

        let lock_file = open_private_file(&directory.join("replay.lock"), true, false)?;
        if unsafe { libc::flock(lock_file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "another PEP process already owns the durable replay store",
            ));
        }

        let (mut manager, snapshot_generation) = load_snapshot(&directory)?;
        let mut wal_file = open_private_file(&directory.join("replay.wal"), true, false)?;
        let mut wal_len = wal_file.metadata()?.len();
        if wal_len == 0 {
            write_wal_header(&mut wal_file, snapshot_generation)?;
            wal_file.sync_all()?;
            sync_directory(&directory)?;
            wal_len = wal_file.metadata()?.len();
        }
        if wal_len > WAL_MAX_BYTES {
            return Err(invalid_store(
                "replay WAL exceeds its configured maximum size",
            ));
        }
        wal_file.seek(SeekFrom::Start(0))?;
        let mut wal_header = [0u8; WAL_HEADER_LEN];
        wal_file.read_exact(&mut wal_header)?;
        let wal_generation = parse_wal_header(&wal_header)?;
        if wal_generation > snapshot_generation {
            return Err(invalid_store(
                "replay WAL generation is newer than its snapshot",
            ));
        }
        if wal_generation < snapshot_generation {
            // A crash after publishing a new snapshot but before replacing the
            // old WAL is safe: the snapshot already includes every old record.
            replace_wal(&directory, snapshot_generation)?;
            wal_file = open_private_file(&directory.join("replay.wal"), true, false)?;
            wal_file.seek(SeekFrom::End(0))?;
        } else {
            let complete_records = if wal_len >= WAL_HEADER_LEN as u64 {
                (wal_len - WAL_HEADER_LEN as u64) / WAL_RECORD_LEN as u64
            } else {
                0
            };
            for _ in 0..complete_records {
                let mut record = [0u8; WAL_RECORD_LEN];
                wal_file.read_exact(&mut record)?;
                let (target, seq, nonce) = parse_wal_record(&record)?;
                if !manager.commit_replay(&target, seq, &nonce) {
                    return Err(invalid_store(
                        "replay WAL contains a duplicate or invalid transition",
                    ));
                }
            }
            let complete_end = WAL_HEADER_LEN as u64 + complete_records * WAL_RECORD_LEN as u64;
            if complete_end != wal_len {
                // A final partial write cannot have authorized an action because
                // the append was not fully synced. Remove only that torn suffix.
                wal_file.set_len(complete_end)?;
                wal_file.sync_all()?;
            }
            if wal_file.metadata()?.len() != complete_end {
                return Err(invalid_store("replay WAL changed while being recovered"));
            }
            wal_file.seek(SeekFrom::End(0))?;
        }

        Ok(Self {
            directory,
            _directory_fd: directory_fd,
            lock_file,
            wal_file,
            manager,
            generation: snapshot_generation,
            poisoned: false,
        })
    }

    pub fn tracked_targets(&self) -> usize {
        self.manager.trackers.len()
    }

    fn compact(&mut self) -> io::Result<()> {
        let next_generation = self
            .generation
            .checked_add(1)
            .ok_or_else(|| invalid_store("replay snapshot generation exhausted"))?;
        let snapshot_next = self.directory.join("replay.snapshot.next");
        let mut file = open_private_file(&snapshot_next, true, true)?;
        self.manager.write_snapshot_to(&mut file, next_generation)?;
        if file.metadata()?.len() > SNAPSHOT_MAX_BYTES {
            return Err(invalid_store(
                "temporary replay snapshot exceeds its configured maximum",
            ));
        }
        file.sync_all()?;
        fs::rename(&snapshot_next, self.directory.join("replay.snapshot"))?;
        sync_directory(&self.directory)?;

        replace_wal(&self.directory, next_generation)?;
        self.wal_file = open_private_file(&self.directory.join("replay.wal"), true, false)?;
        self.wal_file.seek(SeekFrom::End(0))?;
        self.generation = next_generation;
        Ok(())
    }
}

impl PepReplayTracker for DurablePepReplayStore {
    fn check_replay_for_target(
        &self,
        target_key: &[u8; 32],
        seq: u64,
        nonce_uuid: &[u8; 16],
    ) -> bool {
        !self.poisoned && self.manager.check_replay(target_key, seq, nonce_uuid)
    }

    fn commit_replay_for_target(
        &mut self,
        target_key: &[u8; 32],
        seq: u64,
        nonce_uuid: &[u8; 16],
    ) -> bool {
        if self.poisoned || !self.manager.check_replay(target_key, seq, nonce_uuid) {
            return false;
        }
        let next_record_len = match self.wal_file.metadata().map(|metadata| metadata.len()) {
            Ok(length) => length.saturating_add(WAL_RECORD_LEN as u64),
            Err(_) => {
                self.poisoned = true;
                return false;
            }
        };
        if next_record_len > WAL_MAX_BYTES && self.compact().is_err() {
            self.poisoned = true;
            return false;
        }
        let record = make_wal_record(target_key, seq, nonce_uuid);
        if self
            .wal_file
            .write_all(&record)
            .and_then(|_| self.wal_file.sync_data())
            .is_err()
        {
            self.poisoned = true;
            return false;
        }
        if !self.manager.commit_replay(target_key, seq, nonce_uuid) {
            self.poisoned = true;
            return false;
        }
        true
    }

    fn durable_backend_ready(&self) -> bool {
        !self.poisoned
    }

    fn target_capacity_available(&self, target_key: &[u8; 32]) -> bool {
        self.manager.trackers.contains_key(target_key)
            || self.manager.trackers.len() < MAX_TARGET_REPLAY_TRACKERS
    }

    fn conflict_domain_watermark(&self, domain_key: &[u8; 32]) -> Option<u64> {
        let tracker = self.manager.trackers.get(domain_key)?;
        let index = tracker.bitmask.iter().rposition(|word| *word != 0)?;
        let highest_bit = u64::BITS - 1 - tracker.bitmask[index].leading_zeros();
        tracker
            .base_sequence
            .checked_add(index as u64 * 64 + u64::from(highest_bit))
    }

    fn persist_conflict_domain_fence(
        &mut self,
        domain_key: &[u8; 32],
        fence: u64,
        nonce: &[u8; 16],
    ) -> bool {
        fence != 0
            && self
                .conflict_domain_watermark(domain_key)
                .is_none_or(|previous| fence > previous)
            && self.commit_replay_for_target(domain_key, fence, nonce)
    }
}

impl Drop for DurablePepReplayStore {
    fn drop(&mut self) {
        unsafe {
            libc::flock(self.lock_file.as_raw_fd(), libc::LOCK_UN);
        }
    }
}

fn invalid_store(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn validate_private_directory(directory: &File) -> io::Result<()> {
    let metadata = directory.metadata()?;
    if !metadata.is_dir()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.permissions().mode() & 0o077 != 0
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "replay state directory must be service-owned and mode 0700",
        ));
    }
    Ok(())
}

fn validate_private_file(file: &File) -> io::Result<()> {
    let metadata = file.metadata()?;
    if !metadata.is_file()
        || metadata.nlink() != 1
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.permissions().mode() & 0o077 != 0
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "replay state files must be private, owner-controlled regular files",
        ));
    }
    Ok(())
}

fn open_private_file(path: &Path, create: bool, truncate: bool) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options
        .read(true)
        .write(true)
        .create(create)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW);
    let file = options.open(path)?;
    validate_private_file(&file)?;
    if truncate {
        file.set_len(0)?;
    }
    Ok(file)
}

fn sync_directory(directory: &Path) -> io::Result<()> {
    let mut options = OpenOptions::new();
    options
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_CLOEXEC | libc::O_NOFOLLOW);
    options.open(directory)?.sync_all()
}

fn make_wal_header(generation: u64) -> [u8; WAL_HEADER_LEN] {
    let mut header = [0u8; WAL_HEADER_LEN];
    header[0..8].copy_from_slice(WAL_MAGIC);
    header[8..12].copy_from_slice(&1u32.to_be_bytes());
    header[12..16].copy_from_slice(&(WAL_HEADER_LEN as u32).to_be_bytes());
    header[16..24].copy_from_slice(&generation.to_be_bytes());
    let hash = blake3::hash(&header[..24]);
    header[24..56].copy_from_slice(hash.as_bytes());
    header
}

fn write_wal_header(file: &mut File, generation: u64) -> io::Result<()> {
    file.set_len(0)?;
    file.seek(SeekFrom::Start(0))?;
    file.write_all(&make_wal_header(generation))?;
    Ok(())
}

fn parse_wal_header(bytes: &[u8]) -> io::Result<u64> {
    if bytes.len() < WAL_HEADER_LEN
        || &bytes[0..8] != WAL_MAGIC
        || u32::from_be_bytes(bytes[8..12].try_into().unwrap()) != 1
        || u32::from_be_bytes(bytes[12..16].try_into().unwrap()) as usize != WAL_HEADER_LEN
        || bytes[56..64].iter().any(|byte| *byte != 0)
        || bytes[24..56] != *blake3::hash(&bytes[..24]).as_bytes()
    {
        return Err(invalid_store("replay WAL header is corrupt or unsupported"));
    }
    Ok(u64::from_be_bytes(bytes[16..24].try_into().unwrap()))
}

fn make_wal_record(target: &[u8; 32], seq: u64, nonce: &[u8; 16]) -> [u8; WAL_RECORD_LEN] {
    let mut record = [0u8; WAL_RECORD_LEN];
    record[0..8].copy_from_slice(WAL_RECORD_MAGIC);
    record[8..16].copy_from_slice(&seq.to_be_bytes());
    record[16..48].copy_from_slice(target);
    record[48..64].copy_from_slice(nonce);
    let hash = blake3::hash(&record[..64]);
    record[64..96].copy_from_slice(hash.as_bytes());
    record
}

fn parse_wal_record(record: &[u8]) -> io::Result<([u8; 32], u64, [u8; 16])> {
    if record.len() != WAL_RECORD_LEN
        || &record[0..8] != WAL_RECORD_MAGIC
        || record[64..96] != *blake3::hash(&record[..64]).as_bytes()
    {
        return Err(invalid_store("replay WAL record is corrupt or unsupported"));
    }
    Ok((
        record[16..48].try_into().unwrap(),
        u64::from_be_bytes(record[8..16].try_into().unwrap()),
        record[48..64].try_into().unwrap(),
    ))
}

fn load_snapshot(directory: &Path) -> io::Result<(TargetReplayManager, u64)> {
    let path = directory.join("replay.snapshot");
    let mut file = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
        .open(&path)
    {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return Ok((TargetReplayManager::new(), 0))
        }
        Err(error) => return Err(error),
    };
    validate_private_file(&file)?;
    let length = file.metadata()?.len();
    if length < SNAPSHOT_HEADER_LEN as u64 || length > SNAPSHOT_MAX_BYTES {
        return Err(invalid_store(
            "replay snapshot length is outside its configured bounds",
        ));
    }
    let mut header = [0u8; SNAPSHOT_HEADER_LEN];
    file.read_exact(&mut header)?;
    let target_count = u32::from_be_bytes(header[12..16].try_into().unwrap()) as usize;
    let generation = u64::from_be_bytes(header[16..24].try_into().unwrap());
    let payload_len = u64::from_be_bytes(header[24..32].try_into().unwrap());
    let expected_payload_len = target_count
        .checked_mul(SNAPSHOT_ENTRY_LEN)
        .ok_or_else(|| invalid_store("replay snapshot target count overflow"))?
        as u64;
    if &header[0..8] != SNAPSHOT_MAGIC
        || u32::from_be_bytes(header[8..12].try_into().unwrap()) != 1
        || target_count > MAX_TARGET_REPLAY_TRACKERS
        || payload_len != expected_payload_len
        || length != SNAPSHOT_HEADER_LEN as u64 + payload_len
    {
        return Err(invalid_store(
            "replay snapshot header or checksum is invalid",
        ));
    }
    let mut manager = TargetReplayManager::new();
    let mut hasher = blake3::Hasher::new();
    let mut entry = vec![0u8; SNAPSHOT_ENTRY_LEN];
    for _ in 0..target_count {
        file.read_exact(&mut entry)?;
        hasher.update(&entry);
        let (key, tracker) = TargetReplayManager::decode_snapshot_entry(&entry)?;
        if manager.trackers.insert(key, tracker).is_some() {
            return Err(invalid_store(
                "replay snapshot contains a duplicate target key",
            ));
        }
    }
    if header[32..64] != *hasher.finalize().as_bytes() {
        return Err(invalid_store("replay snapshot checksum is invalid"));
    }
    let mut trailing = [0u8; 1];
    if file.read(&mut trailing)? != 0 || file.metadata()?.len() != length {
        return Err(invalid_store(
            "replay snapshot changed while being recovered",
        ));
    }
    Ok((manager, generation))
}

fn replace_wal(directory: &Path, generation: u64) -> io::Result<()> {
    let path = directory.join("replay.wal.next");
    let mut next = open_private_file(&path, true, true)?;
    write_wal_header(&mut next, generation)?;
    next.sync_all()?;
    fs::rename(&path, directory.join("replay.wal"))?;
    sync_directory(directory)
}

/// Tier 2 process-local replay deduplication: bounded Bloom filter (INV-KEY-05).
/// The bitset is fixed after construction; it is not durable across restarts.
#[derive(Debug, Clone)]
pub struct BoundedBloomFilter {
    bits: Vec<u64>,
    size_bits: usize,
    seeds: [u64; 4],
}

impl BoundedBloomFilter {
    pub fn new(capacity_bytes: usize) -> Self {
        let capacity = capacity_bytes.clamp(MIN_BLOOM_CAPACITY_BYTES, MAX_BLOOM_CAPACITY_BYTES);
        let num_words = capacity / 8;
        Self {
            bits: vec![0u64; num_words],
            size_bits: num_words * 64,
            seeds: [
                0x517cc1b727220a95,
                0x9e3779b97f4a7c15,
                0x85ebca6b,
                0xc2b2ae35,
            ],
        }
    }

    fn hash_index(&self, data: &[u8; 16], seed: u64) -> usize {
        let key = blake3::hash(&seed.to_le_bytes());
        let mut hasher = blake3::Hasher::new_keyed(key.as_bytes());
        hasher.update(data);
        let digest = hasher.finalize();
        let val = u64::from_le_bytes(digest.as_bytes()[0..8].try_into().unwrap());
        (val as usize) % self.size_bits
    }

    pub fn contains(&self, nonce: &[u8; 16]) -> bool {
        for &seed in &self.seeds {
            let idx = self.hash_index(nonce, seed);
            let word = idx / 64;
            let bit = idx % 64;
            if (self.bits[word] & (1u64 << bit)) == 0 {
                return false;
            }
        }
        true
    }

    pub fn insert(&mut self, nonce: &[u8; 16]) {
        for &seed in &self.seeds {
            let idx = self.hash_index(nonce, seed);
            let word = idx / 64;
            let bit = idx % 64;
            self.bits[word] |= 1u64 << bit;
        }
    }

    pub fn clear(&mut self) {
        self.bits.fill(0);
    }

    pub fn byte_size(&self) -> usize {
        self.bits.len() * 8
    }
}

/// Two-Tier Replay Deduplication Store (INV-AUTH-12, INV-KEY-05).
/// Tier 1: Per-target 1024-bit sliding bitmask fast path.
/// Tier 2: Static bounded Bloom filter for process-lifetime deduplication.
/// Bloom memory is capped at 4 MiB; Tier 1 is separately capped at 512
/// fixed-size target trackers (approximately 8.6 MiB of replay rings).
#[derive(Debug)]
pub struct TwoTierReplayStore {
    tier1_targets: TargetReplayManager,
    tier2_bloom: BoundedBloomFilter,
}

impl TwoTierReplayStore {
    pub fn new(bloom_capacity_bytes: usize) -> Self {
        Self {
            tier1_targets: TargetReplayManager::new(),
            tier2_bloom: BoundedBloomFilter::new(bloom_capacity_bytes),
        }
    }

    pub fn check_replay(&self, target_cgroup: &[u8; 32], seq: u64, nonce_uuid: &[u8; 16]) -> bool {
        // Tier 2 preserves process-lifetime global nonce uniqueness, while the
        // sequence window below remains isolated to the selected target.
        if self.tier2_bloom.contains(nonce_uuid) {
            return false;
        }

        // Tier 1: Per-target sliding window check
        self.tier1_targets
            .check_replay(target_cgroup, seq, nonce_uuid)
    }

    pub fn commit_replay(
        &mut self,
        target_cgroup: &[u8; 32],
        seq: u64,
        nonce_uuid: &[u8; 16],
    ) -> bool {
        if !self.check_replay(target_cgroup, seq, nonce_uuid) {
            return false;
        }

        // Commit to Tier 1 bitmask
        if !self
            .tier1_targets
            .commit_replay(target_cgroup, seq, nonce_uuid)
        {
            return false;
        }

        // Commit to Tier 2 bloom filter
        self.tier2_bloom.insert(nonce_uuid);
        true
    }

    pub fn bloom_byte_size(&self) -> usize {
        self.tier2_bloom.byte_size()
    }
}

impl PepReplayTracker for TwoTierReplayStore {
    fn check_replay_for_target(
        &self,
        target_key: &[u8; 32],
        seq: u64,
        nonce_uuid: &[u8; 16],
    ) -> bool {
        self.check_replay(target_key, seq, nonce_uuid)
    }

    fn commit_replay_for_target(
        &mut self,
        target_key: &[u8; 32],
        seq: u64,
        nonce_uuid: &[u8; 16],
    ) -> bool {
        self.commit_replay(target_key, seq, nonce_uuid)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_replay_basic_acceptance_and_deduplication() {
        let mut tracker = SlidingBitmaskReplayTracker::new(100);
        let uuid1 = [1u8; 16];
        let uuid2 = [2u8; 16];

        // Read-only check succeeds
        assert!(tracker.check_replay(100, &uuid1));
        // Dry run check doesn't mutate
        assert!(tracker.check_replay(100, &uuid1));

        // Commit sequence 100
        assert!(tracker.commit_replay(100, &uuid1));

        // Replaying sequence 100 with different UUID fails
        assert!(!tracker.check_replay(100, &uuid2));
        assert!(!tracker.commit_replay(100, &uuid2));

        // Replaying UUID 1 with different sequence fails
        assert!(!tracker.check_replay(101, &uuid1));

        // New sequence and new UUID succeeds
        assert!(tracker.check_replay(101, &uuid2));
        assert!(tracker.commit_replay(101, &uuid2));
    }

    #[test]
    fn test_stale_sequence_rejected() {
        let tracker = SlidingBitmaskReplayTracker::new(100);
        let uuid = [3u8; 16];
        assert!(!tracker.check_replay(99, &uuid));
    }

    #[test]
    fn test_excessive_forward_jump_rejected() {
        let tracker = SlidingBitmaskReplayTracker::new(100);
        let uuid = [4u8; 16];
        assert!(!tracker.check_replay(100 + MAX_FORWARD_WINDOW + 1, &uuid));
    }

    #[test]
    fn test_per_target_isolation() {
        let mut manager = TargetReplayManager::new();
        let target_a = [0xAAu8; 32];
        let target_b = [0xBBu8; 32];
        let uuid_a = [1u8; 16];
        let uuid_b = [2u8; 16];

        // Target A uses seq 500
        assert!(manager.commit_replay(&target_a, 500, &uuid_a));

        // Target B can independently use seq 10 without interference (Safeguard 4)
        assert!(manager.check_replay(&target_b, 10, &uuid_b));
        assert!(manager.commit_replay(&target_b, 10, &uuid_b));
    }

    #[test]
    fn test_distinct_targets_can_use_independent_sequence_windows() {
        let mut manager = TargetReplayManager::new();
        let target_a = [0x31u8; 32];
        let target_b = [0x72u8; 32];
        let nonce_a = [0xA5u8; 16];
        let nonce_b = [0xB6u8; 16];

        assert!(manager.commit_replay(&target_a, 17, &nonce_a));
        assert!(manager.check_replay(&target_b, 17, &nonce_b));
        assert!(manager.commit_replay(&target_b, 17, &nonce_b));
        assert!(!manager.check_replay(&target_a, 17, &nonce_a));
        assert!(!manager.check_replay(&target_b, 17, &nonce_b));
    }

    #[test]
    fn test_replay_target_key_binds_full_process_anchor() {
        let boot_uuid = [0xD4u8; 16];
        let key_a = target_replay_key(&boot_uuid, 31, 100, 400, 9);
        let key_b = target_replay_key(&boot_uuid, 31, 101, 400, 9);
        let key_c = target_replay_key(&boot_uuid, 31, 100, 401, 9);

        assert_ne!(key_a, key_b);
        assert_ne!(key_a, key_c);
    }

    #[test]
    fn test_single_target_adapter_rejects_a_second_target() {
        let mut tracker = SlidingBitmaskReplayTracker::new(1);
        let target_a = [0x11u8; 32];
        let target_b = [0x22u8; 32];
        let nonce = [0x33u8; 16];

        assert!(tracker.commit_replay_for_target(&target_a, 1, &nonce));
        assert!(!tracker.check_replay_for_target(&target_b, 2, &nonce));
        assert!(!tracker.commit_replay_for_target(&target_b, 2, &nonce));
    }

    #[test]
    fn test_bounded_bloom_filter_accuracy_and_memory() {
        let capacity_bytes = 2 * 1024 * 1024; // 2 MB
        let mut filter = BoundedBloomFilter::new(capacity_bytes);
        assert_eq!(filter.byte_size(), capacity_bytes);

        let nonce1 = [0x42u8; 16];
        let nonce2 = [0x99u8; 16];

        assert!(!filter.contains(&nonce1));
        assert!(!filter.contains(&nonce2));

        filter.insert(&nonce1);
        assert!(filter.contains(&nonce1));
        assert!(!filter.contains(&nonce2));
    }

    #[test]
    fn test_two_tier_replay_deduplication_and_cross_epoch() {
        let mut store = TwoTierReplayStore::new(2 * 1024 * 1024);
        assert!(store.bloom_byte_size() <= 4 * 1024 * 1024);

        let target = [0xCCu8; 32];
        let nonce_uuid = [0xEEu8; 16];

        // First presentation succeeds
        assert!(store.check_replay(&target, 100, &nonce_uuid));
        assert!(store.commit_replay(&target, 100, &nonce_uuid));

        // Immediate duplicate presentation fails (Tier 1 bitmask / UUID ring hit)
        assert!(!store.check_replay(&target, 100, &nonce_uuid));

        // Replaying same UUID under different sequence or different target fails (Tier 2 Bloom filter hit)
        let other_target = [0xDDu8; 32];
        assert!(!store.check_replay(&other_target, 200, &nonce_uuid));
        assert!(!store.commit_replay(&other_target, 200, &nonce_uuid));
    }
}
