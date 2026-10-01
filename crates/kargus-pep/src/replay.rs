//! # replay.rs
//! Sliding-Window Bitmask Anti-Replay Tracker and Per-Target Replay Manager.
//! Conforms to ADR-0004, Problem 5 §4, and Invariant INV-AUTH-12.

use std::collections::HashMap;

/// Maximum permissible forward sequence jump within valid lease window.
/// Defends against sequence jump DoS attacks (T12) and arithmetic overflow hazards (Safeguard 2).
pub const MAX_FORWARD_WINDOW: u64 = 65_536;
pub const MAX_TARGET_REPLAY_TRACKERS: usize = 512;
pub const MIN_BLOOM_CAPACITY_BYTES: usize = 1024;
pub const MAX_BLOOM_CAPACITY_BYTES: usize = 4 * 1024 * 1024;

/// Replay state is scoped to ADR-0017's immutable process anchor, not to the
/// PEP process. Including boot UUID and birth time prevents PID/cgroup reuse
/// from inheriting another workload's replay window.
pub(crate) fn target_replay_key(
    boot_uuid: &[u8; 16],
    cgroup_id: u64,
    pidfd_birth_nsec: u64,
    host_pid: u32,
    mnt_ns_id: u64,
) -> [u8; 16] {
    let mut hasher = blake3::Hasher::new_derive_key("K-ARGUS PEP target replay key v1");
    hasher.update(boot_uuid);
    hasher.update(&cgroup_id.to_be_bytes());
    hasher.update(&pidfd_birth_nsec.to_be_bytes());
    hasher.update(&host_pid.to_be_bytes());
    hasher.update(&mnt_ns_id.to_be_bytes());
    let digest = hasher.finalize();
    let mut key = [0u8; 16];
    key.copy_from_slice(&digest.as_bytes()[..16]);
    key
}

/// Interface used by canonical admission to keep replay checks target-local.
/// Implementations must make `commit_replay_for_target` atomic with respect to
/// other callers sharing the backend. Durable implementations must persist the
/// commit before returning success.
pub trait PepReplayTracker {
    fn check_replay_for_target(
        &self,
        target_key: &[u8; 16],
        seq: u64,
        nonce_uuid: &[u8; 16],
    ) -> bool;

    fn commit_replay_for_target(
        &mut self,
        target_key: &[u8; 16],
        seq: u64,
        nonce_uuid: &[u8; 16],
    ) -> bool;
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
    bound_target_key: Option<[u8; 16]>,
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
        for slot in &self.recent_uuids {
            if let Some(existing) = slot {
                if existing == uuid_bytes {
                    return false; // Replay detected!
                }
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
        target_key: &[u8; 16],
        seq: u64,
        nonce_uuid: &[u8; 16],
    ) -> bool {
        if self.bound_target_key.map_or(false, |bound| bound != *target_key) {
            return false;
        }
        self.check_replay(seq, nonce_uuid)
    }

    fn commit_replay_for_target(
        &mut self,
        target_key: &[u8; 16],
        seq: u64,
        nonce_uuid: &[u8; 16],
    ) -> bool {
        if self.bound_target_key.map_or(false, |bound| bound != *target_key) {
            return false;
        }
        if !self.commit_replay(seq, nonce_uuid) {
            return false;
        }
        self.bound_target_key = Some(*target_key);
        true
    }
}

/// Manages a fixed maximum number of immutable-target replay trackers to
/// prevent cross-target sequence contamination and attacker-driven map growth.
#[derive(Debug)]
pub struct TargetReplayManager {
    trackers: HashMap<[u8; 16], SlidingBitmaskReplayTracker>,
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
    pub fn check_replay(&self, target_cgroup: &[u8; 16], seq: u64, uuid_bytes: &[u8; 16]) -> bool {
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
    pub fn commit_replay(&mut self, target_cgroup: &[u8; 16], seq: u64, uuid_bytes: &[u8; 16]) -> bool {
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
        target_cgroup: &[u8; 16],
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
}

impl PepReplayTracker for TargetReplayManager {
    fn check_replay_for_target(
        &self,
        target_key: &[u8; 16],
        seq: u64,
        nonce_uuid: &[u8; 16],
    ) -> bool {
        self.check_replay(target_key, seq, nonce_uuid)
    }

    fn commit_replay_for_target(
        &mut self,
        target_key: &[u8; 16],
        seq: u64,
        nonce_uuid: &[u8; 16],
    ) -> bool {
        self.commit_replay(target_key, seq, nonce_uuid)
    }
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
            seeds: [0x517cc1b727220a95, 0x9e3779b97f4a7c15, 0x85ebca6b, 0xc2b2ae35],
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

    pub fn check_replay(&self, target_cgroup: &[u8; 16], seq: u64, nonce_uuid: &[u8; 16]) -> bool {
        // Tier 2 preserves process-lifetime global nonce uniqueness, while the
        // sequence window below remains isolated to the selected target.
        if self.tier2_bloom.contains(nonce_uuid) {
            return false;
        }

        // Tier 1: Per-target sliding window check
        self.tier1_targets.check_replay(target_cgroup, seq, nonce_uuid)
    }

    pub fn commit_replay(&mut self, target_cgroup: &[u8; 16], seq: u64, nonce_uuid: &[u8; 16]) -> bool {
        if !self.check_replay(target_cgroup, seq, nonce_uuid) {
            return false;
        }

        // Commit to Tier 1 bitmask
        if !self.tier1_targets.commit_replay(target_cgroup, seq, nonce_uuid) {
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
        target_key: &[u8; 16],
        seq: u64,
        nonce_uuid: &[u8; 16],
    ) -> bool {
        self.check_replay(target_key, seq, nonce_uuid)
    }

    fn commit_replay_for_target(
        &mut self,
        target_key: &[u8; 16],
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
        let target_a = [0xAAu8; 16];
        let target_b = [0xBBu8; 16];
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
        let target_a = [0x31u8; 16];
        let target_b = [0x72u8; 16];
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
        let target_a = [0x11u8; 16];
        let target_b = [0x22u8; 16];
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

        let target = [0xCCu8; 16];
        let nonce_uuid = [0xEEu8; 16];

        // First presentation succeeds
        assert!(store.check_replay(&target, 100, &nonce_uuid));
        assert!(store.commit_replay(&target, 100, &nonce_uuid));

        // Immediate duplicate presentation fails (Tier 1 bitmask / UUID ring hit)
        assert!(!store.check_replay(&target, 100, &nonce_uuid));

        // Replaying same UUID under different sequence or different target fails (Tier 2 Bloom filter hit)
        let other_target = [0xDDu8; 16];
        assert!(!store.check_replay(&other_target, 200, &nonce_uuid));
        assert!(!store.commit_replay(&other_target, 200, &nonce_uuid));
    }
}
