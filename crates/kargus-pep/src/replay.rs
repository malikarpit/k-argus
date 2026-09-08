//! # replay.rs
//! Sliding-Window Bitmask Anti-Replay Tracker and Per-Target Replay Manager.
//! Conforms to ADR-0004, Problem 5 §4, and Invariant INV-AUTH-12.

use std::collections::HashMap;

/// Maximum permissible forward sequence jump within valid lease window.
/// Defends against sequence jump DoS attacks (T12) and arithmetic overflow hazards (Safeguard 2).
pub const MAX_FORWARD_WINDOW: u64 = 65_536;

/// Fixed-size sliding-window bitmask replay tracker for a single target process.
/// Memory: strictly 128 bytes bitmask + 16 KB ring buffer (O(1) memory, INV-AUTH-21).
#[derive(Debug, Clone)]
pub struct SlidingBitmaskReplayTracker {
    base_sequence: u64,
    bitmask: [u64; 16], // 16 words * 64 bits = 1,024 bits sliding window
    recent_uuids: [Option<[u8; 16]>; 1024],
    uuid_head: usize,
}

impl SlidingBitmaskReplayTracker {
    pub fn new(initial_seq: u64) -> Self {
        Self {
            base_sequence: initial_seq,
            bitmask: [0; 16],
            recent_uuids: [None; 1024],
            uuid_head: 0,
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

    /// Commit sequence number and UUID nonce to persistent sliding window filter.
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

/// Manages per-target replay trackers to prevent cross-target sequence contamination (Safeguard 4).
#[derive(Debug, Default)]
pub struct TargetReplayManager {
    trackers: HashMap<[u8; 16], SlidingBitmaskReplayTracker>,
}

impl TargetReplayManager {
    pub fn new() -> Self {
        Self {
            trackers: HashMap::new(),
        }
    }

    /// Read-only check for a specific target cgroup UUID
    pub fn check_replay(&mut self, target_cgroup: &[u8; 16], seq: u64, uuid_bytes: &[u8; 16]) -> bool {
        let tracker = self
            .trackers
            .entry(*target_cgroup)
            .or_insert_with(|| SlidingBitmaskReplayTracker::new(seq.saturating_sub(64)));
        tracker.check_replay(seq, uuid_bytes)
    }

    /// Commit replay for a specific target cgroup UUID
    pub fn commit_replay(&mut self, target_cgroup: &[u8; 16], seq: u64, uuid_bytes: &[u8; 16]) -> bool {
        let tracker = self
            .trackers
            .entry(*target_cgroup)
            .or_insert_with(|| SlidingBitmaskReplayTracker::new(seq.saturating_sub(64)));
        tracker.commit_replay(seq, uuid_bytes)
    }

    /// Get or create tracker for target
    pub fn get_or_create(&mut self, target_cgroup: &[u8; 16], initial_seq: u64) -> &mut SlidingBitmaskReplayTracker {
        self.trackers
            .entry(*target_cgroup)
            .or_insert_with(|| SlidingBitmaskReplayTracker::new(initial_seq))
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
}
