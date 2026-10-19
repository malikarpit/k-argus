//! # dedup.rs
//! Sliding-Window Bitmask Deduplicator and Multi-Sender Sequence Tracker.
//! Conforms to Problem 11 (INV-P11-06, MR_1) and Problem 6 (P6.2-01..12).

use std::collections::HashMap;

pub const DEDUP_WINDOW_BITS: usize = 1024;
pub const DEDUP_WINDOW_WORDS: usize = 16; // 16 * 64 = 1,024 bits
pub const MAX_FORWARD_WINDOW: u64 = 65_536; // Guard against massive forward sequence jumps (DoS / overflow)
pub const MAX_TRACKED_SENDERS: usize = 10_000; // Guard against memory exhaustion via spoofed senders (ADR-0010)

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeduplicationError {
    EpochMismatch,
    ExpiredSequence(u64),
    DuplicateSequence(u64),
    ExcessiveJump(u64),
    ArithmeticOverflow,
    SenderCapacityExceeded,
}

impl std::fmt::Display for DeduplicationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::EpochMismatch => write!(f, "sequence belongs to mismatched epoch"),
            Self::ExpiredSequence(seq) => {
                write!(f, "sequence {} is older than sliding window base", seq)
            }
            Self::DuplicateSequence(seq) => {
                write!(f, "sequence {} has already been seen (duplicate)", seq)
            }
            Self::ExcessiveJump(seq) => write!(
                f,
                "sequence {} jumped forward beyond safety threshold (DoS protection)",
                seq
            ),
            Self::ArithmeticOverflow => {
                write!(f, "arithmetic overflow while updating deduplication window")
            }
            Self::SenderCapacityExceeded => write!(
                f,
                "maximum tracked senders capacity exceeded (DoS protection)"
            ),
        }
    }
}

impl std::error::Error for DeduplicationError {}

/// O(1) sliding-window sequence deduplicator using a 1,024-bit fixed bitmask.
#[derive(Debug, Clone)]
pub struct SlidingBitmaskDeduplicator {
    epoch: u64,
    base_sequence: u64,
    bitmask: [u64; DEDUP_WINDOW_WORDS], // 1,024-bit sliding window
}

impl SlidingBitmaskDeduplicator {
    pub fn new(epoch: u64, initial_seq: u64) -> Self {
        Self {
            epoch,
            base_sequence: initial_seq,
            bitmask: [0; DEDUP_WINDOW_WORDS],
        }
    }

    #[inline(always)]
    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    #[inline(always)]
    pub fn base_sequence(&self) -> u64 {
        self.base_sequence
    }

    /// Checks and records sequence number.
    /// Returns Ok(()) if the message is fresh and accepted.
    /// Returns Err(DeduplicationError) if stale, replayed, or from mismatched epoch.
    pub fn check_and_accept(&mut self, epoch: u64, seq: u64) -> Result<(), DeduplicationError> {
        if epoch != self.epoch {
            return Err(DeduplicationError::EpochMismatch);
        }

        if seq < self.base_sequence {
            return Err(DeduplicationError::ExpiredSequence(seq));
        }

        let offset = match seq.checked_sub(self.base_sequence) {
            Some(diff) => diff,
            None => return Err(DeduplicationError::ExpiredSequence(seq)),
        };

        if offset > MAX_FORWARD_WINDOW {
            return Err(DeduplicationError::ExcessiveJump(seq));
        }

        if offset < (DEDUP_WINDOW_BITS as u64) {
            let word_idx = (offset / 64) as usize;
            let bit_idx = (offset % 64) as usize;
            // Explicit 1u64 typing prevents 32-bit shift overflow panics
            if (self.bitmask[word_idx] & (1u64 << bit_idx)) != 0 {
                return Err(DeduplicationError::DuplicateSequence(seq));
            }
            self.bitmask[word_idx] |= 1u64 << bit_idx;
            Ok(())
        } else {
            // Forward jump: advance window
            let shift_words = ((offset - 1023) / 64 + 1) as usize;
            for i in 0..DEDUP_WINDOW_WORDS {
                if i + shift_words < DEDUP_WINDOW_WORDS {
                    self.bitmask[i] = self.bitmask[i + shift_words];
                } else {
                    self.bitmask[i] = 0;
                }
            }
            let shift_seq = match (shift_words as u64).checked_mul(64) {
                Some(s) => s,
                None => return Err(DeduplicationError::ArithmeticOverflow),
            };
            self.base_sequence = match self.base_sequence.checked_add(shift_seq) {
                Some(b) => b,
                None => return Err(DeduplicationError::ArithmeticOverflow),
            };
            if let Some(new_offset) = seq.checked_sub(self.base_sequence) {
                if new_offset < (DEDUP_WINDOW_BITS as u64) {
                    let word_idx = (new_offset / 64) as usize;
                    let bit_idx = (new_offset % 64) as usize;
                    self.bitmask[word_idx] |= 1u64 << bit_idx;
                }
            }
            Ok(())
        }
    }
}

/// Manages per-sender deduplicators to prevent cross-sender sequence collision.
#[derive(Debug)]
pub struct PerSenderDeduplicator {
    senders: HashMap<String, SlidingBitmaskDeduplicator>,
    max_senders: usize,
}

impl Default for PerSenderDeduplicator {
    fn default() -> Self {
        Self::new()
    }
}

impl PerSenderDeduplicator {
    pub fn new() -> Self {
        Self {
            senders: HashMap::new(),
            max_senders: MAX_TRACKED_SENDERS,
        }
    }

    pub fn with_max_senders(max_senders: usize) -> Self {
        Self {
            senders: HashMap::new(),
            max_senders,
        }
    }

    /// Checks and accepts a sequence for a specific peer sender.
    pub fn check_and_accept(
        &mut self,
        sender_id: &str,
        epoch: u64,
        seq: u64,
    ) -> Result<(), DeduplicationError> {
        if !self.senders.contains_key(sender_id) && self.senders.len() >= self.max_senders {
            return Err(DeduplicationError::SenderCapacityExceeded);
        }

        let dedup = self
            .senders
            .entry(sender_id.to_string())
            .or_insert_with(|| {
                // Full 1,024-bit window initialization avoids premature sequence expiration
                SlidingBitmaskDeduplicator::new(epoch, seq.saturating_sub(DEDUP_WINDOW_BITS as u64))
            });

        // If peer rebooted and started a newer epoch, reset its deduplicator
        if epoch > dedup.epoch() {
            *dedup = SlidingBitmaskDeduplicator::new(
                epoch,
                seq.saturating_sub(DEDUP_WINDOW_BITS as u64),
            );
        }

        dedup.check_and_accept(epoch, seq)
    }

    pub fn sender_count(&self) -> usize {
        self.senders.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_dedup_basic_sequence() {
        let mut dedup = SlidingBitmaskDeduplicator::new(1, 0);

        // Accept sequences 0, 1, 2
        assert!(dedup.check_and_accept(1, 0).is_ok());
        assert!(dedup.check_and_accept(1, 1).is_ok());
        assert!(dedup.check_and_accept(1, 2).is_ok());

        // Duplicates rejected
        assert_eq!(
            dedup.check_and_accept(1, 1),
            Err(DeduplicationError::DuplicateSequence(1))
        );
        assert_eq!(
            dedup.check_and_accept(1, 0),
            Err(DeduplicationError::DuplicateSequence(0))
        );
    }

    #[test]
    fn test_dedup_out_of_order_within_window() {
        let mut dedup = SlidingBitmaskDeduplicator::new(1, 100);

        // Sequence numbers arrive out-of-order within 1,024 range
        assert!(dedup.check_and_accept(1, 150).is_ok());
        assert!(dedup.check_and_accept(1, 110).is_ok());
        assert!(dedup.check_and_accept(1, 100).is_ok());
        assert!(dedup.check_and_accept(1, 200).is_ok());

        // Duplicate out-of-order rejected
        assert_eq!(
            dedup.check_and_accept(1, 110),
            Err(DeduplicationError::DuplicateSequence(110))
        );

        // Older than base rejected
        assert_eq!(
            dedup.check_and_accept(1, 99),
            Err(DeduplicationError::ExpiredSequence(99))
        );
    }

    #[test]
    fn test_dedup_sliding_forward_window() {
        let mut dedup = SlidingBitmaskDeduplicator::new(1, 0);
        assert!(dedup.check_and_accept(1, 10).is_ok());

        // Forward jump beyond 1024 bits (e.g. 1500)
        assert!(dedup.check_and_accept(1, 1500).is_ok());

        // Base sequence should have shifted forward
        assert!(dedup.base_sequence() > 0);

        // Old sequence 10 should now be expired
        assert_eq!(
            dedup.check_and_accept(1, 10),
            Err(DeduplicationError::ExpiredSequence(10))
        );

        // Duplicate 1500 rejected
        assert_eq!(
            dedup.check_and_accept(1, 1500),
            Err(DeduplicationError::DuplicateSequence(1500))
        );
    }

    #[test]
    fn test_dedup_excessive_forward_jump() {
        let mut dedup = SlidingBitmaskDeduplicator::new(1, 0);
        // Jump > MAX_FORWARD_WINDOW (65,536)
        assert_eq!(
            dedup.check_and_accept(1, 100_000),
            Err(DeduplicationError::ExcessiveJump(100_000))
        );
    }

    #[test]
    fn test_dedup_epoch_mismatch() {
        let mut dedup = SlidingBitmaskDeduplicator::new(1, 0);
        assert_eq!(
            dedup.check_and_accept(2, 1),
            Err(DeduplicationError::EpochMismatch)
        );
    }

    #[test]
    fn test_per_sender_isolation() {
        let mut tracker = PerSenderDeduplicator::new();

        // Node A and Node B can both have seq 1, 2 without collision
        assert!(tracker.check_and_accept("node-a", 1, 1).is_ok());
        assert!(tracker.check_and_accept("node-b", 1, 1).is_ok());

        assert!(tracker.check_and_accept("node-a", 1, 2).is_ok());
        assert!(tracker.check_and_accept("node-b", 1, 2).is_ok());

        // Replaying Node A's seq 1 fails
        assert_eq!(
            tracker.check_and_accept("node-a", 1, 1),
            Err(DeduplicationError::DuplicateSequence(1))
        );
        // But Node B's seq 3 succeeds
        assert!(tracker.check_and_accept("node-b", 1, 3).is_ok());

        // If Node A bumps epoch to 2, its sequences reset cleanly
        assert!(tracker.check_and_accept("node-a", 2, 1).is_ok());
    }

    #[test]
    fn test_per_sender_capacity_exceeded() {
        let mut tracker = PerSenderDeduplicator::with_max_senders(2);

        // First two senders are accepted
        assert!(tracker.check_and_accept("node-a", 1, 1).is_ok());
        assert!(tracker.check_and_accept("node-b", 1, 1).is_ok());
        assert_eq!(tracker.sender_count(), 2);

        // Third sender exceeds max_senders capacity ceiling
        assert_eq!(
            tracker.check_and_accept("node-c", 1, 1),
            Err(DeduplicationError::SenderCapacityExceeded)
        );
        assert_eq!(tracker.sender_count(), 2);

        // Existing senders continue to be served without disruption
        assert!(tracker.check_and_accept("node-a", 1, 2).is_ok());
        assert!(tracker.check_and_accept("node-b", 1, 2).is_ok());
    }
}
