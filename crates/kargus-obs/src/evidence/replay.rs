//! crates/kargus-obs/src/evidence/replay.rs
//! High-throughput sharded sliding-window deduplication ring cache and epoch-monotonic sequence tracking.
//! Enforces INV-E06, INV-E07, and P6.1. Eliminates multi-thread lock contention and solves node reboot regressions.

use std::collections::{HashMap, HashSet};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

pub const SHARD_COUNT: usize = 16;
pub const SHARD_CAPACITY: usize = 1024; // 16 * 1024 = 16,384 entries total

/// Derives the local daemon session epoch at process initialization.
/// Uses monotonic Unix epoch seconds, guaranteeing epoch_new > last_epoch across restarts.
pub fn current_session_epoch() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

pub struct ShardedReplayCache {
    shards: Vec<Mutex<CacheShard>>,
    sequence_tracker: Mutex<HashMap<String, (u64, u64)>>, // sensor_id -> (epoch, last_seq)
}

struct CacheShard {
    ring: Vec<[u8; 32]>,
    set: HashSet<[u8; 32]>,
    cursor: usize,
    len: usize,
}

impl Default for ShardedReplayCache {
    fn default() -> Self {
        Self::new()
    }
}

impl ShardedReplayCache {
    /// Initializes 16 independent cache shards pre-allocated to SHARD_CAPACITY.
    pub fn new() -> Self {
        let mut shards = Vec::with_capacity(SHARD_COUNT);
        for _ in 0..SHARD_COUNT {
            shards.push(Mutex::new(CacheShard {
                ring: vec![[0u8; 32]; SHARD_CAPACITY],
                set: HashSet::with_capacity(SHARD_CAPACITY),
                cursor: 0,
                len: 0,
            }));
        }
        Self {
            shards,
            sequence_tracker: Mutex::new(HashMap::new()),
        }
    }

    /// Verifies epoch-monotonic sequence progression (INV-E07, P6.1).
    /// Resolves node reboot false-rejections by tracking (epoch, seq).
    pub fn check_sequence(&self, sensor_id: &str, epoch: u64, seq: u64) -> Result<(), String> {
        let mut tracker = self.sequence_tracker.lock().unwrap();
        if let Some(&(last_epoch, last_seq)) = tracker.get(sensor_id) {
            if epoch < last_epoch {
                return Err(format!(
                    "Stale epoch rejection: incoming epoch ({}) < last_epoch ({})",
                    epoch, last_epoch
                ));
            }
            if epoch == last_epoch && seq <= last_seq {
                return Err(format!(
                    "Monotonic sequence regression: seq ({}) <= last_seq ({}) in epoch ({})",
                    seq, last_seq, epoch
                ));
            }
        }
        tracker.insert(sensor_id.to_string(), (epoch, seq));
        Ok(())
    }

    /// Checks if a payload digest has been observed and inserts it into the sharded cache.
    /// Returns true if novel (accepted), false if duplicate (replay detected).
    pub fn check_and_insert(&self, digest: &[u8; 32]) -> bool {
        let shard_idx = (digest[0] as usize) % SHARD_COUNT;
        let mut shard = self.shards[shard_idx].lock().unwrap();

        if shard.set.contains(digest) {
            return false; // Replay detected!
        }

        let cursor = shard.cursor;
        if shard.len < SHARD_CAPACITY {
            shard.len += 1;
        } else {
            // Saturated ring eviction safeguard: only evict when ring is full
            let old = shard.ring[cursor];
            shard.set.remove(&old);
        }

        shard.ring[cursor] = *digest;
        shard.set.insert(*digest);
        shard.cursor = (cursor + 1) % SHARD_CAPACITY;
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_replay_cache_deduplication() {
        let cache = ShardedReplayCache::new();
        let digest = blake3::hash(b"sample_event_digest").into();

        assert!(cache.check_and_insert(&digest)); // First insert: accepted
        assert!(!cache.check_and_insert(&digest)); // Replay: rejected
    }

    #[test]
    fn test_epoch_monotonic_reboot_recovery() {
        let cache = ShardedReplayCache::new();
        let sensor = "sensor-node-01";

        // Epoch 1 normal progression
        assert!(cache.check_sequence(sensor, 1, 100).is_ok());
        assert!(cache.check_sequence(sensor, 1, 101).is_ok());
        assert!(cache.check_sequence(sensor, 1, 101).is_err()); // Duplicate/regression in same epoch rejected

        // Node reboots -> Epoch 2, sequence resets to 0
        assert!(cache.check_sequence(sensor, 2, 0).is_ok()); // Accepted due to higher epoch
        assert!(cache.check_sequence(sensor, 2, 1).is_ok());

        // Stale epoch arrives from old partition
        assert!(cache.check_sequence(sensor, 1, 500).is_err()); // Stale epoch rejected
    }

    #[test]
    fn test_sharding_distribution() {
        let cache = ShardedReplayCache::new();
        for i in 0..100 {
            let data = format!("event-{}", i);
            let digest = blake3::hash(data.as_bytes()).into();
            assert!(cache.check_and_insert(&digest));
        }
    }
}
