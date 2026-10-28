//! crates/kargus-obs/src/evidence/replay.rs
//! High-throughput sharded sliding-window deduplication ring cache and epoch-monotonic sequence tracking.
//! Enforces INV-E06, INV-E07, and P6.1. Eliminates multi-thread lock contention and solves node reboot regressions.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

pub const SHARD_COUNT: usize = 16;
pub const SHARD_CAPACITY: usize = 1024; // 16 * 1024 = 16,384 entries total

/// Crash-persistent epoch and sequence tracking store (INV-E07, P6.1).
/// Persists (sensor_id -> (epoch, last_seq)) to disk using atomic rename to survive
/// unexpected crashes or power loss without rolling back sequence invariants.
pub struct PersistentSequenceStore {
    path: PathBuf,
    records: Mutex<HashMap<String, (u64, u64)>>,
}

impl PersistentSequenceStore {
    /// Loads the store from the specified file path, or creates an empty store if the file does not exist.
    pub fn load_or_create<P: AsRef<Path>>(path: P) -> std::io::Result<Self> {
        let p = path.as_ref().to_path_buf();
        let mut map = HashMap::new();
        if p.exists() {
            let content = std::fs::read_to_string(&p)?;
            for line in content.lines() {
                let line = line.trim();
                if line.is_empty() || line.starts_with('#') {
                    continue;
                }
                // Format: sensor_id=epoch:seq
                if let Some((sensor, rest)) = line.split_once('=') {
                    if let Some((epoch_s, seq_s)) = rest.split_once(':') {
                        if let (Ok(epoch), Ok(seq)) = (epoch_s.parse::<u64>(), seq_s.parse::<u64>())
                        {
                            map.insert(sensor.to_string(), (epoch, seq));
                        }
                    }
                }
            }
        }
        Ok(Self {
            path: p,
            records: Mutex::new(map),
        })
    }

    /// Verifies epoch-monotonic progression and atomically updates on disk.
    pub fn check_and_advance(&self, sensor_id: &str, epoch: u64, seq: u64) -> Result<(), String> {
        let mut map = self.records.lock().unwrap();
        if let Some(&(last_epoch, last_seq)) = map.get(sensor_id) {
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
        map.insert(sensor_id.to_string(), (epoch, seq));
        if let Err(e) = self.flush_locked(&map) {
            return Err(format!(
                "Failed to persist monotonic sequence to disk: {}",
                e
            ));
        }
        Ok(())
    }

    /// Returns the current (epoch, seq) for a sensor if known.
    pub fn get_sequence(&self, sensor_id: &str) -> Option<(u64, u64)> {
        let map = self.records.lock().unwrap();
        map.get(sensor_id).copied()
    }

    fn flush_locked(&self, map: &HashMap<String, (u64, u64)>) -> std::io::Result<()> {
        let mut content = String::with_capacity(map.len() * 40);
        for (sensor, (epoch, seq)) in map {
            use std::fmt::Write;
            let _ = writeln!(&mut content, "{}={}:{}", sensor, epoch, seq);
        }
        if let Some(parent) = self.path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let tmp_path = self
            .path
            .with_extension(format!("tmp.{}", std::process::id()));
        std::fs::write(&tmp_path, content.as_bytes())?;
        std::fs::rename(&tmp_path, &self.path)?;
        Ok(())
    }
}

pub struct ShardedReplayCache {
    shards: Vec<Mutex<CacheShard>>,
    sequence_tracker: Mutex<HashMap<String, (u64, u64)>>, // sensor_id -> (epoch, last_seq)
    persistent_store: Option<PersistentSequenceStore>,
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
            persistent_store: None,
        }
    }

    /// Initializes a ShardedReplayCache with crash-persistent epoch/sequence tracking (C03-B04).
    pub fn with_persistent_path<P: AsRef<Path>>(path: P) -> std::io::Result<Self> {
        let store = PersistentSequenceStore::load_or_create(path)?;
        let mut shards = Vec::with_capacity(SHARD_COUNT);
        for _ in 0..SHARD_COUNT {
            shards.push(Mutex::new(CacheShard {
                ring: vec![[0u8; 32]; SHARD_CAPACITY],
                set: HashSet::with_capacity(SHARD_CAPACITY),
                cursor: 0,
                len: 0,
            }));
        }
        Ok(Self {
            shards,
            sequence_tracker: Mutex::new(HashMap::new()),
            persistent_store: Some(store),
        })
    }

    /// Verifies epoch-monotonic sequence progression (INV-E07, P6.1).
    /// Resolves node reboot false-rejections by tracking (epoch, seq).
    /// If persistent store is configured, advances state atomically on disk.
    pub fn check_sequence(&self, sensor_id: &str, epoch: u64, seq: u64) -> Result<(), String> {
        if let Some(ref store) = self.persistent_store {
            return store.check_and_advance(sensor_id, epoch, seq);
        }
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
