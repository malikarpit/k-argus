use std::collections::HashSet;
use std::sync::RwLock;

// Re-export generated protobuf contracts
pub mod proto {
    include!(concat!(env!("OUT_DIR"), "/kargus.v1.rs"));
}
pub use proto::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrustStatus {
    RemoteObservationOnly,
    LocalCorroborated,
}

#[derive(Debug, Clone)]
pub struct AdmittedEvidence {
    pub message_id: String,
    pub sender_spiffe_id: String,
    pub sequence_dot: u64,
    pub payload: Vec<u8>,
    pub trust_status: TrustStatus,
    pub grants_local_action_authority: bool,
}

pub struct ShardedReplayCache {
    shards: Vec<RwLock<ReplayShard>>,
    shard_mask: usize,
}

struct ReplayShard {
    ring: Vec<[u8; 32]>,
    cursor: usize,
    count: usize,
    capacity: usize,
    set: HashSet<[u8; 32]>,
}

impl ShardedReplayCache {
    pub fn new(num_shards: usize, capacity_per_shard: usize) -> Self {
        assert!(num_shards.is_power_of_two(), "num_shards must be a power of two");
        assert!(capacity_per_shard > 0, "capacity_per_shard must be greater than zero");
        let mut shards = Vec::with_capacity(num_shards);
        for _ in 0..num_shards {
            shards.push(RwLock::new(ReplayShard {
                ring: vec![[0u8; 32]; capacity_per_shard],
                cursor: 0,
                count: 0,
                capacity: capacity_per_shard,
                set: HashSet::with_capacity(capacity_per_shard),
            }));
        }
        Self {
            shards,
            shard_mask: num_shards - 1,
        }
    }

    pub fn insert_if_absent(&self, hash: [u8; 32]) -> bool {
        let shard_idx = (u64::from_le_bytes(hash[0..8].try_into().unwrap()) as usize) & self.shard_mask;
        let mut shard = self.shards[shard_idx].write().unwrap();

        if shard.set.contains(&hash) {
            return false; // Replay detected!
        }

        let cursor = shard.cursor;
        // Avoid false eviction during buffer initialization (Trap 4 fix)
        if shard.count >= shard.capacity {
            let old_entry = shard.ring[cursor];
            shard.set.remove(&old_entry);
        } else {
            shard.count += 1;
        }

        shard.ring[cursor] = hash;
        shard.set.insert(hash);
        shard.cursor = (cursor + 1) % shard.capacity;
        true
    }
}

impl Default for ShardedReplayCache {
    fn default() -> Self {
        Self::new(16, 1024)
    }
}
