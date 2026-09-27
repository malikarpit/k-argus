use std::collections::{HashMap, VecDeque};
use std::sync::RwLock;
use crate::types::proto::{EquivocationProofRecord, MeshEvidenceMessage};

pub const DEFAULT_EQUIVOCATION_WINDOW: u64 = 2_048;
pub const MAX_EQUIVOCATION_WINDOW: u64 = 2_048;
pub const MAX_FORWARD_JUMP: u64 = 1_000;
pub const MAX_RECENT_MESSAGES: usize = 4;
pub const MAX_TRACKED_PEERS: usize = 64;

#[derive(Debug)]
struct PeerEquivocationState {
    high_watermark: u64,
    insert_count: u64,
    digests: HashMap<u64, [u8; 32]>,
    replay_digests: HashMap<[u8; 32], u64>,
    recent_messages: VecDeque<(u64, MeshEvidenceMessage)>,
}

impl Default for PeerEquivocationState {
    fn default() -> Self {
        Self {
            high_watermark: 0,
            insert_count: 0,
            digests: HashMap::new(),
            replay_digests: HashMap::new(),
            recent_messages: VecDeque::with_capacity(MAX_RECENT_MESSAGES),
        }
    }
}

#[derive(Debug)]
pub enum EquivocationError {
    InvalidSequence,
    ReplayDetected([u8; 32]),
    StaleSequence { slot: u64, oldest_accepted: u64 },
    EquivocationDetected(EquivocationProofRecord),
    EquivocationEvidenceUnavailable {
        producer_spiffe_id: String,
        sequence_dot: u64,
        first_payload_digest: [u8; 32],
        second_payload_digest: [u8; 32],
    },
    ForwardJumpExceeded {
        slot: u64,
        high_watermark: u64,
        max_jump: u64,
    },
    PeerCapacityExceeded { max_peers: usize },
}

#[derive(Debug)]
pub struct AntiEquivocationTracker {
    peers: RwLock<HashMap<String, PeerEquivocationState>>,
    window_size: u64,
    max_forward_jump: u64,
}

impl Default for AntiEquivocationTracker {
    fn default() -> Self {
        Self::new(DEFAULT_EQUIVOCATION_WINDOW)
    }
}

impl AntiEquivocationTracker {
    pub fn new(window_size: u64) -> Self {
        Self {
            peers: RwLock::new(HashMap::new()),
            window_size: window_size.min(MAX_EQUIVOCATION_WINDOW),
            max_forward_jump: MAX_FORWARD_JUMP,
        }
    }

    pub fn with_jump_limit(window_size: u64, max_forward_jump: u64) -> Self {
        Self {
            peers: RwLock::new(HashMap::new()),
            window_size: window_size.min(MAX_EQUIVOCATION_WINDOW),
            max_forward_jump: max_forward_jump.min(MAX_FORWARD_JUMP),
        }
    }

    /// Observes a sequence dot emitted by a peer.
    /// Returns:
    /// - Ok(()): slot successfully recorded.
    /// - Err(EquivocationError::EquivocationDetected(record)): two divergent digests for the same slot.
    /// - Err(EquivocationError::ForwardJumpExceeded { ... }): sequence jump exceeds forward boundary (anti-state-wipe).
    pub fn observe(
        &self,
        peer_id: &str,
        slot: u64,
        payload_digest: [u8; 32],
        message: &MeshEvidenceMessage,
        detected_timestamp_ns: u64,
    ) -> Result<(), EquivocationError> {
        self.observe_inner(peer_id, slot, payload_digest, message, detected_timestamp_ns, None)
    }

    /// Atomically checks and commits the authenticated replay identity and
    /// equivocation dot. A rejected frame must not poison either bounded state
    /// structure, and expired dots must not become admissible after pruning.
    pub fn observe_authenticated(
        &self,
        peer_id: &str,
        slot: u64,
        payload_digest: [u8; 32],
        replay_digest: [u8; 32],
        message: &MeshEvidenceMessage,
        detected_timestamp_ns: u64,
    ) -> Result<(), EquivocationError> {
        self.observe_inner(
            peer_id,
            slot,
            payload_digest,
            message,
            detected_timestamp_ns,
            Some(replay_digest),
        )
    }

    fn observe_inner(
        &self,
        peer_id: &str,
        slot: u64,
        payload_digest: [u8; 32],
        message: &MeshEvidenceMessage,
        detected_timestamp_ns: u64,
        replay_digest: Option<[u8; 32]>,
    ) -> Result<(), EquivocationError> {
        if slot == 0 {
            return Err(EquivocationError::InvalidSequence);
        }
        let mut map = self.peers.write().unwrap();
        if !map.contains_key(peer_id) && map.len() >= MAX_TRACKED_PEERS {
            return Err(EquivocationError::PeerCapacityExceeded {
                max_peers: MAX_TRACKED_PEERS,
            });
        }
        let state = map.entry(peer_id.to_string()).or_default();
        self.check_and_commit(
            state,
            peer_id,
            slot,
            payload_digest,
            replay_digest,
            message,
            detected_timestamp_ns,
        )
    }

    fn check_and_commit(
        &self,
        state: &mut PeerEquivocationState,
        peer_id: &str,
        slot: u64,
        payload_digest: [u8; 32],
        replay_digest: Option<[u8; 32]>,
        message: &MeshEvidenceMessage,
        detected_timestamp_ns: u64,
    ) -> Result<(), EquivocationError> {
        if let Some(hash) = replay_digest {
            if state.replay_digests.contains_key(&hash) {
                return Err(EquivocationError::ReplayDetected(hash));
            }
        }

        if state.high_watermark > 0 {
            let oldest_accepted = state.high_watermark.saturating_sub(self.window_size);
            if slot < oldest_accepted {
                return Err(EquivocationError::StaleSequence { slot, oldest_accepted });
            }
            if slot > state.high_watermark.saturating_add(self.max_forward_jump) {
                return Err(EquivocationError::ForwardJumpExceeded {
                    slot,
                    high_watermark: state.high_watermark,
                    max_jump: self.max_forward_jump,
                });
            }
        }

        // Detect dot conflicts before committing either replay or equivocation
        // state. The exclusive peer lock makes this validation/commit atomic.
        if let Some(&existing_digest) = state.digests.get(&slot) {
            if existing_digest != payload_digest {
                let existing_msg = state
                    .recent_messages
                    .iter()
                    .find(|(s, _)| *s == slot)
                    .map(|(_, m)| m.clone());
                let Some(existing_msg) = existing_msg else {
                    // Never fabricate a prior signed envelope by copying the
                    // conflicting frame and swapping its digest. Preserve the
                    // known digest conflict, but report that portable proof
                    // material has aged out of the bounded message cache.
                    return Err(EquivocationError::EquivocationEvidenceUnavailable {
                        producer_spiffe_id: peer_id.to_string(),
                        sequence_dot: slot,
                        first_payload_digest: existing_digest,
                        second_payload_digest: payload_digest,
                    });
                };
                let (message_1, message_2) = if existing_digest < payload_digest {
                    (existing_msg, message.clone())
                } else {
                    (message.clone(), existing_msg)
                };
                return Err(EquivocationError::EquivocationDetected(EquivocationProofRecord {
                    producer_spiffe_id: peer_id.to_string(),
                    sequence_dot: slot,
                    message_1: Some(message_1),
                    message_2: Some(message_2),
                    detected_timestamp_ns,
                }));
            }
        }

        if !state.digests.contains_key(&slot) {
            state.digests.insert(slot, payload_digest);
            if state.recent_messages.len() >= MAX_RECENT_MESSAGES {
                state.recent_messages.pop_front();
            }
            state.recent_messages.push_back((slot, message.clone()));
            state.high_watermark = state.high_watermark.max(slot);
            state.insert_count += 1;
        }

        if let Some(hash) = replay_digest {
            state.replay_digests.insert(hash, slot);
        }

        // Retain only the active dot window. This both caps memory and ensures
        // a dot pruned from the digest map cannot later be accepted as new.
        let cutoff = state.high_watermark.saturating_sub(self.window_size);
        state.digests.retain(|&existing_slot, _| existing_slot >= cutoff);
        state.replay_digests.retain(|_, original_slot| *original_slot >= cutoff);
        state.recent_messages.retain(|(existing_slot, _)| *existing_slot >= cutoff);

        Ok(())
    }

}
