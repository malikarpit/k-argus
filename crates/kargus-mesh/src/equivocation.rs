use std::collections::{HashMap, VecDeque};
use std::sync::RwLock;
use crate::types::proto::{EquivocationProofRecord, MeshEvidenceMessage};

pub const DEFAULT_EQUIVOCATION_WINDOW: u64 = 10_000;
pub const MAX_FORWARD_JUMP: u64 = 1_000;
pub const MAX_RECENT_MESSAGES: usize = 64;

#[derive(Debug)]
struct PeerEquivocationState {
    high_watermark: u64,
    insert_count: u64,
    digests: HashMap<u64, [u8; 32]>,
    recent_messages: VecDeque<(u64, MeshEvidenceMessage)>,
}

impl Default for PeerEquivocationState {
    fn default() -> Self {
        Self {
            high_watermark: 0,
            insert_count: 0,
            digests: HashMap::new(),
            recent_messages: VecDeque::with_capacity(MAX_RECENT_MESSAGES),
        }
    }
}

#[derive(Debug)]
pub enum EquivocationError {
    EquivocationDetected(EquivocationProofRecord),
    ForwardJumpExceeded {
        slot: u64,
        high_watermark: u64,
        max_jump: u64,
    },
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
            window_size,
            max_forward_jump: MAX_FORWARD_JUMP,
        }
    }

    pub fn with_jump_limit(window_size: u64, max_forward_jump: u64) -> Self {
        Self {
            peers: RwLock::new(HashMap::new()),
            window_size,
            max_forward_jump,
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
    ) -> Result<(), EquivocationError> {
        let mut map = self.peers.write().unwrap();
        let state = map.entry(peer_id.to_string()).or_default();

        // 1. Check Forward-Jump Boundary (Anti-State-Wipe Invariant)
        if state.high_watermark > 0 && slot > state.high_watermark + self.max_forward_jump {
            return Err(EquivocationError::ForwardJumpExceeded {
                slot,
                high_watermark: state.high_watermark,
                max_jump: self.max_forward_jump,
            });
        }

        // 2. Check for Conflicting Digest at Same Slot
        if let Some(&existing_digest) = state.digests.get(&slot) {
            if existing_digest != payload_digest {
                // EQUIVOCATION DETECTED!
                let now_ns = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_nanos() as u64;

                // Attempt to retrieve full previous message from Tier 2 ring buffer
                let existing_msg = state
                    .recent_messages
                    .iter()
                    .find(|(s, _)| *s == slot)
                    .map(|(_, m)| m.clone())
                    .unwrap_or_else(|| {
                        // If rotated out of Tier 2, synthesize with recorded digest
                        let mut syn = message.clone();
                        syn.payload_digest = existing_digest.to_vec();
                        syn
                    });

                // Canonical byte ordering of conflicting messages by payload digest (Theorem 4.1, P6.7-03)
                let (m1, m2) = if existing_digest < payload_digest {
                    (existing_msg, message.clone())
                } else {
                    (message.clone(), existing_msg)
                };

                return Err(EquivocationError::EquivocationDetected(EquivocationProofRecord {
                    producer_spiffe_id: peer_id.to_string(),
                    sequence_dot: slot,
                    message_1: Some(m1),
                    message_2: Some(m2),
                    detected_timestamp_ns: now_ns,
                }));
            }
        } else {
            // New slot: record digest in Tier 1
            state.digests.insert(slot, payload_digest);

            // Record in Tier 2 recent message ring buffer (bounded K=64)
            if state.recent_messages.len() >= MAX_RECENT_MESSAGES {
                state.recent_messages.pop_front();
            }
            state.recent_messages.push_back((slot, message.clone()));

            // Update scalar high watermark
            state.high_watermark = state.high_watermark.max(slot);
            state.insert_count += 1;

            // Amortized pruning: prune every 256 inserts rather than on every packet
            if state.insert_count % 256 == 0 && state.high_watermark > self.window_size {
                let cutoff = state.high_watermark - self.window_size;
                state.digests.retain(|&k, _| k >= cutoff);
                state.recent_messages.retain(|(s, _)| *s >= cutoff);
            }
        }

        Ok(())
    }
}
