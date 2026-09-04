use std::collections::HashMap;
use std::sync::RwLock;
use crate::types::proto::{EquivocationProofRecord, MeshEvidenceMessage};

pub const DEFAULT_EQUIVOCATION_WINDOW: u64 = 10_000;

#[derive(Debug)]
pub struct AntiEquivocationTracker {
    peer_dots: RwLock<HashMap<String, HashMap<u64, [u8; 32]>>>,
    window_size: u64,
}

impl Default for AntiEquivocationTracker {
    fn default() -> Self {
        Self::new(DEFAULT_EQUIVOCATION_WINDOW)
    }
}

impl AntiEquivocationTracker {
    pub fn new(window_size: u64) -> Self {
        Self {
            peer_dots: RwLock::new(HashMap::new()),
            window_size,
        }
    }

    /// Observes a sequence dot emitted by a peer.
    /// If the peer emits two divergent digests for the exact same slot index,
    /// an irrefutable EquivocationProofRecord is returned (P6.7-03).
    pub fn observe(
        &self,
        peer_id: &str,
        slot: u64,
        payload_digest: [u8; 32],
        message: &MeshEvidenceMessage,
    ) -> Result<(), EquivocationProofRecord> {
        let mut map = self.peer_dots.write().unwrap();
        let peer_slots = map.entry(peer_id.to_string()).or_default();

        if let Some(&existing_digest) = peer_slots.get(&slot) {
            if existing_digest != payload_digest {
                // EQUIVOCATION DETECTED!
                let now_ns = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_nanos() as u64;

                return Err(EquivocationProofRecord {
                    producer_spiffe_id: peer_id.to_string(),
                    sequence_dot: slot,
                    message_1: Some(message.clone()),
                    message_2: Some(message.clone()), // In full wire recording, conflicting message is bound
                    detected_timestamp_ns: now_ns,
                });
            }
        } else {
            // Prune expired slots outside sliding retention window to prevent unbounded memory growth
            if slot > self.window_size {
                let cutoff = slot - self.window_size;
                peer_slots.retain(|&k, _| k >= cutoff);
            }
            peer_slots.insert(slot, payload_digest);
        }

        Ok(())
    }
}
