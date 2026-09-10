//! # liveness.rs
//! Peer Node Liveness Detection, Heartbeat Monitor, and Partition Transitions.
//! Conforms to Problem 11 §3, Invariants INV-P11-01..02, and ADR-0006/0026.

use kargus_common::{NodePartitionState, PeerHeartbeat};
use std::collections::HashMap;

pub const HEARTBEAT_CADENCE_NS: u64 = 100_000_000; // 100 ms (tau_hb)
pub const FAILURE_THRESHOLD_MISSES: u32 = 3; // K_fail = 3 missed heartbeats (300 ms)
pub const RECOVERY_DWELL_NS: u64 = 5_000_000_000; // 5,000 ms (tau_dwell, ADR-0026)

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LivenessTransition {
    EnteredSuspect { peer_id: String },
    EnteredPartition { peer_id: String },
    PeerReconnected { peer_id: String },
    DwellCompleted { peer_id: String },
}

#[derive(Debug, Clone)]
pub struct PeerState {
    pub peer_id: String,
    pub current_epoch: u64,
    pub last_seq: u64,
    pub last_heartbeat_ns: u64,
    pub consecutive_misses: u32,
    pub state: NodePartitionState,
    pub reconnected_at_ns: Option<u64>,
}

#[derive(Debug)]
pub struct PeerLivenessMonitor {
    local_node_id: String,
    peers: HashMap<String, PeerState>,
    cadence_ns: u64,
    failure_threshold_misses: u32,
    recovery_dwell_ns: u64,
}

impl PeerLivenessMonitor {
    pub fn new(local_node_id: impl Into<String>) -> Self {
        Self {
            local_node_id: local_node_id.into(),
            peers: HashMap::new(),
            cadence_ns: HEARTBEAT_CADENCE_NS,
            failure_threshold_misses: FAILURE_THRESHOLD_MISSES,
            recovery_dwell_ns: RECOVERY_DWELL_NS,
        }
    }

    pub fn with_timings(
        local_node_id: impl Into<String>,
        cadence_ns: u64,
        failure_threshold_misses: u32,
        recovery_dwell_ns: u64,
    ) -> Self {
        Self {
            local_node_id: local_node_id.into(),
            peers: HashMap::new(),
            cadence_ns,
            failure_threshold_misses,
            recovery_dwell_ns,
        }
    }

    pub fn register_peer(&mut self, peer_id: impl Into<String>, initial_epoch: u64) {
        let id = peer_id.into();
        self.peers.insert(
            id.clone(),
            PeerState {
                peer_id: id,
                current_epoch: initial_epoch,
                last_seq: 0,
                last_heartbeat_ns: 0,
                consecutive_misses: 0,
                state: NodePartitionState::Healthy,
                reconnected_at_ns: None,
            },
        );
    }

    /// Records an incoming heartbeat from a peer node.
    pub fn record_heartbeat(
        &mut self,
        heartbeat: &PeerHeartbeat,
        current_time_ns: u64,
    ) -> Vec<LivenessTransition> {
        let mut transitions = Vec::new();
        let peer = self
            .peers
            .entry(heartbeat.node_id.clone())
            .or_insert_with(|| PeerState {
                peer_id: heartbeat.node_id.clone(),
                current_epoch: heartbeat.current_epoch,
                last_seq: heartbeat.sequence_number,
                last_heartbeat_ns: current_time_ns,
                consecutive_misses: 0,
                state: NodePartitionState::Healthy,
                reconnected_at_ns: None,
            });

        peer.last_heartbeat_ns = current_time_ns;
        peer.consecutive_misses = 0;
        peer.current_epoch = heartbeat.current_epoch;
        peer.last_seq = heartbeat.sequence_number;

        if peer.state == NodePartitionState::Partitioned
            || peer.state == NodePartitionState::Suspect
        {
            peer.state = NodePartitionState::Recovering;
            peer.reconnected_at_ns = Some(current_time_ns);
            transitions.push(LivenessTransition::PeerReconnected {
                peer_id: peer.peer_id.clone(),
            });
        }

        transitions
    }

    pub fn local_node_id(&self) -> &str {
        &self.local_node_id
    }

    /// Ticks time forward to check for missed heartbeats or dwell timer completions.
    pub fn tick_liveness(&mut self, current_time_ns: u64) -> Vec<LivenessTransition> {
        let mut transitions = Vec::new();

        for peer in self.peers.values_mut() {
            if peer.last_heartbeat_ns == 0 {
                continue;
            }

            let elapsed = current_time_ns.saturating_sub(peer.last_heartbeat_ns);
            let expected_misses = (elapsed / self.cadence_ns) as u32;

            if expected_misses > peer.consecutive_misses {
                peer.consecutive_misses = expected_misses;

                if peer.consecutive_misses >= self.failure_threshold_misses
                    && peer.state != NodePartitionState::Partitioned
                {
                    peer.state = NodePartitionState::Partitioned;
                    peer.reconnected_at_ns = None;
                    transitions.push(LivenessTransition::EnteredPartition {
                        peer_id: peer.peer_id.clone(),
                    });
                } else if peer.consecutive_misses >= 1
                    && peer.consecutive_misses < self.failure_threshold_misses
                    && peer.state == NodePartitionState::Healthy
                {
                    peer.state = NodePartitionState::Suspect;
                    transitions.push(LivenessTransition::EnteredSuspect {
                        peer_id: peer.peer_id.clone(),
                    });
                }
            }

            // Check if dwell timer expired in Recovering state
            if peer.state == NodePartitionState::Recovering {
                if let Some(reconn_time) = peer.reconnected_at_ns {
                    if current_time_ns >= reconn_time.saturating_add(self.recovery_dwell_ns) {
                        peer.state = NodePartitionState::Healthy;
                        peer.reconnected_at_ns = None;
                        transitions.push(LivenessTransition::DwellCompleted {
                            peer_id: peer.peer_id.clone(),
                        });
                    }
                }
            }
        }

        transitions
    }

    /// Aggregates the worst-case partition status across all tracked peers.
    pub fn aggregate_mesh_state(&self) -> NodePartitionState {
        if self.peers.is_empty() {
            return NodePartitionState::Healthy;
        }

        let mut has_partitioned = false;
        let mut has_recovering = false;
        let mut has_suspect = false;

        for peer in self.peers.values() {
            match peer.state {
                NodePartitionState::Partitioned => has_partitioned = true,
                NodePartitionState::Recovering => has_recovering = true,
                NodePartitionState::Suspect => has_suspect = true,
                _ => {}
            }
        }

        if has_partitioned {
            NodePartitionState::Partitioned
        } else if has_recovering {
            NodePartitionState::Recovering
        } else if has_suspect {
            NodePartitionState::Suspect
        } else {
            NodePartitionState::Healthy
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_heartbeat_loss_transitions_to_suspect_then_partition() {
        let mut monitor = PeerLivenessMonitor::new("node-local");
        assert_eq!(monitor.local_node_id(), "node-local");
        monitor.register_peer("peer-1", 1);

        let t0 = 1_000_000_000u64;
        let hb = PeerHeartbeat {
            node_id: "peer-1".to_string(),
            current_epoch: 1,
            sequence_number: 1,
            timestamp_ns: t0,
            state_digest: vec![],
            fencing_token: 1,
            signature: vec![],
        };
        monitor.record_heartbeat(&hb, t0);
        assert_eq!(monitor.aggregate_mesh_state(), NodePartitionState::Healthy);

        // 1 miss (100ms later) -> Suspect
        let t1 = t0 + 100_000_000;
        let tr1 = monitor.tick_liveness(t1);
        assert_eq!(
            tr1,
            vec![LivenessTransition::EnteredSuspect {
                peer_id: "peer-1".to_string()
            }]
        );
        assert_eq!(monitor.aggregate_mesh_state(), NodePartitionState::Suspect);

        // 3 misses (300ms later) -> Partitioned
        let t3 = t0 + 300_000_000;
        let tr3 = monitor.tick_liveness(t3);
        assert_eq!(
            tr3,
            vec![LivenessTransition::EnteredPartition {
                peer_id: "peer-1".to_string()
            }]
        );
        assert_eq!(
            monitor.aggregate_mesh_state(),
            NodePartitionState::Partitioned
        );
    }

    #[test]
    fn test_reconnection_and_dwell_completion() {
        let mut monitor = PeerLivenessMonitor::new("node-local");
        monitor.register_peer("peer-1", 1);

        let t0 = 1_000_000_000u64;
        let hb = PeerHeartbeat {
            node_id: "peer-1".to_string(),
            current_epoch: 1,
            sequence_number: 1,
            timestamp_ns: t0,
            state_digest: vec![],
            fencing_token: 1,
            signature: vec![],
        };
        monitor.record_heartbeat(&hb, t0);

        // Drop 3 misses
        monitor.tick_liveness(t0 + 300_000_000);
        assert_eq!(
            monitor.aggregate_mesh_state(),
            NodePartitionState::Partitioned
        );

        // Peer reconnects at t_reconn
        let t_reconn = t0 + 1_000_000_000;
        let hb_reconn = PeerHeartbeat {
            node_id: "peer-1".to_string(),
            current_epoch: 1,
            sequence_number: 2,
            timestamp_ns: t_reconn,
            state_digest: vec![],
            fencing_token: 2,
            signature: vec![],
        };
        let tr_reconn = monitor.record_heartbeat(&hb_reconn, t_reconn);
        assert_eq!(
            tr_reconn,
            vec![LivenessTransition::PeerReconnected {
                peer_id: "peer-1".to_string()
            }]
        );
        assert_eq!(
            monitor.aggregate_mesh_state(),
            NodePartitionState::Recovering
        );

        // During dwell (every 50ms), send heartbeats so connection stays healthy
        for offset_ms in (50..5000).step_by(50) {
            let t = t_reconn + offset_ms * 1_000_000;
            let hb_loop = PeerHeartbeat {
                node_id: "peer-1".to_string(),
                current_epoch: 1,
                sequence_number: 2 + (offset_ms / 50),
                timestamp_ns: t,
                state_digest: vec![],
                fencing_token: 2,
                signature: vec![],
            };
            monitor.record_heartbeat(&hb_loop, t);
            let tr = monitor.tick_liveness(t);
            assert!(tr.is_empty(), "Should not transition while dwell is running with active heartbeats");
            assert_eq!(
                monitor.aggregate_mesh_state(),
                NodePartitionState::Recovering
            );
        }

        // At 5,000ms, dwell completes -> Healthy
        let t_end = t_reconn + 5_000_000_000;
        let hb_end = PeerHeartbeat {
            node_id: "peer-1".to_string(),
            current_epoch: 1,
            sequence_number: 105,
            timestamp_ns: t_end,
            state_digest: vec![],
            fencing_token: 2,
            signature: vec![],
        };
        monitor.record_heartbeat(&hb_end, t_end);
        let tr_done = monitor.tick_liveness(t_end);
        assert_eq!(
            tr_done,
            vec![LivenessTransition::DwellCompleted {
                peer_id: "peer-1".to_string()
            }]
        );
        assert_eq!(monitor.aggregate_mesh_state(), NodePartitionState::Healthy);
    }
}
