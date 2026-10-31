// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
// Copyright (c) 2026 Arpit. All rights reserved.

//! # crdt.rs
//! Phase ENG-08: Epistemic Multi-Value Register (delta-EMVR) and Causal State Convergence.
//! Conforms to ADR-0019, ADR-0021, Problem 6 §7.4, and Invariants P6.1-06, P6.6-01.

use std::collections::{HashMap, HashSet};

pub const K_MAX_SIBLINGS: usize = 8;
pub const SHIELD_CONFLICT_THRESHOLD: f64 = 0.50;
pub const MAX_DETACHED_DOTS: usize = 1024;

/// Causal Dot d = (replica_id, sequence).
/// Uniquely identifies a single discrete causal mutation in Plane 2 (Problem 6 §7.4.3).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CausalDot {
    pub replica_id: String,
    pub sequence: u64,
}

impl CausalDot {
    pub fn new(replica_id: impl Into<String>, sequence: u64) -> Self {
        Self {
            replica_id: replica_id.into(),
            sequence,
        }
    }
}

/// Dotted Version Vector (DVV) representing causal context D.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DottedVersionVector {
    pub vector_clock: HashMap<String, u64>,
    pub detached_dots: HashSet<CausalDot>,
}

impl DottedVersionVector {
    pub fn new() -> Self {
        Self::default()
    }

    /// Checks if dot d is causally dominated by this context: n <= V[replica] or d in detached_dots
    pub fn contains(&self, dot: &CausalDot) -> bool {
        if let Some(&seq) = self.vector_clock.get(&dot.replica_id) {
            if dot.sequence <= seq {
                return true;
            }
        }
        self.detached_dots.contains(dot)
    }

    /// Adds a dot into the causal context, updating the contiguous vector clock frontier
    pub fn add_dot(&mut self, dot: CausalDot) {
        if dot.sequence == 0 {
            return;
        }

        let current_seq = self.vector_clock.get(&dot.replica_id).copied().unwrap_or(0);
        if dot.sequence == current_seq + 1 {
            self.vector_clock
                .insert(dot.replica_id.clone(), dot.sequence);
            // Absorb any contiguous detached dots
            loop {
                let next_seq = self.vector_clock.get(&dot.replica_id).copied().unwrap() + 1;
                let next_dot = CausalDot::new(&dot.replica_id, next_seq);
                if self.detached_dots.remove(&next_dot) {
                    self.vector_clock.insert(dot.replica_id.clone(), next_seq);
                } else {
                    break;
                }
            }
        } else if dot.sequence > current_seq + 1
            && (self.detached_dots.contains(&dot) || self.detached_dots.len() < MAX_DETACHED_DOTS)
        {
            self.detached_dots.insert(dot);
        }
    }

    /// Computes context union D' = D1 \cup D2 (commutative, associative, idempotent)
    pub fn union_with(&self, other: &DottedVersionVector) -> DottedVersionVector {
        let mut result = DottedVersionVector::new();

        // Merge contiguous vector clocks taking component-wise maximum
        for (rep, &seq) in &self.vector_clock {
            result.vector_clock.insert(rep.clone(), seq);
        }
        for (rep, &seq) in &other.vector_clock {
            let max_seq = result.vector_clock.get(rep).copied().unwrap_or(0).max(seq);
            result.vector_clock.insert(rep.clone(), max_seq);
        }

        // Merge detached dots that are not dominated by the merged vector clock
        for dot in &self.detached_dots {
            if !result.contains(dot) && result.detached_dots.len() < MAX_DETACHED_DOTS {
                result.detached_dots.insert(dot.clone());
            }
        }
        for dot in &other.detached_dots {
            if !result.contains(dot) && result.detached_dots.len() < MAX_DETACHED_DOTS {
                result.detached_dots.insert(dot.clone());
            }
        }

        result
    }
}

/// Epistemic Projection Status (Problem 6 §7.4.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EpistemicStatus {
    Resolved,
    Contested,
    DegradedUnresolved,
}

/// Concurrent State Claim within Epistemic Multi-Value Register.
#[derive(Debug, Clone, PartialEq)]
pub struct StateClaim {
    pub target_entity: String,
    pub assertion: String,
    pub confidence: f64,
    pub timestamp_ns: u64,
    pub dot: CausalDot,
}

/// Epistemic Multi-Value Register with Bounded Sibling Cardinality (delta-EMVR).
/// Implements join-semilattice operator (⊔_delta-EMVR) from Problem 6 §7.4.
#[derive(Debug, Clone, PartialEq)]
pub struct EpistemicMultiValueRegister {
    pub siblings: Vec<StateClaim>,
    pub causal_context: DottedVersionVector,
    pub conflict_mass: f64,
    pub status: EpistemicStatus,
}

impl Default for EpistemicMultiValueRegister {
    fn default() -> Self {
        Self {
            siblings: Vec::new(),
            causal_context: DottedVersionVector::default(),
            conflict_mass: 0.0,
            status: EpistemicStatus::Resolved,
        }
    }
}

impl EpistemicMultiValueRegister {
    pub fn new() -> Self {
        Self::default()
    }

    /// Injects a new local mutation, advancing the causal context
    pub fn update(
        &mut self,
        target: impl Into<String>,
        assertion: impl Into<String>,
        confidence: f64,
        timestamp_ns: u64,
        replica_id: impl Into<String>,
        sequence: u64,
    ) {
        let rep_id = replica_id.into();
        let dot = CausalDot::new(&rep_id, sequence);
        self.causal_context.add_dot(dot.clone());

        let new_claim = StateClaim {
            target_entity: target.into(),
            assertion: assertion.into(),
            confidence,
            timestamp_ns,
            dot,
        };

        // Filter out prior claims causally dominated by this replica's update
        self.siblings
            .retain(|c| !(c.dot.replica_id == rep_id && c.dot.sequence < sequence));
        self.siblings.push(new_claim);

        self.recompute_conflict_mass();
    }

    /// Merges another replica state using semilattice operator (⊔_delta-EMVR)
    pub fn join(&self, other: &EpistemicMultiValueRegister) -> EpistemicMultiValueRegister {
        let mut result = EpistemicMultiValueRegister::new();
        // 1. Union causal contexts
        result.causal_context = self.causal_context.union_with(&other.causal_context);

        // 2. Filter causally dominated claims (Problem 6 §7.4.4)
        for c in &self.siblings {
            if !other.causal_context.contains(&c.dot) || other.siblings.contains(c) {
                result.siblings.push(c.clone());
            }
        }

        for oc in &other.siblings {
            if !self.causal_context.contains(&oc.dot) && !result.siblings.contains(oc) {
                result.siblings.push(oc.clone());
            }
        }

        result.recompute_conflict_mass();
        result
    }

    /// Returns true if acute contradiction requires fail-closed SAFE_HOLD (E0)
    pub fn is_shield_triggered(&self) -> bool {
        self.conflict_mass > SHIELD_CONFLICT_THRESHOLD
            || self.status == EpistemicStatus::DegradedUnresolved
    }

    fn recompute_conflict_mass(&mut self) {
        if self.siblings.is_empty() {
            self.conflict_mass = 0.0;
            self.status = EpistemicStatus::Resolved;
            return;
        }

        // Sibling explosion defense (ADR-0019, Problem 6 §7.4.4 Case C)
        if self.siblings.len() > K_MAX_SIBLINGS {
            self.siblings.sort_by(|a, b| {
                a.timestamp_ns
                    .cmp(&b.timestamp_ns)
                    .then_with(|| a.dot.replica_id.cmp(&b.dot.replica_id))
                    .then_with(|| a.dot.sequence.cmp(&b.dot.sequence))
                    .then_with(|| a.target_entity.cmp(&b.target_entity))
                    .then_with(|| a.assertion.cmp(&b.assertion))
            });
            self.siblings.truncate(K_MAX_SIBLINGS);
            self.conflict_mass = 1.0;
            self.status = EpistemicStatus::DegradedUnresolved;
            return;
        }

        if self.siblings.len() == 1 {
            self.conflict_mass = 0.0;
            self.status = EpistemicStatus::Resolved;
            return;
        }

        // Check for semantic consensus vs semantic contradiction
        let mut distinct_assertions = HashSet::new();
        for c in &self.siblings {
            distinct_assertions.insert(&c.assertion);
        }

        if distinct_assertions.len() == 1 {
            // Multi-witness unanimous agreement across independent peers
            self.conflict_mass = 0.0;
            self.status = EpistemicStatus::Resolved;
        } else {
            // Genuine epistemic contradiction (e.g. MALICIOUS vs BENIGN)
            let base_conflict = 0.50;
            let sibling_factor = (self.siblings.len() - 1) as f64 / (K_MAX_SIBLINGS - 1) as f64;
            self.conflict_mass = (base_conflict + 0.50 * sibling_factor).min(1.0);
            self.status = EpistemicStatus::Contested;
        }
    }

    /// Converts this register into a MeshCrdtSyncMessage protobuf frame
    pub fn to_proto(
        &self,
        header: Option<crate::types::proto::MeshHeader>,
    ) -> crate::types::proto::MeshCrdtSyncMessage {
        let mut sorted_siblings = self.siblings.clone();
        sorted_siblings.sort_by(|a, b| {
            a.timestamp_ns
                .cmp(&b.timestamp_ns)
                .then_with(|| a.dot.replica_id.cmp(&b.dot.replica_id))
                .then_with(|| a.dot.sequence.cmp(&b.dot.sequence))
                .then_with(|| a.target_entity.cmp(&b.target_entity))
                .then_with(|| a.assertion.cmp(&b.assertion))
        });
        let mut hasher = blake3::Hasher::new();
        for s in &sorted_siblings {
            hasher.update(s.target_entity.as_bytes());
            hasher.update(s.assertion.as_bytes());
            hasher.update(&s.confidence.to_le_bytes());
            hasher.update(&s.timestamp_ns.to_le_bytes());
            hasher.update(s.dot.replica_id.as_bytes());
            hasher.update(&s.dot.sequence.to_le_bytes());
        }
        let state_digest = hasher.finalize().as_bytes().to_vec();

        crate::types::proto::MeshCrdtSyncMessage {
            header,
            claims: sorted_siblings.into_iter().map(|s| s.to_proto()).collect(),
            causal_context: Some(self.causal_context.to_proto()),
            conflict_mass: self.conflict_mass,
            state_digest,
        }
    }

    /// Reconstructs an EpistemicMultiValueRegister from a MeshCrdtSyncMessage protobuf frame
    pub fn from_proto(msg: &crate::types::proto::MeshCrdtSyncMessage) -> Self {
        let mut siblings = Vec::new();
        for c in &msg.claims {
            siblings.push(StateClaim::from_proto(c));
        }
        let causal_context = msg
            .causal_context
            .as_ref()
            .map(DottedVersionVector::from_proto)
            .unwrap_or_default();

        let mut reg = Self {
            siblings,
            causal_context,
            conflict_mass: msg.conflict_mass,
            status: EpistemicStatus::Resolved,
        };
        reg.recompute_conflict_mass();
        reg
    }
}

impl CausalDot {
    pub fn to_proto(&self) -> crate::types::proto::CausalDotProto {
        crate::types::proto::CausalDotProto {
            replica_id: self.replica_id.clone(),
            sequence: self.sequence,
        }
    }

    pub fn from_proto(proto: &crate::types::proto::CausalDotProto) -> Self {
        Self {
            replica_id: proto.replica_id.clone(),
            sequence: proto.sequence,
        }
    }
}

impl DottedVersionVector {
    pub fn to_proto(&self) -> crate::types::proto::DottedVersionVectorProto {
        let mut detached_dots: Vec<crate::types::proto::CausalDotProto> =
            self.detached_dots.iter().map(|d| d.to_proto()).collect();
        // Sort for deterministic serialization
        detached_dots.sort_by(|a, b| {
            a.replica_id
                .cmp(&b.replica_id)
                .then(a.sequence.cmp(&b.sequence))
        });

        crate::types::proto::DottedVersionVectorProto {
            vector_clock: self.vector_clock.clone(),
            detached_dots,
        }
    }

    pub fn from_proto(proto: &crate::types::proto::DottedVersionVectorProto) -> Self {
        let mut detached_dots = HashSet::new();
        for d in &proto.detached_dots {
            detached_dots.insert(CausalDot::from_proto(d));
        }
        Self {
            vector_clock: proto.vector_clock.clone(),
            detached_dots,
        }
    }
}

impl StateClaim {
    pub fn to_proto(&self) -> crate::types::proto::StateClaimProto {
        crate::types::proto::StateClaimProto {
            target_entity: self.target_entity.clone(),
            assertion: self.assertion.clone(),
            confidence: self.confidence,
            timestamp_ns: self.timestamp_ns,
            dot: Some(self.dot.to_proto()),
        }
    }

    pub fn from_proto(proto: &crate::types::proto::StateClaimProto) -> Self {
        let dot = proto
            .dot
            .as_ref()
            .map(CausalDot::from_proto)
            .unwrap_or_else(|| CausalDot::new("", 0));
        Self {
            target_entity: proto.target_entity.clone(),
            assertion: proto.assertion.clone(),
            confidence: proto.confidence,
            timestamp_ns: proto.timestamp_ns,
            dot,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use prost::Message;

    #[test]
    fn test_crdt_proto_roundtrip() {
        let mut reg = EpistemicMultiValueRegister::new();
        reg.update(
            "proc:v1:target-01",
            "SUSPICIOUS",
            0.85,
            1_000_000,
            "node-a",
            1,
        );
        reg.update(
            "proc:v1:target-01",
            "MALICIOUS",
            0.95,
            2_000_000,
            "node-b",
            1,
        );

        assert_eq!(reg.siblings.len(), 2);
        assert!(reg.conflict_mass > 0.0);

        let proto_msg = reg.to_proto(None);
        let mut encoded = Vec::new();
        proto_msg
            .encode(&mut encoded)
            .expect("Failed to encode MeshCrdtSyncMessage");

        let decoded_msg = crate::types::proto::MeshCrdtSyncMessage::decode(&encoded[..])
            .expect("Failed to decode MeshCrdtSyncMessage");
        let decoded_reg = EpistemicMultiValueRegister::from_proto(&decoded_msg);

        assert_eq!(decoded_reg.siblings.len(), reg.siblings.len());
        assert_eq!(
            decoded_reg.causal_context.vector_clock,
            reg.causal_context.vector_clock
        );
        assert!((decoded_reg.conflict_mass - reg.conflict_mass).abs() < 1e-6);
        assert_eq!(decoded_reg.status, reg.status);
    }

    #[test]
    fn test_crdt_partition_reconciliation_commutativity() {
        // Node Alpha creates an alert during partition
        let mut reg_alpha = EpistemicMultiValueRegister::new();
        reg_alpha.update(
            "proc:target-alpha",
            "MALICIOUS",
            0.99,
            1000,
            "node-alpha",
            1,
        );

        // Node Beta observes the same entity concurrently as benign
        let mut reg_beta = EpistemicMultiValueRegister::new();
        reg_beta.update("proc:target-alpha", "BENIGN", 0.80, 1050, "node-beta", 1);

        // Alpha and Beta exchange wire frames
        let alpha_msg = reg_alpha.to_proto(None);
        let beta_msg = reg_beta.to_proto(None);

        let received_by_beta = EpistemicMultiValueRegister::from_proto(&alpha_msg);
        let received_by_alpha = EpistemicMultiValueRegister::from_proto(&beta_msg);

        // Join states on both nodes
        let beta_converged = reg_beta.join(&received_by_beta);
        let alpha_converged = reg_alpha.join(&received_by_alpha);

        // Commutativity assertion: both nodes reach identical conflict states
        assert_eq!(alpha_converged.siblings.len(), 2);
        assert_eq!(beta_converged.siblings.len(), 2);
        assert_eq!(alpha_converged.status, EpistemicStatus::Contested);
        assert_eq!(beta_converged.status, EpistemicStatus::Contested);
        assert!((alpha_converged.conflict_mass - beta_converged.conflict_mass).abs() < 1e-6);
        assert!(alpha_converged.is_shield_triggered());
        assert!(beta_converged.is_shield_triggered());
    }

    #[test]
    fn test_crdt_sibling_overflow_commutativity() {
        // Node Alpha creates 6 concurrent siblings
        let mut reg_alpha = EpistemicMultiValueRegister::new();
        for i in 1..=6 {
            reg_alpha.update(
                "proc:target-overflow",
                format!("CLAIM_A_{}", i),
                0.80 + (i as f64) * 0.01,
                1000 + i * 10,
                format!("node-a-{}", i),
                1,
            );
        }

        // Node Beta creates 6 concurrent siblings
        let mut reg_beta = EpistemicMultiValueRegister::new();
        for i in 1..=6 {
            reg_beta.update(
                "proc:target-overflow",
                format!("CLAIM_B_{}", i),
                0.80 + (i as f64) * 0.01,
                1000 + i * 10 + 5,
                format!("node-b-{}", i),
                1,
            );
        }

        // Total concurrent claims = 12 > K_MAX_SIBLINGS (8)
        let alpha_join_beta = reg_alpha.join(&reg_beta);
        let beta_join_alpha = reg_beta.join(&reg_alpha);

        assert_eq!(alpha_join_beta.siblings.len(), K_MAX_SIBLINGS);
        assert_eq!(beta_join_alpha.siblings.len(), K_MAX_SIBLINGS);
        assert_eq!(alpha_join_beta.siblings, beta_join_alpha.siblings);
        assert_eq!(alpha_join_beta.conflict_mass, beta_join_alpha.conflict_mass);
        assert_eq!(alpha_join_beta.status, EpistemicStatus::DegradedUnresolved);
        assert_eq!(beta_join_alpha.status, EpistemicStatus::DegradedUnresolved);

        // Wire representation digests must also match byte-for-byte
        let proto_ab = alpha_join_beta.to_proto(None);
        let proto_ba = beta_join_alpha.to_proto(None);
        assert_eq!(proto_ab.state_digest, proto_ba.state_digest);
    }

    #[test]
    fn test_crdt_proto_state_digest_deterministic() {
        let mut reg_1 = EpistemicMultiValueRegister::new();
        reg_1.update("target-x", "CLAIM_1", 0.9, 100, "node-1", 1);
        reg_1.update("target-x", "CLAIM_2", 0.8, 200, "node-2", 1);

        let mut reg_2 = EpistemicMultiValueRegister::new();
        reg_2.update("target-x", "CLAIM_2", 0.8, 200, "node-2", 1);
        reg_2.update("target-x", "CLAIM_1", 0.9, 100, "node-1", 1);

        assert_eq!(
            reg_1.to_proto(None).state_digest,
            reg_2.to_proto(None).state_digest
        );
    }

    #[test]
    fn test_detached_dots_capacity_bound() {
        let mut dvv = DottedVersionVector::new();
        // Insert 2000 non-contiguous sequence dots
        for seq in (10..=4000).step_by(2) {
            dvv.add_dot(CausalDot::new("node-x", seq));
        }

        assert_eq!(dvv.detached_dots.len(), MAX_DETACHED_DOTS);
    }
}
