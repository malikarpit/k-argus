// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
// Copyright (c) 2026 Arpit. All rights reserved.

//! # crdt.rs
//! Phase ENG-08: Epistemic Multi-Value Register (delta-EMVR) and Causal State Convergence.
//! Conforms to ADR-0019, ADR-0021, Problem 6 §7.4, and Invariants P6.1-06, P6.6-01.

use std::collections::{HashMap, HashSet};

pub const K_MAX_SIBLINGS: usize = 8;
pub const SHIELD_CONFLICT_THRESHOLD: f64 = 0.50;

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
            self.vector_clock.insert(dot.replica_id.clone(), dot.sequence);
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
        } else if dot.sequence > current_seq + 1 {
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
            if !result.contains(dot) {
                result.detached_dots.insert(dot.clone());
            }
        }
        for dot in &other.detached_dots {
            if !result.contains(dot) {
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
        self.siblings.retain(|c| !(c.dot.replica_id == rep_id && c.dot.sequence < sequence));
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
        self.conflict_mass > SHIELD_CONFLICT_THRESHOLD || self.status == EpistemicStatus::DegradedUnresolved
    }

    fn recompute_conflict_mass(&mut self) {
        if self.siblings.is_empty() {
            self.conflict_mass = 0.0;
            self.status = EpistemicStatus::Resolved;
            return;
        }

        // Sibling explosion defense (ADR-0019, Problem 6 §7.4.4 Case C)
        if self.siblings.len() > K_MAX_SIBLINGS {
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
}
