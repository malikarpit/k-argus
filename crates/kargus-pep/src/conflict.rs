// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
// Copyright (c) 2026 Arpit. All rights reserved.

//! # conflict.rs
//! Target Conflict Domain Reservation & Monotonic Fencing Precedence.
//! Conforms to Problem 5 §7, and Invariants P5.7-09, P5.6-10, P5.6-11.

use std::collections::{HashMap, HashSet};
use std::sync::RwLock;

pub const ERR_FENCE_SUPERSEDED: &str =
    "REJECTED_FENCE_SUPERSEDED: fencing token older than or equal to active reservation";
pub const ERR_CONFLICT_CONCURRENT: &str =
    "REJECTED_CONFLICT_CONCURRENT: conflict domain currently held by active in-flight mutation";

struct TableState {
    active_locks: HashSet<String>,
    fencing_watermarks: HashMap<String, u64>,
}

/// Thread-safe in-memory table managing conflict domain reservations and monotonic fencing tokens.
pub struct ConflictDomainLockTable {
    state: RwLock<TableState>,
}

impl ConflictDomainLockTable {
    pub fn new() -> Self {
        Self {
            state: RwLock::new(TableState {
                active_locks: HashSet::new(),
                fencing_watermarks: HashMap::new(),
            }),
        }
    }

    /// Attempts to acquire reservation for conflict domain with monotonic fencing token.
    /// Strictly rejects superseded or stale tokens (P5.6-11, TEST-NEG-07) and concurrent in-flight conflicts (P5.7-09).
    pub fn try_acquire(&self, domain: &str, fencing_token: u64) -> Result<(), &'static str> {
        let mut state = self.state.write().unwrap();

        // 1. Invariant P5.6-11: Monotonic Fencing Precedence
        // Tokens older than or equal to the watermark are permanently superseded
        if let Some(&watermark) = state.fencing_watermarks.get(domain) {
            if fencing_token <= watermark {
                return Err(ERR_FENCE_SUPERSEDED);
            }
        }

        // 2. Invariant P5.7-09: Conflict Domain Mutual Exclusion
        // Concurrent in-flight operations on the same domain must serialize
        if state.active_locks.contains(domain) {
            return Err(ERR_CONFLICT_CONCURRENT);
        }

        state.active_locks.insert(domain.to_string());
        state
            .fencing_watermarks
            .insert(domain.to_string(), fencing_token);
        Ok(())
    }

    /// Releases active reservation for conflict domain while permanently preserving the monotonic watermark.
    pub fn release(&self, domain: &str) {
        let mut state = self.state.write().unwrap();
        state.active_locks.remove(domain);
    }

    /// Reserve a domain whose signed order is checked in the durable replay store.
    pub(crate) fn reserve_durable_domain(&self, domain: &str) -> Result<(), &'static str> {
        if self
            .state
            .write()
            .unwrap()
            .active_locks
            .insert(domain.to_string())
        {
            Ok(())
        } else {
            Err(ERR_CONFLICT_CONCURRENT)
        }
    }

    /// Checks if domain is currently locked by an active in-flight mutation.
    pub fn is_locked(&self, domain: &str) -> bool {
        let state = self.state.read().unwrap();
        state.active_locks.contains(domain)
    }

    /// Returns current fencing watermark for domain if present.
    pub fn current_token(&self, domain: &str) -> Option<u64> {
        let state = self.state.read().unwrap();
        state.fencing_watermarks.get(domain).copied()
    }

    /// Clears all locks and watermarks (primarily for test resets).
    pub fn clear(&self) {
        let mut state = self.state.write().unwrap();
        state.active_locks.clear();
        state.fencing_watermarks.clear();
    }
}

impl Default for ConflictDomainLockTable {
    fn default() -> Self {
        Self::new()
    }
}
