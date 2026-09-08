// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
// Copyright (c) 2026 Arpit. All rights reserved.

//! # conflict.rs
//! Target Conflict Domain Reservation & Monotonic Fencing Precedence.
//! Conforms to Problem 5 §7, and Invariants P5.7-09, P5.6-10, P5.6-11.

use std::collections::HashMap;
use std::sync::RwLock;

pub const ERR_FENCE_SUPERSEDED: &str =
    "REJECTED_FENCE_SUPERSEDED: fencing token older than or equal to active reservation";

/// Thread-safe in-memory table managing conflict domain reservations and monotonic fencing tokens.
pub struct ConflictDomainLockTable {
    locks: RwLock<HashMap<String, u64>>,
}

impl ConflictDomainLockTable {
    pub fn new() -> Self {
        Self {
            locks: RwLock::new(HashMap::new()),
        }
    }

    /// Attempts to acquire reservation for conflict domain with monotonic fencing token.
    /// Strictly rejects superseded or stale tokens (P5.6-11, TEST-NEG-07).
    pub fn try_acquire(&self, domain: &str, fencing_token: u64) -> Result<(), &'static str> {
        let mut locks = self.locks.write().unwrap();
        if let Some(&current_token) = locks.get(domain) {
            if fencing_token <= current_token {
                return Err(ERR_FENCE_SUPERSEDED);
            }
        }
        locks.insert(domain.to_string(), fencing_token);
        Ok(())
    }

    /// Releases active reservation for conflict domain.
    pub fn release(&self, domain: &str) {
        let mut locks = self.locks.write().unwrap();
        locks.remove(domain);
    }

    /// Checks if domain is currently locked.
    pub fn is_locked(&self, domain: &str) -> bool {
        let locks = self.locks.read().unwrap();
        locks.contains_key(domain)
    }

    /// Returns current fencing token for domain if present.
    pub fn current_token(&self, domain: &str) -> Option<u64> {
        let locks = self.locks.read().unwrap();
        locks.get(domain).copied()
    }

    /// Clears all domain locks.
    pub fn clear(&self) {
        let mut locks = self.locks.write().unwrap();
        locks.clear();
    }
}
