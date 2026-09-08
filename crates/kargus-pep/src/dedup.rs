// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
// Copyright (c) 2026 Arpit. All rights reserved.

//! # dedup.rs
//! In-Memory Execution Deduplication Cache and Idempotency Enforcement.
//! Conforms to Problem 5 §6, ADR-0004, and Invariants P5.6-04, P5.6-06, P5.7-06.

use std::collections::{HashMap, VecDeque};
use std::sync::RwLock;
use kargus_common::enforcement::IdempotencyClass;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionReceipt {
    pub execution_id: String,
    pub capability_id: String,
    pub timestamp_ns: u64,
    pub outcome_code: u32,
    pub message: String,
}

#[derive(Debug, PartialEq, Eq)]
pub enum DedupCheckResult {
    /// Action has not been executed previously. Permitted to proceed.
    NewExecution,
    /// Action was previously executed under Class I or Class II idempotency.
    CachedReceipt(ExecutionReceipt),
    /// Duplicate execution of Class III non-idempotent action rejected (P5.6-06).
    RejectedDuplicateClassIII,
}

struct StoreState {
    cache: HashMap<[u8; 32], (IdempotencyClass, ExecutionReceipt)>,
    order: VecDeque<[u8; 32]>,
}

pub struct DeduplicationStore {
    state: RwLock<StoreState>,
    max_entries: usize,
}

impl DeduplicationStore {
    pub fn new(max_entries: usize) -> Self {
        Self {
            state: RwLock::new(StoreState {
                cache: HashMap::new(),
                order: VecDeque::new(),
            }),
            max_entries: max_entries.max(1024),
        }
    }

    /// Derives canonical 32-byte BLAKE3 key from capability_id and action_digest.
    pub fn derive_key(capability_id: &str, action_digest: &[u8]) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"kargus-pep-dedup-v1:");
        hasher.update(capability_id.as_bytes());
        hasher.update(action_digest);
        *hasher.finalize().as_bytes()
    }

    /// Evaluates deduplication cache before physical execution.
    pub fn check(&self, key: &[u8; 32], idempotency: IdempotencyClass) -> DedupCheckResult {
        let state = self.state.read().unwrap();
        if let Some((_, receipt)) = state.cache.get(key) {
            match idempotency {
                IdempotencyClass::ClassI | IdempotencyClass::ClassII => {
                    DedupCheckResult::CachedReceipt(receipt.clone())
                }
                IdempotencyClass::ClassIII => {
                    DedupCheckResult::RejectedDuplicateClassIII
                }
            }
        } else {
            DedupCheckResult::NewExecution
        }
    }

    /// Records completed execution receipt in deduplication cache with deterministic FIFO eviction.
    pub fn record(
        &self,
        key: [u8; 32],
        idempotency: IdempotencyClass,
        receipt: ExecutionReceipt,
    ) {
        let mut state = self.state.write().unwrap();
        if state.cache.contains_key(&key) {
            state.cache.insert(key, (idempotency, receipt));
            return;
        }

        while state.cache.len() >= self.max_entries {
            if let Some(oldest_key) = state.order.pop_front() {
                state.cache.remove(&oldest_key);
            } else {
                break;
            }
        }

        state.order.push_back(key);
        state.cache.insert(key, (idempotency, receipt));
    }

    /// Clears cache (primarily for unit testing).
    pub fn clear(&self) {
        let mut state = self.state.write().unwrap();
        state.cache.clear();
        state.order.clear();
    }
}
