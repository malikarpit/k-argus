// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
// Copyright (c) 2026 Arpit. All rights reserved.

//! # dedup.rs
//! In-Memory Execution Deduplication Cache and Idempotency Enforcement.
//! Conforms to Problem 5 §6, ADR-0004, and Invariants P5.6-04, P5.6-06, P5.7-06.

use std::collections::HashMap;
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

pub struct DeduplicationStore {
    cache: RwLock<HashMap<[u8; 32], (IdempotencyClass, ExecutionReceipt)>>,
    max_entries: usize,
}

impl DeduplicationStore {
    pub fn new(max_entries: usize) -> Self {
        Self {
            cache: RwLock::new(HashMap::new()),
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
        let cache = self.cache.read().unwrap();
        if let Some((_, receipt)) = cache.get(key) {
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

    /// Records completed execution receipt in deduplication cache.
    pub fn record(
        &self,
        key: [u8; 32],
        idempotency: IdempotencyClass,
        receipt: ExecutionReceipt,
    ) {
        let mut cache = self.cache.write().unwrap();
        if cache.len() >= self.max_entries {
            // Evict arbitrary entry when capacity is reached (bounded memory)
            if let Some(first_key) = cache.keys().next().cloned() {
                cache.remove(&first_key);
            }
        }
        cache.insert(key, (idempotency, receipt));
    }

    /// Clears cache (primarily for unit testing).
    pub fn clear(&self) {
        let mut cache = self.cache.write().unwrap();
        cache.clear();
    }
}
