// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
// Copyright (c) 2026 Arpit. All rights reserved.

//! # transaction.rs
//! Transactional Containment Outcomes, Write-Ahead Logging (WAL),
//! Authorized Fallback Discipline, and Feedback Receipts.
//!
//! Conforms to:
//! - Roadmap Milestone C10-B04:
//!   "Define PREPARED/ADMITTED/COMMITTED/VERIFIED/FAILED/PARTIAL/RECOVERED states,
//!    spend/journal ordering, bounded D-state waits, multi-action permission and feedback receipts.
//!    Targets: PEP pipeline/WAL/fallback, authority recovery token and audit contract;
//!    test error injection at every effect boundary.
//!    Do not: broaden to network isolation on any timeout, report an error before checking
//!    if an effect committed, or suppress independent-oracle disagreement.
//!    Done/oracle: duplicate delivery/crash/ENOSPC/BPF map error/freeze timeout produces one
//!    coherent history; recovery cannot touch unrelated resources and every fallback
//!    independently passes admission."
//! - ADR-0015, ADR-0017, ADR-0020, ADR-0024
//! - Invariants INV-AUTH-01..07, INV-ACT-10, P5.7-01..16, SEC-PRIV-02, SEC-TOCTOU-04

use std::fs::{File, OpenOptions};
use std::io::{self, BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use serde::{Deserialize, Serialize};

use kargus_common::{
    CapabilityToken, ConfirmationLevel, ContainmentActionType, ExecutionOutcome,
};
use crate::admission::AdmissionContext;

/// The 7 Transactional Lifecycle States (C10-B04 Contract).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[repr(u32)]
pub enum TransactionalExecutionState {
    /// 1. PREPARED: Capability token ingested, target process parsed, conflict domain locked.
    Prepared = 1,
    /// 2. ADMITTED: Target PEP admission gate validated Phi_admit to TRUE; WAL intent journaled.
    Admitted = 2,
    /// 3. COMMITTED: Actuator invoked kernel syscall / BPF map update; syscall returned 0.
    Committed = 3,
    /// 4. VERIFIED: Independent observation oracle physically confirmed containment (e.g. cgroup.events frozen 1).
    Verified = 4,
    /// 5. FAILED: Terminal failure before or during actuation (admission rejected, ENOSPC, BPF map error).
    Failed = 5,
    /// 6. PARTIAL: Effect committed in kernel, but observation timed out or diverged without confirming full objective.
    Partial = 6,
    /// 7. RECOVERED: Authorized rollback / undo saga completed cleanly and verified.
    Recovered = 7,
}

impl TransactionalExecutionState {
    pub fn is_terminal(&self) -> bool {
        matches!(self, Self::Verified | Self::Failed | Self::Partial | Self::Recovered)
    }

    pub fn is_successful(&self) -> bool {
        matches!(self, Self::Verified | Self::Recovered)
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Prepared => "PREPARED",
            Self::Admitted => "ADMITTED",
            Self::Committed => "COMMITTED",
            Self::Verified => "VERIFIED",
            Self::Failed => "FAILED",
            Self::Partial => "PARTIAL",
            Self::Recovered => "RECOVERED",
        }
    }

    /// Derives transactional state from pipeline execution outcome and confirmation level.
    pub fn from_outcome_and_level(
        outcome: ExecutionOutcome,
        level: ConfirmationLevel,
    ) -> Self {
        match (outcome, level) {
            (ExecutionOutcome::AdmittedAndEnforced, ConfirmationLevel::Observed) => Self::Verified,
            (ExecutionOutcome::AdmittedAndEnforced, ConfirmationLevel::Committed) => Self::Committed,
            (ExecutionOutcome::AdmittedAndEnforced, ConfirmationLevel::Accepted) => Self::Admitted,
            (ExecutionOutcome::RejectedLocalInvariantVeto, ConfirmationLevel::Committed) => Self::Partial,
            _ => Self::Failed,
        }
    }
}

/// Structured Feedback Receipt emitted for state reassessment (C10-B04, C11-B01).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransactionalFeedbackReceipt {
    pub receipt_id: String,
    pub saga_id: String,
    pub capability_id: String,
    pub proposal_id: String,
    pub target_resource: String,
    pub initial_state: TransactionalExecutionState,
    pub final_state: TransactionalExecutionState,
    pub outcome: ExecutionOutcome,
    pub confirmation_level: ConfirmationLevel,
    pub oracle_observation: String,
    pub fallback_attempted: bool,
    pub fallback_passed_admission: bool,
    pub prepared_at_ns: u64,
    pub admitted_at_ns: u64,
    pub committed_at_ns: u64,
    pub completed_at_ns: u64,
}

/// Fallback validation errors enforcing anti-broadening discipline.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum FallbackVetoError {
    #[error("fallback action is unspecified in capability token; broadening to network isolation refused")]
    UnauthorizedFallback,
    #[error("fallback action {0:?} rejected by target PEP admission policy")]
    AdmissionRejected(ContainmentActionType),
    #[error("unsupported fallback action type: {0}")]
    UnsupportedAction(i32),
}

/// Authorized Fallback Discipline (ADR-0024 & C10-B04):
/// Fallback is ONLY permitted if explicitly authorized in `token.fallback_action`
/// and independently passes Target PEP admission.
pub struct AuthorizedFallbackValidator;

impl AuthorizedFallbackValidator {
    /// Validates whether a fallback action is explicitly permitted and passes admission.
    pub fn validate_and_admit_fallback(
        token: &CapabilityToken,
        ctx: &AdmissionContext,
    ) -> Result<ContainmentActionType, FallbackVetoError> {
        if token.fallback_action == 0 {
            // Strictly forbid broadening to network isolation when fallback is unspecified
            return Err(FallbackVetoError::UnauthorizedFallback);
        }

        let fallback_action = kargus_common::parse_action_type(token.fallback_action)
            .map_err(|_| FallbackVetoError::UnsupportedAction(token.fallback_action))?;

        // Fallback action must be an approved containment or safe hold action
        match fallback_action {
            ContainmentActionType::ActionTypeNetworkIsolate => {
                // If the target is an essential service, network isolation is vetoed
                if ctx.is_essential_service {
                    return Err(FallbackVetoError::AdmissionRejected(fallback_action));
                }
                Ok(fallback_action)
            }
            ContainmentActionType::ActionTypeSafeHold => {
                Ok(fallback_action)
            }
            _ => Err(FallbackVetoError::AdmissionRejected(fallback_action)),
        }
    }
}

/// Pre-commit inspection discipline:
/// Do not report an error before checking if an effect actually committed in the kernel.
pub struct PreCommitInspector;

impl PreCommitInspector {
    /// Checks whether `cgroup.freeze` was actually written `1` before reporting failure.
    pub fn is_cgroup_freeze_committed(
        handle: &kargus_common::PinnedCgroupHandle,
    ) -> bool {
        match crate::actuator::recovery::CgroupRecoverySupervisor::read_freeze_file(handle) {
            Ok(content) => content.trim() == "1",
            Err(_) => false,
        }
    }
}

/// Log record stored in the durable transactional WAL.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransactionalLogRecord {
    pub tx_id: String,
    pub capability_id: String,
    pub state: TransactionalExecutionState,
    pub timestamp_ns: u64,
    pub details: Option<String>,
}

/// Crash-consistent Write-Ahead Logging (WAL) journal enforcing spend/journal ordering.
/// Admitted state is committed to disk before mutating kernel state.
pub struct TransactionalWalJournal {
    file_path: PathBuf,
    simulate_enospc: bool,
}

impl TransactionalWalJournal {
    pub fn open(path: &Path) -> io::Result<Self> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        // Ensure file exists
        OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)?;

        Ok(Self {
            file_path: path.to_path_buf(),
            simulate_enospc: false,
        })
    }

    /// Sets simulation of ENOSPC (disk full) error injection at effect boundary.
    pub fn set_simulate_enospc(&mut self, enable: bool) {
        self.simulate_enospc = enable;
    }

    /// Appends a transactional state transition to WAL with durable fsync.
    pub fn record_transition(
        &mut self,
        tx_id: &str,
        cap_id: &str,
        state: TransactionalExecutionState,
        timestamp_ns: u64,
        details: Option<&str>,
    ) -> io::Result<()> {
        if self.simulate_enospc {
            return Err(io::Error::new(
                io::ErrorKind::StorageFull,
                "Simulated ENOSPC: disk full during WAL append",
            ));
        }

        let record = TransactionalLogRecord {
            tx_id: tx_id.to_string(),
            capability_id: cap_id.to_string(),
            state,
            timestamp_ns,
            details: details.map(|s| s.to_string()),
        };

        let json_line = serde_json::to_string(&record)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;

        let mut file = OpenOptions::new()
            .append(true)
            .open(&self.file_path)?;

        writeln!(file, "{}", json_line)?;
        file.sync_all()?;
        Ok(())
    }

    /// Reads all records from WAL.
    pub fn read_all_records(&self) -> io::Result<Vec<TransactionalLogRecord>> {
        let file = File::open(&self.file_path)?;
        let reader = BufReader::new(file);
        let mut records = Vec::new();

        for line in reader.lines() {
            let line = line?;
            if line.trim().is_empty() {
                continue;
            }
            let record: TransactionalLogRecord = serde_json::from_str(&line)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
            records.push(record);
        }

        Ok(records)
    }

    /// Returns the complete state transition history for a given transaction ID.
    pub fn get_tx_history(&self, tx_id: &str) -> io::Result<Vec<TransactionalExecutionState>> {
        let all = self.read_all_records()?;
        Ok(all
            .into_iter()
            .filter(|r| r.tx_id == tx_id)
            .map(|r| r.state)
            .collect())
    }

    /// Checks if a transaction was admitted but never committed or verified (uncommitted crash).
    pub fn has_uncommitted_tx(&self, tx_id: &str) -> io::Result<bool> {
        let history = self.get_tx_history(tx_id)?;
        let has_admitted = history.contains(&TransactionalExecutionState::Admitted);
        let has_terminal = history.iter().any(|s| s.is_terminal());
        Ok(has_admitted && !has_terminal)
    }
}
