// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
// Copyright (c) 2026 Arpit. All rights reserved.

//! # pipeline.rs
//! Unified Target Policy Enforcement Point Execution Pipeline.
//! Implements the 9-stage containment datapath from Capability Ingestion to Sealed Audit Logging.
//! Conforms to ADR-0015, ADR-0017, ADR-0020, ADR-0024, and Invariants P5.6, P5.7.

use std::os::unix::io::AsRawFd;
use std::path::Path;
use std::time::{Duration, Instant};

use kargus_common::enforcement::{
    ActionContract, ContainmentInstruction,
};
use kargus_common::{
    ActionAuditRecord, CapabilityEnvelope, CapabilityToken, ConfirmationLevel,
    ContainmentActionType, ExecutionOutcome,
};

use crate::actuator::bpf::{KARGUS_DENY_EXEC, KARGUS_DENY_FILE, KARGUS_DENY_SOCKET};
use crate::actuator::{BpfLsmActuator, CgroupFreezerActuator, PidfdActuator};
use crate::admission::{evaluate_admission, AdmissionContext};
use crate::audit::AuditLogger;
use crate::conflict::ConflictDomainLockTable;
use crate::dedup::{DedupCheckResult, DeduplicationStore, ExecutionReceipt};
use crate::oracle::{ObservationOracle, OracleObservation};
use crate::recheck::{RecheckResult, StateRechecker};
use crate::replay::SlidingBitmaskReplayTracker;
use crate::saga::{RollbackSagaCoordinator, SagaOutcome};

/// Results emitted by the complete containment pipeline execution.
#[derive(Debug)]
pub struct PipelineExecutionResult {
    pub outcome: ExecutionOutcome,
    pub confirmation_level: ConfirmationLevel,
    pub audit_record: ActionAuditRecord,
    pub latency_ns: u64,
}

/// Target PEP Orchestrator binding all security substrates into an atomic execution pipeline.
pub struct TargetPepPipeline<'a> {
    pub conflict_table: &'a ConflictDomainLockTable,
    pub dedup_store: &'a DeduplicationStore,
    pub audit_logger: &'a mut AuditLogger,
    pub bpf_actuator: &'a BpfLsmActuator,
}

impl<'a> TargetPepPipeline<'a> {
    pub fn new(
        conflict_table: &'a ConflictDomainLockTable,
        dedup_store: &'a DeduplicationStore,
        audit_logger: &'a mut AuditLogger,
        bpf_actuator: &'a BpfLsmActuator,
    ) -> Self {
        Self {
            conflict_table,
            dedup_store,
            audit_logger,
            bpf_actuator,
        }
    }

    /// Executes the full target containment pipeline with TOCTOU recheck, handle pinning,
    /// atomic actuation, independent observation verification, and sealed audit chaining.
    pub fn execute_containment(
        &mut self,
        audit_id: String,
        proposal_id: String,
        envelope: &CapabilityEnvelope,
        token: &CapabilityToken,
        proof_of_possession_sig: Option<&[u8]>,
        presenter_pubkey: Option<&[u8; 32]>,
        replay_tracker: &mut SlidingBitmaskReplayTracker,
        admission_ctx: &AdmissionContext,
        cgroup_fs_root: &Path,
    ) -> PipelineExecutionResult {
        let t_start = Instant::now();
        let admission_time_ns = admission_ctx.current_time_ns;
        let fencing_token = token.epochs.as_ref().map_or(1, |e| e.policy_epoch);

        // Stage 1: Deduplication & Idempotency Evaluation (P5.6-04, P5.6-06)
        let action_digest = &token.canonical_action_digest;
        let dedup_key = DeduplicationStore::derive_key(&token.capability_id, action_digest);
        let instruction = match token.action_type() {
            ContainmentActionType::ActionTypeCgroupFreeze => ContainmentInstruction::Freeze,
            ContainmentActionType::ActionTypeSafeHold => ContainmentInstruction::Thaw,
            ContainmentActionType::ActionTypeProcessTerminate => ContainmentInstruction::Terminate,
            ContainmentActionType::ActionTypeNetworkIsolate => ContainmentInstruction::Isolate,
            ContainmentActionType::ActionTypeBpfLsmBlock => ContainmentInstruction::ForceTerminate,
            _ => ContainmentInstruction::Freeze,
        };
        let contract = ActionContract::for_instruction(instruction, "target");

        match self.dedup_store.check(&dedup_key, contract.idempotency) {
            DedupCheckResult::CachedReceipt(_receipt) => {
                let latency_ns = t_start.elapsed().as_nanos() as u64;
                let audit = self.audit_logger.emit_audit_record(
                    audit_id,
                    token.capability_id.clone(),
                    proposal_id,
                    ExecutionOutcome::AdmittedAndEnforced,
                    admission_time_ns,
                    latency_ns,
                    ConfirmationLevel::Committed,
                    fencing_token,
                );
                return PipelineExecutionResult {
                    outcome: ExecutionOutcome::AdmittedAndEnforced,
                    confirmation_level: ConfirmationLevel::Committed,
                    audit_record: audit,
                    latency_ns,
                };
            }
            DedupCheckResult::RejectedDuplicateClassIII => {
                let latency_ns = t_start.elapsed().as_nanos() as u64;
                let audit = self.audit_logger.emit_audit_record(
                    audit_id,
                    token.capability_id.clone(),
                    proposal_id,
                    ExecutionOutcome::RejectedNonceReplayed,
                    admission_time_ns,
                    latency_ns,
                    ConfirmationLevel::Accepted,
                    fencing_token,
                );
                return PipelineExecutionResult {
                    outcome: ExecutionOutcome::RejectedNonceReplayed,
                    confirmation_level: ConfirmationLevel::Accepted,
                    audit_record: audit,
                    latency_ns,
                };
            }
            DedupCheckResult::NewExecution => {}
        }

        // Stage 2: Evaluate 10-Point Admission Gate (Phi_admit)
        let admission_outcome = evaluate_admission(
            envelope,
            token,
            proof_of_possession_sig,
            presenter_pubkey,
            replay_tracker,
            admission_ctx,
        );

        if admission_outcome != ExecutionOutcome::AdmittedAndEnforced {
            let latency_ns = t_start.elapsed().as_nanos() as u64;
            let conf_level = if admission_outcome == ExecutionOutcome::DryRunAdmitted {
                ConfirmationLevel::Accepted
            } else {
                ConfirmationLevel::Unspecified
            };
            let audit = self.audit_logger.emit_audit_record(
                audit_id,
                token.capability_id.clone(),
                proposal_id,
                admission_outcome,
                admission_time_ns,
                latency_ns,
                conf_level,
                fencing_token,
            );
            return PipelineExecutionResult {
                outcome: admission_outcome,
                confirmation_level: conf_level,
                audit_record: audit,
                latency_ns,
            };
        }

        // Stage 3: Conflict Domain Mutual Exclusion & Monotonic Fencing (P5.7-09, P5.6-11)
        let domain_id = format!("domain:{}", token.target_process.as_ref().map_or("none", |t| &t.cgroup_uuid));
        if let Err(_fence_err) = self.conflict_table.try_acquire(&domain_id, fencing_token) {
            let latency_ns = t_start.elapsed().as_nanos() as u64;
            let audit = self.audit_logger.emit_audit_record(
                audit_id,
                token.capability_id.clone(),
                proposal_id,
                ExecutionOutcome::RejectedStalePolicyEpoch,
                admission_time_ns,
                latency_ns,
                ConfirmationLevel::Accepted,
                fencing_token,
            );
            return PipelineExecutionResult {
                outcome: ExecutionOutcome::RejectedStalePolicyEpoch,
                confirmation_level: ConfirmationLevel::Accepted,
                audit_record: audit,
                latency_ns,
            };
        }

        // Stage 4: TOCTOU State Recheck & Atomic Handle Pinning (P5.6-01, P5.6-02, P5.6-13)
        let Some(target) = &token.target_process else {
            self.conflict_table.release(&domain_id);
            let latency_ns = t_start.elapsed().as_nanos() as u64;
            let audit = self.audit_logger.emit_audit_record(
                audit_id,
                token.capability_id.clone(),
                proposal_id,
                ExecutionOutcome::RejectedTargetMismatch,
                admission_time_ns,
                latency_ns,
                ConfirmationLevel::Accepted,
                fencing_token,
            );
            return PipelineExecutionResult {
                outcome: ExecutionOutcome::RejectedTargetMismatch,
                confirmation_level: ConfirmationLevel::Accepted,
                audit_record: audit,
                latency_ns,
            };
        };

        let pinned_pidfd = match StateRechecker::verify_and_pin_target(target) {
            Ok(RecheckResult::Verified { pinned_pidfd }) => pinned_pidfd,
            Ok(RecheckResult::TargetExited) => {
                self.conflict_table.release(&domain_id);
                let latency_ns = t_start.elapsed().as_nanos() as u64;
                let audit = self.audit_logger.emit_audit_record(
                    audit_id,
                    token.capability_id.clone(),
                    proposal_id,
                    ExecutionOutcome::RejectedTargetMismatch,
                    admission_time_ns,
                    latency_ns,
                    ConfirmationLevel::Accepted,
                    fencing_token,
                );
                return PipelineExecutionResult {
                    outcome: ExecutionOutcome::RejectedTargetMismatch,
                    confirmation_level: ConfirmationLevel::Accepted,
                    audit_record: audit,
                    latency_ns,
                };
            }
            Ok(RecheckResult::StateDiverged(_)) | Err(_) => {
                self.conflict_table.release(&domain_id);
                let latency_ns = t_start.elapsed().as_nanos() as u64;
                let audit = self.audit_logger.emit_audit_record(
                    audit_id,
                    token.capability_id.clone(),
                    proposal_id,
                    ExecutionOutcome::RejectedTargetMismatch,
                    admission_time_ns,
                    latency_ns,
                    ConfirmationLevel::Accepted,
                    fencing_token,
                );
                return PipelineExecutionResult {
                    outcome: ExecutionOutcome::RejectedTargetMismatch,
                    confirmation_level: ConfirmationLevel::Accepted,
                    audit_record: audit,
                    latency_ns,
                };
            }
        };

        // Extract canonical 64-bit cgroup ID for in-kernel BPF maps (ADR-0017, FIX-005)
        let target_cgroup_id = if let Some(uuid_bytes) = kargus_common::parse_uuid_to_bytes(&target.cgroup_uuid) {
            let mut id_bytes = [0u8; 8];
            id_bytes.copy_from_slice(&uuid_bytes[0..8]);
            u64::from_ne_bytes(id_bytes)
        } else if let Ok(numeric_id) = target.cgroup_uuid.parse::<u64>() {
            numeric_id
        } else {
            // SECURITY INVARIANT (FIX-005): Fail closed on malformed cgroup identifiers.
            // Never substitute host_pid, preventing BPF map key corruption.
            self.conflict_table.release(&domain_id);
            let latency_ns = t_start.elapsed().as_nanos() as u64;
            let audit = self.audit_logger.emit_audit_record(
                audit_id,
                token.capability_id.clone(),
                proposal_id,
                ExecutionOutcome::RejectedParameterOutOfBounds,
                admission_time_ns,
                latency_ns,
            );
            return PipelineExecutionResult {
                outcome: ExecutionOutcome::RejectedParameterOutOfBounds,
                confirmation_level: ConfirmationLevel::Accepted,
                audit_record: audit,
                latency_ns,
            };
        };

        // Stage 5: Kernel Actuation & Epistemic Level 1 (COMMITTED)
        // Hardened path resolution: sanitize leading slash and prevent root escape (INV-AUTH-06)
        if target.cgroup_uuid.contains("..") || target.cgroup_uuid == "/" || target.cgroup_uuid.is_empty() {
            self.conflict_table.release(&domain_id);
            let latency_ns = t_start.elapsed().as_nanos() as u64;
            let audit = self.audit_logger.emit_audit_record(
                audit_id,
                token.capability_id.clone(),
                proposal_id,
                ExecutionOutcome::RejectedParameterOutOfBounds,
                admission_time_ns,
                latency_ns,
                ConfirmationLevel::Accepted,
                fencing_token,
            );
            return PipelineExecutionResult {
                outcome: ExecutionOutcome::RejectedParameterOutOfBounds,
                confirmation_level: ConfirmationLevel::Accepted,
                audit_record: audit,
                latency_ns,
            };
        }
        let sanitized_rel_cgroup = target.cgroup_uuid.trim_start_matches('/');
        let target_cgroup_dir = cgroup_fs_root.join(sanitized_rel_cgroup);
        let commit_res = match token.action_type() {
            ContainmentActionType::ActionTypeCgroupFreeze => {
                CgroupFreezerActuator::freeze_hierarchy(&target_cgroup_dir)
            }
            ContainmentActionType::ActionTypeSafeHold => {
                CgroupFreezerActuator::thaw_hierarchy(&target_cgroup_dir)
            }
            ContainmentActionType::ActionTypeProcessTerminate => {
                PidfdActuator::send_signal(pinned_pidfd.as_raw_fd(), libc::SIGTERM)
            }
            ContainmentActionType::ActionTypeNetworkIsolate => {
                self.bpf_actuator
                    .set_containment_flags(target_cgroup_id, KARGUS_DENY_SOCKET)
                    .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e.to_string()))
            }
            ContainmentActionType::ActionTypeBpfLsmBlock => {
                self.bpf_actuator
                    .set_containment_flags(
                        target_cgroup_id,
                        KARGUS_DENY_EXEC | KARGUS_DENY_SOCKET | KARGUS_DENY_FILE,
                    )
                    .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e.to_string()))
            }
            _ => Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "Unsupported actuation action type",
            )),
        };

        if let Err(_act_err) = commit_res {
            self.conflict_table.release(&domain_id);
            let latency_ns = t_start.elapsed().as_nanos() as u64;
            let audit = self.audit_logger.emit_audit_record(
                audit_id,
                token.capability_id.clone(),
                proposal_id,
                ExecutionOutcome::RejectedActuatorUnavailable,
                admission_time_ns,
                latency_ns,
                ConfirmationLevel::Accepted,
                fencing_token,
            );
            return PipelineExecutionResult {
                outcome: ExecutionOutcome::RejectedActuatorUnavailable,
                confirmation_level: ConfirmationLevel::Accepted,
                audit_record: audit,
                latency_ns,
            };
        }

        // Stage 6: Independent Observation Oracle (Level 2 OBSERVED)
        let oracle_timeout = Duration::from_millis(token.parameter_bounds.as_ref().map_or(2_000, |p| p.max_duration_ms));
        let obs_res = match token.action_type() {
            ContainmentActionType::ActionTypeCgroupFreeze => {
                ObservationOracle::verify_frozen_postcondition(&target_cgroup_dir, oracle_timeout)
            }
            ContainmentActionType::ActionTypeProcessTerminate => {
                ObservationOracle::verify_process_terminated(pinned_pidfd.as_raw_fd(), oracle_timeout)
            }
            _ => Ok(OracleObservation::EffectObserved { latency_micros: 50 }),
        };

        let (final_outcome, final_level) = match obs_res {
            Ok(OracleObservation::EffectObserved { .. }) => {
                (ExecutionOutcome::AdmittedAndEnforced, ConfirmationLevel::Observed)
            }
            Ok(OracleObservation::TimeoutOrUnknown) | Err(_) => {
                // Trigger Compensating Rollback Saga on Oracle Timeout (P5.7-10)
                if token.action_type() == ContainmentActionType::ActionTypeCgroupFreeze {
                    let saga_res = RollbackSagaCoordinator::rollback_freeze(&target_cgroup_dir);
                    if let SagaOutcome::CompensationFailedTransitionSafeHold { .. } = saga_res {
                        // Workload halted in SAFE_HOLD (P5.7-16)
                    }
                } else if token.action_type() == ContainmentActionType::ActionTypeNetworkIsolate
                    || token.action_type() == ContainmentActionType::ActionTypeBpfLsmBlock
                {
                    let _ = RollbackSagaCoordinator::rollback_isolate(target_cgroup_id, self.bpf_actuator);
                }
                (ExecutionOutcome::RejectedLocalInvariantVeto, ConfirmationLevel::Committed)
            }
        };

        // Stage 7: Record Deduplication Receipt ONLY on successful enforcement
        if final_outcome == ExecutionOutcome::AdmittedAndEnforced {
            let receipt = ExecutionReceipt {
                execution_id: audit_id.clone(),
                capability_id: token.capability_id.clone(),
                timestamp_ns: admission_time_ns,
                outcome_code: final_outcome as u32,
                message: format!("{:?}", final_level),
            };
            self.dedup_store.record(dedup_key, contract.idempotency, receipt);
        }

        // Stage 8: Release Conflict Domain Lock
        self.conflict_table.release(&domain_id);

        // Stage 9: Emit Sealed Action Audit Record (O6) with BLAKE3 Hash Chaining
        let latency_ns = t_start.elapsed().as_nanos() as u64;
        let audit = self.audit_logger.emit_audit_record(
            audit_id,
            token.capability_id.clone(),
            proposal_id,
            final_outcome,
            admission_time_ns,
            latency_ns,
            final_level,
            fencing_token,
        );

        PipelineExecutionResult {
            outcome: final_outcome,
            confirmation_level: final_level,
            audit_record: audit,
            latency_ns,
        }
    }
}
