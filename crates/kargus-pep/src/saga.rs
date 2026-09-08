// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
// Copyright (c) 2026 Arpit. All rights reserved.

//! # saga.rs
//! Forward Compensating Sagas, Rollback Orchestration, and Fail-Closed SAFE_HOLD Transitions.
//! Conforms to ADR-0024, Problem 5 §7, and Invariants P5.7-05, P5.7-10, P5.7-11, P5.7-16.

use std::path::Path;
use std::time::Instant;
use crate::actuator::bpf::BpfLsmActuator;
use crate::actuator::cgroup::CgroupFreezerActuator;

#[derive(Debug, PartialEq, Eq)]
pub enum SagaOutcome {
    CompensatedSuccessfully { latency_micros: u64 },
    CompensationFailedTransitionSafeHold { reason: String },
}

pub struct RollbackSagaCoordinator;

impl RollbackSagaCoordinator {
    /// Executes forward recovery saga for frozen workload (< 2 ms recovery, ADR-0024).
    /// If thawing fails, transitions workload unconditionally to SAFE_HOLD (E0) (P5.7-16).
    pub fn rollback_freeze(cgroup_path: &Path) -> SagaOutcome {
        let start = Instant::now();
        match CgroupFreezerActuator::thaw_hierarchy(cgroup_path) {
            Ok(_) => {
                let latency = start.elapsed().as_micros() as u64;
                SagaOutcome::CompensatedSuccessfully {
                    latency_micros: latency,
                }
            }
            Err(e) => {
                SagaOutcome::CompensationFailedTransitionSafeHold {
                    reason: format!(
                        "P5.7-16: Thaw compensation failed ({}). Workload transitioned to SAFE_HOLD (E0). Halting autonomous mutations.",
                        e
                    ),
                }
            }
        }
    }

    /// Executes forward recovery saga for isolated network workload.
    pub fn rollback_isolate(cgroup_id: u64, bpf_actuator: &BpfLsmActuator) -> SagaOutcome {
        let start = Instant::now();
        match bpf_actuator.remove_containment(cgroup_id) {
            Ok(_) => {
                let latency = start.elapsed().as_micros() as u64;
                SagaOutcome::CompensatedSuccessfully {
                    latency_micros: latency,
                }
            }
            Err(e) => {
                SagaOutcome::CompensationFailedTransitionSafeHold {
                    reason: format!(
                        "P5.7-16: BPF isolate compensation failed ({}). Workload transitioned to SAFE_HOLD (E0).",
                        e
                    ),
                }
            }
        }
    }
}
