// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
// Copyright (c) 2026 Arpit. All rights reserved.

//! # saga.rs
//! Forward Compensating Sagas with explicit reporting when SAFE_HOLD is unavailable.
//! Conforms to ADR-0024, Problem 5 §7, and Invariants P5.7-05, P5.7-10, P5.7-11, P5.7-16.

use crate::actuator::bpf::BpfLsmActuator;
use crate::actuator::cgroup::CgroupFreezerActuator;
use crate::actuator::xdp::{IpPrefix, XdpActuator};
use std::path::Path;
use std::time::Instant;

#[derive(Debug, PartialEq, Eq)]
pub enum SagaOutcome {
    CompensatedSuccessfully { latency_micros: u64 },
    CompensationFailed { reason: String },
}

pub struct RollbackSagaCoordinator;

impl RollbackSagaCoordinator {
    /// Attempts thaw only through the fail-closed cgroup boundary. A failure is
    /// reported accurately; this function cannot claim SAFE_HOLD without a backend.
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
                SagaOutcome::CompensationFailed {
                    reason: format!(
                        "P5.7-16: Thaw compensation failed ({}); SAFE_HOLD could not be engaged because no verified kernel backend is available.",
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
                SagaOutcome::CompensationFailed {
                    reason: format!(
                        "P5.7-16: BPF isolate compensation failed ({}); SAFE_HOLD could not be engaged because no verified kernel backend is available.",
                        e
                    ),
                }
            }
        }
    }

    /// Executes forward recovery saga for isolated network workload (XDP CIDR rules) (Batch 5.2, C10-B04).
    pub fn rollback_xdp_batch(prefixes: &[IpPrefix], xdp_actuator: &XdpActuator) -> SagaOutcome {
        let start = Instant::now();
        let mut errors = Vec::new();
        for prefix in prefixes {
            if let Err(e) = xdp_actuator.rollback_single_prefix(prefix) {
                errors.push(format!("{}/{}: {}", prefix.addr, prefix.prefixlen, e));
            }
        }
        if errors.is_empty() {
            let latency = start.elapsed().as_micros() as u64;
            SagaOutcome::CompensatedSuccessfully {
                latency_micros: latency,
            }
        } else {
            SagaOutcome::CompensationFailed {
                reason: format!(
                    "P5.7-16: XDP rollback compensation failed for prefixes [{}]; SAFE_HOLD could not be engaged.",
                    errors.join(", ")
                ),
            }
        }
    }
}
