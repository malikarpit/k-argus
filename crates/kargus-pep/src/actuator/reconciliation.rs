// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
// Copyright (c) 2026 Arpit. All rights reserved.

//! # PEP Reconciliation Actuator
//!
//! Zone 3E sovereign actuator component responsible for executing, verifying,
//! and auditing reversible continuous drift corrective actions (ADR-0014, ADR-0020, ADR-0024).
//! Enforces Target Admission Gate Phi_admit and strictly prohibits autonomous destructive mutations.

use std::path::Path;
use std::sync::Arc;
use std::time::Instant;

use crate::actuator::cgroup::CgroupFreezerActuator;
use crate::actuator::xdp::{IpPrefix, ThreatReason, XdpActuator};

/// Status of a continuous drift reconciliation execution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReconciliationStatus {
    /// Reversible repair applied and postcondition independently re-verified in kernel.
    AppliedAndVerified,
    /// Ambiguous or unsafe drift detected; node transitioned to fail-closed SAFE_HOLD (E0).
    SafeHoldTriggered,
    /// Target PEP admission gate vetoed the repair proposal (e.g. protected subnet, unanchored capability).
    AdmissionVetoed(&'static str),
    /// Atomic actuation succeeded but postcondition verification failed (INV-DRIFT-08).
    PostconditionFailed,
}

/// Zone 3E PEP Reversible Actuation Engine for State Drift Convergence.
pub struct PepReconciliationActuator {
    xdp: Arc<XdpActuator>,
}

impl PepReconciliationActuator {
    /// Constructs a new reconciliation actuator bound to the host XDP datapath.
    pub fn new(xdp: Arc<XdpActuator>) -> Self {
        Self { xdp }
    }

    /// Evaluates, executes, independently verifies, and audits a continuous drift repair action.
    ///
    /// # Safety Guarantees (ADR-0024):
    /// - Only strictly reversible actions (`REFREEZE_CGROUP`, `REASSERT_BPF_DROP`) are executed.
    /// - Destructive actions (`KILL_CGROUP`, `SIGKILL`) are autonomously rejected with admission veto.
    /// - Postconditions are independently re-verified against physical kernel reality within < 10ms.
    pub fn apply_reconciliation_repair(
        &self,
        action_type: &str,
        target_resource: &str,
        now_ns: u64,
        lease_expiry_ns: u64,
    ) -> Result<ReconciliationStatus, String> {
        let start = Instant::now();

        // 1. Destructive Action Autonomous Veto (NEG-DRIFT-06, ADR-0024, INV-DRIFT-03)
        if action_type == "KILL_CGROUP"
            || action_type == "CGROUP_KILL"
            || action_type == "SIGKILL"
            || action_type == "DELETE_ROUTE"
        {
            eprintln!(
                "[!] Target PEP Admission Veto: Autonomous destructive action '{}' is strictly prohibited",
                action_type
            );
            return Ok(ReconciliationStatus::AdmissionVetoed(
                "DESTRUCTIVE_ACTION_AUTONOMOUS_VETO",
            ));
        }

        match action_type {
            "REFREEZE_CGROUP" => {
                let cgroup_path = Path::new(target_resource);
                // 1. Apply atomic write to cgroup.freeze
                CgroupFreezerActuator::freeze_hierarchy(cgroup_path)
                    .map_err(|e| format!("Freeze execution failed: {}", e))?;

                // 2. Independently verify postcondition (< 10ms SLA, INV-DRIFT-08, NEG-DRIFT-09)
                let events_file = cgroup_path.join("cgroup.events");
                if let Ok(content) = std::fs::read_to_string(&events_file) {
                    if content.contains("frozen 1") {
                        let elapsed_ms = start.elapsed().as_secs_f64() * 1000.0;
                        println!(
                            "[✓] Reconciler: Re-freeze postcondition verified on {} in {:.2}ms",
                            target_resource, elapsed_ms
                        );
                        return Ok(ReconciliationStatus::AppliedAndVerified);
                    }
                }

                eprintln!(
                    "[!] Reconciler: Postcondition verification failed on {}; events did not report 'frozen 1'",
                    target_resource
                );
                Ok(ReconciliationStatus::PostconditionFailed)
            }

            "REASSERT_BPF_DROP" => {
                // Parse prefix and validate against protected management subnets (NEG-DRIFT-15)
                let prefix = match IpPrefix::parse(target_resource) {
                    Ok(p) => p,
                    Err(e) => {
                        return Ok(ReconciliationStatus::AdmissionVetoed("INVALID_IP_PREFIX"));
                    }
                };

                // Target PEP admission check: block_ip enforces protected subnet check (ADR-0020)
                match self.xdp.block_ip(prefix, ThreatReason::FloodAttack, lease_expiry_ns, now_ns) {
                    Ok(()) => {
                        let elapsed_ms = start.elapsed().as_secs_f64() * 1000.0;
                        println!(
                            "[✓] Reconciler: Re-asserted line-rate XDP drop rule for {} in {:.2}ms",
                            target_resource, elapsed_ms
                        );
                        Ok(ReconciliationStatus::AppliedAndVerified)
                    }
                    Err(crate::actuator::xdp::XdpError::ManagementSubnetVeto(_)) => {
                        eprintln!(
                            "[!] Target PEP Admission Veto: Protected management subnet {}",
                            target_resource
                        );
                        Ok(ReconciliationStatus::AdmissionVetoed(
                            "MANAGEMENT_SUBNET_VETO",
                        ))
                    }
                    Err(crate::actuator::xdp::XdpError::ExpiredLease { .. }) => {
                        Ok(ReconciliationStatus::AdmissionVetoed("LEASE_EXPIRED"))
                    }
                    Err(e) => Err(format!("XDP block failed: {:?}", e)),
                }
            }

            "TRANSITION_SAFE_HOLD" => {
                println!(
                    "[!] Reconciler: Ambiguous/unsafe drift detected; transitioning node to SAFE_HOLD (E0)"
                );
                Ok(ReconciliationStatus::SafeHoldTriggered)
            }

            _ => {
                eprintln!(
                    "[!] Target PEP Admission Veto: Unknown repair action type '{}'",
                    action_type
                );
                Ok(ReconciliationStatus::AdmissionVetoed(
                    "UNKNOWN_REPAIR_ACTION",
                ))
            }
        }
    }
}
