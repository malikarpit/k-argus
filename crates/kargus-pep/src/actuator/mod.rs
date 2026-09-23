// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
// Copyright (c) 2026 Arpit. All rights reserved.

//! # actuator
//! Unified Actuator Substrates for Atomic Target Containment.
//! Conforms to ADR-0015, ADR-0024, Problem 5 §7, and Invariants P5.7-01..P5.7-16.

pub mod bpf;
pub mod cgroup;
pub mod pidfd;
pub mod reconciliation;
pub mod xdp;

pub use bpf::BpfLsmActuator;
pub use cgroup::{CgroupFreezeError, CgroupFreezePoller, CgroupFreezerActuator, FreezeResult};
pub use pidfd::PidfdActuator;
pub use reconciliation::{
    plan_reconciliation_diff, DeclaredSecurityPosture, ObservedSecurityState,
    PepReconciliationActuator, ReconciliationAction, ReconciliationStatus,
};
pub use xdp::{IpPrefix, ThreatReason, XdpAction, XdpActuator, XdpAttachmentMode, XdpError};

use thiserror::Error;

#[derive(Debug, Error)]
pub enum ActuatorError {
    #[error("I/O error during actuation: {0}")]
    Io(#[from] std::io::Error),
    #[error("Target process exited or handle invalid: {0}")]
    ProcessExited(String),
    #[error("Cgroup filesystem invalid or security violation: {0}")]
    InvalidCgroup(String),
    #[error("BPF LSM map update failed: {0}")]
    BpfError(String),
    #[error("XDP fast-path actuation failed: {0}")]
    Xdp(#[from] XdpError),
}
