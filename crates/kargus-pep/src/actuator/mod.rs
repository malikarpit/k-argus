// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
// Copyright (c) 2026 Arpit. All rights reserved.

//! # actuator
//! Unified Actuator Substrates for Atomic Target Containment.
//! Conforms to ADR-0015, ADR-0024, Problem 5 §7, and Invariants P5.7-01..P5.7-16.

pub mod bpf;
pub mod bpf_sys;
pub mod cgroup;
pub mod pidfd;
pub mod reconciliation;
pub mod recovery;
pub mod xdp;

pub use bpf::{
    BpfLsmActuator, DEFAULT_BPF_LSM_LINK_PIN_PATH, DEFAULT_BPF_LSM_MAP_PIN_PATH, KARGUS_DENY_EXEC,
    KARGUS_DENY_FILE, KARGUS_DENY_SOCKET,
};
pub use cgroup::{CgroupFreezeError, CgroupFreezePoller, CgroupFreezerActuator};
pub use pidfd::PidfdActuator;
pub use reconciliation::{
    plan_reconciliation_diff, refuse_resurrect_expired_lease, CallerZone, ControllerOwnership,
    CorrectiveDriftProposal, DeclaredSecurityPosture, ObservedSecurityState,
    PepReconciliationActuator, PrivilegedObservationBoundary, ReconciliationAction,
    ReconciliationAuthContext, ReconciliationControllerRegistry, ReconciliationHysteresisTracker,
    ReconciliationStatus,
};
pub use recovery::{
    BackendRecoveryOutcome, CgroupFreezeWatchdog, CgroupRecoverySupervisor, CgroupWatchdogHandle,
    ContainmentLeaseRecord, DurableContainmentJournal, DurableNetworkLeaseJournal, LeaseState,
    NetworkContainmentLeaseRecord, NetworkRecoverySupervisor, ThawOutcome,
};
pub use xdp::{
    default_protected_ipv4_subnets, default_protected_ipv6_subnets, DenialMechanismScope,
    IpNetworkScope, IpPrefix, IpPrefixV6, KargusLpmKey, KargusLpmKeyV6, KargusXdpActionVal,
    ThreatReason, XdpAction, XdpActuator, XdpAttachmentMode, XdpError, XdpTransactionReceipt,
    DEFAULT_MAX_XDP_RULES, DEFAULT_XDP_LINK_PIN_PATH, DEFAULT_XDP_LPM_MAP_PIN_PATH,
};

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
