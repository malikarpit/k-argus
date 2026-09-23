// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
// Copyright (c) 2026 Arpit. All rights reserved.

//! Fail-closed boundary for BPF LSM containment.
//!
//! The PEP currently has no owned BPF link and map supplied by a trusted loader.
//! A raw map FD alone cannot prove that an enforcing program is attached, and a
//! userspace shadow map is not kernel evidence. Until loader/link verification is
//! wired into the PEP, this adapter deliberately reports the backend unavailable.

use super::ActuatorError;

pub const KARGUS_DENY_EXEC: u32 = 1 << 0;
pub const KARGUS_DENY_SOCKET: u32 = 1 << 1;
pub const KARGUS_DENY_FILE: u32 = 1 << 2;

/// Actuator boundary for kernel-verified eBPF LSM containment.
///
/// This implementation intentionally cannot claim success: no production loader
/// currently gives the PEP an owned, verified BPF link/map pair. Treating a
/// userspace cache or an unverified raw map FD as enforcement would be unsafe.
pub struct BpfLsmActuator;

impl BpfLsmActuator {
    pub fn new() -> Self {
        Self
    }

    fn unavailable<T>() -> Result<T, ActuatorError> {
        Err(ActuatorError::BpfError(
            "kernel BPF LSM backend unavailable: PEP has no verified attached link/map".into(),
        ))
    }

    /// Fails closed until an owned kernel link/map backend can be verified.
    pub fn set_containment_flags(&self, _cgroup_id: u64, _flags: u32) -> Result<(), ActuatorError> {
        Self::unavailable()
    }

    /// Fails closed until an owned kernel link/map backend can be verified.
    pub fn remove_containment(&self, _cgroup_id: u64) -> Result<(), ActuatorError> {
        Self::unavailable()
    }

    /// Never returns userspace intent or cached state as kernel observation.
    pub fn get_containment_flags(&self, _cgroup_id: u64) -> Result<Option<u32>, ActuatorError> {
        Self::unavailable()
    }
}
