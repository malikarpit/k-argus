// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
// Copyright (c) 2026 Arpit. All rights reserved.

//! # bpf.rs
//! In-Kernel eBPF LSM Containment Actuator Substrate.
//! Conforms to ADR-0003, ADR-0010, ADR-0015, ADR-0020, ADR-0024,
//! Problem 5 §7, and Invariants P5.7-01..P5.7-16.
//!
//! Provides a fail-closed userspace adapter for the kernel-owned
//! `kargus_denied_cgroups` (`BPF_MAP_TYPE_HASH`) map. A map update is not
//! reported as enforcement unless the live link/program/map binding verifies.

use super::bpf_sys::{
    bpf_link_program_uses_map, bpf_map_delete_elem, bpf_map_get_info, bpf_map_lookup_elem,
    bpf_map_update_elem, bpf_obj_get, BPF_ANY, BPF_ATTACH_TYPE_LSM_MAC, BPF_LINK_TYPE_TRACING,
    BPF_MAP_TYPE_HASH, BPF_PROG_TYPE_LSM,
};
use super::ActuatorError;
use crate::pipeline::AdmittedBpfMutation;
use std::path::Path;
use std::sync::{Arc, RwLock};

#[cfg(unix)]
use std::os::unix::io::{AsRawFd, OwnedFd};

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
struct BpfLsmPolicyValue {
    flags: u32,
    reserved: u32,
    exec_lease_expiry_boot_ns: u64,
    socket_lease_expiry_boot_ns: u64,
    file_lease_expiry_boot_ns: u64,
}

impl BpfLsmPolicyValue {
    fn from_ne_bytes(bytes: [u8; 32]) -> Self {
        Self {
            flags: u32::from_ne_bytes(bytes[0..4].try_into().unwrap()),
            reserved: u32::from_ne_bytes(bytes[4..8].try_into().unwrap()),
            exec_lease_expiry_boot_ns: u64::from_ne_bytes(bytes[8..16].try_into().unwrap()),
            socket_lease_expiry_boot_ns: u64::from_ne_bytes(bytes[16..24].try_into().unwrap()),
            file_lease_expiry_boot_ns: u64::from_ne_bytes(bytes[24..32].try_into().unwrap()),
        }
    }

    fn to_ne_bytes(self) -> [u8; 32] {
        let mut bytes = [0u8; 32];
        bytes[0..4].copy_from_slice(&self.flags.to_ne_bytes());
        bytes[4..8].copy_from_slice(&self.reserved.to_ne_bytes());
        bytes[8..16].copy_from_slice(&self.exec_lease_expiry_boot_ns.to_ne_bytes());
        bytes[16..24].copy_from_slice(&self.socket_lease_expiry_boot_ns.to_ne_bytes());
        bytes[24..32].copy_from_slice(&self.file_lease_expiry_boot_ns.to_ne_bytes());
        bytes
    }

    fn expiry_mut(&mut self, flag: u32) -> Option<&mut u64> {
        match flag {
            KARGUS_DENY_EXEC => Some(&mut self.exec_lease_expiry_boot_ns),
            KARGUS_DENY_SOCKET => Some(&mut self.socket_lease_expiry_boot_ns),
            KARGUS_DENY_FILE => Some(&mut self.file_lease_expiry_boot_ns),
            _ => None,
        }
    }
}

pub const KARGUS_DENY_EXEC: u32 = 1 << 0;
pub const KARGUS_DENY_SOCKET: u32 = 1 << 1;
pub const KARGUS_DENY_FILE: u32 = 1 << 2;
const KARGUS_SUPPORTED_DENY_FLAGS: u32 = KARGUS_DENY_EXEC | KARGUS_DENY_SOCKET | KARGUS_DENY_FILE;

/// Default pin path for the in-kernel BPF LSM containment hash map
pub const DEFAULT_BPF_LSM_MAP_PIN_PATH: &str = "/sys/fs/bpf/kargus/kargus_denied_cgroups_v2";
pub const DEFAULT_BPF_LSM_LINK_PIN_PATH: &str = "/sys/fs/bpf/kargus/kargus_lsm_link";

#[cfg(unix)]
#[derive(Debug)]
pub struct BpfLsmKernelBackend {
    map_fd: OwnedFd,
    link_fd: Option<OwnedFd>,
}

#[cfg(unix)]
impl BpfLsmKernelBackend {
    /// Opens both pinned objects and validates the map schema. The enclosing
    /// actuator also verifies that this live LSM link references this exact map.
    pub fn open_pinned<P: AsRef<Path>, Q: AsRef<Path>>(
        map_path: P,
        link_path: Q,
    ) -> Result<Self, ActuatorError> {
        let map_path_ref = map_path.as_ref();
        let link_path_ref = link_path.as_ref();
        let map_fd = bpf_obj_get(map_path_ref).map_err(|e| {
            ActuatorError::BpfError(format!(
                "Failed to open pinned BPF map at '{}': {e}",
                map_path_ref.display()
            ))
        })?;
        let link_fd = bpf_obj_get(link_path_ref).map_err(|error| {
            ActuatorError::BpfError(format!(
                "Failed to open pinned BPF LSM link at '{}': {error}",
                link_path_ref.display()
            ))
        })?;

        let info = bpf_map_get_info(map_fd.as_raw_fd()).map_err(|e| {
            ActuatorError::BpfError(format!(
                "Failed to query BPF map info for '{}': {e}",
                map_path_ref.display()
            ))
        })?;

        // Invariant check: Map must be BPF_MAP_TYPE_HASH with 8-byte key and 4-byte value
        if info.map_type != BPF_MAP_TYPE_HASH {
            return Err(ActuatorError::BpfError(format!(
                "BPF map '{}' is type {} (expected BPF_MAP_TYPE_HASH={})",
                map_path_ref.display(),
                info.map_type,
                BPF_MAP_TYPE_HASH
            )));
        }
        if info.key_size != 8 || info.value_size != 32 || info.max_entries != 1024 {
            return Err(ActuatorError::BpfError(format!(
                "BPF map '{}' geometry mismatch: key_size={}, val_size={}, max_entries={} (expected 8/32/1024)",
                map_path_ref.display(),
                info.key_size,
                info.value_size,
                info.max_entries
            )));
        }

        Ok(Self {
            map_fd,
            link_fd: Some(link_fd),
        })
    }

    /// Verifies the map descriptor and its live LSM link/program association.
    pub fn verify(&self) -> bool {
        let info = match bpf_map_get_info(self.map_fd.as_raw_fd()) {
            Ok(info)
                if info.map_type == BPF_MAP_TYPE_HASH
                    && info.key_size == 8
                    && info.value_size == 32
                    && info.max_entries == 1024 =>
            {
                info
            }
            _ => return false,
        };
        let Some(link) = self.link_fd.as_ref() else {
            return false;
        };
        bpf_link_program_uses_map(
            link.as_raw_fd(),
            BPF_LINK_TYPE_TRACING,
            BPF_ATTACH_TYPE_LSM_MAC,
            BPF_PROG_TYPE_LSM,
            info.id,
        )
        .unwrap_or(false)
    }

    /// Inserts or updates containment policy flags for target cgroup.
    fn update_cgroup_flags(
        &self,
        cgroup_id: u64,
        flags: u32,
        admission: &AdmittedBpfMutation,
    ) -> Result<(), ActuatorError> {
        let key_bytes = cgroup_id.to_ne_bytes();
        // Keep each denial class and its independent lease. Expired bits are
        // pruned opportunistically so unrelated active classes are preserved.
        let now_boot_ns = kargus_common::try_boottime_now_ns().map_err(|error| {
            ActuatorError::BpfError(format!("CLOCK_BOOTTIME unavailable: {error}"))
        })?;
        let mut policy = self.lookup_cgroup_policy(cgroup_id)?.unwrap_or_default();
        for flag in [KARGUS_DENY_EXEC, KARGUS_DENY_SOCKET, KARGUS_DENY_FILE] {
            let expired = policy
                .expiry_mut(flag)
                .map(|expiry| *expiry != 0 && now_boot_ns >= *expiry)
                .unwrap_or(false);
            if expired {
                policy.flags &= !flag;
                if let Some(expiry) = policy.expiry_mut(flag) {
                    *expiry = 0;
                }
            }
        }
        let lease_expiry = admission.lease_expiry_boottime_ns();
        for flag in [KARGUS_DENY_EXEC, KARGUS_DENY_SOCKET, KARGUS_DENY_FILE] {
            if flags & flag != 0 {
                let was_active = policy.flags & flag != 0;
                policy.flags |= flag;
                if let Some(expiry) = policy.expiry_mut(flag) {
                    if !was_active {
                        *expiry = lease_expiry;
                    } else if *expiry != 0 {
                        *expiry = (*expiry).max(lease_expiry);
                    }
                }
            }
        }
        let val_bytes = policy.to_ne_bytes();

        // Revalidate both lease and link/map ownership after the lookup and
        // immediately before the mutating syscall.
        if !admission.permits(cgroup_id, flags, false) || !self.verify() {
            return Err(ActuatorError::BpfError(
                "admission receipt expired or BPF link/map binding changed before update".into(),
            ));
        }

        bpf_map_update_elem(
            self.map_fd.as_raw_fd(),
            key_bytes.as_ptr(),
            val_bytes.as_ptr(),
            BPF_ANY,
        )
        .map_err(|e| {
            ActuatorError::BpfError(format!(
                "bpf(BPF_MAP_UPDATE_ELEM) failed for cgroup {cgroup_id}: {e}"
            ))
        })
    }

    fn remove_cgroup_flags(
        &self,
        cgroup_id: u64,
        flags: u32,
        admission: &AdmittedBpfMutation,
    ) -> Result<(), ActuatorError> {
        let Some(mut policy) = self.lookup_cgroup_policy(cgroup_id)? else {
            return Ok(());
        };
        let existing = policy.flags;
        let remaining = existing & !flags;
        if !admission.permits(cgroup_id, flags, true) || !self.verify() {
            return Err(ActuatorError::BpfError(
                "release receipt expired or BPF link/map binding changed before update".into(),
            ));
        }
        if remaining == existing {
            return Ok(());
        }
        policy.flags = remaining;
        for flag in [KARGUS_DENY_EXEC, KARGUS_DENY_SOCKET, KARGUS_DENY_FILE] {
            if flags & flag != 0 {
                if let Some(expiry) = policy.expiry_mut(flag) {
                    *expiry = 0;
                }
            }
        }
        let key_bytes = cgroup_id.to_ne_bytes();
        if remaining == 0 {
            bpf_map_delete_elem(self.map_fd.as_raw_fd(), key_bytes.as_ptr()).map_err(|error| {
                ActuatorError::BpfError(format!(
                    "bpf(BPF_MAP_DELETE_ELEM) failed for cgroup {cgroup_id}: {error}"
                ))
            })
        } else {
            let value_bytes = policy.to_ne_bytes();
            bpf_map_update_elem(
                self.map_fd.as_raw_fd(),
                key_bytes.as_ptr(),
                value_bytes.as_ptr(),
                BPF_ANY,
            )
            .map_err(|error| {
                ActuatorError::BpfError(format!(
                    "bpf(BPF_MAP_UPDATE_ELEM) failed while releasing cgroup {cgroup_id}: {error}"
                ))
            })
        }
    }

    fn clear_recovered_cgroup_flags(
        &self,
        cgroup_id: u64,
        flags: u32,
    ) -> Result<bool, ActuatorError> {
        let Some(mut policy) = self.lookup_cgroup_policy(cgroup_id)? else {
            return Ok(false);
        };
        let existing = policy.flags;
        let remaining = existing & !flags;
        if !self.verify() {
            return Err(ActuatorError::BpfError(
                "BPF link/map binding changed before recovery clearance".into(),
            ));
        }
        if remaining == existing {
            return Ok(false);
        }
        policy.flags = remaining;
        for flag in [KARGUS_DENY_EXEC, KARGUS_DENY_SOCKET, KARGUS_DENY_FILE] {
            if flags & flag != 0 {
                if let Some(expiry) = policy.expiry_mut(flag) {
                    *expiry = 0;
                }
            }
        }
        let key_bytes = cgroup_id.to_ne_bytes();
        if remaining == 0 {
            bpf_map_delete_elem(self.map_fd.as_raw_fd(), key_bytes.as_ptr()).map_err(|error| {
                ActuatorError::BpfError(format!(
                    "bpf(BPF_MAP_DELETE_ELEM) failed during recovery for cgroup {cgroup_id}: {error}"
                ))
            })?;
        } else {
            let value_bytes = policy.to_ne_bytes();
            bpf_map_update_elem(
                self.map_fd.as_raw_fd(),
                key_bytes.as_ptr(),
                value_bytes.as_ptr(),
                BPF_ANY,
            )
            .map_err(|error| {
                ActuatorError::BpfError(format!(
                    "bpf(BPF_MAP_UPDATE_ELEM) failed during recovery for cgroup {cgroup_id}: {error}"
                ))
            })?;
        }
        let observed = self.lookup_cgroup_flags(cgroup_id)?.unwrap_or(0);
        if observed & flags != 0 {
            return Err(ActuatorError::BpfError(format!(
                "recovery verification failed: flags {:#x} still active on cgroup {cgroup_id}",
                observed & flags
            )));
        }
        Ok(true)
    }

    /// Queries active containment policy flags directly from the in-kernel map.
    fn lookup_cgroup_flags(&self, cgroup_id: u64) -> Result<Option<u32>, ActuatorError> {
        let Some(mut policy) = self.lookup_cgroup_policy(cgroup_id)? else {
            return Ok(None);
        };
        let now_boot_ns = kargus_common::try_boottime_now_ns().map_err(|error| {
            ActuatorError::BpfError(format!("CLOCK_BOOTTIME unavailable: {error}"))
        })?;
        for flag in [KARGUS_DENY_EXEC, KARGUS_DENY_SOCKET, KARGUS_DENY_FILE] {
            let expired = policy
                .expiry_mut(flag)
                .map(|expiry| *expiry != 0 && now_boot_ns >= *expiry)
                .unwrap_or(false);
            if expired {
                policy.flags &= !flag;
            }
        }
        Ok(Some(policy.flags))
    }

    fn lookup_cgroup_policy(
        &self,
        cgroup_id: u64,
    ) -> Result<Option<BpfLsmPolicyValue>, ActuatorError> {
        let key_bytes = cgroup_id.to_ne_bytes();
        let mut val_bytes = [0u8; 32];

        match bpf_map_lookup_elem(
            self.map_fd.as_raw_fd(),
            key_bytes.as_ptr(),
            val_bytes.as_mut_ptr(),
        ) {
            Ok(true) => Ok(Some(BpfLsmPolicyValue::from_ne_bytes(val_bytes))),
            Ok(false) => Ok(None),
            Err(e) => Err(ActuatorError::BpfError(format!(
                "bpf(BPF_MAP_LOOKUP_ELEM) failed for cgroup {cgroup_id}: {e}"
            ))),
        }
    }
}

/// Actuator boundary for kernel-verified eBPF LSM containment.
///
/// If no verified kernel link/map backend is attached, all operations fail
/// closed to prevent false claims of enforcement.
#[derive(Clone, Default)]
pub struct BpfLsmActuator {
    #[cfg(unix)]
    inner: Arc<RwLock<Option<BpfLsmKernelBackend>>>,
}

impl BpfLsmActuator {
    /// Initializes an unattached BpfLsmActuator instance.
    ///
    /// Fails closed on all operations until an owned kernel backend is provided.
    pub fn new() -> Self {
        Self {
            #[cfg(unix)]
            inner: Arc::new(RwLock::new(None)),
        }
    }

    /// Opens a pinned BPF LSM map and its pinned link as one verified pair.
    pub fn open_pinned<P: AsRef<Path>, Q: AsRef<Path>>(
        map_path: P,
        link_path: Q,
    ) -> Result<Self, ActuatorError> {
        #[cfg(unix)]
        {
            let backend = BpfLsmKernelBackend::open_pinned(map_path, link_path)?;
            if !backend.verify() {
                return Self::unavailable();
            }
            Ok(Self {
                inner: Arc::new(RwLock::new(Some(backend))),
            })
        }
        #[cfg(not(unix))]
        {
            let _ = (map_path, link_path);
            Self::unavailable()
        }
    }

    /// Initializes a BpfLsmActuator with pre-opened, owned file descriptors.
    #[cfg(unix)]
    pub fn with_handles(map_fd: OwnedFd, link_fd: Option<OwnedFd>) -> Result<Self, ActuatorError> {
        let info = bpf_map_get_info(map_fd.as_raw_fd())
            .map_err(|e| ActuatorError::BpfError(format!("Invalid BPF map descriptor: {e}")))?;

        if info.map_type != BPF_MAP_TYPE_HASH
            || info.key_size != 8
            || info.value_size != 32
            || info.max_entries != 1024
        {
            return Err(ActuatorError::BpfError(
                "Provided map descriptor does not match kargus_denied_cgroups_v2 schema".into(),
            ));
        }

        let backend = BpfLsmKernelBackend { map_fd, link_fd };
        if !backend.verify() {
            return Self::unavailable();
        }

        Ok(Self {
            inner: Arc::new(RwLock::new(Some(backend))),
        })
    }

    /// Attaches an existing pinned bpffs map/link pair to this actuator.
    pub fn attach_pinned<P: AsRef<Path>, Q: AsRef<Path>>(
        &self,
        map_path: P,
        link_path: Q,
    ) -> Result<(), ActuatorError> {
        #[cfg(unix)]
        {
            let backend = BpfLsmKernelBackend::open_pinned(map_path, link_path)?;
            if !backend.verify() {
                return Self::unavailable();
            }
            let mut guard = self
                .inner
                .write()
                .map_err(|e| ActuatorError::BpfError(e.to_string()))?;
            *guard = Some(backend);
            Ok(())
        }
        #[cfg(not(unix))]
        {
            let _ = (map_path, link_path);
            Self::unavailable()
        }
    }

    /// Verifies whether the actuator currently holds a genuine, kernel-verified link/map.
    pub fn verify_attachment(&self) -> bool {
        #[cfg(unix)]
        {
            if let Ok(guard) = self.inner.read() {
                if let Some(ref backend) = *guard {
                    return backend.verify();
                }
            }
        }
        false
    }

    /// Alias for verify_attachment() conforming to actuator trait patterns.
    pub fn is_attached(&self) -> bool {
        self.verify_attachment()
    }

    fn unavailable<T>() -> Result<T, ActuatorError> {
        Err(ActuatorError::BpfError(
            "kernel BPF LSM backend unavailable: PEP has no verified attached link/map".into(),
        ))
    }

    /// Direct mutation is intentionally unavailable: callers must use the
    /// canonical target-side PEP pipeline, which holds a short-lived admission
    /// receipt bound to this exact target and denial set.
    pub fn set_containment_flags(&self, cgroup_id: u64, flags: u32) -> Result<(), ActuatorError> {
        let _ = (cgroup_id, flags);
        Err(ActuatorError::BpfError(
            "canonical target-side admission receipt required for BPF mutation".into(),
        ))
    }

    /// Inserts containment flags only for the exact target/action admitted by
    /// `TargetPepPipeline`. The receipt is unforgeable to downstream crate
    /// consumers and rechecked immediately before the kernel map update.
    pub(crate) fn set_containment_flags_after_admission(
        &self,
        admission: &AdmittedBpfMutation,
        cgroup_id: u64,
        flags: u32,
    ) -> Result<(), ActuatorError> {
        if flags == 0 || flags & !KARGUS_SUPPORTED_DENY_FLAGS != 0 {
            return Err(ActuatorError::BpfError(
                "containment flags are empty or contain unsupported bits".into(),
            ));
        }
        if !admission.permits(cgroup_id, flags, false) {
            return Err(ActuatorError::BpfError(
                "admission receipt does not authorize this target, action, or live lease".into(),
            ));
        }
        #[cfg(unix)]
        {
            let guard = self
                .inner
                .write()
                .map_err(|e| ActuatorError::BpfError(e.to_string()))?;
            if let Some(ref backend) = *guard {
                if !backend.verify() {
                    return Self::unavailable();
                }
                // Recheck after lock acquisition and backend verification so a
                // queued writer cannot actuate after the admitted lease expires.
                if !admission.permits(cgroup_id, flags, false) {
                    return Err(ActuatorError::BpfError(
                        "admission receipt expired before kernel map update".into(),
                    ));
                }
                return backend.update_cgroup_flags(cgroup_id, flags, admission);
            }
        }
        let _ = (cgroup_id, flags);
        Self::unavailable()
    }

    /// Removes only the exact denial classes in an admitted BPF recovery
    /// receipt. Other active flags for this cgroup are preserved.
    pub(crate) fn remove_containment_after_admission(
        &self,
        admission: &AdmittedBpfMutation,
        cgroup_id: u64,
        flags: u32,
    ) -> Result<(), ActuatorError> {
        if flags == 0 || flags & !KARGUS_SUPPORTED_DENY_FLAGS != 0 {
            return Err(ActuatorError::BpfError(
                "release flags are empty or contain unsupported bits".into(),
            ));
        }
        if !admission.permits(cgroup_id, flags, true) {
            return Err(ActuatorError::BpfError(
                "admission receipt does not authorize this target, release set, or live lease"
                    .into(),
            ));
        }
        #[cfg(unix)]
        {
            let guard = self
                .inner
                .write()
                .map_err(|error| ActuatorError::BpfError(error.to_string()))?;
            if let Some(ref backend) = *guard {
                if !backend.verify() || !admission.permits(cgroup_id, flags, true) {
                    return Self::unavailable();
                }
                return backend.remove_cgroup_flags(cgroup_id, flags, admission);
            }
        }
        let _ = (cgroup_id, flags);
        Self::unavailable()
    }

    /// Direct removal remains unavailable; use an explicitly admitted
    /// BPF_LSM_RELEASE capability through the target PEP.
    pub fn remove_containment(&self, cgroup_id: u64) -> Result<(), ActuatorError> {
        let _ = cgroup_id;
        Err(ActuatorError::BpfError(
            "containment removal requires a separately admitted recovery action".into(),
        ))
    }

    /// Crate-private bounded lease recovery path used exclusively by
    /// `CgroupRecoverySupervisor` for expired or crashed journaled leases.
    pub(crate) fn clear_recovered_flags(
        &self,
        cgroup_id: u64,
        flags: u32,
    ) -> Result<bool, ActuatorError> {
        if flags == 0 || flags & !KARGUS_SUPPORTED_DENY_FLAGS != 0 {
            return Err(ActuatorError::BpfError(
                "recovery flags are empty or contain unsupported bits".into(),
            ));
        }
        #[cfg(unix)]
        {
            let guard = self
                .inner
                .write()
                .map_err(|error| ActuatorError::BpfError(error.to_string()))?;
            if let Some(ref backend) = *guard {
                if !backend.verify() {
                    return Self::unavailable();
                }
                return backend.clear_recovered_cgroup_flags(cgroup_id, flags);
            }
        }
        let _ = cgroup_id;
        Self::unavailable()
    }

    /// Queries containment policy flags directly from the kernel map.
    pub fn get_containment_flags(&self, cgroup_id: u64) -> Result<Option<u32>, ActuatorError> {
        #[cfg(unix)]
        {
            let guard = self
                .inner
                .read()
                .map_err(|e| ActuatorError::BpfError(e.to_string()))?;
            if let Some(ref backend) = *guard {
                if !backend.verify() {
                    return Self::unavailable();
                }
                return backend.lookup_cgroup_flags(cgroup_id);
            }
        }
        let _ = cgroup_id;
        Self::unavailable()
    }
}
