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
    self, bpf_link_program_uses_map, bpf_map_delete_elem, bpf_map_get_info,
    bpf_map_lookup_elem, bpf_map_update_elem, bpf_obj_get, BPF_ANY, BPF_MAP_TYPE_HASH,
};
use super::ActuatorError;
use std::path::Path;
use std::sync::{Arc, RwLock};

#[cfg(unix)]
use std::os::unix::io::{AsRawFd, OwnedFd};

pub const KARGUS_DENY_EXEC: u32 = 1 << 0;
pub const KARGUS_DENY_SOCKET: u32 = 1 << 1;
pub const KARGUS_DENY_FILE: u32 = 1 << 2;
const KARGUS_SUPPORTED_DENY_FLAGS: u32 = KARGUS_DENY_EXEC | KARGUS_DENY_SOCKET | KARGUS_DENY_FILE;

/// Default pin path for the in-kernel BPF LSM containment hash map
pub const DEFAULT_BPF_LSM_MAP_PIN_PATH: &str = "/sys/fs/bpf/kargus/kargus_denied_cgroups";

#[cfg(unix)]
#[derive(Debug)]
pub struct BpfLsmKernelBackend {
    map_fd: OwnedFd,
    link_fd: Option<OwnedFd>,
}

#[cfg(unix)]
impl BpfLsmKernelBackend {
    /// Opens the pinned BPF LSM map and validates its in-kernel properties.
    pub fn open_pinned<P: AsRef<Path>>(path: P) -> Result<Self, ActuatorError> {
        let path_ref = path.as_ref();
        let map_fd = bpf_obj_get(path_ref).map_err(|e| {
            ActuatorError::BpfError(format!(
                "Failed to open pinned BPF map at '{}': {e}",
                path_ref.display()
            ))
        })?;

        let info = bpf_map_get_info(map_fd.as_raw_fd()).map_err(|e| {
            ActuatorError::BpfError(format!(
                "Failed to query BPF map info for '{}': {e}",
                path_ref.display()
            ))
        })?;

        // Invariant check: Map must be BPF_MAP_TYPE_HASH with 8-byte key and 4-byte value
        if info.map_type != BPF_MAP_TYPE_HASH {
            return Err(ActuatorError::BpfError(format!(
                "BPF map '{}' is type {} (expected BPF_MAP_TYPE_HASH={})",
                path_ref.display(),
                info.map_type,
                BPF_MAP_TYPE_HASH
            )));
        }
        if info.key_size != 8 || info.value_size != 4 || info.max_entries != 1024 {
            return Err(ActuatorError::BpfError(format!(
                "BPF map '{}' geometry mismatch: key_size={}, val_size={}, max_entries={} (expected 8/4/1024)",
                path_ref.display(),
                info.key_size,
                info.value_size,
                info.max_entries
            )));
        }

        Ok(Self {
            map_fd,
            link_fd: None,
        })
    }

    /// Verifies the map descriptor and its live LSM link/program association.
    pub fn verify(&self) -> bool {
        let info = match bpf_map_get_info(self.map_fd.as_raw_fd()) {
            Ok(info)
                if info.map_type == BPF_MAP_TYPE_HASH
                    && info.key_size == 8
                    && info.value_size == 4
                    && info.max_entries == 1024 => info,
            _ => return false,
        };
        let Some(link) = self.link_fd.as_ref() else {
            return false;
        };
        bpf_link_program_uses_map(
            link.as_raw_fd(),
            bpf_sys::BPF_LINK_TYPE_TRACING,
            bpf_sys::BPF_ATTACH_TYPE_LSM_MAC,
            bpf_sys::BPF_PROG_TYPE_LSM,
            info.id,
        )
        .unwrap_or(false)
    }

    /// Inserts or updates containment policy flags for target cgroup.
    fn update_cgroup_flags(&self, cgroup_id: u64, flags: u32) -> Result<(), ActuatorError> {
        let key_bytes = cgroup_id.to_ne_bytes();
        // Additive containment must not clear a different active denial class.
        // PEP serializes writers through its actuator lock; recovery uses the
        // separately authorized removal path.
        let existing = self.lookup_cgroup_flags(cgroup_id)?.unwrap_or(0);
        let val_bytes = (existing | flags).to_ne_bytes();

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

    /// Removes containment policy flags for target cgroup.
    fn delete_cgroup_flags(&self, cgroup_id: u64) -> Result<(), ActuatorError> {
        let key_bytes = cgroup_id.to_ne_bytes();

        match bpf_map_delete_elem(self.map_fd.as_raw_fd(), key_bytes.as_ptr()) {
            Ok(()) => Ok(()),
            Err(e) => {
                if e.raw_os_error() == Some(libc::ENOENT) {
                    // Idempotent deletion: Entry was already absent
                    Ok(())
                } else {
                    Err(ActuatorError::BpfError(format!(
                        "bpf(BPF_MAP_DELETE_ELEM) failed for cgroup {cgroup_id}: {e}"
                    )))
                }
            }
        }
    }

    /// Queries active containment policy flags directly from the in-kernel map.
    fn lookup_cgroup_flags(&self, cgroup_id: u64) -> Result<Option<u32>, ActuatorError> {
        let key_bytes = cgroup_id.to_ne_bytes();
        let mut val_bytes = [0u8; 4];

        match bpf_map_lookup_elem(
            self.map_fd.as_raw_fd(),
            key_bytes.as_ptr(),
            val_bytes.as_mut_ptr(),
        ) {
            Ok(true) => Ok(Some(u32::from_ne_bytes(val_bytes))),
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

    /// Opens an in-kernel BPF LSM containment map from a pinned bpffs path.
    pub fn open_pinned<P: AsRef<Path>>(path: P) -> Result<Self, ActuatorError> {
        #[cfg(unix)]
        {
            let backend = BpfLsmKernelBackend::open_pinned(path)?;
            if !backend.verify() {
                return Self::unavailable();
            }
            Ok(Self {
                inner: Arc::new(RwLock::new(Some(backend))),
            })
        }
        #[cfg(not(unix))]
        {
            let _ = path;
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
            || info.value_size != 4
            || info.max_entries != 1024
        {
            return Err(ActuatorError::BpfError(
                "Provided map descriptor does not match kargus_denied_cgroups schema".into(),
            ));
        }

        let backend = BpfLsmKernelBackend {
            map_fd,
            link_fd,
        };
        if !backend.verify() {
            return Self::unavailable();
        }

        Ok(Self {
            inner: Arc::new(RwLock::new(Some(backend))),
        })
    }

    /// Attaches an existing pinned bpffs map to this actuator.
    pub fn attach_pinned<P: AsRef<Path>>(&self, path: P) -> Result<(), ActuatorError> {
        #[cfg(unix)]
        {
            let backend = BpfLsmKernelBackend::open_pinned(path)?;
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
            let _ = path;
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

    /// Inserts containment policy flags for target cgroup into the kernel map.
    pub fn set_containment_flags(&self, cgroup_id: u64, flags: u32) -> Result<(), ActuatorError> {
        if flags == 0 || flags & !KARGUS_SUPPORTED_DENY_FLAGS != 0 {
            return Err(ActuatorError::BpfError(
                "containment flags are empty or contain unsupported bits".into(),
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
                return backend.update_cgroup_flags(cgroup_id, flags);
            }
        }
        let _ = (cgroup_id, flags);
        Self::unavailable()
    }

    /// Removes containment policy flags for target cgroup from the kernel map.
    pub fn remove_containment(&self, cgroup_id: u64) -> Result<(), ActuatorError> {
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
                return backend.delete_cgroup_flags(cgroup_id);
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
