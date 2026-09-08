// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
// Copyright (c) 2026 Arpit. All rights reserved.

//! # bpf.rs
//! In-Kernel eBPF LSM Map Injection Actuator Substrate.
//! Conforms to ADR-0015, Problem 5 §7, and Invariant P5.7-03.

use std::collections::HashMap;
use std::os::unix::io::RawFd;
use std::sync::RwLock;
use super::ActuatorError;

pub const KARGUS_DENY_EXEC: u32 = 1 << 0;
pub const KARGUS_DENY_SOCKET: u32 = 1 << 1;
pub const KARGUS_DENY_FILE: u32 = 1 << 2;

/// Actuator interface for managing in-kernel eBPF LSM fast-path containment flags.
pub struct BpfLsmActuator {
    #[allow(dead_code)]
    map_fd: Option<RawFd>,
    local_shadow_map: RwLock<HashMap<u64, u32>>,
}

impl BpfLsmActuator {
    pub fn new() -> Self {
        Self {
            map_fd: None,
            local_shadow_map: RwLock::new(HashMap::new()),
        }
    }

    pub fn with_map_fd(map_fd: RawFd) -> Self {
        Self {
            map_fd: Some(map_fd),
            local_shadow_map: RwLock::new(HashMap::new()),
        }
    }

    /// Injects containment bitmask into BPF hash map for target cgroup v2 ID.
    /// Provides sub-microsecond inline kernel enforcement (ADR-0015).
    pub fn set_containment_flags(&self, cgroup_id: u64, flags: u32) -> Result<(), ActuatorError> {
        // Update local shadow map for fast verification & platform independence
        {
            let mut shadow = self.local_shadow_map.write().unwrap();
            shadow.insert(cgroup_id, flags);
        }

        // On Linux with active map fd, invoke BPF syscall bpf_map_update_elem
        #[cfg(target_os = "linux")]
        if let Some(fd) = self.map_fd {
            let key = cgroup_id;
            let val = flags;
            // BPF_MAP_UPDATE_ELEM = 2, flags = BPF_ANY (0)
            #[repr(C)]
            struct BpfAttrUpdate {
                map_fd: u32,
                key: u64,
                value: u64,
                flags: u64,
            }
            let attr = BpfAttrUpdate {
                map_fd: fd as u32,
                key: &key as *const u64 as u64,
                value: &val as *const u32 as u64,
                flags: 0,
            };
            let ret = unsafe {
                libc::syscall(
                    libc::SYS_bpf,
                    2, // BPF_MAP_UPDATE_ELEM
                    &attr as *const BpfAttrUpdate,
                    std::mem::size_of::<BpfAttrUpdate>(),
                )
            };
            if ret < 0 {
                return Err(ActuatorError::BpfError(format!(
                    "bpf_map_update_elem failed for cgroup {}: {}",
                    cgroup_id,
                    std::io::Error::last_os_error()
                )));
            }
        }

        Ok(())
    }

    /// Clears containment flags for target cgroup ID during compensating saga (Release/Thaw).
    pub fn remove_containment(&self, cgroup_id: u64) -> Result<(), ActuatorError> {
        {
            let mut shadow = self.local_shadow_map.write().unwrap();
            shadow.remove(&cgroup_id);
        }

        #[cfg(target_os = "linux")]
        if let Some(fd) = self.map_fd {
            let key = cgroup_id;
            #[repr(C)]
            struct BpfAttrDelete {
                map_fd: u32,
                key: u64,
            }
            let attr = BpfAttrDelete {
                map_fd: fd as u32,
                key: &key as *const u64 as u64,
            };
            let ret = unsafe {
                libc::syscall(
                    libc::SYS_bpf,
                    3, // BPF_MAP_DELETE_ELEM
                    &attr as *const BpfAttrDelete,
                    std::mem::size_of::<BpfAttrDelete>(),
                )
            };
            // Ignore ENOENT (2) if element was not present
            if ret < 0 {
                let err = std::io::Error::last_os_error();
                if err.raw_os_error() != Some(libc::ENOENT) {
                    return Err(ActuatorError::BpfError(format!(
                        "bpf_map_delete_elem failed for cgroup {}: {}",
                        cgroup_id, err
                    )));
                }
            }
        }

        Ok(())
    }

    /// Queries current containment flags for a cgroup.
    pub fn get_containment_flags(&self, cgroup_id: u64) -> Result<Option<u32>, ActuatorError> {
        let shadow = self.local_shadow_map.read().unwrap();
        Ok(shadow.get(&cgroup_id).copied())
    }
}
