//! # kargus-common
//! Shared FFI types and data structures between kernel and userspace.

#[repr(C, packed)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CanonicalProcessAnchor {
    pub boot_id: [u8; 16],
    pub cgroup_uuid: [u8; 16],
    pub pidfd_birth_nsec: u64,
    pub host_pid: u32,
    pub mnt_ns_id: u32,
}

impl CanonicalProcessAnchor {
    pub fn new(boot_id: [u8; 16], cgroup_uuid: [u8; 16], pidfd_birth_nsec: u64, host_pid: u32, mnt_ns_id: u32) -> Self {
        Self { boot_id, cgroup_uuid, pidfd_birth_nsec, host_pid, mnt_ns_id }
    }
}
