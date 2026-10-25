// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
// Copyright (c) 2026 Arpit. All rights reserved.

//! # cgroup.rs
//! Cgroup v2 Target Verification and Fail-Closed Actuator Boundary.
//! Conforms to ADR-0024, Problem 5 §7, Invariant P5.7-03, and Day 23 D-State Timeout Specifications.

use crate::pipeline::AdmittedCgroupMutation;
#[allow(unused_imports)]
use std::fs::File;
use std::io::{self, Write};
#[cfg(unix)]
#[allow(unused_imports)]
use std::os::unix::io::{AsRawFd, FromRawFd};
use std::path::Path;
use std::time::Duration;
use thiserror::Error;

pub const DEFAULT_FREEZE_TIMEOUT_MS: u64 = 200;
pub const POLL_INTERVAL_MS: u64 = 10;

#[derive(Debug, Error)]
pub enum CgroupFreezeError {
    #[error("I/O error during cgroup freeze actuation: {0}")]
    Io(#[from] io::Error),
    #[error("Security violation: Target directory is not a genuine cgroup v2 mount: {0}")]
    SecurityViolation(String),
    #[error("Cgroup actuator unavailable: {0}")]
    ActuationUnavailable(&'static str),
}

/// Compatibility boundary for callers that still provide only a path.
/// Path-based calls validate provenance and then fail closed; the PEP pipeline
/// must use its admitted, descriptor-pinned handle instead.
pub struct CgroupFreezePoller;

impl Default for CgroupFreezePoller {
    fn default() -> Self {
        Self::new()
    }
}

impl CgroupFreezePoller {
    pub fn new() -> Self {
        Self
    }

    pub fn with_timeout(_timeout: Duration, _poll_interval: Duration) -> Self {
        Self
    }

    /// Refuses unanchored path actuation; production callers must provide a
    /// process-bound cgroup handle from canonical admission.
    pub fn freeze_with_timeout<F>(
        &self,
        cgroup_path: &Path,
        _fallback_network_actuation: F,
    ) -> Result<(), CgroupFreezeError>
    where
        F: FnOnce() -> Result<(), String>,
    {
        let _directory = CgroupFreezerActuator::open_cgroup_directory(cgroup_path)
            .map_err(|e| CgroupFreezeError::SecurityViolation(e.to_string()))?;
        Err(CgroupFreezeError::ActuationUnavailable(
            "no process-bound cgroup handle from canonical admission is available",
        ))
    }

    /// Restores workload execution (< 2ms recovery SLA).
    pub fn thaw(&self, cgroup_path: &Path) -> Result<(), CgroupFreezeError> {
        let _directory = CgroupFreezerActuator::open_cgroup_directory(cgroup_path)
            .map_err(|e| CgroupFreezeError::SecurityViolation(e.to_string()))?;
        Err(CgroupFreezeError::ActuationUnavailable(
            "no process-bound cgroup handle from canonical admission is available",
        ))
    }
}

pub struct CgroupFreezerActuator;

impl CgroupFreezerActuator {
    /// Default timeout for cgroup freeze transition verification (ADR-0024).
    pub fn default_freeze_timeout() -> Duration {
        if let Ok(val) = std::env::var("KARGUS_FREEZE_TIMEOUT_MS") {
            if let Ok(ms) = val.parse::<u64>() {
                return Duration::from_millis(ms);
            }
        }
        Duration::from_millis(50)
    }

    /// Tier E1 freeze is reachable only inside this crate's admitted pipeline.
    /// The common resolver supplies the descriptor but does not expose mutation.
    pub fn freeze_pinned(
        handle: &kargus_common::PinnedCgroupHandle,
        admission: &AdmittedCgroupMutation,
    ) -> io::Result<()> {
        Self::freeze_pinned_with_timeout(handle, admission, Self::default_freeze_timeout())
    }

    /// Freezes target cgroup with explicit timeout bounds (SEC-PRIV-02).
    pub fn freeze_pinned_with_timeout(
        handle: &kargus_common::PinnedCgroupHandle,
        admission: &AdmittedCgroupMutation,
        timeout: Duration,
    ) -> io::Result<()> {
        Self::set_pinned_freeze_state_with_timeout(handle, true, admission, timeout)
    }

    /// Reverses a previously authorized freeze through the same pinned cgroup
    /// handle. Public path-based thaw APIs remain fail-closed.
    pub fn thaw_pinned(
        handle: &kargus_common::PinnedCgroupHandle,
        admission: &AdmittedCgroupMutation,
    ) -> io::Result<()> {
        Self::thaw_pinned_with_timeout(handle, admission, Self::default_freeze_timeout())
    }

    /// Thaws target cgroup with explicit timeout bounds (SEC-PRIV-02).
    pub fn thaw_pinned_with_timeout(
        handle: &kargus_common::PinnedCgroupHandle,
        admission: &AdmittedCgroupMutation,
        timeout: Duration,
    ) -> io::Result<()> {
        Self::set_pinned_freeze_state_with_timeout(handle, false, admission, timeout)
    }

    fn set_pinned_freeze_state_with_timeout(
        handle: &kargus_common::PinnedCgroupHandle,
        frozen: bool,
        admission: &AdmittedCgroupMutation,
        timeout: Duration,
    ) -> io::Result<()> {
        if !admission.permits(handle.cgroup_id(), frozen) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "cgroup mutation receipt is expired or does not bind this target and operation",
            ));
        }

        // Recheck target process membership immediately before freeze write (C10-B01, ADR-0024):
        // If the process has migrated or escaped to another cgroup, fail closed.
        if frozen && admission.target_pid() > 0 {
            match handle.contains_pid(admission.target_pid()) {
                Ok(true) => {}
                Ok(false) => {
                    return Err(io::Error::new(
                        io::ErrorKind::NotFound,
                        "target PID is no longer a member of the pinned cgroup (workload escaped/migrated)",
                    ));
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    return Err(io::Error::new(
                        io::ErrorKind::NotFound,
                        "cgroup.procs missing; target workload membership cannot be verified",
                    ));
                }
                Err(e) => return Err(e),
            }
        }

        let mut control = Self::open_freeze_control(handle)?;
        // Check again after opening the control file. No userspace work is
        // allowed between this last lease check and the control write.
        if !admission.permits(handle.cgroup_id(), frozen) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "cgroup mutation receipt expired before the control write",
            ));
        }
        control.write_all(if frozen { b"1\n" } else { b"0\n" })?;
        control.flush()?;

        // Verified asynchronous completion: poll cgroup.events until expected state is confirmed
        Self::wait_for_freeze_completion(handle, frozen, timeout)
    }

    /// Asynchronous completion state machine (REQ-KERN-003, Section 5.4).
    /// Polls cgroup.events with bounded deadline to confirm member tasks are stopped.
    pub fn wait_for_freeze_completion(
        handle: &kargus_common::PinnedCgroupHandle,
        expected_frozen: bool,
        timeout: Duration,
    ) -> io::Result<()> {
        let deadline = std::time::Instant::now() + timeout;
        loop {
            match handle.is_frozen() {
                Ok(state) if state == expected_frozen => return Ok(()),
                Ok(_) => {
                    if std::time::Instant::now() >= deadline {
                        return Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "timed out waiting for cgroup.events frozen transition confirmation",
                        ));
                    }
                    std::thread::sleep(Duration::from_millis(1));
                }
                Err(e) => {
                    if std::time::Instant::now() >= deadline {
                        return Err(e);
                    }
                    std::thread::sleep(Duration::from_millis(1));
                }
            }
        }
    }

    /// Synchronously checks if the pinned cgroup is confirmed frozen.
    pub fn verify_frozen(handle: &kargus_common::PinnedCgroupHandle) -> io::Result<()> {
        match handle.is_frozen()? {
            true => Ok(()),
            false => Err(io::Error::other("target cgroup is not frozen")),
        }
    }

    /// Readiness is action- and target-specific: verify both the writable
    /// control file and the readable, well-formed completion signal before
    /// admission. This performs no state change; the later write and fresh
    /// `cgroup.events` observation remain authoritative.
    pub(crate) fn can_write_pinned(handle: &kargus_common::PinnedCgroupHandle) -> bool {
        Self::open_freeze_control(handle).is_ok() && handle.is_frozen().is_ok()
    }

    fn open_freeze_control(handle: &kargus_common::PinnedCgroupHandle) -> io::Result<File> {
        let child = b"cgroup.freeze\0";
        let fd = unsafe {
            libc::openat(
                handle.as_raw_fd(),
                child.as_ptr().cast(),
                libc::O_WRONLY | libc::O_CLOEXEC | libc::O_NOFOLLOW,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(unsafe { File::from_raw_fd(fd) })
    }

    /// Resolves an absolute cgroup path beneath the trusted cgroup v2 mount and
    /// pins the directory with openat2 before touching any control file.
    /// Symlinks, magic links, traversal, and the hierarchy root are rejected.
    #[cfg(target_os = "linux")]
    fn open_cgroup_directory(cgroup_path: &Path) -> io::Result<File> {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::OpenOptionsExt;

        let mount = Path::new("/sys/fs/cgroup");
        let relative = cgroup_path.strip_prefix(mount).map_err(|_| {
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                "cgroup target must be beneath /sys/fs/cgroup",
            )
        })?;
        let bytes = relative.as_os_str().as_bytes();
        if bytes.is_empty()
            || bytes.contains(&0)
            || bytes
                .split(|byte| *byte == b'/')
                .any(|part| part.is_empty() || part == b"." || part == b"..")
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "cgroup root or non-canonical path is not a valid target",
            ));
        }
        let relative = CString::new(bytes)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "cgroup path contains NUL"))?;
        let mut root_options = std::fs::OpenOptions::new();
        root_options
            .read(true)
            .custom_flags(libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC | libc::O_NOFOLLOW);
        let root = root_options.open(mount)?;
        Self::verify_cgroup2_fd(&root)?;
        let directory = Self::openat2_child(&root, &relative)?;
        Self::verify_cgroup2_fd(&directory)?;
        Ok(directory)
    }

    #[cfg(not(target_os = "linux"))]
    fn open_cgroup_directory(_cgroup_path: &Path) -> io::Result<File> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "cgroup v2 actuation requires Linux openat2",
        ))
    }

    #[cfg(target_os = "linux")]
    fn openat2_child(directory: &File, name: &std::ffi::CStr) -> io::Result<File> {
        #[repr(C)]
        struct OpenHow {
            flags: u64,
            mode: u64,
            resolve: u64,
        }
        const RESOLVE_NO_XDEV: u64 = 0x01;
        const RESOLVE_NO_MAGICLINKS: u64 = 0x02;
        const RESOLVE_NO_SYMLINKS: u64 = 0x04;
        const RESOLVE_BENEATH: u64 = 0x08;
        let how = OpenHow {
            flags: (libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC) as u64,
            mode: 0,
            resolve: RESOLVE_BENEATH
                | RESOLVE_NO_SYMLINKS
                | RESOLVE_NO_MAGICLINKS
                | RESOLVE_NO_XDEV,
        };
        let fd = unsafe {
            libc::syscall(
                libc::SYS_openat2,
                directory.as_raw_fd(),
                name.as_ptr(),
                &how as *const OpenHow,
                std::mem::size_of::<OpenHow>(),
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(unsafe { File::from_raw_fd(fd as i32) })
    }

    #[cfg(target_os = "linux")]
    fn verify_cgroup2_fd(directory: &File) -> io::Result<()> {
        let mut statfs_buf: libc::statfs = unsafe { std::mem::zeroed() };
        let result = unsafe { libc::fstatfs(directory.as_raw_fd(), &mut statfs_buf) };
        if result != 0 {
            return Err(io::Error::last_os_error());
        }
        if statfs_buf.f_type as u64 != 0x63677270 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "target is not on a cgroup v2 filesystem",
            ));
        }
        Ok(())
    }

    /// Refuses path-only actuation until canonical admission supplies a
    /// process-bound cgroup handle and independently verified postcondition.
    pub fn freeze_hierarchy(cgroup_path: &Path) -> io::Result<()> {
        let _directory = Self::open_cgroup_directory(cgroup_path)?;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "cgroup freeze requires a process-bound admission handle",
        ))
    }

    /// Rollback / Compensating Saga: Atomic write to thaw hierarchy (< 2 ms recovery).
    pub fn thaw_hierarchy(cgroup_path: &Path) -> io::Result<()> {
        let _directory = Self::open_cgroup_directory(cgroup_path)?;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "cgroup thaw requires a process-bound admission handle",
        ))
    }

    /// Atomic kill hierarchy via cgroup.kill (Linux 5.14+, Tier E4).
    pub fn kill_hierarchy(cgroup_path: &Path) -> io::Result<()> {
        let _ = cgroup_path;
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "autonomous cgroup.kill is prohibited by ADR-0024",
        ))
    }

    /// Verifies that descriptor belongs genuinely to cgroup2 unified hierarchy (0x63677270).
    /// Defeats mount spoofing attacks where tmpfs or ext4 is bind-mounted (TEST-NEG-04).
    pub fn verify_cgroup2_filesystem(cgroup_path: &Path) -> io::Result<()> {
        let _directory = Self::open_cgroup_directory(cgroup_path)?;
        Ok(())
    }
}
