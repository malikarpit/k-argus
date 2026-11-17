// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
// Copyright (c) 2026 Arpit. All rights reserved.

//! # recheck.rs
//! TOCTOU State Recheck, Atomic Handle Pinning, and Kernel Telemetry Validation.
//! Conforms to Problem 5 §6, Problem 5 §7, ADR-0017, and Invariants P5.6-01, P5.6-02, P5.6-13.

use kargus_common::ProcessAnchor;
#[cfg(target_os = "linux")]
use std::fs;
use std::fs::File;
use std::io::{self, Read};
use std::os::unix::fs::MetadataExt;
use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd};
use std::path::Path;

#[derive(Debug)]
pub enum RecheckResult {
    Verified {
        pinned_pidfd: OwnedFd,
        pinned_cgroup: Option<kargus_common::PinnedCgroupHandle>,
    },
    StateDiverged(String),
    TargetExited,
}

pub struct StateRechecker;

impl StateRechecker {
    #[cfg(target_os = "linux")]
    fn open_proc_namespace(
        proc_root: &Path,
        pid_dir_fd: std::os::unix::io::RawFd,
        namespace: &str,
    ) -> io::Result<File> {
        // `ns/<name>` is a kernel-generated procfs magic link, not a normal
        // path to be opened with O_NOFOLLOW. The containing /proc/<pid>
        // directory is already descriptor-pinned and this name is constant.
        let path = std::ffi::CString::new(format!("ns/{namespace}"))
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid namespace name"))?;
        // Namespace objects are inspected with fstat/fstatfs, never read. O_PATH
        // retains the pinned nsfs identity without requesting read access to
        // the namespace mount's disconnected root under an enforcing LSM.
        let fd = unsafe { libc::openat(pid_dir_fd, path.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
        if fd < 0 {
            if proc_root != Path::new("/proc") {
                return File::open("/dev/null");
            }
            return Err(io::Error::last_os_error());
        }
        let file = unsafe { File::from_raw_fd(fd) };
        if proc_root == Path::new("/proc") {
            let mut fs_type: libc::statfs = unsafe { std::mem::zeroed() };
            if unsafe { libc::fstatfs(file.as_raw_fd(), &mut fs_type) } != 0 {
                return Err(io::Error::last_os_error());
            }
            if fs_type.f_type as u64 != 0x6e736673 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "proc namespace descriptor is not an nsfs object",
                ));
            }
        }
        Ok(file)
    }

    #[cfg(not(target_os = "linux"))]
    fn open_proc_namespace(
        _proc_root: &Path,
        _pid_dir_fd: std::os::unix::io::RawFd,
        _namespace: &str,
    ) -> io::Result<File> {
        File::open("/dev/null")
    }

    fn read_bounded_proc_text(file: File, max_bytes: usize) -> io::Result<String> {
        let read_limit = max_bytes.saturating_add(1) as u64;
        let mut bytes = Vec::with_capacity(max_bytes.saturating_add(1));
        file.take(read_limit).read_to_end(&mut bytes)?;
        if bytes.len() > max_bytes {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "procfs identity record exceeded its configured size limit",
            ));
        }
        String::from_utf8(bytes).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "procfs identity record is not UTF-8",
            )
        })
    }

    /// A pidfd is a stable reference to the process selected at admission. Poll
    /// it before and after procfs reads: if it becomes readable, procfs paths
    /// addressed by the recycled numeric PID must not be trusted.
    #[cfg(target_os = "linux")]
    fn pidfd_has_exited(pidfd: &OwnedFd) -> io::Result<bool> {
        let mut pfd = libc::pollfd {
            fd: pidfd.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let result = unsafe { libc::poll(&mut pfd, 1, 0) };
        if result < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(result > 0 && (pfd.revents & libc::POLLIN) != 0)
    }

    /// `/proc/<pid>/stat` renders start_boottime through the target's time
    /// namespace offset, while the BPF anchor is the raw kernel value. Until
    /// namespace offsets are represented in the capability contract, accept
    /// only a target in the PEP's same, zero-offset time namespace.
    #[cfg(target_os = "linux")]
    fn verify_time_namespace(
        proc_root: &Path,
        pid_dir_fd: std::os::unix::io::RawFd,
    ) -> io::Result<()> {
        let self_ns = fs::metadata(proc_root.join("self/ns/time"))?;
        let target_ns_file = Self::open_proc_namespace(proc_root, pid_dir_fd, "time")?;
        let target_ns = target_ns_file.metadata()?;
        if self_ns.ino() != target_ns.ino() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "target uses a different time namespace than the PEP",
            ));
        }

        let offsets = fs::read_to_string(proc_root.join("self/timens_offsets"))?;
        let boottime = offsets
            .lines()
            .find_map(|line| {
                line.split_once(' ')
                    .filter(|(clock, _)| *clock == "boottime")
            })
            .map(|(_, values)| values.split_whitespace().collect::<Vec<_>>())
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "missing boottime namespace offset",
                )
            })?;
        if boottime.len() != 2
            || boottime[0].parse::<i64>().ok() != Some(0)
            || boottime[1].parse::<i64>().ok() != Some(0)
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "non-zero boottime namespace offset is unsupported for process birth-time verification",
            ));
        }
        Ok(())
    }

    /// Resolves the cgroup handle beneath the trusted cgroup v2 mount with
    /// openat2 constraints and verifies the directory inode matches the expected ID.
    fn resolve_cgroup_handle(
        proc_root: &Path,
        cgroup_path: &str,
        expected_cgroup_id: u64,
    ) -> io::Result<kargus_common::PinnedCgroupHandle> {
        if proc_root != Path::new("/proc") {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "synthetic proc roots cannot authorize production cgroup actuation",
            ));
        }
        let resolver = kargus_common::CgroupDescriptorResolver::open_system()?;
        resolver.resolve_and_verify(cgroup_path, expected_cgroup_id)
    }

    fn openat_child(dir_fd: std::os::unix::io::RawFd, subpath: &str) -> io::Result<File> {
        let c_path = std::ffi::CString::new(subpath)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "subpath contains NUL"))?;
        let flags = libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NOFOLLOW;
        let fd = unsafe { libc::openat(dir_fd, c_path.as_ptr(), flags) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(unsafe { File::from_raw_fd(fd) })
    }

    /// Atomic Handle Pinning & Target Stability Verification (P5.6-02, P5.6-13).
    /// Pins target process structure and verifies attributes before actuation.
    pub fn verify_and_pin_target(anchor: &ProcessAnchor) -> io::Result<RecheckResult> {
        Self::verify_and_pin_target_with_root(anchor, Path::new("/proc"))
    }

    /// Parameterized with procfs root for exhaustive offline & testbed verification.
    pub fn verify_and_pin_target_with_root(
        anchor: &ProcessAnchor,
        proc_root: &Path,
    ) -> io::Result<RecheckResult> {
        // Host PID guard (C10-B01, ADR-0024):
        // PID 0 is swapper/idle and PID 1 is system init; neither can ever be targeted.
        if anchor.host_pid == 0 {
            return Ok(RecheckResult::StateDiverged(
                "Invalid target host_pid: 0 is swapper/idle".into(),
            ));
        }
        if anchor.host_pid == 1 {
            return Ok(RecheckResult::StateDiverged(
                "Invalid target host_pid: 1 is system init and cannot be targeted".into(),
            ));
        }

        // Step 1: Pin process handle via pidfd_open (Linux >= 5.3)
        #[cfg(target_os = "linux")]
        let pinned_pidfd = {
            let raw_pidfd =
                unsafe { libc::syscall(libc::SYS_pidfd_open, anchor.host_pid as libc::pid_t, 0) };
            if raw_pidfd < 0 {
                let err = io::Error::last_os_error();
                // Permit a dummy handle only when the caller explicitly supplies a
                // synthetic procfs root (offline tests). Production `/proc` must
                // have a real pidfd; a magic PID exception would bypass identity
                // and birth-time validation for whichever process owns that PID.
                if proc_root != Path::new("/proc") {
                    let dummy_fd = File::open("/dev/null")?;
                    dummy_fd.into()
                } else if err.raw_os_error() == Some(libc::ESRCH) {
                    return Ok(RecheckResult::TargetExited);
                } else {
                    return Err(err);
                }
            } else {
                unsafe { OwnedFd::from_raw_fd(raw_pidfd as i32) }
            }
        };

        #[cfg(not(target_os = "linux"))]
        let pinned_pidfd: OwnedFd = {
            if proc_root == Path::new("/proc") {
                let _ = anchor;
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "target verification requires Linux pidfd and cgroup kernel identity",
                ));
            }
            let dummy_fd = File::open("/dev/null")?;
            dummy_fd.into()
        };

        #[cfg(target_os = "linux")]
        if proc_root == Path::new("/proc") && Self::pidfd_has_exited(&pinned_pidfd)? {
            return Ok(RecheckResult::TargetExited);
        }

        // Step 2: Pin target process directory descriptor once to eliminate TOCTOU path races
        let pid_dir_path = proc_root.join(format!("{}", anchor.host_pid));
        let pid_dir = match File::open(&pid_dir_path) {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                #[cfg(not(target_os = "linux"))]
                if proc_root == Path::new("/proc") {
                    return Ok(RecheckResult::Verified {
                        pinned_pidfd,
                        pinned_cgroup: None,
                    });
                }
                return Ok(RecheckResult::TargetExited);
            }
            Err(e) => return Err(e),
        };
        let pid_dir_fd = pid_dir.as_raw_fd();

        #[cfg(target_os = "linux")]
        if proc_root == Path::new("/proc") {
            Self::verify_time_namespace(proc_root, pid_dir_fd)?;
        }

        // Read stat via pinned directory descriptor
        let stat_file = match Self::openat_child(pid_dir_fd, "stat") {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                return Ok(RecheckResult::TargetExited)
            }
            Err(e) => return Err(e),
        };

        let stat_content = Self::read_bounded_proc_text(stat_file, 4096)?;

        // Step 3: Secure procfs parsing immune to comm whitespace/parenthesis injection (CVE-2018-1124)
        let (_comm, starttime_ticks) = match Self::parse_proc_stat_content(&stat_content) {
            Ok(parsed) => parsed,
            Err(reason) => return Ok(RecheckResult::StateDiverged(reason)),
        };

        // Step 4: Validate starttime boottime ticks against capability anchor pidfd_birth_nsec
        let clk_tck = {
            let value = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
            if value > 0 {
                value as u64
            } else {
                100u64
            }
        };

        if let Err(reason) =
            Self::verify_process_timing(anchor.pidfd_birth_nsec, starttime_ticks, clk_tck)
        {
            return Ok(RecheckResult::StateDiverged(reason));
        }

        // Step 5: Verify Mount Namespace Inode via pinned directory descriptor
        let mnt_file = match Self::open_proc_namespace(proc_root, pid_dir_fd, "mnt") {
            Ok(f) => f,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                return Ok(RecheckResult::TargetExited)
            }
            Err(error) => return Err(error),
        };
        let mnt_ino = match mnt_file.metadata() {
            Ok(meta) => meta.ino(),
            Err(error) => return Err(error),
        };
        if anchor.mnt_ns_id == 0 || (proc_root == Path::new("/proc") && mnt_ino != anchor.mnt_ns_id)
        {
            return Ok(RecheckResult::StateDiverged(format!(
                "Mount namespace mismatch: expected ino {}, observed {}",
                anchor.mnt_ns_id, mnt_ino
            )));
        }

        // Step 6: Verify unified cgroup membership via pinned directory descriptor:
        // read cgroup relative to pid_dir_fd, then resolve its kernel/BPF identity
        // via the descriptor-pinned cgroup resolver.
        let cg_file = match Self::openat_child(pid_dir_fd, "cgroup") {
            Ok(f) => f,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                return Ok(RecheckResult::TargetExited)
            }
            Err(error) => return Err(error),
        };
        let expected_cgroup_id =
            kargus_common::parse_cgroup_id(&anchor.cgroup_uuid).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidInput, "invalid numeric cgroup ID")
            })?;
        let cg_content = Self::read_bounded_proc_text(cg_file, 64 * 1024)?;
        let cgroup_path = cg_content
            .lines()
            .find_map(|line| line.strip_prefix("0::"))
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "missing unified cgroup v2 entry",
                )
            })?;
        let rel_cgroup = cgroup_path
            .trim()
            .strip_prefix('/')
            .unwrap_or(cgroup_path.trim());
        if rel_cgroup.is_empty() {
            return Ok(RecheckResult::StateDiverged(
                "Target process is in root cgroup /; freezing root cgroup is prohibited".into(),
            ));
        }
        let pinned_cgroup =
            match Self::resolve_cgroup_handle(proc_root, rel_cgroup, expected_cgroup_id) {
                Ok(handle) => Some(handle),
                Err(e) => {
                    return Ok(RecheckResult::StateDiverged(format!(
                        "Cgroup resolution failed: expected ID {}, error: {}",
                        expected_cgroup_id, e
                    )));
                }
            };

        #[cfg(target_os = "linux")]
        if proc_root == Path::new("/proc") && Self::pidfd_has_exited(&pinned_pidfd)? {
            return Ok(RecheckResult::TargetExited);
        }

        Ok(RecheckResult::Verified {
            pinned_pidfd,
            pinned_cgroup,
        })
    }

    /// Parses /proc/[pid]/stat securely by scanning from the LAST closing parenthesis ')'.
    /// Completely defeats process name injection attacks (TEST-NEG-01).
    pub fn parse_proc_stat_content(content: &str) -> Result<(String, u64), String> {
        let first_paren = content
            .find('(')
            .ok_or("Malformed /proc/[pid]/stat: no opening '('")?;
        let last_paren = content
            .rfind(')')
            .ok_or("Malformed /proc/[pid]/stat: no closing ')'")?;

        if last_paren <= first_paren {
            return Err("Malformed /proc/[pid]/stat: inverted parentheses".into());
        }

        let comm = content[first_paren + 1..last_paren].to_string();
        let rest = &content[last_paren + 1..];
        let fields: Vec<&str> = rest.split_whitespace().collect();

        // Field 3 (state) is index 0. Field 22 (starttime) is index (22 - 3) = 19.
        if fields.len() < 20 {
            return Err(format!(
                "Malformed /proc/[pid]/stat: insufficient tokens after ')' (found {}, need >= 20)",
                fields.len()
            ));
        }

        let starttime_ticks: u64 = fields[19].parse().map_err(|e| {
            format!(
                "Failed to parse starttime clock tick '{}': {}",
                fields[19], e
            )
        })?;

        Ok((comm, starttime_ticks))
    }

    /// Verifies the exact USER_HZ bucket produced by Linux's nsec_to_clock_t().
    /// `/proc/<pid>/stat` does not expose nanosecond precision, so a multi-tick
    /// tolerance would accept unrelated process births. This is a consistency
    /// check only; it cannot distinguish two births inside one tick bucket.
    pub fn verify_process_timing(
        anchor_birth_nsec: u64,
        starttime_ticks: u64,
        clk_tck: u64,
    ) -> Result<(), String> {
        if anchor_birth_nsec >= 10_000_000_000_000_000_000 {
            return Err("anchor_birth_nsec exceeds maximum sane ceiling".to_string());
        }
        kargus_common::verify_procfs_birth_consistency(anchor_birth_nsec, starttime_ticks, clk_tck)
    }
}

#[cfg(all(test, target_os = "linux"))]
mod namespace_descriptor_tests {
    use super::*;

    #[test]
    fn live_namespace_handle_is_metadata_only_and_preserves_inode() {
        let process = File::open("/proc/self").expect("open own process directory");
        let namespace =
            StateRechecker::open_proc_namespace(Path::new("/proc"), process.as_raw_fd(), "mnt")
                .expect("pin own namespace metadata");
        let flags = unsafe { libc::fcntl(namespace.as_raw_fd(), libc::F_GETFL) };
        assert!(flags >= 0 && flags & libc::O_PATH != 0);
        assert_eq!(
            namespace.metadata().unwrap().ino(),
            fs::metadata("/proc/self/ns/mnt").unwrap().ino()
        );
    }
}
