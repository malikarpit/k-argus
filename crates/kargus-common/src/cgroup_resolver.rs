// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
// Copyright (c) 2026 Arpit. All rights reserved.

//! # cgroup_resolver.rs
//!
//! Kernel-Enforced Descriptor-Pinned Cgroup Resolution and Actuation Substrate.
//! Conforms to ADR-0017, ADR-0024, FIX-005, FIX-014, and Problem 5 §7.
//!
//! ## Design & Threat Model
//! In Linux cgroup v2, a workload's identity is defined by its numeric cgroup directory
//! inode ID (emitted by in-kernel `bpf_get_current_cgroup_id()`).
//!
//! Traditional tools turn this into a path string (e.g. `/sys/fs/cgroup/docker/...`)
//! and perform string concatenation followed by `std::fs::File::open(...)`.
//! This introduces fatal TOCTOU and symlink-traversal vulnerabilities:
//! 1. An adversary can swap a parent directory or place a symlink beneath `/sys/fs/cgroup/`
//!    between permission check and actuation, causing privileged writes to arbitrary files.
//! 2. Path-based resolution can migrate between stat and write if cgroups are recreated.
//!
//! This module eliminates path-based TOCTOU entirely:
//! - Opens the fixed `/sys/fs/cgroup` hierarchy as a confined root file descriptor (`O_PATH | O_DIRECTORY`).
//! - Resolves relative subdirectories strictly via Linux `openat2(2)` with flags:
//!   `RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS | RESOLVE_NO_XDEV`.
//! - Atomically checks `fstat(dir_fd).st_ino == expected_cgroup_id`.
//! - Retains an `OwnedFd` handle to the pinned cgroup directory (`PinnedCgroupHandle`).
//! - Exposes a pinned descriptor and bounded event observation; mutating control
//!   files are kept in the PEP crate so common callers cannot bypass admission.

use std::fs::File;
use std::io::{self, Read};
#[allow(unused_imports)]
use std::os::unix::fs::MetadataExt;
use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd, RawFd};
#[allow(unused_imports)]
use std::path::Path;

#[allow(dead_code)]
#[repr(C)]
struct OpenHow {
    flags: u64,
    mode: u64,
    resolve: u64,
}

#[allow(dead_code)]
const RESOLVE_NO_MAGICLINKS: u64 = 0x02;
#[allow(dead_code)]
const RESOLVE_NO_SYMLINKS: u64 = 0x04;
#[allow(dead_code)]
const RESOLVE_BENEATH: u64 = 0x08;
#[allow(dead_code)]
const RESOLVE_NO_XDEV: u64 = 0x01;
#[allow(dead_code)]
const CGROUP2_SUPER_MAGIC: libc::c_long = 0x6367_7270;

/// A pinned, kernel-verified descriptor handle to a specific cgroup-v2 directory.
/// The common crate exposes identity and read-only observation only.
#[derive(Debug)]
pub struct PinnedCgroupHandle {
    dir_fd: OwnedFd,
    cgroup_id: u64,
}

impl PinnedCgroupHandle {
    /// Creates a handle from an owned descriptor after the resolver has verified it.
    #[allow(dead_code)]
    pub fn new(dir_fd: OwnedFd, cgroup_id: u64) -> Self {
        Self { dir_fd, cgroup_id }
    }

    /// The 64-bit cgroup-v2 directory inode ID verified at resolution time.
    #[inline]
    pub fn cgroup_id(&self) -> u64 {
        self.cgroup_id
    }

    /// Access the raw file descriptor of the pinned directory.
    #[inline]
    pub fn as_raw_fd(&self) -> RawFd {
        self.dir_fd.as_raw_fd()
    }

    /// Opens `cgroup.events` via `openat(O_RDONLY | O_NOFOLLOW)`.
    pub fn open_events(&self) -> io::Result<File> {
        self.open_child_file_read("cgroup.events")
    }

    /// Reads `cgroup.events` and returns whether the cgroup is currently in state `frozen 1`.
    pub fn is_frozen(&self) -> io::Result<bool> {
        let mut file = self.open_events()?;
        const MAX_EVENTS_BYTES: usize = 1024;
        let mut content = Vec::with_capacity(MAX_EVENTS_BYTES);
        Read::by_ref(&mut file)
            .take((MAX_EVENTS_BYTES + 1) as u64)
            .read_to_end(&mut content)?;
        if content.len() > MAX_EVENTS_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "cgroup.events exceeds its bounded kernel-file size",
            ));
        }
        let content = std::str::from_utf8(&content).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidData, "cgroup.events is not UTF-8")
        })?;
        let mut frozen = None;
        for line in content.lines() {
            let mut fields = line.split_ascii_whitespace();
            if fields.next() == Some("frozen") {
                let state = match (fields.next(), fields.next()) {
                    (Some("0"), None) => false,
                    (Some("1"), None) => true,
                    _ => {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "malformed frozen state in cgroup.events",
                        ))
                    }
                };
                if frozen.replace(state).is_some() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "duplicate frozen state in cgroup.events",
                    ));
                }
            }
        }
        frozen.ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "cgroup.events omitted frozen state",
            )
        })
    }

    /// Opens `cgroup.procs` via `openat(O_RDONLY | O_NOFOLLOW)`.
    pub fn open_procs(&self) -> io::Result<File> {
        self.open_child_file_read("cgroup.procs")
    }

    /// Reads `cgroup.procs` and checks whether `pid` is currently registered as a member.
    /// Defends against post-verification cgroup workload migration (SEC-TOCTOU-04, INV-TOCTOU-04).
    pub fn contains_pid(&self, pid: u32) -> io::Result<bool> {
        let mut file = match self.open_procs() {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
            Err(e) => return Err(e),
        };
        const MAX_PROCS_BYTES: usize = 64 * 1024;
        let mut content = Vec::with_capacity(4096);
        Read::by_ref(&mut file)
            .take((MAX_PROCS_BYTES + 1) as u64)
            .read_to_end(&mut content)?;
        if content.len() > MAX_PROCS_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "cgroup.procs exceeds bounded read size limit",
            ));
        }
        let text = match std::str::from_utf8(&content) {
            Ok(t) => t,
            Err(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "cgroup.procs is not UTF-8",
                ))
            }
        };
        for line in text.lines() {
            if let Ok(p) = line.trim().parse::<u32>() {
                if p == pid {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }

    fn open_child_file_read(&self, child_name: &str) -> io::Result<File> {
        let c_name = std::ffi::CString::new(child_name)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "child name contains NUL"))?;

        let flags = libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NOFOLLOW;
        let fd = unsafe { libc::openat(self.dir_fd.as_raw_fd(), c_name.as_ptr(), flags) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(unsafe { File::from_raw_fd(fd) })
    }
}

/// Secure cgroup directory resolver pinned to `/sys/fs/cgroup`.
pub struct CgroupDescriptorResolver {
    #[allow(dead_code)]
    root_fd: OwnedFd,
}

impl CgroupDescriptorResolver {
    /// Opens the default system cgroup v2 hierarchy at `/sys/fs/cgroup`.
    pub fn open_system() -> io::Result<Self> {
        #[cfg(target_os = "linux")]
        {
            if std::mem::size_of::<libc::ino_t>() < std::mem::size_of::<u64>() {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "cgroup identity requires 64-bit kernfs inode numbers",
                ));
            }
            Self::open_at_root(Path::new("/sys/fs/cgroup"))
        }
        #[cfg(not(target_os = "linux"))]
        {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "cgroup v2 resolution requires Linux openat2",
            ))
        }
    }

    /// Opens and validates the fixed system hierarchy. Kept private so callers
    /// cannot mint an actionable handle rooted at an arbitrary filesystem.
    #[cfg(target_os = "linux")]
    fn open_at_root(root_path: &Path) -> io::Result<Self> {
        use std::os::unix::ffi::OsStrExt;

        let path_c = std::ffi::CString::new(root_path.as_os_str().as_bytes())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "root path contains NUL"))?;

        let fd = unsafe {
            libc::open(
                path_c.as_ptr(),
                libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC | libc::O_NOFOLLOW,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let root_fd = unsafe { OwnedFd::from_raw_fd(fd) };
        Self::verify_cgroup2_fd(root_fd.as_raw_fd())?;
        Ok(Self { root_fd })
    }

    #[cfg(target_os = "linux")]
    fn verify_cgroup2_fd(fd: RawFd) -> io::Result<()> {
        let mut statfs_buf: libc::statfs = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstatfs(fd, &mut statfs_buf) } != 0 {
            return Err(io::Error::last_os_error());
        }
        if statfs_buf.f_type != CGROUP2_SUPER_MAGIC {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "resolver root is not a cgroup v2 filesystem",
            ));
        }
        Ok(())
    }

    /// Resolves a relative cgroup path beneath the root using `openat2` and verifies
    /// that the opened directory's inode matches `expected_cgroup_id`.
    ///
    /// # Security Invariants
    /// 1. Reject relative traversal (`..` or `.`).
    /// 2. Confinement enforced by `openat2` flags `RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS`.
    /// 3. Inode comparison `fstat.st_ino == expected_cgroup_id` confirms the kernel object identity.
    pub fn resolve_and_verify(
        &self,
        relative_path: &str,
        expected_cgroup_id: u64,
    ) -> io::Result<PinnedCgroupHandle> {
        if expected_cgroup_id == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "zero cgroup identity is not actionable",
            ));
        }
        if relative_path.is_empty()
            || relative_path.starts_with('/')
            || relative_path
                .split('/')
                .any(|part| part.is_empty() || part == "." || part == "..")
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "cgroup path is empty, non-canonical, or contains traversal components",
            ));
        }

        let relative_c = std::ffi::CString::new(relative_path)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "cgroup path contains NUL"))?;

        #[cfg(target_os = "linux")]
        {
            let how = OpenHow {
                flags: (libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC) as u64,
                mode: 0,
                resolve: RESOLVE_BENEATH
                    | RESOLVE_NO_SYMLINKS
                    | RESOLVE_NO_MAGICLINKS
                    | RESOLVE_NO_XDEV,
            };

            let raw_fd = unsafe {
                libc::syscall(
                    libc::SYS_openat2,
                    self.root_fd.as_raw_fd(),
                    relative_c.as_ptr(),
                    &how as *const OpenHow,
                    std::mem::size_of::<OpenHow>(),
                )
            };

            if raw_fd < 0 {
                return Err(io::Error::last_os_error());
            }

            let dir_fd = unsafe { OwnedFd::from_raw_fd(raw_fd as i32) };
            let dir_file = File::from(dir_fd);
            let metadata = dir_file.metadata()?;
            if !metadata.is_dir() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "resolved cgroup target is not a directory",
                ));
            }
            Self::verify_cgroup2_fd(dir_file.as_raw_fd())?;
            let observed_ino = metadata.ino();

            if observed_ino != expected_cgroup_id {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "cgroup directory inode mismatch: expected {}, observed {}",
                        expected_cgroup_id, observed_ino
                    ),
                ));
            }

            // Keep the exact openat2 descriptor whose identity was checked. O_PATH
            // descriptors are valid dirfds for openat; reopening by pathname would
            // reintroduce a rename/replacement race between check and use.
            Ok(PinnedCgroupHandle::new(dir_file.into(), observed_ino))
        }

        #[cfg(not(target_os = "linux"))]
        {
            let _ = (relative_c, expected_cgroup_id);
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "cgroup v2 resolution requires Linux openat2",
            ))
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::ffi::OsStrExt;

    #[test]
    fn test_pinned_cgroup_handle_bounded_event_observation() {
        let temp_dir = std::env::temp_dir().join(format!("test_cgroup_{}", std::process::id()));
        let _ = fs::remove_dir_all(&temp_dir);
        fs::create_dir_all(&temp_dir).unwrap();

        // This test bypasses resolver provenance only inside this private unit
        // module and exercises read-only descriptor-relative event parsing.
        let events_file = temp_dir.join("cgroup.events");
        fs::write(&events_file, b"frozen 0\n").unwrap();

        let path = std::ffi::CString::new(temp_dir.as_os_str().as_bytes()).unwrap();
        #[cfg(target_os = "linux")]
        let flags = libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC;
        #[cfg(not(target_os = "linux"))]
        let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC;
        let fd = unsafe { libc::open(path.as_ptr(), flags) };
        assert!(fd >= 0);
        let handle = PinnedCgroupHandle::new(unsafe { OwnedFd::from_raw_fd(fd) }, 1);

        // Events check
        fs::write(&events_file, b"populated 1\nfrozen 1\n").unwrap();
        assert!(handle.is_frozen().unwrap());

        fs::write(&events_file, b"populated 1\nfrozen 0\n").unwrap();
        assert!(!handle.is_frozen().unwrap());

        let _ = fs::remove_dir_all(&temp_dir);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn test_traversal_rejection() {
        let temp_dir =
            std::env::temp_dir().join(format!("test_cgroup_trav_{}", std::process::id()));
        let _ = fs::create_dir_all(&temp_dir);

        let path = std::ffi::CString::new(temp_dir.as_os_str().as_bytes()).unwrap();
        let fd = unsafe {
            libc::open(
                path.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        };
        assert!(fd >= 0);
        // The deliberately synthetic root exists only in this module-local test;
        // production callers can obtain roots only via `open_system()`.
        let resolver = CgroupDescriptorResolver {
            root_fd: unsafe { OwnedFd::from_raw_fd(fd) },
        };
        let res = resolver.resolve_and_verify("../etc", 1);
        assert!(res.is_err());
        assert_eq!(res.unwrap_err().kind(), io::ErrorKind::PermissionDenied);

        let _ = fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn test_pinned_cgroup_handle_contains_pid() {
        let temp_dir = std::env::temp_dir().join(format!("test_cgroup_pid_{}", std::process::id()));
        let _ = fs::remove_dir_all(&temp_dir);
        fs::create_dir_all(&temp_dir).unwrap();

        let procs_file = temp_dir.join("cgroup.procs");
        fs::write(&procs_file, b"100\n200\n300\n").unwrap();

        let path = std::ffi::CString::new(temp_dir.as_os_str().as_bytes()).unwrap();
        let fd = unsafe {
            libc::open(
                path.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        };
        assert!(fd >= 0);
        let handle = PinnedCgroupHandle::new(unsafe { OwnedFd::from_raw_fd(fd) }, 42);

        // Positive check: PIDs in cgroup.procs
        assert!(handle.contains_pid(100).unwrap());
        assert!(handle.contains_pid(200).unwrap());
        assert!(handle.contains_pid(300).unwrap());

        // Negative check: PID not in cgroup.procs
        assert!(!handle.contains_pid(400).unwrap());

        // Workload migration simulation (SEC-TOCTOU-04): PID 100 migrates out
        fs::write(&procs_file, b"200\n300\n").unwrap();
        assert!(!handle.contains_pid(100).unwrap());
        assert!(handle.contains_pid(200).unwrap());

        let _ = fs::remove_dir_all(&temp_dir);
    }
}
