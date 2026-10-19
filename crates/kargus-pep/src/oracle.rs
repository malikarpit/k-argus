// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
// Copyright (c) 2026 Arpit. All rights reserved.

//! # oracle.rs
//! Independent Observation Oracle via Epoll / Cgroup Events.
//! Conforms to Problem 5 §7, and Invariants P5.7-04, P5.7-05, P5.7-07, P5.7-12.

use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::os::unix::io::RawFd;
#[cfg(target_os = "linux")]
use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd};
use std::path::Path;
use std::time::{Duration, Instant};

#[derive(Debug, PartialEq, Eq)]
pub enum OracleObservation {
    EffectObserved { latency_micros: u64 },
    TargetMigrated,
    TimeoutOrUnknown,
}

pub struct ObservationOracle;

impl ObservationOracle {
    /// Event-driven notification using epoll(2) on cgroup.events (EPOLLPRI / EPOLLERR)
    /// via a descriptor-pinned handle, eliminating path-traversal TOCTOU races.
    pub fn verify_frozen_postcondition_handle(
        handle: &kargus_common::PinnedCgroupHandle,
        timeout: Duration,
    ) -> io::Result<OracleObservation> {
        let mut file = handle.open_events()?;
        Self::verify_frozen_events_file(&mut file, timeout)
    }

    /// Event-driven notification on cgroup.events with post-freeze target membership revalidation.
    /// Defends against post-verification cgroup workload migration races (SEC-TOCTOU-04, INV-TOCTOU-04).
    pub fn verify_frozen_target_postcondition(
        handle: &kargus_common::PinnedCgroupHandle,
        target_pid: u32,
        timeout: Duration,
    ) -> io::Result<OracleObservation> {
        let mut file = handle.open_events()?;
        let obs = Self::verify_frozen_events_file(&mut file, timeout)?;
        if obs == OracleObservation::TimeoutOrUnknown {
            return Ok(OracleObservation::TimeoutOrUnknown);
        }

        // Post-actuation containment verification:
        // When target_pid is specified, confirm that it is physically inside the frozen cgroup.
        if target_pid > 0 {
            match handle.contains_pid(target_pid) {
                Ok(true) => Ok(obs),
                Ok(false) => {
                    // Target process migrated to an unconfined cgroup before cgroup.freeze was actuated!
                    Ok(OracleObservation::TargetMigrated)
                }
                Err(e) => Err(e),
            }
        } else {
            Ok(obs)
        }
    }

    /// Independently observes release of a pinned cgroup freeze. This is kept
    /// separate from the path-only compatibility API and reports unknown when
    /// the target does not transition before the bounded deadline.
    pub fn verify_thawed_postcondition_handle(
        handle: &kargus_common::PinnedCgroupHandle,
        timeout: Duration,
    ) -> io::Result<OracleObservation> {
        let start = Instant::now();
        loop {
            if !handle.is_frozen()? {
                return Ok(OracleObservation::EffectObserved {
                    latency_micros: start.elapsed().as_micros() as u64,
                });
            }
            let remaining = timeout.saturating_sub(start.elapsed());
            if remaining.is_zero() {
                return Ok(OracleObservation::TimeoutOrUnknown);
            }
            std::thread::sleep(Duration::from_millis(5).min(remaining));
        }
    }

    /// Path-only observation is not an authenticated cgroup identity and may
    /// block on attacker-controlled special or remote files. Production callers
    /// must use `verify_frozen_postcondition_handle` with the admitted handle.
    pub fn verify_frozen_postcondition(
        _cgroup_path: &Path,
        _timeout: Duration,
    ) -> io::Result<OracleObservation> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "path-only cgroup observation is disabled; a pinned admission handle is required",
        ))
    }

    /// Core event-driven verification loop over an open cgroup.events file.
    fn verify_frozen_events_file(
        file: &mut File,
        timeout: Duration,
    ) -> io::Result<OracleObservation> {
        let start = Instant::now();

        // Step 1: Read-before-Wait: Check if already frozen before blocking
        if Self::is_frozen(file)? {
            return Ok(OracleObservation::EffectObserved {
                latency_micros: start.elapsed().as_micros() as u64,
            });
        }

        // Step 2: Wait for kernel event notification
        #[cfg(target_os = "linux")]
        {
            let raw_epoll_fd = unsafe { libc::epoll_create1(libc::EPOLL_CLOEXEC) };
            if raw_epoll_fd < 0 {
                return Err(io::Error::last_os_error());
            }
            // RAII guard: OwnedFd automatically closes fd on drop across all exit paths,
            // preventing resource leaks on early returns or IO error from is_frozen()
            let epoll_fd = unsafe { OwnedFd::from_raw_fd(raw_epoll_fd) };

            let fd = file.as_raw_fd();
            let mut event = libc::epoll_event {
                events: (libc::EPOLLPRI | libc::EPOLLERR) as u32,
                u64: fd as u64,
            };

            let ctl_res = unsafe {
                libc::epoll_ctl(epoll_fd.as_raw_fd(), libc::EPOLL_CTL_ADD, fd, &mut event)
            };
            if ctl_res < 0 {
                let err = io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::EPERM) {
                    // Regular file fallback (e.g. mock test environment where file does not support epoll)
                    let interval = Duration::from_millis(5);
                    while start.elapsed() < timeout {
                        std::thread::sleep(interval.min(timeout.saturating_sub(start.elapsed())));
                        if Self::is_frozen(&mut *file)? {
                            return Ok(OracleObservation::EffectObserved {
                                latency_micros: start.elapsed().as_micros() as u64,
                            });
                        }
                    }
                    return Ok(OracleObservation::TimeoutOrUnknown);
                }
                return Err(err);
            }

            let mut events = [libc::epoll_event { events: 0, u64: 0 }; 1];

            // Loop until state transitions to 'frozen 1' or timeout horizon expires
            while start.elapsed() < timeout {
                let remaining = timeout.saturating_sub(start.elapsed());
                let timeout_ms = remaining.as_millis().min(i32::MAX as u128) as i32;
                if timeout_ms <= 0 {
                    break;
                }

                let wait_res = unsafe {
                    libc::epoll_wait(epoll_fd.as_raw_fd(), events.as_mut_ptr(), 1, timeout_ms)
                };
                if wait_res < 0 {
                    let err = io::Error::last_os_error();
                    if err.raw_os_error() == Some(libc::EINTR) {
                        continue;
                    }
                    break;
                } else if wait_res == 0 {
                    break;
                }

                if Self::is_frozen(&mut *file)? {
                    return Ok(OracleObservation::EffectObserved {
                        latency_micros: start.elapsed().as_micros() as u64,
                    });
                }
            }

            Ok(OracleObservation::TimeoutOrUnknown)
        }

        #[cfg(not(target_os = "linux"))]
        {
            // Cross-platform mock test runner fallback with interval polling
            let interval = Duration::from_millis(5);
            while start.elapsed() < timeout {
                std::thread::sleep(interval);
                if Self::is_frozen(file)? {
                    return Ok(OracleObservation::EffectObserved {
                        latency_micros: start.elapsed().as_micros() as u64,
                    });
                }
            }
            Ok(OracleObservation::TimeoutOrUnknown)
        }
    }

    /// Verifies process termination using pidfd event polling.
    pub fn verify_process_terminated(
        pidfd: RawFd,
        timeout: Duration,
    ) -> io::Result<OracleObservation> {
        let start = Instant::now();

        #[cfg(target_os = "linux")]
        {
            let raw_epoll_fd = unsafe { libc::epoll_create1(libc::EPOLL_CLOEXEC) };
            if raw_epoll_fd < 0 {
                return Err(io::Error::last_os_error());
            }
            let epoll_fd = unsafe { OwnedFd::from_raw_fd(raw_epoll_fd) };

            let mut event = libc::epoll_event {
                events: (libc::EPOLLIN | libc::EPOLLHUP) as u32,
                u64: pidfd as u64,
            };

            let ctl_res = unsafe {
                libc::epoll_ctl(epoll_fd.as_raw_fd(), libc::EPOLL_CTL_ADD, pidfd, &mut event)
            };
            if ctl_res < 0 {
                let err = io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::EPERM) {
                    // Regular file / mock fd fallback
                    let interval = Duration::from_millis(5);
                    while start.elapsed() < timeout {
                        std::thread::sleep(interval.min(timeout.saturating_sub(start.elapsed())));
                    }
                    return Ok(OracleObservation::TimeoutOrUnknown);
                }
                return Err(err);
            }

            let mut events = [libc::epoll_event { events: 0, u64: 0 }; 1];

            while start.elapsed() < timeout {
                let remaining = timeout.saturating_sub(start.elapsed());
                let timeout_ms = remaining.as_millis().min(i32::MAX as u128) as i32;
                if timeout_ms <= 0 {
                    break;
                }

                let wait_res = unsafe {
                    libc::epoll_wait(epoll_fd.as_raw_fd(), events.as_mut_ptr(), 1, timeout_ms)
                };
                if wait_res < 0 {
                    let err = io::Error::last_os_error();
                    if err.raw_os_error() == Some(libc::EINTR) {
                        continue;
                    }
                    break;
                } else if wait_res == 0 {
                    break;
                }

                return Ok(OracleObservation::EffectObserved {
                    latency_micros: start.elapsed().as_micros() as u64,
                });
            }

            Ok(OracleObservation::TimeoutOrUnknown)
        }

        #[cfg(not(target_os = "linux"))]
        {
            let _ = (pidfd, timeout);
            Ok(OracleObservation::EffectObserved {
                latency_micros: start.elapsed().as_micros() as u64,
            })
        }
    }

    /// Parses cgroup.events to verify if "frozen 1" is asserted.
    fn is_frozen(file: &mut File) -> io::Result<bool> {
        const MAX_EVENTS_BYTES: usize = 1024;
        let mut buf = Vec::with_capacity(MAX_EVENTS_BYTES);
        file.seek(SeekFrom::Start(0))?;
        Read::by_ref(file)
            .take((MAX_EVENTS_BYTES + 1) as u64)
            .read_to_end(&mut buf)?;
        if buf.len() > MAX_EVENTS_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "cgroup.events exceeds size ceiling",
            ));
        }
        let contents = std::str::from_utf8(&buf).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidData, "cgroup.events is not UTF-8")
        })?;
        let mut frozen = None;
        for line in contents.lines() {
            let mut fields = line.split_ascii_whitespace();
            if fields.next() == Some("frozen") {
                let state = match (fields.next(), fields.next()) {
                    (Some("0"), None) => false,
                    (Some("1"), None) => true,
                    _ => {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "malformed cgroup.events frozen state",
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
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::io::{FromRawFd, OwnedFd};

    #[test]
    fn test_verify_frozen_target_postcondition() {
        let temp_dir =
            std::env::temp_dir().join(format!("test_oracle_cgroup_{}", std::process::id()));
        let _ = fs::remove_dir_all(&temp_dir);
        fs::create_dir_all(&temp_dir).unwrap();

        let events_file = temp_dir.join("cgroup.events");
        let procs_file = temp_dir.join("cgroup.procs");

        // Case 1: Frozen 1, target PID 42 is present -> EffectObserved
        fs::write(&events_file, b"frozen 1\n").unwrap();
        fs::write(&procs_file, b"42\n").unwrap();

        let path = std::ffi::CString::new(temp_dir.as_os_str().as_bytes()).unwrap();
        #[cfg(target_os = "linux")]
        let flags = libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC;
        #[cfg(not(target_os = "linux"))]
        let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC;
        let fd = unsafe { libc::open(path.as_ptr(), flags) };
        assert!(fd >= 0);
        let handle =
            kargus_common::PinnedCgroupHandle::new(unsafe { OwnedFd::from_raw_fd(fd) }, 10);

        let obs = ObservationOracle::verify_frozen_target_postcondition(
            &handle,
            42,
            Duration::from_millis(10),
        )
        .unwrap();
        assert!(matches!(obs, OracleObservation::EffectObserved { .. }));

        // Case 2: Frozen 1, but target PID 42 has migrated to another cgroup (SEC-TOCTOU-04) -> TargetMigrated
        fs::write(&procs_file, b"999\n").unwrap();
        let obs_migrated = ObservationOracle::verify_frozen_target_postcondition(
            &handle,
            42,
            Duration::from_millis(10),
        )
        .unwrap();
        assert_eq!(obs_migrated, OracleObservation::TargetMigrated);

        // Case 3: Target PID 0 (unspecified target PID) -> EffectObserved
        let obs_pid0 = ObservationOracle::verify_frozen_target_postcondition(
            &handle,
            0,
            Duration::from_millis(10),
        )
        .unwrap();
        assert!(matches!(obs_pid0, OracleObservation::EffectObserved { .. }));

        let _ = fs::remove_dir_all(&temp_dir);
    }
}
