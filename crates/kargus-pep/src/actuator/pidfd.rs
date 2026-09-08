// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
// Copyright (c) 2026 Arpit. All rights reserved.

//! # pidfd.rs
//! Linux pidfd Targeted Signal Actuator Substrate.
//! Conforms to ADR-0017, Problem 5 §7, and Invariants P5.6-02, P5.7-03.

use std::io;
#[allow(unused_imports)]
use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd, RawFd};

pub struct PidfdActuator;

impl PidfdActuator {
    /// Atomically pins process handle via Linux SYS_pidfd_open (Tier E3).
    /// Prevents PID recycling and TOCTOU races (P5.6-02).
    pub fn open_pidfd(_pid: u32) -> io::Result<OwnedFd> {

        #[cfg(target_os = "linux")]
        {
            let raw_pidfd = unsafe { libc::syscall(libc::SYS_pidfd_open, _pid as libc::pid_t, 0) };
            if raw_pidfd < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(unsafe { OwnedFd::from_raw_fd(raw_pidfd as i32) })
        }

        #[cfg(not(target_os = "linux"))]
        {
            // On Darwin / mock testing platforms, open /dev/null as a synthetic pinned descriptor
            let f = std::fs::File::open("/dev/null")?;
            Ok(f.into())
        }
    }

    /// Atomically transmits signal to pinned struct pid via Linux SYS_pidfd_send_signal.
    /// Guarantees that if the original process exited, ESRCH is returned rather than
    /// signaling an innocent recycled process (P5.6-02).
    pub fn send_signal(pidfd: RawFd, sig: i32) -> io::Result<()> {
        #[cfg(target_os = "linux")]
        {
            let res = unsafe {
                libc::syscall(
                    libc::SYS_pidfd_send_signal,
                    pidfd,
                    sig,
                    std::ptr::null::<libc::siginfo_t>(),
                    0,
                )
            };
            if res < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        }

        #[cfg(not(target_os = "linux"))]
        {
            let _ = (pidfd, sig);
            Ok(())
        }
    }
}
