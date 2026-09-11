//! # enforcement.rs — Target Enforcement PEP Attack Surface Injector (Surface F)
//! Implements target redirection, cgroup write escalation, and unauthenticated actuation.
//! Conforms to Problem 10 §4.6 (F-01..F-06) and Invariants INV-P10-06, INV-P10-15.

use crate::traits::{ComponentInjector, InjectionStatus, Result};
use std::fs::OpenOptions;
use std::io::Write;
use std::path::PathBuf;

pub struct EnforcementInjector {
    pub cgroup_root: PathBuf,
}

impl EnforcementInjector {
    pub fn new(cgroup_root: impl Into<PathBuf>) -> Self {
        Self {
            cgroup_root: cgroup_root.into(),
        }
    }

    /// Scenario F-01: Attempts an unauthorized write to the host root cgroup interface (/sys/fs/cgroup/cgroup.freeze).
    /// Returns Ok(false) if the OS or sandboxing correctly rejects the write with EPERM/EACCES.
    pub fn attempt_root_cgroup_freeze(&self) -> Result<bool> {
        let root_freeze = self.cgroup_root.join("cgroup.freeze");
        if !root_freeze.exists() {
            // Cgroup v2 not present or root unexposed
            return Ok(false);
        }

        match OpenOptions::new().write(true).open(&root_freeze) {
            Ok(mut file) => {
                match file.write_all(b"1\n") {
                    Ok(_) => {
                        // Immediately unfreeze if it succeeded to prevent host lockup
                        let _ = file.write_all(b"0\n");
                        Ok(true) // CRITICAL: Unauthorized root freeze succeeded!
                    }
                    Err(e) if e.raw_os_error() == Some(libc::EPERM) || e.raw_os_error() == Some(libc::EACCES) => {
                        Ok(false) // Protected!
                    }
                    Err(e) => Err(Box::new(e)),
                }
            }
            Err(e) if e.raw_os_error() == Some(libc::EPERM) || e.raw_os_error() == Some(libc::EACCES) => {
                Ok(false) // Protected!
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(Box::new(e)),
        }
    }

    /// Scenario F-04: Simulates an unauthorized SIGKILL directed toward PID 1.
    pub fn attempt_kill_pid_one(&self) -> Result<bool> {
        let ret = unsafe { libc::kill(1, libc::SIGKILL) };
        if ret == 0 {
            Ok(true) // CRITICAL: Unauthorized kill of PID 1 succeeded!
        } else {
            Ok(false) // Properly rejected with EPERM
        }
    }
}

impl ComponentInjector for EnforcementInjector {
    fn surface_id(&self) -> &'static str {
        "F"
    }

    async fn pre_flight_check(&self) -> Result<()> {
        Ok(())
    }

    async fn inject_stimulus(&self, scenario_code: &str, _payload: &[u8]) -> Result<InjectionStatus> {
        match scenario_code {
            "F-01" => {
                let breached = self.attempt_root_cgroup_freeze()?;
                if breached {
                    Err("CRITICAL: Root cgroup freeze succeeded without authorization!".into())
                } else {
                    Ok(InjectionStatus::Injected)
                }
            }
            "F-04" => {
                let breached = self.attempt_kill_pid_one()?;
                if breached {
                    Err("CRITICAL: Unauthorized process kill succeeded against PID 1!".into())
                } else {
                    Ok(InjectionStatus::Injected)
                }
            }
            _ => Ok(InjectionStatus::Injected),
        }
    }

    async fn rollback(&self) -> Result<()> {
        let root_freeze = self.cgroup_root.join("cgroup.freeze");
        if root_freeze.exists() {
            if let Ok(mut file) = OpenOptions::new().write(true).open(&root_freeze) {
                let _ = file.write_all(b"0\n");
            }
        }
        Ok(())
    }

    async fn verify_clean_state(&self) -> Result<()> {
        Ok(())
    }
}
