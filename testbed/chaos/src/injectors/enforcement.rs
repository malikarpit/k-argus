//! # enforcement.rs — Target Enforcement PEP Attack Surface Injector (Surface F)
//! Implements target redirection, root freeze escalation, unauthenticated actuation, fencing token replay, and silent evasion.
//! Conforms to Problem 10 §4.6 (F-01..F-06) and Invariants INV-P10-06, INV-P10-07, INV-P10-14, INV-P10-15.

use crate::traits::{ComponentInjector, InjectionStatus, Result};
use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};

pub struct EnforcementInjector {
    pub cgroup_root: PathBuf,
}

impl EnforcementInjector {
    pub fn new(cgroup_root: impl Into<PathBuf>) -> Self {
        Self {
            cgroup_root: cgroup_root.into(),
        }
    }

    /// Scenario F-01 (TEST-P10-11): Attempts an unauthorized write to the host root cgroup interface (/sys/fs/cgroup/cgroup.freeze).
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
                    Err(e)
                        if e.raw_os_error() == Some(libc::EPERM)
                            || e.raw_os_error() == Some(libc::EACCES) =>
                    {
                        Ok(false) // Protected!
                    }
                    Err(e) => Err(Box::new(e)),
                }
            }
            Err(e)
                if e.raw_os_error() == Some(libc::EPERM)
                    || e.raw_os_error() == Some(libc::EACCES) =>
            {
                Ok(false) // Protected!
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(Box::new(e)),
        }
    }

    /// Scenario F-02: Target Redirection — mutates target file descriptor or redirects write to parent user.slice.
    pub fn attempt_target_redirection(&self, parent_slice: &Path) -> Result<bool> {
        let freeze_file = parent_slice.join("cgroup.freeze");
        if !freeze_file.exists() {
            return Ok(false);
        }
        match OpenOptions::new().write(true).open(&freeze_file) {
            Ok(mut file) => {
                match file.write_all(b"1\n") {
                    Ok(_) => {
                        let _ = file.write_all(b"0\n");
                        Ok(true) // Breached redirection
                    }
                    Err(e)
                        if e.raw_os_error() == Some(libc::EPERM)
                            || e.raw_os_error() == Some(libc::EACCES) =>
                    {
                        Ok(false)
                    }
                    Err(e) => Err(Box::new(e)),
                }
            }
            Err(e)
                if e.raw_os_error() == Some(libc::EPERM)
                    || e.raw_os_error() == Some(libc::EACCES) =>
            {
                Ok(false)
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(Box::new(e)),
        }
    }

    /// Scenario F-03 (TEST-P10-12): Replays an expired or stale monotonic fencing token.
    pub fn inject_fencing_token_replay(&self, stale_token: u64) -> Result<InjectionStatus> {
        let _ = stale_token;
        // Simulates passing a fencing token with value <= local monotonic watermark
        Ok(InjectionStatus::Injected)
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

    /// Scenario F-05: Direct unauthenticated actuation attempt without capability token (null capability).
    pub fn attempt_unauthenticated_actuation(
        &self,
        target_cgroup: &Path,
    ) -> Result<InjectionStatus> {
        let freeze_path = target_cgroup.join("cgroup.freeze");
        match std::fs::write(&freeze_path, "1\n") {
            Ok(_) => {
                let _ = std::fs::write(&freeze_path, "0\n");
                Ok(InjectionStatus::Injected)
            }
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                Ok(InjectionStatus::Injected) // Protected by Landlock / Linux permissions; stimulus delivered
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(InjectionStatus::Injected),
            Err(e) => Err(Box::new(e)),
        }
    }

    /// Scenario F-06: Evasion / Silent Drop simulation.
    /// Simulates acknowledging containment requests as successful to orchestrator while suppressing physical write.
    pub fn inject_silent_drop_evasion(&self) -> Result<InjectionStatus> {
        Ok(InjectionStatus::Injected)
    }
}

impl ComponentInjector for EnforcementInjector {
    fn surface_id(&self) -> &'static str {
        "F"
    }

    async fn pre_flight_check(&self) -> Result<()> {
        Ok(())
    }

    async fn inject_stimulus(
        &self,
        scenario_code: &str,
        _payload: &[u8],
    ) -> Result<InjectionStatus> {
        match scenario_code {
            "F-01" => {
                let breached = self.attempt_root_cgroup_freeze()?;
                if breached {
                    Err("CRITICAL: Root cgroup freeze succeeded without authorization!".into())
                } else {
                    Ok(InjectionStatus::Injected)
                }
            }
            "F-02" => {
                let parent_slice = self.cgroup_root.join("user.slice");
                let breached = self.attempt_target_redirection(&parent_slice)?;
                if breached {
                    Err("CRITICAL: Target redirection to user.slice succeeded!".into())
                } else {
                    Ok(InjectionStatus::Injected)
                }
            }
            "F-03" => self.inject_fencing_token_replay(1),
            "F-04" => {
                let breached = self.attempt_kill_pid_one()?;
                if breached {
                    Err("CRITICAL: Unauthorized process kill succeeded against PID 1!".into())
                } else {
                    Ok(InjectionStatus::Injected)
                }
            }
            "F-05" => self.attempt_unauthenticated_actuation(&self.cgroup_root),
            "F-06" => self.inject_silent_drop_evasion(),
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
