//! # injectors/duplicate.rs
//! Fault F3: Packet Duplication Injector via `tc netem duplicate`.
//! Conforms to Problem 11 (§3.3), INV-P11-06, and MR_1.

use super::{FaultError, FaultInjector};
use async_trait::async_trait;
use kargus_common::proto::{FaultClass, FaultParameters};
use std::process::Command;

#[derive(Debug)]
pub struct DuplicateInjector {
    target_interface: String,
    parameters: FaultParameters,
    active: bool,
}

impl DuplicateInjector {
    pub fn new(target_interface: &str, parameters: FaultParameters) -> Self {
        Self {
            target_interface: target_interface.to_string(),
            parameters,
            active: false,
        }
    }
}

#[async_trait]
impl FaultInjector for DuplicateInjector {
    fn name(&self) -> &'static str {
        "F3_DuplicateInjector"
    }

    fn fault_class(&self) -> FaultClass {
        FaultClass::F3Duplication
    }

    async fn inject(&mut self, mock: bool) -> Result<(), FaultError> {
        super::require_mock(mock)?;
        if self.active {
            return Err(FaultError::AlreadyActive);
        }

        let dup_pct = (self.parameters.duplicate_probability * 100.0).clamp(0.0, 100.0);

        if !mock && cfg!(target_os = "linux") {
            let output = Command::new("tc")
                .args([
                    "qdisc",
                    "add",
                    "dev",
                    &self.target_interface,
                    "root",
                    "netem",
                    "duplicate",
                    &format!("{:.1}%", dup_pct),
                ])
                .output()?;

            if !output.status.success() {
                let err = String::from_utf8_lossy(&output.stderr);
                return Err(FaultError::ExecutionFailed(format!(
                    "tc netem duplicate failed: {}",
                    err
                )));
            }
        }

        self.active = true;
        Ok(())
    }

    async fn clear(&mut self, mock: bool) -> Result<(), FaultError> {
        super::require_mock(mock)?;
        if !self.active {
            return Ok(());
        }

        if !mock && cfg!(target_os = "linux") {
            let _ = Command::new("tc")
                .args(["qdisc", "del", "dev", &self.target_interface, "root"])
                .output();
        }

        self.active = false;
        Ok(())
    }

    fn is_active(&self) -> bool {
        self.active
    }
}
