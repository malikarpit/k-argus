//! # injectors/reorder.rs
//! Fault F4: Packet Reordering Injector via `tc netem delay ... reorder ...`.
//! Conforms to Problem 11 (§3.3), INV-P11-07, and MR_4.

use super::{FaultError, FaultInjector};
use async_trait::async_trait;
use kargus_common::proto::{FaultClass, FaultParameters};
use std::process::Command;

#[derive(Debug)]
pub struct ReorderInjector {
    target_interface: String,
    parameters: FaultParameters,
    active: bool,
}

impl ReorderInjector {
    pub fn new(target_interface: &str, parameters: FaultParameters) -> Self {
        Self {
            target_interface: target_interface.to_string(),
            parameters,
            active: false,
        }
    }
}

#[async_trait]
impl FaultInjector for ReorderInjector {
    fn name(&self) -> &'static str {
        "F4_ReorderInjector"
    }

    fn fault_class(&self) -> FaultClass {
        FaultClass::F4Reordering
    }

    async fn inject(&mut self, mock: bool) -> Result<(), FaultError> {
        super::require_mock(mock)?;
        if self.active {
            return Err(FaultError::AlreadyActive);
        }

        let delay_ms = self.parameters.reorder_delay_ms.max(10);
        let reorder_pct = (self.parameters.reorder_probability * 100.0).clamp(0.0, 100.0);

        if !mock && cfg!(target_os = "linux") {
            let output = Command::new("tc")
                .args([
                    "qdisc",
                    "add",
                    "dev",
                    &self.target_interface,
                    "root",
                    "netem",
                    "delay",
                    &format!("{}ms", delay_ms),
                    "reorder",
                    &format!("{:.1}%", reorder_pct),
                ])
                .output()?;

            if !output.status.success() {
                let err = String::from_utf8_lossy(&output.stderr);
                return Err(FaultError::ExecutionFailed(format!(
                    "tc netem reorder failed: {}",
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
