//! # injectors/loss.rs
//! Fault F2: Packet Loss Injector with Gilbert-Elliott Burst Correlation via `tc netem`.
//! Conforms to Problem 11 (§3.3), INV-P11-08, and ADR-0010.

use super::{FaultError, FaultInjector};
use async_trait::async_trait;
use kargus_common::proto::{FaultClass, FaultParameters};
use std::process::Command;

#[derive(Debug)]
pub struct LossInjector {
    target_interface: String,
    parameters: FaultParameters,
    active: bool,
}

impl LossInjector {
    pub fn new(target_interface: &str, parameters: FaultParameters) -> Self {
        Self {
            target_interface: target_interface.to_string(),
            parameters,
            active: false,
        }
    }
}

#[async_trait]
impl FaultInjector for LossInjector {
    fn name(&self) -> &'static str {
        "F2_LossInjector"
    }

    fn fault_class(&self) -> FaultClass {
        FaultClass::F2Loss
    }

    async fn inject(&mut self, mock: bool) -> Result<(), FaultError> {
        super::require_mock(mock)?;
        if self.active {
            return Err(FaultError::AlreadyActive);
        }

        let loss_pct = (self.parameters.loss_probability * 100.0).clamp(0.0, 100.0);
        let corr_pct = (self.parameters.loss_correlation * 100.0).clamp(0.0, 100.0);

        if !mock && cfg!(target_os = "linux") {
            let output = Command::new("tc")
                .args([
                    "qdisc",
                    "add",
                    "dev",
                    &self.target_interface,
                    "root",
                    "netem",
                    "loss",
                    &format!("{:.1}%", loss_pct),
                    &format!("{:.1}%", corr_pct),
                ])
                .output()?;

            if !output.status.success() {
                let err = String::from_utf8_lossy(&output.stderr);
                return Err(FaultError::ExecutionFailed(format!(
                    "tc netem loss failed: {}",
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
