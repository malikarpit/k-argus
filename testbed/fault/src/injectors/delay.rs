//! # injectors/delay.rs
//! Fault F1: Network Delay and Jitter Injector via Linux Traffic Control (`tc netem`).
//! Conforms to Problem 11 (§3.3), INV-P11-05, and ADR-0010.

use super::{FaultError, FaultInjector};
use async_trait::async_trait;
use kargus_common::proto::{FaultClass, FaultParameters};
use std::process::Command;

#[derive(Debug)]
pub struct DelayInjector {
    target_interface: String,
    parameters: FaultParameters,
    active: bool,
}

impl DelayInjector {
    pub fn new(target_interface: &str, parameters: FaultParameters) -> Self {
        Self {
            target_interface: target_interface.to_string(),
            parameters,
            active: false,
        }
    }
}

#[async_trait]
impl FaultInjector for DelayInjector {
    fn name(&self) -> &'static str {
        "F1_DelayInjector"
    }

    fn fault_class(&self) -> FaultClass {
        FaultClass::F1Delay
    }

    async fn inject(&mut self, mock: bool) -> Result<(), FaultError> {
        super::require_mock(mock)?;
        if self.active {
            return Err(FaultError::AlreadyActive);
        }

        let delay_ms = self.parameters.delay_mean_ms.max(1);
        let jitter_ms = self.parameters.delay_jitter_ms;
        let dist = if self.parameters.delay_distribution.is_empty() {
            "normal"
        } else {
            &self.parameters.delay_distribution
        };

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
                    &format!("{}ms", jitter_ms),
                    "distribution",
                    dist,
                ])
                .output()?;

            if !output.status.success() {
                let err = String::from_utf8_lossy(&output.stderr);
                return Err(FaultError::ExecutionFailed(format!(
                    "tc netem delay failed: {}",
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
