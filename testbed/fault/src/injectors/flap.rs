//! # injectors/flap.rs
//! Fault F8: Reconnection and Link Flapping Injector with Dwell Timer Verification.
//! Conforms to Problem 11 (§3.3), INV-P11-10, and ADR-0026.

use super::{FaultError, FaultInjector};
use async_trait::async_trait;
use kargus_common::proto::{FaultClass, FaultParameters};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tokio::task::JoinHandle;

impl Drop for FlapInjector {
    fn drop(&mut self) {
        self.running.store(false, Ordering::SeqCst);
        if let Some(task) = self.task_handle.take() {
            task.abort();
        }
    }
}

#[derive(Debug)]
pub struct FlapInjector {
    target: String,
    parameters: FaultParameters,
    active: bool,
    running: Arc<AtomicBool>,
    task_handle: Option<JoinHandle<()>>,
}

impl FlapInjector {
    pub fn new(target: &str, parameters: FaultParameters) -> Self {
        Self {
            target: target.to_string(),
            parameters,
            active: false,
            running: Arc::new(AtomicBool::new(false)),
            task_handle: None,
        }
    }
}

#[async_trait]
impl FaultInjector for FlapInjector {
    fn name(&self) -> &'static str {
        "F8_FlapInjector"
    }

    fn fault_class(&self) -> FaultClass {
        FaultClass::F8ReconnectionFlap
    }

    async fn inject(&mut self, mock: bool) -> Result<(), FaultError> {
        super::require_mock(mock)?;
        if self.active {
            return Err(FaultError::AlreadyActive);
        }

        let flap_period = self.parameters.flap_period_ms.max(200) as u64;
        let half_period = flap_period / 2;
        let target = self.target.clone();

        self.running.store(true, Ordering::SeqCst);
        let running_flag = self.running.clone();

        let handle = tokio::spawn(async move {
            let mut cut = false;
            while running_flag.load(Ordering::SeqCst) {
                cut = !cut;
                if !mock && cfg!(target_os = "linux") {
                    let state = if cut { "down" } else { "up" };
                    let _ = std::process::Command::new("ip")
                        .args(["link", "set", "dev", &target, state])
                        .output();
                }
                tokio::time::sleep(tokio::time::Duration::from_millis(half_period)).await;
            }
        });

        self.task_handle = Some(handle);
        self.active = true;
        Ok(())
    }

    async fn clear(&mut self, mock: bool) -> Result<(), FaultError> {
        super::require_mock(mock)?;
        if !self.active {
            return Ok(());
        }

        self.running.store(false, Ordering::SeqCst);
        if let Some(h) = self.task_handle.take() {
            h.abort();
        }

        if !mock && cfg!(target_os = "linux") {
            let _ = std::process::Command::new("ip")
                .args(["link", "set", "dev", &self.target, "up"])
                .output();
        }

        self.active = false;
        Ok(())
    }

    fn is_active(&self) -> bool {
        self.active
    }
}
