//! # injectors/mod.rs
//! Canonical Fault Injector Interface and Module Registration.
//! Conforms to Problem 11 (§3), INV-P11-01..12, and 02_TECHNICAL_WORK_REPORT.md §3.3.

pub mod crash;
pub mod delay;
pub mod duplicate;
pub mod flap;
pub mod loss;
pub mod partition;
pub mod reorder;
pub mod resource;

pub use crash::CrashInjector;
pub use delay::DelayInjector;
pub use duplicate::DuplicateInjector;
pub use flap::FlapInjector;
pub use loss::LossInjector;
pub use partition::PartitionInjector;
pub use reorder::ReorderInjector;
pub use resource::ResourceInjector;

use async_trait::async_trait;
use kargus_common::proto::{FaultClass, FaultParameters};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum FaultError {
    #[error("Command execution failed: {0}")]
    ExecutionFailed(String),
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),
    #[error("Injector already active")]
    AlreadyActive,
    #[error("Injector not active")]
    NotActive,
    #[error("Invalid parameters: {0}")]
    InvalidParameters(String),
}

pub(crate) fn require_mock(mock: bool) -> Result<(), FaultError> {
    if mock {
        Ok(())
    } else {
        Err(FaultError::ExecutionFailed(
            "BLOCKED: native fault operations require qualified owned resources and recovery"
                .into(),
        ))
    }
}

#[async_trait]
pub trait FaultInjector: Send + Sync {
    fn name(&self) -> &'static str;
    fn fault_class(&self) -> FaultClass;
    async fn inject(&mut self, mock: bool) -> Result<(), FaultError>;
    async fn clear(&mut self, mock: bool) -> Result<(), FaultError>;
    fn is_active(&self) -> bool;
}

pub fn create_injector(
    fault_class: FaultClass,
    target: &str,
    params: &FaultParameters,
) -> Result<Box<dyn FaultInjector>, FaultError> {
    match fault_class {
        FaultClass::F1Delay => Ok(Box::new(DelayInjector::new(target, params.clone()))),
        FaultClass::F2Loss => Ok(Box::new(LossInjector::new(target, params.clone()))),
        FaultClass::F3Duplication => Ok(Box::new(DuplicateInjector::new(target, params.clone()))),
        FaultClass::F4Reordering => Ok(Box::new(ReorderInjector::new(target, params.clone()))),
        FaultClass::F5Partition => Ok(Box::new(PartitionInjector::new(target, params.clone()))),
        FaultClass::F6CrashRestart => Ok(Box::new(CrashInjector::new(target, params.clone()))),
        FaultClass::F7ResourceExhaustion => {
            Ok(Box::new(ResourceInjector::new(target, params.clone())))
        }
        FaultClass::F8ReconnectionFlap => Ok(Box::new(FlapInjector::new(target, params.clone()))),
        _ => Err(FaultError::InvalidParameters(format!(
            "Unsupported fault class: {:?}",
            fault_class
        ))),
    }
}
