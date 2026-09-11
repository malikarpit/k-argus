//! # traits.rs — Core Component Injector Abstractions for Phase ENG-12
//! Conforms to Problem 10 §2, ADR-0011, and ADR-0016.

use std::error::Error;
use std::fmt;

pub type Result<T> = std::result::Result<T, Box<dyn Error + Send + Sync>>;

/// Terminal and intermediate status of an adversarial stimulus injection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InjectionStatus {
    Ready,
    Injected,
    Reverted,
    Failed,
}

impl fmt::Display for InjectionStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ready => write!(f, "READY"),
            Self::Injected => write!(f, "INJECTED"),
            Self::Reverted => write!(f, "REVERTED"),
            Self::Failed => write!(f, "FAILED"),
        }
    }
}

/// Asynchronous lifecycle interface implemented by each component attack surface injector.
/// Uses native async trait methods (supported in Rust 1.75+).
pub trait ComponentInjector: Send + Sync {
    /// Identifies the targeted component surface ("G", "E", "A", "K", "Z", "F").
    fn surface_id(&self) -> &'static str;

    /// Validates that testbed preconditions are satisfied before injection.
    fn pre_flight_check(&self) -> impl std::future::Future<Output = Result<()>> + Send;

    /// Injects the designated adversarial stimulus into the targeted component.
    fn inject_stimulus(
        &self,
        scenario_code: &str,
        payload: &[u8],
    ) -> impl std::future::Future<Output = Result<InjectionStatus>> + Send;

    /// Reverts injected faults and restores nominal environment state.
    fn rollback(&self) -> impl std::future::Future<Output = Result<()>> + Send;

    /// Asserts that the component has returned to a clean, isolated state.
    fn verify_clean_state(&self) -> impl std::future::Future<Output = Result<()>> + Send;
}
