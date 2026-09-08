//! # kargus-pep
//! Zone 3E Target Policy Enforcement Point & Admission Gate.
//! Conforms to ADR-0004, ADR-0005, ADR-0007, ADR-0020, and Grand Safety Composition Lemma 7.2-A.

pub mod admission;
pub mod audit;
pub mod dry_run;
pub mod replay;

pub use admission::{evaluate_admission, AdmissionContext, MAX_LEASE_DURATION_NS};
pub use audit::AuditLogger;
pub use dry_run::{DryRunDecisionTrace, DryRunTracer};
pub use replay::{SlidingBitmaskReplayTracker, TargetReplayManager, MAX_FORWARD_WINDOW};
