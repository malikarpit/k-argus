//! # kargus-auth
//! Zone 3A Capability Token Minter and Policy Authority Service.
//! Conforms to ADR-0004, ADR-0005, ADR-0007, and Problem 5.

pub mod canonical;
pub mod minter;
pub mod policy;

pub use canonical::{
    action_type_subsystem, compute_canonical_action_digest, dsse_pre_authentication_encoding,
    CanonicalError,
};
pub use minter::{CapabilityMinter, MintingError, CAPABILITY_PAYLOAD_TYPE};
pub use policy::{PolicyEngine, PolicyEvaluationError, PolicyRuleSet};
