//! # kargus-auth
//! Zone 3A Capability Token Minter and Policy Authority Service.
//! Conforms to ADR-0004, ADR-0005, ADR-0007, and Problem 5.

pub mod canonical;
pub mod minter;
pub mod sequences;
pub mod policy;
pub mod partition_policy;
pub mod liveness;
pub mod rotation;
pub mod svid;
pub mod presenter;

pub use canonical::{
    action_type_subsystem, compute_canonical_action_digest, dsse_pre_authentication_encoding,
    CanonicalError,
};
pub use minter::{CapabilityMinter, MintingError, CAPABILITY_PAYLOAD_TYPE};
pub use sequences::PersistentTargetSequenceStore;
pub use policy::{compute_consequence_certificate_hash, PolicyEngine, PolicyEvaluationError, PolicyRuleSet};
pub use partition_policy::{
    AuthorizationOutcome, PartitionPolicyController, CLOCK_SKEW_TOLERANCE_NS,
    DEFAULT_MAX_STALE_LEASE_NS, DEFAULT_RECOVERY_DWELL_NS,
};
pub use liveness::{
    LivenessTransition, PeerLivenessMonitor, PeerState, FAILURE_THRESHOLD_MISSES,
    HEARTBEAT_CADENCE_NS, MAX_TRACKED_PEERS, RECOVERY_DWELL_NS,
};
pub use rotation::{
    KeyRotationManager, KeyState, ManagedKey, PublicKeyEntry, RotatablePublicKeyRing,
};
pub use svid::{SpiffeId, SvidValidationError, SvidValidator, TrustBundle, X509Svid};
pub use presenter::{build_execution_request, present_capability_to_pep, sign_dpop};
