//! # kargus-obs
//! Zone 1: Ingress Observation Broker Library and Modules.

pub mod normalizer;
pub mod validator;
pub mod evidence;

pub use normalizer::{FramingError, ObservationEvent, ReusableNormalizer};
pub use validator::{ObservationValidator, ValidationError};
pub use evidence::{
    current_session_epoch, EvidenceObject, EvidenceSigner, EvidenceVerifier, PaeEncoder,
    ShardedReplayCache, SignatureEntry,
};
