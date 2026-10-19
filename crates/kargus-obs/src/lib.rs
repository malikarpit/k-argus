//! # kargus-obs
//! Zone 1: Ingress Observation Broker Library and Modules.

pub mod backpressure;
pub mod evidence;
pub mod normalizer;
pub mod timing;
pub mod validator;

pub use backpressure::{
    BackpressureError, BoundedDedupArena, BoundedEventQueue, RecoveryRateLimiter,
    DEFAULT_MAX_DEDUP_CAPACITY, DEFAULT_MAX_QUEUE_CAPACITY,
};
pub use evidence::{
    EvidenceObject, EvidenceSigner, EvidenceVerifier, PaeEncoder, ShardedReplayCache,
    SignatureEntry,
};
pub use normalizer::{
    AsyncHashEnricher, FramingError, HashJob, HashStore, ObservationEvent, ReusableNormalizer,
};
pub use timing::{monotonic_raw_nanos, StageTimingAdapter, TemporalCoordinate};
pub use validator::{ObservationValidator, ValidationError};
