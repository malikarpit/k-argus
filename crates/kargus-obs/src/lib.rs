//! # kargus-obs
//! Zone 1: Ingress Observation Broker Library and Modules.

pub mod backpressure;
pub mod cgroup_routing;
pub mod collector_owner;
pub mod diagnostic;
pub mod egress;
pub mod evidence;
pub mod frame_pool;
pub mod local_v2;
pub mod node_route;
pub mod normalizer;
pub mod origin_timing;
pub mod pmu;
pub mod timing;
pub mod validator;

pub use backpressure::{
    BackpressureError, BoundedDedupArena, BoundedEventQueue, LossAccountingLedger,
    RecoveryRateLimiter, DEFAULT_MAX_DEDUP_CAPACITY, DEFAULT_MAX_QUEUE_CAPACITY,
};
pub use evidence::{
    verify_socket_peer_uid, AdmitError, DecoderError, EnrolledKey, EnrolledSignerRegistry,
    EvidenceAssertion, EvidenceObject, EvidenceSigner, EvidenceVerifier, FrameDecoder, KeyStatus,
    PaeEncoder, PersistentSequenceStore, ShardedReplayCache, SignatureEntry,
    DEFAULT_MAX_FRAME_SIZE, HARD_MAX_FRAME_CEILING,
};
pub use normalizer::{
    AsyncHashEnricher, FramingError, HashJob, HashStore, ObservationEvent, ReusableNormalizer,
};
pub use pmu::{
    CusumDetector, MicroarchitecturalFeatureVector, MockPmuSensor, PmuAnomalyClassification,
    PmuCounterSnapshot, PmuSensor, PmuSensorError, PmuSensorManager, PmuSubsystem,
};
pub use timing::{monotonic_raw_nanos, StageTimingAdapter, TemporalCoordinate};
pub use validator::{ObservationValidator, ValidationError};
