//! # kargus-obs
//! Zone 1: Ingress Observation Broker Library and Modules.

pub mod normalizer;

pub use normalizer::{FramingError, ObservationEvent, ReusableNormalizer};
