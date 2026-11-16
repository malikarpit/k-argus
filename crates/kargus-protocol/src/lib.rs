//! Shared, bounded evidence contracts. No transport, private keys or actuation.
pub mod clock_sample;
pub mod freshness;
pub mod observation_context;
pub mod observation_v2;

pub const MAX_FRAME_SIZE: usize = 65_536; // 64 KB wire ceiling (INV-E07)
