//! # kargus-loader
//! Privileged Trusted BPF Loader and Map Provisioner Daemon.
//! Conforms to REQ-KERN-001, ADR-0015, and Section 5.1 of DOC-REP-PROD-HARD-2026-10.

pub mod manifest;
pub mod ipc;
pub mod pinning;

pub use manifest::BpfProbeManifest;
pub use ipc::{send_fd, recv_fd};
pub use pinning::PinnedBpfMapManager;
