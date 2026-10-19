//! # kargus-loader
//! Privileged Trusted BPF Loader and Map Provisioner Daemon.
//! Conforms to REQ-KERN-001, ADR-0015, and Section 5.1 of DOC-REP-PROD-HARD-2026-10.

pub mod ipc;
pub mod manifest;
pub mod pinning;

pub use ipc::{recv_fd, send_fd};
pub use manifest::BpfProbeManifest;
pub use pinning::PinnedBpfMapManager;
