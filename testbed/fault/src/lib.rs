//! # kargus-fault-harness
//! Distributed Failure Testbed, Network Namespace Link Emulation,
//! 9-State Fault Controller, and Independent Recovery Oracle (Problem 11 / Phase ENG-13).
//! Conforms to INV-P11-01..12, MR_1..MR_7, and ADR-0004/0006/0010/0016/0020/0024/0026.

pub mod catalog;
pub mod controller;
pub mod injectors;
pub mod watchdog;

pub use catalog::*;
pub use controller::*;
pub use injectors::*;
pub use watchdog::*;
