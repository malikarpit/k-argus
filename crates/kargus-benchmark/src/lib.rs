//! # kargus-benchmark
//! Performance, Overhead, and Scalability Benchmarking Harness for Phase ENG-14.
//! Conforms to Problem 12 (P12.1–P12.32), Baseline Ladder B0–B4, and INV-P12-01..16.

pub mod catalog;
pub mod cgroup;
pub mod hdr_histogram;
pub mod open_loop;
pub mod pmu;

pub use catalog::{find_scenario, get_canonical_catalog, BenchmarkScenario};
pub use cgroup::CgroupCollector;
pub use hdr_histogram::HdrHistogram;
pub use open_loop::OpenLoopGenerator;
pub use pmu::{PmuCollector, PmuSample};
