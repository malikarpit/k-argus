//! # kargus-benchmark
//! Performance, Overhead, and Scalability Benchmarking Harness for Phase ENG-14.
//! Conforms to Problem 12 (P12.1–P12.32), Baseline Ladder B0–B4, and INV-P12-01..16.

pub mod catalog;
pub mod cgroup;
pub mod deployment_lifecycle;
pub mod hdr_histogram;
pub mod open_loop;
pub mod pmu;
pub mod stage_attribution;

pub use catalog::{find_scenario, get_canonical_catalog, BenchmarkScenario};
pub use cgroup::CgroupCollector;
pub use deployment_lifecycle::{
    DeploymentLifecycleStateMachine, DeploymentState, EpochMonotonicityGuard, LifecycleError,
    ReversibleContainmentDrill, SupportedDistroRow,
};
pub use hdr_histogram::HdrHistogram;
pub use open_loop::OpenLoopGenerator;
pub use pmu::{PmuCollector, PmuSample};
pub use stage_attribution::{
    calculate_metrics, evaluate_stage_attribution, AntiPatternAudit, BootstrapConfidenceInterval,
    BootstrapEstimator, ComprehensiveResourceAccounting, DaemonMemoryAccounting,
    DistributionMetrics, FrozenPerformanceThresholds, StageAttributionReport, StageLatencies,
};
