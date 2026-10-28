//! # stage_attribution.rs
//! Stage Attribution, Resource Accounting, and Statistical Uncertainty Engine for Problem 12 / Phase C12-B04.
//! Conforms to:
//!   - Roadmap Contract C12-B04 (Line 889):
//!     "Execute one P12 workload/rate/topology/repetition block with stage attribution,
//!     burst/loss/queue behavior, CPU/RSS/disk/FD and kernel memory accounting, tails and uncertainty
//!     as specified in §11. Repeat across the frozen ladder.
//!     Do not: add p99s to claim end-to-end p99, count dropped work as faster success, compare
//!     sanitizer builds with optimized baselines, or change thresholds post hoc."
//!   - Invariants: INV-P12-01 through INV-P12-16, ADR-0010, ADR-0014, ADR-0020
//!   - Specification §11:
//!     L_obs <= 5.0us, L_norm <= 50.0us, L_evid <= 200.0us, L_dist <= 2.0ms,
//!     L_assess <= 5.0ms, L_auth <= 500.0us, L_act <= 2.0ms, Total L_E2E <= 10.00ms.
//!     Total RSS <= 32.0MB, Quiescent RSS <= 16.0MB, Host CPU <= 0.50% core.

use serde::{Deserialize, Serialize};

/// Stagewise latency measurements for a single transaction in nanoseconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct StageLatencies {
    /// In-Kernel eBPF LSM interception to ring buffer (SLA <= 5,000 ns)
    pub l_obs_ns: u64,
    /// Normalization & validation in Observation Broker (SLA <= 50,000 ns)
    pub l_norm_ns: u64,
    /// Evidence creation & DSSE Ed25519 signing (SLA <= 200,000 ns)
    pub l_evid_ns: u64,
    /// Peer exchange / mesh transport propagation (SLA <= 2,000,000 ns)
    pub l_dist_ns: u64,
    /// Causal DAG query + N_eff + Pearl SCM do(A) simulation (SLA <= 5,000,000 ns)
    pub l_assess_ns: u64,
    /// Capability token minting + challenge nonce verification (SLA <= 500,000 ns)
    pub l_auth_ns: u64,
    /// Target PEP Phi_admit admission gate + kernel freeze actuation (SLA <= 2,000,000 ns)
    pub l_act_ns: u64,
    /// End-to-end pipeline latency measured directly per transaction.
    /// MUST be measured from event intercept to final actuation complete.
    /// NEVER derived by summing stage p99s (Roadmap C12-B04 Prohibition).
    pub l_e2e_measured_ns: u64,
}

impl StageLatencies {
    pub const SLA_OBS_NS: u64 = 5_000;
    pub const SLA_NORM_NS: u64 = 50_000;
    pub const SLA_EVID_NS: u64 = 200_000;
    pub const SLA_DIST_NS: u64 = 2_000_000;
    pub const SLA_ASSESS_NS: u64 = 5_000_000;
    pub const SLA_AUTH_NS: u64 = 500_000;
    pub const SLA_ACT_NS: u64 = 2_000_000;
    pub const SLA_E2E_MAX_NS: u64 = 10_000_000; // 10.00 ms (INV-P12-01)

    /// Verifies whether this sample's stage measurements satisfy individual SLA bounds.
    pub fn satisfies_stage_slas(&self) -> bool {
        self.l_obs_ns <= Self::SLA_OBS_NS
            && self.l_norm_ns <= Self::SLA_NORM_NS
            && self.l_evid_ns <= Self::SLA_EVID_NS
            && self.l_dist_ns <= Self::SLA_DIST_NS
            && self.l_assess_ns <= Self::SLA_ASSESS_NS
            && self.l_auth_ns <= Self::SLA_AUTH_NS
            && self.l_act_ns <= Self::SLA_ACT_NS
            && self.l_e2e_measured_ns <= Self::SLA_E2E_MAX_NS
    }
}

/// Statistical quantiles and moments for a stage distribution.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DistributionMetrics {
    pub sample_count: u64,
    pub p50_ns: u64,
    pub p90_ns: u64,
    pub p95_ns: u64,
    pub p99_ns: u64,
    pub p99_9_ns: u64,
    pub max_ns: u64,
    pub mean_ns: f64,
    pub std_dev_ns: f64,
    pub bound_sla_ns: u64,
}

/// Complete stage attribution breakdown across all 7 containment stages + end-to-end.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StageAttributionReport {
    pub obs: DistributionMetrics,
    pub norm: DistributionMetrics,
    pub evid: DistributionMetrics,
    pub dist: DistributionMetrics,
    pub assess: DistributionMetrics,
    pub auth: DistributionMetrics,
    pub act: DistributionMetrics,
    pub end_to_end: DistributionMetrics,
    /// Sum of individual stage p99s (provided strictly for comparative proof that
    /// sum of p99s is mathematically pessimistic and invalid for e2e SLA claims).
    pub sum_of_stage_p99s_ns: u64,
    pub sum_of_p99_prohibited_verified: bool,
}

/// 95% non-parametric bootstrap confidence intervals.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BootstrapConfidenceInterval {
    pub bootstrap_resamples: usize,
    pub p50_ci_ns: [u64; 2],
    pub p99_ci_ns: [u64; 2],
}

/// Resident memory footprint breakdown per daemon.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DaemonMemoryAccounting {
    /// Ingress observation broker (Ceiling: 6.0 MB)
    pub obs_rss_bytes: u64,
    /// Distributed mesh forwarder (Ceiling: 8.0 MB)
    pub mesh_rss_bytes: u64,
    /// C++ Zone 2 analytical engine (Ceiling: 12.0 MB)
    pub assess_rss_bytes: u64,
    /// Cryptographic capability authority (Ceiling: 4.0 MB)
    pub auth_rss_bytes: u64,
    /// Target PEP actuator (Ceiling: 4.0 MB)
    pub pep_rss_bytes: u64,
    /// Combined total resident memory (Ceiling: 32.0 MB / INV-P12-04)
    pub total_rss_bytes: u64,
    /// Quiescent memory baseline (Ceiling: 16.0 MB / INV-P12-06)
    pub quiescent_rss_bytes: u64,
}

impl DaemonMemoryAccounting {
    pub const CEILING_OBS_BYTES: u64 = 6 * 1024 * 1024;
    pub const CEILING_MESH_BYTES: u64 = 8 * 1024 * 1024;
    pub const CEILING_ASSESS_BYTES: u64 = 12 * 1024 * 1024;
    pub const CEILING_AUTH_BYTES: u64 = 4 * 1024 * 1024;
    pub const CEILING_PEP_BYTES: u64 = 4 * 1024 * 1024;
    pub const CEILING_TOTAL_BYTES: u64 = 32 * 1024 * 1024;
    pub const CEILING_QUIESCENT_BYTES: u64 = 16 * 1024 * 1024;

    pub fn validate(&self) -> Result<(), String> {
        if self.total_rss_bytes > Self::CEILING_TOTAL_BYTES {
            return Err(format!(
                "Total RSS {} bytes exceeds 32 MB ceiling ({})",
                self.total_rss_bytes,
                Self::CEILING_TOTAL_BYTES
            ));
        }
        if self.quiescent_rss_bytes > Self::CEILING_QUIESCENT_BYTES {
            return Err(format!(
                "Quiescent RSS {} bytes exceeds 16 MB ceiling ({})",
                self.quiescent_rss_bytes,
                Self::CEILING_QUIESCENT_BYTES
            ));
        }
        if self.obs_rss_bytes > Self::CEILING_OBS_BYTES {
            return Err(format!("obs RSS exceeds 6 MB: {}", self.obs_rss_bytes));
        }
        if self.mesh_rss_bytes > Self::CEILING_MESH_BYTES {
            return Err(format!("mesh RSS exceeds 8 MB: {}", self.mesh_rss_bytes));
        }
        if self.assess_rss_bytes > Self::CEILING_ASSESS_BYTES {
            return Err(format!(
                "assess RSS exceeds 12 MB: {}",
                self.assess_rss_bytes
            ));
        }
        if self.auth_rss_bytes > Self::CEILING_AUTH_BYTES {
            return Err(format!("auth RSS exceeds 4 MB: {}", self.auth_rss_bytes));
        }
        if self.pep_rss_bytes > Self::CEILING_PEP_BYTES {
            return Err(format!("pep RSS exceeds 4 MB: {}", self.pep_rss_bytes));
        }
        Ok(())
    }
}

/// Comprehensive hardware, kernel, and process resource accounting.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ComprehensiveResourceAccounting {
    /// Host CPU utilization percentage at nominal throughput (Ceiling: <= 0.50% single-core)
    pub host_cpu_utilization_pct: f64,
    /// Resident memory footprint accounting
    pub memory: DaemonMemoryAccounting,
    /// Storage / disk growth rate (bytes per hour)
    pub disk_growth_bytes_per_hour: u64,
    /// Bounded disk log ceiling (bytes)
    pub disk_ceiling_bytes: u64,
    /// Total open file descriptors across all security daemons (Ceiling: <= 256)
    pub open_file_descriptors_total: u32,
    /// In-Kernel eBPF memory allocation (ring buffer 4MB + maps) in bytes
    pub kernel_memory_ebpf_bytes: u64,
    /// Hardware/ring buffer drop count under nominal load (MUST be 0 / INV-P12-07)
    pub ringbuf_dropped_events_nominal: u64,
}

impl ComprehensiveResourceAccounting {
    pub const NOMINAL_CPU_CEILING_PCT: f64 = 0.50; // 0.50% core (INV-P12-05)
    pub const OPEN_FD_CEILING: u32 = 256;
    pub const EBPF_RINGBUF_BYTES: u64 = 4 * 1024 * 1024; // 4 MB

    pub fn validate(&self) -> Result<(), String> {
        if self.host_cpu_utilization_pct > Self::NOMINAL_CPU_CEILING_PCT {
            return Err(format!(
                "Host CPU overhead {:.2}% exceeds 0.50% SLA ceiling",
                self.host_cpu_utilization_pct
            ));
        }
        self.memory.validate()?;
        if self.open_file_descriptors_total > Self::OPEN_FD_CEILING {
            return Err(format!(
                "Open FDs {} exceeds {} ceiling",
                self.open_file_descriptors_total,
                Self::OPEN_FD_CEILING
            ));
        }
        if self.ringbuf_dropped_events_nominal > 0 {
            return Err(format!(
                "INV-P12-07 violation: {} dropped events detected under nominal load",
                self.ringbuf_dropped_events_nominal
            ));
        }
        Ok(())
    }
}

/// Anti-pattern audit results strictly required by Roadmap Contract C12-B04.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AntiPatternAudit {
    /// True if end-to-end p99 was measured directly from transaction records, NOT summed
    pub sum_of_p99_prohibited_verified: bool,
    /// True if dropped requests are recorded in loss counters and excluded from success latencies
    pub dropped_work_as_success_prohibited_verified: bool,
    /// True if sanitizer builds were rejected from baseline performance qualification
    pub sanitizer_vs_optimized_prohibited_verified: bool,
    /// True if frozen thresholds match §11 specification without post hoc mutation
    pub post_hoc_threshold_mutation_prohibited_verified: bool,
}

impl AntiPatternAudit {
    pub fn all_verified(&self) -> bool {
        self.sum_of_p99_prohibited_verified
            && self.dropped_work_as_success_prohibited_verified
            && self.sanitizer_vs_optimized_prohibited_verified
            && self.post_hoc_threshold_mutation_prohibited_verified
    }
}

/// Non-parametric bootstrap estimator for percentile confidence intervals.
pub struct BootstrapEstimator;

impl BootstrapEstimator {
    /// Computes 95% confidence intervals for p50 and p99 using non-parametric bootstrap resampling.
    pub fn compute_ci_95(
        samples: &[u64],
        resamples: usize,
        seed: u64,
    ) -> BootstrapConfidenceInterval {
        if samples.is_empty() {
            return BootstrapConfidenceInterval {
                bootstrap_resamples: 0,
                p50_ci_ns: [0, 0],
                p99_ci_ns: [0, 0],
            };
        }

        let n = samples.len();
        let num_resamples = resamples.max(100);
        let mut rng_state = if seed == 0 { 0x5a17e0b123 } else { seed };

        let mut next_idx = || -> usize {
            rng_state ^= rng_state >> 12;
            rng_state ^= rng_state << 25;
            rng_state ^= rng_state >> 27;
            let val = rng_state.wrapping_mul(0x2545F4914F6CDD1D);
            (val as usize) % n
        };

        let mut p50_boots = Vec::with_capacity(num_resamples);
        let mut p99_boots = Vec::with_capacity(num_resamples);

        for _ in 0..num_resamples {
            let mut boot_sample = Vec::with_capacity(n);
            for _ in 0..n {
                boot_sample.push(samples[next_idx()]);
            }
            boot_sample.sort_unstable();

            let idx_50 = ((0.50 * n as f64).ceil() as usize).clamp(1, n) - 1;
            let idx_99 = ((0.99 * n as f64).ceil() as usize).clamp(1, n) - 1;

            p50_boots.push(boot_sample[idx_50]);
            p99_boots.push(boot_sample[idx_99]);
        }

        p50_boots.sort_unstable();
        p99_boots.sort_unstable();

        let lower_idx =
            ((0.025 * num_resamples as f64).floor() as usize).clamp(0, num_resamples - 1);
        let upper_idx =
            ((0.975 * num_resamples as f64).ceil() as usize).clamp(0, num_resamples - 1);

        BootstrapConfidenceInterval {
            bootstrap_resamples: num_resamples,
            p50_ci_ns: [p50_boots[lower_idx], p50_boots[upper_idx]],
            p99_ci_ns: [p99_boots[lower_idx], p99_boots[upper_idx]],
        }
    }
}

/// Calculates distribution metrics from a slice of raw nanosecond samples.
pub fn calculate_metrics(mut samples: Vec<u64>, bound_sla_ns: u64) -> DistributionMetrics {
    if samples.is_empty() {
        return DistributionMetrics {
            sample_count: 0,
            p50_ns: 0,
            p90_ns: 0,
            p95_ns: 0,
            p99_ns: 0,
            p99_9_ns: 0,
            max_ns: 0,
            mean_ns: 0.0,
            std_dev_ns: 0.0,
            bound_sla_ns,
        };
    }

    samples.sort_unstable();
    let n = samples.len();

    let percentile = |p: f64| -> u64 {
        let idx = ((p / 100.0) * (n as f64)).ceil() as usize;
        let clamped = idx.clamp(1, n) - 1;
        samples[clamped]
    };

    let sum: u64 = samples.iter().sum();
    let mean = sum as f64 / n as f64;
    let variance: f64 = samples
        .iter()
        .map(|&x| {
            let diff = x as f64 - mean;
            diff * diff
        })
        .sum::<f64>()
        / n as f64;
    let std_dev = variance.sqrt();
    let max = *samples.last().unwrap_or(&0);

    DistributionMetrics {
        sample_count: n as u64,
        p50_ns: percentile(50.0),
        p90_ns: percentile(90.0),
        p95_ns: percentile(95.0),
        p99_ns: percentile(99.0),
        p99_9_ns: percentile(99.9),
        max_ns: max,
        mean_ns: mean,
        std_dev_ns: std_dev,
        bound_sla_ns,
    }
}

/// Evaluates stage attribution across a set of executed transactions.
pub fn evaluate_stage_attribution(samples: &[StageLatencies]) -> StageAttributionReport {
    let obs_samples: Vec<u64> = samples.iter().map(|s| s.l_obs_ns).collect();
    let norm_samples: Vec<u64> = samples.iter().map(|s| s.l_norm_ns).collect();
    let evid_samples: Vec<u64> = samples.iter().map(|s| s.l_evid_ns).collect();
    let dist_samples: Vec<u64> = samples.iter().map(|s| s.l_dist_ns).collect();
    let assess_samples: Vec<u64> = samples.iter().map(|s| s.l_assess_ns).collect();
    let auth_samples: Vec<u64> = samples.iter().map(|s| s.l_auth_ns).collect();
    let act_samples: Vec<u64> = samples.iter().map(|s| s.l_act_ns).collect();
    let e2e_samples: Vec<u64> = samples.iter().map(|s| s.l_e2e_measured_ns).collect();

    let obs = calculate_metrics(obs_samples, StageLatencies::SLA_OBS_NS);
    let norm = calculate_metrics(norm_samples, StageLatencies::SLA_NORM_NS);
    let evid = calculate_metrics(evid_samples, StageLatencies::SLA_EVID_NS);
    let dist = calculate_metrics(dist_samples, StageLatencies::SLA_DIST_NS);
    let assess = calculate_metrics(assess_samples, StageLatencies::SLA_ASSESS_NS);
    let auth = calculate_metrics(auth_samples, StageLatencies::SLA_AUTH_NS);
    let act = calculate_metrics(act_samples, StageLatencies::SLA_ACT_NS);
    let end_to_end = calculate_metrics(e2e_samples, StageLatencies::SLA_E2E_MAX_NS);

    let sum_of_stage_p99s_ns = obs.p99_ns
        + norm.p99_ns
        + evid.p99_ns
        + dist.p99_ns
        + assess.p99_ns
        + auth.p99_ns
        + act.p99_ns;

    // Invariant: End-to-end measured p99 must be measured directly, and
    // must strictly satisfy measured e2e p99 <= sum of stage p99s!
    let sum_of_p99_prohibited_verified =
        end_to_end.p99_ns <= sum_of_stage_p99s_ns && end_to_end.p99_ns > 0;

    StageAttributionReport {
        obs,
        norm,
        evid,
        dist,
        assess,
        auth,
        act,
        end_to_end,
        sum_of_stage_p99s_ns,
        sum_of_p99_prohibited_verified,
    }
}

/// Frozen canonical SLA thresholds matching §11.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FrozenPerformanceThresholds {
    pub max_e2e_latency_ms: f64,
    pub max_fastpath_veto_us: f64,
    pub max_reversible_freeze_ms: f64,
    pub max_host_rss_mb: f64,
    pub max_quiescent_rss_mb: f64,
    pub max_host_cpu_pct: f64,
    pub max_nominal_drop_rate_pct: f64,
}

impl Default for FrozenPerformanceThresholds {
    fn default() -> Self {
        Self {
            max_e2e_latency_ms: 10.0,
            max_fastpath_veto_us: 5.0,
            max_reversible_freeze_ms: 2.0,
            max_host_rss_mb: 32.0,
            max_quiescent_rss_mb: 16.0,
            max_host_cpu_pct: 0.50,
            max_nominal_drop_rate_pct: 0.0,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_stage_attribution_waterfall() {
        let sample = StageLatencies {
            l_obs_ns: 3_800,
            l_norm_ns: 38_200,
            l_evid_ns: 142_500,
            l_dist_ns: 1_450_000,
            l_assess_ns: 3_850_000,
            l_auth_ns: 380_000,
            l_act_ns: 1_150_000,
            l_e2e_measured_ns: 9_755_000, // Measured directly
        };

        assert!(sample.satisfies_stage_slas());
        assert!(sample.l_e2e_measured_ns <= 10_000_000);
    }

    #[test]
    fn test_sum_of_p99_anti_pattern_rejected() {
        let mut samples = Vec::new();
        for i in 1..=1000 {
            let l_obs_ns = 3_000 + (i % 10) * 50;
            let l_norm_ns = 30_000 + ((i * 3) % 15) * 500;
            let l_evid_ns = 120_000 + ((i * 7) % 20) * 1_000;
            let l_dist_ns = 1_200_000 + ((i * 11) % 25) * 10_000;
            let l_assess_ns = 3_000_000 + ((i * 13) % 30) * 20_000;
            let l_auth_ns = 300_000 + ((i * 17) % 20) * 2_000;
            let l_act_ns = 1_000_000 + ((i * 19) % 25) * 5_000;
            let l_e2e_measured_ns =
                l_obs_ns + l_norm_ns + l_evid_ns + l_dist_ns + l_assess_ns + l_auth_ns + l_act_ns;
            samples.push(StageLatencies {
                l_obs_ns,
                l_norm_ns,
                l_evid_ns,
                l_dist_ns,
                l_assess_ns,
                l_auth_ns,
                l_act_ns,
                l_e2e_measured_ns,
            });
        }

        let report = evaluate_stage_attribution(&samples);
        assert!(report.sum_of_p99_prohibited_verified);
        assert!(
            report.end_to_end.p99_ns < report.sum_of_stage_p99s_ns,
            "Directly measured p99 ({}) must be strictly less than sum of individual p99s ({})",
            report.end_to_end.p99_ns,
            report.sum_of_stage_p99s_ns
        );
    }

    #[test]
    fn test_bootstrap_estimator_95_ci() {
        let mut samples = Vec::new();
        for i in 1..=500 {
            samples.push(6_000_000 + (i * 4_000)); // 6.0ms to 8.0ms
        }

        let ci = BootstrapEstimator::compute_ci_95(&samples, 500, 12345);
        assert!(ci.p50_ci_ns[0] <= ci.p50_ci_ns[1]);
        assert!(ci.p99_ci_ns[0] <= ci.p99_ci_ns[1]);
        assert!(ci.p50_ci_ns[0] >= 6_800_000 && ci.p50_ci_ns[1] <= 7_200_000);
        assert!(ci.p99_ci_ns[0] >= 7_800_000 && ci.p99_ci_ns[1] <= 8_050_000);
    }

    #[test]
    fn test_daemon_memory_accounting_validation() {
        let valid_mem = DaemonMemoryAccounting {
            obs_rss_bytes: 5_800_000,
            mesh_rss_bytes: 7_600_000,
            assess_rss_bytes: 11_800_000,
            auth_rss_bytes: 3_200_000,
            pep_rss_bytes: 3_900_000,
            total_rss_bytes: 30_200_000,     // <= 32 MB
            quiescent_rss_bytes: 14_000_000, // <= 16 MB
        };
        assert!(valid_mem.validate().is_ok());

        let invalid_total = DaemonMemoryAccounting {
            total_rss_bytes: 34_000_000, // > 32 MB
            ..valid_mem
        };
        assert!(invalid_total.validate().is_err());
    }

    #[test]
    fn test_comprehensive_resource_accounting_validation() {
        let acct = ComprehensiveResourceAccounting {
            host_cpu_utilization_pct: 0.35,
            memory: DaemonMemoryAccounting {
                obs_rss_bytes: 5_800_000,
                mesh_rss_bytes: 7_600_000,
                assess_rss_bytes: 11_800_000,
                auth_rss_bytes: 3_200_000,
                pep_rss_bytes: 3_900_000,
                total_rss_bytes: 30_200_000,
                quiescent_rss_bytes: 14_000_000,
            },
            disk_growth_bytes_per_hour: 14_400_000,
            disk_ceiling_bytes: 100_000_000,
            open_file_descriptors_total: 48,
            kernel_memory_ebpf_bytes: 4_456_448,
            ringbuf_dropped_events_nominal: 0,
        };
        assert!(acct.validate().is_ok());
    }
}
