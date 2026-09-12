//! # hdr_histogram.rs
//! High Dynamic Range Histogram with Coordinated Omission Correction.
//! Conforms to Problem 12 (P12.8, P12.18), INV-P12-08, and Gil Tene's HdrHistogram formulation.

use kargus_common::proto::LatencyDistributionSummary;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HdrHistogram {
    samples: Vec<u64>,
    count: u64,
    sum: u64,
    min: u64,
    max: u64,
}

impl Default for HdrHistogram {
    fn default() -> Self {
        Self::new()
    }
}

impl HdrHistogram {
    pub fn new() -> Self {
        Self {
            samples: Vec::with_capacity(10_000),
            count: 0,
            sum: 0,
            min: u64::MAX,
            max: 0,
        }
    }

    /// Records a raw latency value in nanoseconds.
    #[inline]
    pub fn record_value(&mut self, val_ns: u64) {
        let v = val_ns.max(1);
        self.samples.push(v);
        self.count += 1;
        self.sum = self.sum.saturating_add(v);
        if v < self.min {
            self.min = v;
        }
        if v > self.max {
            self.max = v;
        }
    }

    pub const MAX_CO_SAMPLES_PER_EVENT: usize = 10_000;

    /// Records a value with Coordinated Omission correction (Gil Tene model).
    /// If latency exceeds the expected inter-arrival interval, fills in missing backpressured samples.
    /// Defensively bounded by MAX_CO_SAMPLES_PER_EVENT to prevent unbounded heap explosion and allocator stalls.
    pub fn record_value_with_expected_interval(&mut self, val_ns: u64, expected_interval_ns: u64) {
        self.record_value(val_ns);
        if expected_interval_ns > 0 && val_ns > expected_interval_ns {
            let mut missing_value = val_ns.saturating_sub(expected_interval_ns);
            let mut count = 0;
            while missing_value >= expected_interval_ns && count < Self::MAX_CO_SAMPLES_PER_EVENT {
                self.record_value(missing_value);
                missing_value = missing_value.saturating_sub(expected_interval_ns);
                count += 1;
            }
        }
    }

    /// Computes sorted percentiles and statistical metrics.
    pub fn summarize(&mut self) -> LatencyDistributionSummary {
        if self.samples.is_empty() {
            return LatencyDistributionSummary::default();
        }

        self.samples.sort_unstable();
        let n = self.samples.len();

        let percentile = |p: f64| -> u64 {
            let idx = ((p / 100.0) * (n as f64)).ceil() as usize;
            let clamped = idx.clamp(1, n) - 1;
            self.samples[clamped]
        };

        let mean = self.sum as f64 / (n as f64);
        let variance: f64 = self
            .samples
            .iter()
            .map(|&x| {
                let diff = (x as f64) - mean;
                diff * diff
            })
            .sum::<f64>()
            / (n as f64);
        let std_dev = variance.sqrt();

        LatencyDistributionSummary {
            sample_count: self.count,
            p50_latency_ns: percentile(50.0),
            p90_latency_ns: percentile(90.0),
            p95_latency_ns: percentile(95.0),
            p99_latency_ns: percentile(99.0),
            p99_9_latency_ns: percentile(99.9),
            p99_99_latency_ns: percentile(99.99),
            max_latency_ns: self.max,
            mean_latency_ns: mean,
            std_dev_latency_ns: std_dev,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_hdr_histogram_percentiles() {
        let mut hist = HdrHistogram::new();
        for i in 1..=1000 {
            hist.record_value(i * 1000); // 1us to 1000us
        }
        let summary = hist.summarize();

        assert_eq!(summary.sample_count, 1000);
        assert!(summary.p50_latency_ns >= 490_000 && summary.p50_latency_ns <= 510_000);
        assert!(summary.p99_latency_ns >= 980_000);
        assert_eq!(summary.max_latency_ns, 1_000_000);
    }

    #[test]
    fn test_coordinated_omission_correction() {
        let mut hist = HdrHistogram::new();
        // Record 1 request that took 400us when expected was 100us
        hist.record_value_with_expected_interval(400_000, 100_000);

        // Expect 4 recorded samples: 400us, 300us, 200us, 100us
        assert_eq!(hist.count, 4);
    }
}
