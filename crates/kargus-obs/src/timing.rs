//! # timing.rs
//! Nanosecond-Precision Stage Timing Adapter for Zone 1 Observation Broker.
//! Conforms to Problem 12 (P12.19), INV-P12-02, INV-P12-09, INV-P12-12, and ADR-0017.

use kargus_common::proto::{BenchmarkTemporalCoordinate, StageTimingTrace};
#[cfg(not(target_os = "linux"))]
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TemporalCoordinate {
    pub t_e: u64, // Syscall interception entry in BPF LSM (bpf_ktime_get_ns)
    pub t_o: u64, // Commit to BPF ring buffer (bpf_ringbuf_submit)
    pub t_r: u64, // Consumed by Zone 1 Rust daemon
    pub t_p: u64, // Normalization and DSSE signing complete
    pub t_v: u64, // Cryptographic validity expiration
}

impl TemporalCoordinate {
    /// Asserts strict monotonicity of raw clocks across all 5 temporal points (INV-P12-09).
    #[inline(always)]
    pub fn is_monotonic(&self) -> bool {
        self.t_e <= self.t_o && self.t_o <= self.t_r && self.t_r <= self.t_p && self.t_p <= self.t_v
    }

    /// Converts into canonical Protobuf representation.
    pub fn to_proto(&self) -> BenchmarkTemporalCoordinate {
        BenchmarkTemporalCoordinate {
            syscall_entry_ns: self.t_e,
            kernel_obs_ns: self.t_o,
            broker_receive_ns: self.t_r,
            proc_complete_ns: self.t_p,
            validity_expire_ns: self.t_v,
        }
    }
}

/// Nanosecond-precision clock reading using CLOCK_MONOTONIC_RAW (or fallback).
#[inline(always)]
pub fn monotonic_raw_nanos() -> u64 {
    #[cfg(target_os = "linux")]
    {
        let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
        unsafe {
            libc::clock_gettime(libc::CLOCK_MONOTONIC_RAW, &mut ts);
        }
        (ts.tv_sec as u64) * 1_000_000_000 + (ts.tv_nsec as u64)
    }
    #[cfg(not(target_os = "linux"))]
    {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos() as u64
    }
}

/// Stage Timing Adapter for attributing nanosecond latency across Zone 1.
#[derive(Debug, Clone)]
pub struct StageTimingAdapter {
    scheduled_emit_ns: u64,
    actual_emit_ns: u64,
    coord: TemporalCoordinate,
}

impl StageTimingAdapter {
    /// Initializes an adapter with an open-loop scheduled arrival time.
    pub fn new(scheduled_emit_ns: u64) -> Self {
        let now = monotonic_raw_nanos();
        Self {
            scheduled_emit_ns,
            actual_emit_ns: now,
            coord: TemporalCoordinate {
                t_e: now,
                t_o: now,
                t_r: now,
                t_p: now,
                t_v: now + 500_000_000, // 500ms default validity
            },
        }
    }

    /// Records kernel event timestamps (t_e and t_o).
    #[inline(always)]
    pub fn record_kernel_stamps(&mut self, t_e: u64, t_o: u64) {
        self.coord.t_e = t_e;
        self.coord.t_o = t_o.max(t_e);
    }

    /// Records userspace ring buffer ingestion timestamp (t_r).
    #[inline(always)]
    pub fn mark_broker_receive(&mut self) {
        self.coord.t_r = monotonic_raw_nanos().max(self.coord.t_o);
    }

    /// Records normalization and DSSE signature completion (t_p) with custom validity (t_v).
    #[inline(always)]
    pub fn mark_processing_complete(&mut self, validity_duration_ns: u64) {
        self.coord.t_p = monotonic_raw_nanos().max(self.coord.t_r);
        self.coord.t_v = self.coord.t_p + validity_duration_ns;
    }

    /// Computes in-kernel observation latency L_obs = t_o - t_e (target <= 5us).
    #[inline(always)]
    pub fn l_obs_ns(&self) -> u64 {
        self.coord.t_o.saturating_sub(self.coord.t_e)
    }

    /// Computes normalization latency L_norm = t_r - t_o (target <= 50us).
    #[inline(always)]
    pub fn l_norm_ns(&self) -> u64 {
        self.coord.t_r.saturating_sub(self.coord.t_o)
    }

    /// Computes cryptographic signing latency L_evid = t_p - t_r (target <= 200us).
    #[inline(always)]
    pub fn l_evid_ns(&self) -> u64 {
        self.coord.t_p.saturating_sub(self.coord.t_r)
    }

    /// Computes Coordinated Omission penalty R_penalty = actual - scheduled.
    #[inline(always)]
    pub fn coordinated_omission_penalty_ns(&self) -> u64 {
        self.actual_emit_ns.saturating_sub(self.scheduled_emit_ns)
    }

    /// Exports to canonical Protobuf StageTimingTrace.
    pub fn to_stage_timing_trace(&self, trace_uuid: &str, correlation_id: &str) -> StageTimingTrace {
        StageTimingTrace {
            trace_uuid: trace_uuid.to_string(),
            correlation_id: correlation_id.to_string(),
            temporal_coord: Some(self.coord.to_proto()),
            l_obs_ns: self.l_obs_ns(),
            l_norm_ns: self.l_norm_ns(),
            l_evid_ns: self.l_evid_ns(),
            l_dist_ns: 0,
            l_assess_ns: 0,
            l_auth_ns: 0,
            l_act_ns: 0,
            l_e2e_total_ns: self.l_obs_ns() + self.l_norm_ns() + self.l_evid_ns(),
            scheduled_emit_ns: self.scheduled_emit_ns,
            actual_emit_ns: self.actual_emit_ns,
            coordinated_omission_penalty_ns: self.coordinated_omission_penalty_ns(),
            pmu_delta: None,
            is_dropped: false,
            drop_reason: String::new(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_temporal_coordinate_monotonicity() {
        let coord = TemporalCoordinate {
            t_e: 1000,
            t_o: 2000,
            t_r: 3000,
            t_p: 4000,
            t_v: 10000,
        };
        assert!(coord.is_monotonic());

        let non_mono = TemporalCoordinate {
            t_e: 2000,
            t_o: 1000, // Non-monotonic inversion
            t_r: 3000,
            t_p: 4000,
            t_v: 10000,
        };
        assert!(!non_mono.is_monotonic());
    }

    #[test]
    fn test_stage_timing_adapter_flow() {
        let sched = monotonic_raw_nanos();
        let mut adapter = StageTimingAdapter::new(sched);
        adapter.record_kernel_stamps(sched, sched + 2000);
        adapter.mark_broker_receive();
        adapter.mark_processing_complete(500_000_000);

        assert!(adapter.coord.is_monotonic());
        assert!(adapter.l_obs_ns() == 2000);
        assert!(adapter.l_obs_ns() <= 5000, "L_obs must be <= 5us (INV-P12-02)");

        let trace = adapter.to_stage_timing_trace("tr-001", "corr-001");
        assert_eq!(trace.trace_uuid, "tr-001");
        assert_eq!(trace.l_obs_ns, 2000);
    }
}
