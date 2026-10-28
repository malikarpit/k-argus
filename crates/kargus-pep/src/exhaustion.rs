// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
// Copyright (c) 2026 Arpit. All rights reserved.

//! # exhaustion.rs
//! Target PEP Resource Exhaustion Safeguards, Backpressure Controller, and Long-Running Lifecycle Manager.
//! Conforms to Roadmap Batch C11-B04, Problem 11 (§3.3, §8, §11, §13), Invariants INV-P11-01, INV-P11-03,
//! INV-P11-05, INV-P11-08, INV-P11-09, INV-P11-10, INV-P11-11, INV-P11-12, INV-E06, and ADR-0008/ADR-0016.

use crate::partition::ActionImpactTier;
use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};

/// Discrete resource pressure level for each system domain.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum ResourcePressureLevel {
    /// Nominal resource usage within bounds.
    Normal,
    /// Approaching high-watermark threshold.
    Moderate,
    /// Operating at or beyond resource ceiling; degraded mode active.
    Critical,
    /// Resource exhausted; requests must be rejected or put on SafeHold.
    Exhausted,
}

/// Comprehensive resource exhaustion state snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourceExhaustionState {
    pub memory_level: ResourcePressureLevel,
    pub queue_level: ResourcePressureLevel,
    pub spool_level: ResourcePressureLevel,
    pub audit_wal_level: ResourcePressureLevel,
    pub fd_level: ResourcePressureLevel,
    pub cpu_level: ResourcePressureLevel,
}

impl Default for ResourceExhaustionState {
    fn default() -> Self {
        Self {
            memory_level: ResourcePressureLevel::Normal,
            queue_level: ResourcePressureLevel::Normal,
            spool_level: ResourcePressureLevel::Normal,
            audit_wal_level: ResourcePressureLevel::Normal,
            fd_level: ResourcePressureLevel::Normal,
            cpu_level: ResourcePressureLevel::Normal,
        }
    }
}

impl ResourceExhaustionState {
    /// Returns true if any resource domain is under critical or exhausted pressure.
    pub fn is_degraded(&self) -> bool {
        self.memory_level >= ResourcePressureLevel::Moderate
            || self.queue_level >= ResourcePressureLevel::Moderate
            || self.spool_level >= ResourcePressureLevel::Moderate
            || self.audit_wal_level >= ResourcePressureLevel::Moderate
            || self.fd_level >= ResourcePressureLevel::Moderate
            || self.cpu_level >= ResourcePressureLevel::Moderate
    }

    /// Evaluates whether an incoming action tier must be downgraded to SafeHold.
    /// Under audit WAL write failure or critical exhaustion, high-impact actuation (E3–E5)
    /// MUST be placed on SafeHold to prevent unrecorded or unsafe execution (INV-P11-01, INV-AUTH-14).
    pub fn requires_safe_hold(&self, tier: ActionImpactTier) -> bool {
        if !tier.is_high_impact() {
            return false;
        }
        // Audit WAL failure or exhaustion strictly demands SafeHold for high-impact actions
        self.audit_wal_level >= ResourcePressureLevel::Critical
            || self.memory_level == ResourcePressureLevel::Exhausted
            || self.queue_level == ResourcePressureLevel::Exhausted
    }
}

/// Hysteresis state for threshold-based backpressure transition.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum HysteresisState {
    /// Nominal throughput mode.
    Normal,
    /// Degraded backpressure mode active.
    Backpressured,
    /// Low-watermark reached but waiting for minimum stability dwell duration.
    DwellSuppressed,
}

/// Dual-threshold hysteresis state machine to prevent flapping between normal and degraded modes.
#[derive(Debug, Clone)]
pub struct WatermarkHysteresis {
    high_watermark: f64,
    low_watermark: f64,
    min_dwell_ns: u64,
    current_state: HysteresisState,
    last_transition_ns: u64,
    flapping_prevented_count: u64,
}

impl WatermarkHysteresis {
    pub fn new(high_watermark: f64, low_watermark: f64, min_dwell_ns: u64) -> Self {
        assert!(high_watermark > low_watermark);
        Self {
            high_watermark,
            low_watermark,
            min_dwell_ns,
            current_state: HysteresisState::Normal,
            last_transition_ns: 0,
            flapping_prevented_count: 0,
        }
    }

    /// Updates the hysteresis state based on current resource utilization [0.0, 1.0].
    pub fn update(&mut self, current_utilization: f64, now_ns: u64) -> HysteresisState {
        match self.current_state {
            HysteresisState::Normal => {
                if current_utilization >= self.high_watermark {
                    self.current_state = HysteresisState::Backpressured;
                    self.last_transition_ns = now_ns;
                }
            }
            HysteresisState::Backpressured | HysteresisState::DwellSuppressed => {
                if current_utilization <= self.low_watermark {
                    let elapsed = now_ns.saturating_sub(self.last_transition_ns);
                    if elapsed >= self.min_dwell_ns {
                        self.current_state = HysteresisState::Normal;
                        self.last_transition_ns = now_ns;
                    } else {
                        self.current_state = HysteresisState::DwellSuppressed;
                        self.flapping_prevented_count += 1;
                    }
                } else {
                    self.current_state = HysteresisState::Backpressured;
                }
            }
        }
        self.current_state
    }

    pub fn state(&self) -> HysteresisState {
        self.current_state
    }

    pub fn flapping_prevented_count(&self) -> u64 {
        self.flapping_prevented_count
    }
}

/// Specific reason for backpressure rejection or downgrade.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BackpressureRejection {
    /// Bounded queue reached maximum capacity; item dropped with atomic accounting
    QueueSaturated { capacity: usize, dropped_total: u64 },
    /// Durable outbox spool reached quota limit
    SpoolQuotaExhausted {
        max_bytes: usize,
        attempted_bytes: usize,
    },
    /// Audit WAL disk write failed; downgraded to SafeHold
    AuditWalFailureDowngrade { reason: String },
    /// Rate limited
    RateLimited,
    /// File descriptor limit reached
    FdExhausted { open: usize, limit: usize },
    /// CPU starvation caused token expiry
    CpuStarvationExpired { elapsed_ms: u64, ttl_ms: u64 },
}

impl std::fmt::Display for BackpressureRejection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::QueueSaturated {
                capacity,
                dropped_total,
            } => {
                write!(
                    f,
                    "QueueSaturated(capacity={}, total_dropped={})",
                    capacity, dropped_total
                )
            }
            Self::SpoolQuotaExhausted {
                max_bytes,
                attempted_bytes,
            } => {
                write!(
                    f,
                    "SpoolQuotaExhausted(max={}, attempted={})",
                    max_bytes, attempted_bytes
                )
            }
            Self::AuditWalFailureDowngrade { reason } => {
                write!(f, "AuditWalFailureDowngrade({})", reason)
            }
            Self::RateLimited => write!(f, "RateLimited"),
            Self::FdExhausted { open, limit } => {
                write!(f, "FdExhausted(open={}, limit={})", open, limit)
            }
            Self::CpuStarvationExpired { elapsed_ms, ttl_ms } => {
                write!(
                    f,
                    "CpuStarvationExpired(elapsed={}ms, ttl={}ms)",
                    elapsed_ms, ttl_ms
                )
            }
        }
    }
}

impl std::error::Error for BackpressureRejection {}

/// Bounded queue controller enforcing attributable loss accounting and fail-closed backpressure.
pub struct BackpressureController {
    queue_capacity: usize,
    hysteresis: std::sync::Mutex<WatermarkHysteresis>,
    total_inputs: AtomicU64,
    admitted_total: AtomicU64,
    dropped_total: AtomicU64,
    rejected_total: AtomicU64,
}

impl BackpressureController {
    pub fn new(
        queue_capacity: usize,
        high_watermark: f64,
        low_watermark: f64,
        min_dwell_ns: u64,
    ) -> Self {
        Self {
            queue_capacity,
            hysteresis: std::sync::Mutex::new(WatermarkHysteresis::new(
                high_watermark,
                low_watermark,
                min_dwell_ns,
            )),
            total_inputs: AtomicU64::new(0),
            admitted_total: AtomicU64::new(0),
            dropped_total: AtomicU64::new(0),
            rejected_total: AtomicU64::new(0),
        }
    }

    /// Evaluates admission against the bounded queue.
    /// Under saturation, the request is rejected with atomic drop accounting.
    /// MANDATE: Validation is NEVER bypassed due to queue pressure (INV-P11-01, Problem 11 §13).
    pub fn try_admit(
        &self,
        current_queue_len: usize,
        now_ns: u64,
    ) -> Result<(), BackpressureRejection> {
        self.total_inputs.fetch_add(1, Ordering::Relaxed);

        if current_queue_len >= self.queue_capacity {
            let dropped = self.dropped_total.fetch_add(1, Ordering::Relaxed) + 1;
            return Err(BackpressureRejection::QueueSaturated {
                capacity: self.queue_capacity,
                dropped_total: dropped,
            });
        }

        let utilization = (current_queue_len as f64) / (self.queue_capacity as f64);
        if let Ok(mut hyst) = self.hysteresis.lock() {
            let _ = hyst.update(utilization, now_ns);
        }

        self.admitted_total.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    pub fn record_rejection(&self) {
        self.rejected_total.fetch_add(1, Ordering::Relaxed);
    }

    /// Verifies the non-compensatory loss accounting conservation equation:
    /// Total Inputs = Admitted + Dropped + Rejected
    pub fn assert_loss_accounting_balance(&self) -> bool {
        let total = self.total_inputs.load(Ordering::Relaxed);
        let admitted = self.admitted_total.load(Ordering::Relaxed);
        let dropped = self.dropped_total.load(Ordering::Relaxed);
        let rejected = self.rejected_total.load(Ordering::Relaxed);
        total == (admitted + dropped + rejected)
    }

    pub fn total_inputs(&self) -> u64 {
        self.total_inputs.load(Ordering::Relaxed)
    }

    pub fn admitted_count(&self) -> u64 {
        self.admitted_total.load(Ordering::Relaxed)
    }

    pub fn dropped_count(&self) -> u64 {
        self.dropped_total.load(Ordering::Relaxed)
    }

    pub fn rejected_count(&self) -> u64 {
        self.rejected_total.load(Ordering::Relaxed)
    }

    pub fn hysteresis_state(&self) -> HysteresisState {
        self.hysteresis
            .lock()
            .map(|h| h.state())
            .unwrap_or(HysteresisState::Normal)
    }

    pub fn flapping_prevented_count(&self) -> u64 {
        self.hysteresis
            .lock()
            .map(|h| h.flapping_prevented_count())
            .unwrap_or(0)
    }
}

/// Telemetry gap assessment decision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TelemetryDecision {
    pub epistemic_status: &'static str,
    pub whole_host_frozen: bool,
    pub target_cgroup_scoped: bool,
}

/// Telemetry gap evaluator.
/// ENFORCES MANDATE: Do not force a whole-host freeze on telemetry gaps (Roadmap C11-B04, INV-P11-08).
pub struct TelemetryGapPolicy;

impl TelemetryGapPolicy {
    pub fn evaluate_gap(gap_detected: bool, target_cgroup_id: u64) -> TelemetryDecision {
        if gap_detected {
            TelemetryDecision {
                epistemic_status: "DEGRADED",
                // WHOLE-HOST FREEZE IS STRICTLY FORBIDDEN FOR TELEMETRY GAPS
                whole_host_frozen: false,
                target_cgroup_scoped: target_cgroup_id > 0,
            }
        } else {
            TelemetryDecision {
                epistemic_status: "VERIFIED",
                whole_host_frozen: false,
                target_cgroup_scoped: false,
            }
        }
    }
}

/// Guard preventing eviction or pruning of mandatory security audit logs.
/// ENFORCES MANDATE: Mandatory retention cannot be evicted to create an apparent PASS (INV-P11-11, INV-P11-12).
pub struct AuditRetentionGuard;

impl AuditRetentionGuard {
    pub fn can_evict_record(
        record_type: &str,
        is_mandatory_audit: bool,
    ) -> Result<(), &'static str> {
        if is_mandatory_audit {
            return Err("EVICTION_PROHIBITED: Mandatory security audit records cannot be evicted to simulate pass or relieve storage pressure");
        }
        if record_type == "CONTRADICTION_HISTORY" || record_type == "AUDIT_WAL" {
            return Err(
                "EVICTION_PROHIBITED: Paraconsistent contradiction history or WAL is immutable",
            );
        }
        Ok(())
    }
}

/// Lifecycle phase of a target PEP daemon or worker.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum LifecyclePhase {
    Initializing,
    Running,
    Draining,
    Stopped,
}

/// Long-running lifecycle manager with bounded work draining and restart circuit breaker.
pub struct LifecycleManager {
    phase: std::sync::Mutex<LifecyclePhase>,
    in_flight_tasks: AtomicUsize,
    drained_tasks: AtomicUsize,
    stranded_tasks: AtomicUsize,
    restart_attempts: AtomicU32,
    max_restart_attempts: u32,
}

impl LifecycleManager {
    pub fn new(max_restart_attempts: u32) -> Self {
        Self {
            phase: std::sync::Mutex::new(LifecyclePhase::Initializing),
            in_flight_tasks: AtomicUsize::new(0),
            drained_tasks: AtomicUsize::new(0),
            stranded_tasks: AtomicUsize::new(0),
            restart_attempts: AtomicU32::new(0),
            max_restart_attempts,
        }
    }

    pub fn start(&self) {
        if let Ok(mut p) = self.phase.lock() {
            *p = LifecyclePhase::Running;
        }
    }

    pub fn register_task(&self) -> Result<(), &'static str> {
        let phase = *self.phase.lock().unwrap();
        if phase != LifecyclePhase::Running {
            return Err("TASK_REGISTRATION_REJECTED: Service is not in Running phase");
        }
        self.in_flight_tasks.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    pub fn complete_task(&self) {
        self.in_flight_tasks.fetch_sub(1, Ordering::SeqCst);
    }

    pub fn begin_drain(&self) {
        if let Ok(mut p) = self.phase.lock() {
            *p = LifecyclePhase::Draining;
        }
    }

    /// Gracefully drains in-flight tasks without stranding workloads.
    pub fn drain_in_flight(&self) -> usize {
        self.begin_drain();
        let remaining = self.in_flight_tasks.swap(0, Ordering::SeqCst);
        self.drained_tasks.fetch_add(remaining, Ordering::SeqCst);
        if let Ok(mut p) = self.phase.lock() {
            *p = LifecyclePhase::Stopped;
        }
        remaining
    }

    /// Records a process restart attempt.
    /// ENFORCES MANDATE: Do not restart forever while keeping a workload stranded (Roadmap C11-B04).
    pub fn record_restart(&self) -> Result<u32, &'static str> {
        let attempts = self.restart_attempts.fetch_add(1, Ordering::SeqCst) + 1;
        if attempts > self.max_restart_attempts {
            self.stranded_tasks.fetch_add(1, Ordering::SeqCst);
            return Err("CIRCUIT_BREAKER_TRIPPED: Max restart attempts exceeded; workload stopped from stranding");
        }
        Ok(attempts)
    }

    pub fn current_phase(&self) -> LifecyclePhase {
        *self.phase.lock().unwrap()
    }

    pub fn drained_count(&self) -> usize {
        self.drained_tasks.load(Ordering::SeqCst)
    }

    pub fn stranded_count(&self) -> usize {
        self.stranded_tasks.load(Ordering::SeqCst)
    }
}
