//! # timing.rs
//! Nanosecond-Precision Stage Timing Adapter for Zone 3 Target Policy Enforcement Point.
//! Conforms to Problem 12 (P12.19), INV-P12-01, INV-P12-03, and ADR-0020.

use kargus_common::try_monotonic_now_ns;

/// Nanosecond-precision monotonic clock reading.
#[inline(always)]
pub fn monotonic_raw_nanos() -> u64 {
    // Compatibility helper for non-authoritative display paths. Admission
    // always uses the fallible common clock directly; clock failure here must
    // never be interpreted as proof of an actuation SLA.
    try_monotonic_now_ns().unwrap_or(0)
}

/// Timing adapter for PEP admission evaluation and in-kernel actuation.
#[derive(Debug, Clone, Copy)]
pub struct PepTimingAdapter {
    t_auth_start: u64,
    t_auth_end: u64,
    t_act_start: u64,
    t_act_end: u64,
    clock_valid: bool,
}

impl Default for PepTimingAdapter {
    fn default() -> Self {
        Self::new()
    }
}

impl PepTimingAdapter {
    pub fn new() -> Self {
        let (now, clock_valid) = match try_monotonic_now_ns() {
            Ok(now) => (now, true),
            Err(_) => (0, false),
        };
        Self {
            t_auth_start: now,
            t_auth_end: now,
            t_act_start: now,
            t_act_end: now,
            clock_valid,
        }
    }

    /// Marks start of policy evaluation / capability validation.
    #[inline(always)]
    pub fn mark_auth_start(&mut self) {
        self.mark_clock(|this, now| this.t_auth_start = now);
    }

    /// Marks end of policy evaluation (L_auth).
    #[inline(always)]
    pub fn mark_auth_end(&mut self) {
        self.mark_clock(|this, now| this.t_auth_end = now.max(this.t_auth_start));
    }

    /// Marks start of Target PEP physical actuation (cgroup.freeze / BPF map update).
    #[inline(always)]
    pub fn mark_actuation_start(&mut self) {
        self.mark_clock(|this, now| this.t_act_start = now);
    }

    /// Marks completion of Target PEP physical actuation (L_act).
    #[inline(always)]
    pub fn mark_actuation_end(&mut self) {
        self.mark_clock(|this, now| this.t_act_end = now.max(this.t_act_start));
    }

    /// Computes authorization latency L_auth = t_auth_end - t_auth_start (target <= 500us).
    #[inline(always)]
    pub fn l_auth_ns(&self) -> u64 {
        self.t_auth_end.saturating_sub(self.t_auth_start)
    }

    /// Computes physical actuation latency L_act = t_act_end - t_act_start (target <= 2.0ms, INV-P12-03).
    #[inline(always)]
    pub fn l_act_ns(&self) -> u64 {
        self.t_act_end.saturating_sub(self.t_act_start)
    }

    /// Returns true if actuation completed within the 2.0ms SLA deadline (INV-P12-03).
    #[inline(always)]
    pub fn satisfies_actuation_sla(&self) -> bool {
        self.clock_valid && self.l_act_ns() <= 2_000_000
    }

    fn mark_clock(&mut self, update: impl FnOnce(&mut Self, u64)) {
        match try_monotonic_now_ns() {
            Ok(now) => update(self, now),
            Err(_) => self.clock_valid = false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_pep_timing_adapter_lifecycle() {
        let mut adapter = PepTimingAdapter::new();
        adapter.mark_auth_start();
        adapter.mark_auth_end();

        adapter.mark_actuation_start();
        adapter.mark_actuation_end();

        assert!(adapter.satisfies_actuation_sla());
        assert!(
            adapter.l_act_ns() <= 2_000_000,
            "L_act must be <= 2ms (INV-P12-03)"
        );
    }
}
