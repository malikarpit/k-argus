//! # clock.rs
//! Canonical Nanosecond-Precision Monotonic Time and Wall-Clock Anchoring.
//! Conforms to FIX-002, ADR-0003, ADR-0017, and INV-E03.
//!
//! Rationale:
//! The kernel eBPF probes (Zone 0) sample timestamps via `bpf_ktime_get_ns()`
//! which operates in the monotonic boot timeline (CLOCK_MONOTONIC / CLOCK_BOOTTIME).
//! To avoid causality inversions (INV-E03), NTP time-travel vulnerabilities, and
//! clock domain mixing, all security-critical pipelines (Zones 1-3) MUST operate
//! strictly in the monotonic nanosecond domain. Wall-clock (SystemTime / CLOCK_REALTIME)
//! is anchored once at daemon startup and used exclusively for external human-facing
//! audit display.

use std::sync::atomic::{AtomicI64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

/// Global cached offset: (CLOCK_REALTIME - CLOCK_MONOTONIC) in nanoseconds,
/// initialized at startup to allow converting monotonic timestamps to human-readable wall-clock.
static WALL_CLOCK_OFFSET_NS: AtomicI64 = AtomicI64::new(0);

/// Returns the current monotonic timestamp in nanoseconds.
/// On Linux, uses CLOCK_BOOTTIME (matching bpf_ktime_get_boot_ns) or CLOCK_MONOTONIC.
/// On non-Linux (e.g. Darwin), uses CLOCK_MONOTONIC.
#[inline(always)]
pub fn monotonic_now_ns() -> u64 {
    let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    unsafe {
        #[cfg(target_os = "linux")]
        {
            // CLOCK_BOOTTIME includes time during suspend, exactly mirroring BPF's monotonic boot timeline.
            libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut ts);
        }
        #[cfg(not(target_os = "linux"))]
        {
            libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts);
        }
    }
    (ts.tv_sec as u64).saturating_mul(1_000_000_000).saturating_add(ts.tv_nsec as u64)
}

/// Initializes the global wall-clock offset anchor.
pub fn init_clock_anchor() {
    let mono = monotonic_now_ns() as i64;
    let wall = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as i64)
        .unwrap_or(0);
    WALL_CLOCK_OFFSET_NS.store(wall - mono, Ordering::Relaxed);
}

/// Returns the wall-clock offset in nanoseconds: (CLOCK_REALTIME - CLOCK_MONOTONIC).
#[inline]
pub fn wall_clock_offset_ns() -> i64 {
    let offset = WALL_CLOCK_OFFSET_NS.load(Ordering::Relaxed);
    if offset == 0 {
        let mono = monotonic_now_ns() as i64;
        let wall = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos() as i64)
            .unwrap_or(0);
        let calculated = wall - mono;
        WALL_CLOCK_OFFSET_NS.store(calculated, Ordering::Relaxed);
        calculated
    } else {
        offset
    }
}

/// Converts a monotonic timestamp to an approximate wall-clock Unix nanosecond timestamp for display/logging.
#[inline]
pub fn monotonic_to_wall_ns(mono_ns: u64) -> u64 {
    let offset = wall_clock_offset_ns();
    ((mono_ns as i64) + offset).max(0) as u64
}

/// Returns current wall-clock Unix nanoseconds (for external human-facing logs only).
#[inline]
pub fn wall_clock_now_ns() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_monotonic_never_goes_backward() {
        let mut prev = monotonic_now_ns();
        for _ in 0..10_000 {
            let next = monotonic_now_ns();
            assert!(next >= prev, "Monotonic clock moved backwards: prev={}, next={}", prev, next);
            prev = next;
        }
    }

    #[test]
    fn test_monotonic_to_wall_conversion() {
        init_clock_anchor();
        let mono = monotonic_now_ns();
        let wall = monotonic_to_wall_ns(mono);
        let real_wall = wall_clock_now_ns();

        // Converted wall time should be within 100ms of real wall time
        let diff = if wall > real_wall { wall - real_wall } else { real_wall - wall };
        assert!(diff < 100_000_000, "Offset drift too large: {} ns", diff);
    }

    #[test]
    fn test_temporal_coordinate_causality() {
        let t_e = monotonic_now_ns();
        // Simulate small progression
        let t_o = t_e.saturating_add(50);
        let t_r = t_o.saturating_add(200);
        let t_p = t_r.saturating_add(500);
        let t_v = t_p.saturating_add(10_000_000_000);

        assert!(t_e <= t_o);
        assert!(t_o <= t_r);
        assert!(t_r <= t_p);
        assert!(t_p <= t_v);
    }
}
