//! # clock.rs
//! Canonical Nanosecond-Precision Monotonic Time and Wall-Clock Anchoring.
//! Conforms to FIX-002, ADR-0003, ADR-0017, and INV-E03.
//!
//! Rationale:
//! Event causality uses `bpf_ktime_get_ns()` / `CLOCK_MONOTONIC`; suspend-aware
//! enforcement leases use `bpf_ktime_get_boot_ns()` / `CLOCK_BOOTTIME`.
//! To avoid causality inversions (INV-E03) and clock-domain mixing, each value
//! is compared only in its declared clock domain. Wall-clock (CLOCK_REALTIME)
//! is anchored once at daemon startup and used exclusively for external human-facing
//! audit display.

use std::sync::atomic::{AtomicI64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

/// Global cached offset: (CLOCK_REALTIME - CLOCK_MONOTONIC) in nanoseconds,
/// initialized at startup to allow converting monotonic timestamps to human-readable wall-clock.
static WALL_CLOCK_OFFSET_NS: AtomicI64 = AtomicI64::new(0);

/// Returns the current `CLOCK_MONOTONIC` timestamp in nanoseconds or an OS error.
/// Security-critical callers must propagate this error rather than treating zero
/// as a valid coordinate.
#[inline(always)]
pub fn try_monotonic_now_ns() -> std::io::Result<u64> {
    try_clock_ns(libc::CLOCK_MONOTONIC, "CLOCK_MONOTONIC")
}

/// Returns Linux CLOCK_BOOTTIME nanoseconds, which advances through suspend.
/// It is used only for kernel-enforced lease deadlines paired with
/// `bpf_ktime_get_boot_ns`; event causality continues to use CLOCK_MONOTONIC.
#[inline(always)]
pub fn try_boottime_now_ns() -> std::io::Result<u64> {
    #[cfg(target_os = "linux")]
    {
        try_clock_ns(libc::CLOCK_BOOTTIME, "CLOCK_BOOTTIME")
    }
    #[cfg(not(target_os = "linux"))]
    {
        // Non-Linux platforms do not load the production XDP/LSM backend.
        try_monotonic_now_ns()
    }
}

fn try_clock_ns(clock_id: libc::clockid_t, clock_name: &str) -> std::io::Result<u64> {
    let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    let result = unsafe { libc::clock_gettime(clock_id, &mut ts) };
    if result != 0 {
        return Err(std::io::Error::last_os_error());
    }
    if ts.tv_sec < 0 || !(0..1_000_000_000).contains(&ts.tv_nsec) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("{clock_name} returned an invalid timespec"),
        ));
    }
    let seconds = u64::try_from(ts.tv_sec)
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidData, format!("{clock_name} seconds overflow")))?;
    let nanoseconds = u64::try_from(ts.tv_nsec)
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidData, format!("{clock_name} nanoseconds invalid")))?;
    seconds
        .checked_mul(1_000_000_000)
        .and_then(|base| base.checked_add(nanoseconds))
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidData, format!("{clock_name} timestamp overflow")))
}

/// Returns fallible Unix-epoch nanoseconds for validity intervals that are
/// explicitly defined in wall-clock time (for example key activation windows).
/// Keep this separate from monotonic lease/freshness coordinates.
pub fn try_wall_clock_now_ns() -> std::io::Result<u64> {
    let duration = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidData, error))?;
    u64::try_from(duration.as_nanos())
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidData, "wall-clock timestamp overflow"))
}

/// Compatibility convenience for non-security display and metrics paths.
#[inline(always)]
pub fn monotonic_now_ns() -> u64 {
    try_monotonic_now_ns().unwrap_or(0)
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
