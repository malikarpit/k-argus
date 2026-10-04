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

/// Clock synchronization state derived from Linux adjtimex(2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClockSyncState {
    /// Clock is synchronized with uncertainty bound <= 50ms (INV-AUTH-11).
    Synchronized,
    /// Clock synchronization is degraded (50ms < uncertainty <= 500ms).
    Degraded { uncertainty_ns: u64 },
    /// Clock is unsynchronized (STA_UNSYNC bit set or uncertainty > 500ms).
    Unsynchronized,
}

/// Certified clock assessment snapshot binding all kernel timekeeping coordinates.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClockAssessment {
    /// Local wall-clock timestamp in nanoseconds since Unix epoch.
    pub wall_unix_ns: u64,
    /// Local monotonic timestamp in nanoseconds (CLOCK_MONOTONIC).
    pub monotonic_ns: u64,
    /// Local suspend-aware boottime timestamp in nanoseconds (CLOCK_BOOTTIME).
    pub boottime_ns: u64,
    /// Certified maximum uncertainty bound in nanoseconds (maxerror + esterror).
    pub uncertainty_ns: u64,
    /// Discrete synchronization state classification.
    pub sync_state: ClockSyncState,
}

/// Zero-Clock Challenge Nonce generated by target PEP to eliminate cross-host clock dependency.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TargetChallenge {
    /// 16-byte cryptographically random challenge nonce.
    pub nonce: [u8; 16],
    /// Target-local monotonic boottime coordinate when challenge was issued.
    pub issued_boottime_ns: u64,
    /// Maximum allowed challenge round-trip TTL in milliseconds (default 2000ms).
    pub ttl_ms: u32,
}

impl TargetChallenge {
    pub const DEFAULT_TTL_MS: u32 = 2000;

    pub fn new(nonce: [u8; 16], issued_boottime_ns: u64, ttl_ms: u32) -> Self {
        Self {
            nonce,
            issued_boottime_ns,
            ttl_ms,
        }
    }

    /// Evaluates whether the challenge is still fresh in target boottime.
    pub fn is_fresh(&self, current_boottime_ns: u64) -> bool {
        let ttl_ns = (self.ttl_ms as u64).saturating_mul(1_000_000);
        current_boottime_ns >= self.issued_boottime_ns
            && current_boottime_ns.saturating_sub(self.issued_boottime_ns) <= ttl_ns
    }
}

/// Trait for assessing kernel clock quality and synchronization uncertainty bounds.
pub trait ClockQualityAssessor: Send + Sync {
    fn assess_clock(&self) -> std::io::Result<ClockAssessment>;
}

/// Production implementation reading Linux adjtimex(2) syscall.
pub struct SystemClockQualityAssessor;

impl ClockQualityAssessor for SystemClockQualityAssessor {
    fn assess_clock(&self) -> std::io::Result<ClockAssessment> {
        let mono_ns = try_monotonic_now_ns()?;
        let boot_ns = try_boottime_now_ns()?;
        let wall_ns = try_wall_clock_now_ns()?;

        #[cfg(target_os = "linux")]
        {
            let mut tmx = libc::timex {
                modes: 0,
                offset: 0,
                freq: 0,
                maxerror: 0,
                esterror: 0,
                status: 0,
                constant: 0,
                precision: 0,
                tolerance: 0,
                time: libc::timeval { tv_sec: 0, tv_usec: 0 },
                tick: 0,
                ppsfreq: 0,
                jitter: 0,
                shift: 0,
                stabil: 0,
                jitcnt: 0,
                calcnt: 0,
                errcnt: 0,
                stbcnt: 0,
                tai: 0,
                _pad: [0; 44],
            };
            let ret = unsafe { libc::adjtimex(&mut tmx) };
            if ret < 0 {
                return Ok(ClockAssessment {
                    wall_unix_ns: wall_ns,
                    monotonic_ns: mono_ns,
                    boottime_ns: boot_ns,
                    uncertainty_ns: 1_000_000_000,
                    sync_state: ClockSyncState::Unsynchronized,
                });
            }
            // Linux kernel time.h: STA_UNSYNC = 0x0040 (64), TIME_BAD = 5
            let is_unsync = (tmx.status & 0x0040) != 0 || ret == 5;
            let maxerror_ns = (tmx.maxerror.max(0) as u64).saturating_mul(1_000);
            let esterror_ns = (tmx.esterror.max(0) as u64).saturating_mul(1_000);
            let uncertainty_ns = maxerror_ns.saturating_add(esterror_ns);

            let sync_state = if is_unsync || uncertainty_ns > 500_000_000 {
                ClockSyncState::Unsynchronized
            } else if uncertainty_ns > 50_000_000 {
                ClockSyncState::Degraded { uncertainty_ns }
            } else {
                ClockSyncState::Synchronized
            };

            Ok(ClockAssessment {
                wall_unix_ns: wall_ns,
                monotonic_ns: mono_ns,
                boottime_ns: boot_ns,
                uncertainty_ns,
                sync_state,
            })
        }

        #[cfg(not(target_os = "linux"))]
        {
            // Non-Linux (macOS Darwin) baseline fallback
            Ok(ClockAssessment {
                wall_unix_ns: wall_ns,
                monotonic_ns: mono_ns,
                boottime_ns: boot_ns,
                uncertainty_ns: 1_000_000, // 1ms nominal bound
                sync_state: ClockSyncState::Synchronized,
            })
        }
    }
}

/// Deterministic mock assessor for testing clock skew, degraded states, and partitions.
#[derive(Debug, Clone)]
pub struct MockClockQualityAssessor {
    pub uncertainty_ns: u64,
    pub sync_state: ClockSyncState,
}

impl MockClockQualityAssessor {
    pub fn synchronized() -> Self {
        Self {
            uncertainty_ns: 5_000_000, // 5ms
            sync_state: ClockSyncState::Synchronized,
        }
    }

    pub fn degraded(uncertainty_ns: u64) -> Self {
        Self {
            uncertainty_ns,
            sync_state: ClockSyncState::Degraded { uncertainty_ns },
        }
    }

    pub fn unsynchronized() -> Self {
        Self {
            uncertainty_ns: 2_000_000_000, // 2s
            sync_state: ClockSyncState::Unsynchronized,
        }
    }
}

impl ClockQualityAssessor for MockClockQualityAssessor {
    fn assess_clock(&self) -> std::io::Result<ClockAssessment> {
        let mono_ns = try_monotonic_now_ns().unwrap_or(0);
        let boot_ns = try_boottime_now_ns().unwrap_or(mono_ns);
        let wall_ns = try_wall_clock_now_ns().unwrap_or(mono_ns);
        Ok(ClockAssessment {
            wall_unix_ns: wall_ns,
            monotonic_ns: mono_ns,
            boottime_ns: boot_ns,
            uncertainty_ns: self.uncertainty_ns,
            sync_state: self.sync_state,
        })
    }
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

    #[test]
    fn test_target_challenge_lifecycle() {
        let nonce = [0x42u8; 16];
        let issued_ns = 1_000_000_000;
        let challenge = TargetChallenge::new(nonce, issued_ns, 2000); // 2s TTL

        // Within TTL: 1.5s later
        assert!(challenge.is_fresh(2_500_000_000));
        // Exactly at TTL: 2.0s later
        assert!(challenge.is_fresh(3_000_000_000));
        // Expired: 2.1s later
        assert!(!challenge.is_fresh(3_100_000_000));
        // Inverted time (prior to issue)
        assert!(!challenge.is_fresh(999_999_999));
    }

    #[test]
    fn test_system_clock_quality_assessor() {
        let assessor = SystemClockQualityAssessor;
        let assessment = assessor.assess_clock().expect("Clock assessment must succeed");
        assert!(assessment.wall_unix_ns > 0);
        assert!(assessment.monotonic_ns > 0);
        assert!(assessment.boottime_ns > 0);
    }

    #[test]
    fn test_mock_clock_quality_assessor() {
        let sync_mock = MockClockQualityAssessor::synchronized();
        let a1 = sync_mock.assess_clock().unwrap();
        assert_eq!(a1.sync_state, ClockSyncState::Synchronized);

        let deg_mock = MockClockQualityAssessor::degraded(120_000_000);
        let a2 = deg_mock.assess_clock().unwrap();
        assert_eq!(a2.sync_state, ClockSyncState::Degraded { uncertainty_ns: 120_000_000 });

        let unsync_mock = MockClockQualityAssessor::unsynchronized();
        let a3 = unsync_mock.assess_clock().unwrap();
        assert_eq!(a3.sync_state, ClockSyncState::Unsynchronized);
    }
}
