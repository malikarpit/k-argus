// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
// Copyright (c) 2026 Arpit. All rights reserved.

//! Linux clock-quality sampling for the mesh freshness contract. Kernel quality
//! is a declared trusted bound, not a measurement of physical UTC accuracy.
//! Non-Linux nominal quality must never silently certify this production path.

use crate::freshness::{FreshnessError, OriginClockDomain, OriginTimingBinding, ReceiverSample};
use kargus_common::ClockAssessment;
use std::io;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ClockSampleError {
    #[error("mesh live clock certification requires Linux kernel quality")]
    Unsupported,
    #[error("clock sampling I/O failed: {0}")]
    Io(#[from] io::Error),
    #[error("clock snapshot is outside its bracket or contains a detectable step/rollback")]
    Inconsistent,
    #[error("clock snapshot has no usable freshness bound: {0}")]
    Freshness(#[from] FreshnessError),
}

/// A process-local sampler binds the OS boot once at initialization. A process
/// cannot survive a physical reboot; recovery must construct a new sampler.
/// Capture performs no boot-file read, allocation or startup-offset reuse.
pub struct SystemClockSampler {
    boot_id: [u8; 16],
}
impl SystemClockSampler {
    pub fn new() -> io::Result<Self> {
        Ok(Self {
            boot_id: current_boot_identity()?,
        })
    }
    pub fn capture(&self) -> Result<ClockSnapshot, ClockSampleError> {
        #[cfg(target_os = "linux")]
        {
            capture_from(&KernelSource, self.boot_id)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = self.boot_id;
            Err(ClockSampleError::Unsupported)
        }
    }
}

#[derive(Debug)]
pub struct ClockSnapshot {
    boot_id: [u8; 16],
    assessment: ClockAssessment,
    span_ns: u64,
}
impl ClockSnapshot {
    pub fn boot_id(&self) -> [u8; 16] {
        self.boot_id
    }
    pub fn assessment(&self) -> &ClockAssessment {
        &self.assessment
    }
    pub fn span_ns(&self) -> u64 {
        self.span_ns
    }
    pub fn receiver_sample(&self) -> Result<ReceiverSample, FreshnessError> {
        ReceiverSample::from_assessment(self.boot_id, &self.assessment, self.span_ns)
    }
    pub fn origin_binding(
        &self,
        domain: OriginClockDomain,
        validity_ns: u64,
    ) -> Result<OriginTimingBinding, FreshnessError> {
        OriginTimingBinding::from_assessment_in_domain(
            self.boot_id,
            domain,
            &self.assessment,
            validity_ns,
            self.span_ns,
        )
    }
}

#[cfg(any(target_os = "linux", test))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Clock {
    Boottime,
    Monotonic,
    Utc,
}
#[cfg(any(target_os = "linux", test))]
trait Source {
    fn read(&self, clock: Clock) -> io::Result<u64>;
    fn assess(&self) -> io::Result<ClockAssessment>;
}
#[cfg(target_os = "linux")]
struct KernelSource;
#[cfg(target_os = "linux")]
impl Source for KernelSource {
    fn read(&self, clock: Clock) -> io::Result<u64> {
        match clock {
            Clock::Boottime => kargus_common::try_boottime_now_ns(),
            Clock::Monotonic => kargus_common::try_monotonic_now_ns(),
            Clock::Utc => kargus_common::try_wall_clock_now_ns(),
        }
    }
    fn assess(&self) -> io::Result<ClockAssessment> {
        use kargus_common::ClockQualityAssessor;
        kargus_common::SystemClockQualityAssessor.assess_clock()
    }
}
#[cfg(any(target_os = "linux", test))]
fn capture_from(
    source: &impl Source,
    boot_id: [u8; 16],
) -> Result<ClockSnapshot, ClockSampleError> {
    if boot_id == [0; 16] {
        return Err(FreshnessError::InvalidTiming.into());
    }
    // BOOTTIME encloses the entire sample, including any suspend interval.
    // MONOTONIC and UTC are sampled on both sides of the existing assessor.
    let boot_before = source.read(Clock::Boottime)?;
    let mono_before = source.read(Clock::Monotonic)?;
    let utc_before = source.read(Clock::Utc)?;
    let assessment = source.assess()?;
    let utc_after = source.read(Clock::Utc)?;
    let mono_after = source.read(Clock::Monotonic)?;
    let boot_after = source.read(Clock::Boottime)?;
    let samples = [
        boot_before,
        mono_before,
        utc_before,
        utc_after,
        mono_after,
        boot_after,
    ];
    if samples
        .iter()
        .any(|t| *t == 0 || *t >= 10_000_000_000_000_000_000)
    {
        return Err(ClockSampleError::Inconsistent);
    }
    let span_ns = boot_after
        .checked_sub(boot_before)
        .filter(|n| *n > 0)
        .ok_or(ClockSampleError::Inconsistent)?;
    let mono_span = mono_after
        .checked_sub(mono_before)
        .ok_or(ClockSampleError::Inconsistent)?;
    let utc_span = utc_after
        .checked_sub(utc_before)
        .ok_or(ClockSampleError::Inconsistent)?;
    if mono_span > span_ns
        || !(boot_before..=boot_after).contains(&assessment.boottime_ns)
        || !(mono_before..=mono_after).contains(&assessment.monotonic_ns)
        || !(utc_before..=utc_after).contains(&assessment.wall_unix_ns)
    {
        return Err(ClockSampleError::Inconsistent);
    }
    let snapshot = ClockSnapshot {
        boot_id,
        assessment,
        span_ns,
    };
    // Existing synchronized/uncertainty/shape rules remain the only quality
    // thresholds. Full elapsed sampling time is added by both adapters.
    snapshot.receiver_sample()?;
    let utc_budget = span_ns
        .checked_add(
            snapshot
                .assessment
                .uncertainty_ns
                .checked_mul(2)
                .ok_or(ClockSampleError::Inconsistent)?,
        )
        .ok_or(ClockSampleError::Inconsistent)?;
    if utc_span > utc_budget {
        return Err(ClockSampleError::Inconsistent);
    }
    Ok(snapshot)
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

/// OS-provided boot identity; never fabricate a value when the platform cannot
/// supply it. Darwin support permits portable functional tests, not Linux proof.
pub fn current_boot_identity() -> io::Result<[u8; 16]> {
    #[cfg(target_os = "linux")]
    let text = std::fs::read_to_string("/proc/sys/kernel/random/boot_id")?;
    #[cfg(target_os = "macos")]
    let text = {
        let mut bytes = [0u8; 128];
        let mut length = bytes.len();
        let result = unsafe {
            libc::sysctlbyname(
                c"kern.bootsessionuuid".as_ptr(),
                bytes.as_mut_ptr().cast(),
                &mut length,
                std::ptr::null_mut(),
                0,
            )
        };
        if result != 0 {
            return Err(io::Error::last_os_error());
        }
        if length == 0 || length > bytes.len() {
            return Err(invalid("OS boot identity length invalid"));
        }
        std::str::from_utf8(&bytes[..length])
            .map_err(io::Error::other)?
            .trim_end_matches('\0')
            .to_owned()
    };
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    let text: String = return Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "OS boot identity unavailable",
    ));
    let text = text.trim();
    if text.len() != 36 || [8, 13, 18, 23].iter().any(|&i| text.as_bytes()[i] != b'-') {
        return Err(invalid("OS boot identity is not a UUID"));
    }
    let mut result = [0; 16];
    let mut digits = text.bytes().filter(|b| *b != b'-');
    for output in &mut result {
        let high = (digits.next().ok_or_else(|| invalid("short boot UUID"))? as char)
            .to_digit(16)
            .ok_or_else(|| invalid("invalid boot UUID"))?;
        let low = (digits.next().ok_or_else(|| invalid("short boot UUID"))? as char)
            .to_digit(16)
            .ok_or_else(|| invalid("invalid boot UUID"))?;
        *output = (high * 16 + low) as u8;
    }
    if digits.next().is_some() || result == [0; 16] {
        return Err(invalid("invalid boot identity"));
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use kargus_common::ClockSyncState;
    use std::cell::Cell;

    struct Script {
        calls: Cell<usize>,
        times: [u64; 6],
        assessment: ClockAssessment,
        fail: Option<usize>,
    }
    impl Script {
        fn new() -> Self {
            Self {
                calls: Cell::new(0),
                times: [1000, 800, 10_000, 10_020, 820, 1030],
                assessment: ClockAssessment {
                    boottime_ns: 1010,
                    monotonic_ns: 810,
                    wall_unix_ns: 10_010,
                    uncertainty_ns: 2,
                    sync_state: ClockSyncState::Synchronized,
                },
                fail: None,
            }
        }
        fn next(&self) -> io::Result<usize> {
            let n = self.calls.get();
            self.calls.set(n + 1);
            if self.fail == Some(n) {
                Err(io::Error::from(io::ErrorKind::Interrupted))
            } else {
                Ok(n)
            }
        }
    }
    impl Source for Script {
        fn read(&self, clock: Clock) -> io::Result<u64> {
            let call = self.next()?;
            let (index, expected) = match call {
                0 => (0, Clock::Boottime),
                1 => (1, Clock::Monotonic),
                2 => (2, Clock::Utc),
                4 => (3, Clock::Utc),
                5 => (4, Clock::Monotonic),
                6 => (5, Clock::Boottime),
                _ => panic!("unexpected clock read {call}"),
            };
            assert_eq!(clock, expected);
            Ok(self.times[index])
        }
        fn assess(&self) -> io::Result<ClockAssessment> {
            assert_eq!(self.next()?, 3);
            Ok(self.assessment.clone())
        }
    }

    #[test]
    fn clock_bracket_preserves_actual_coordinates_and_total_span_in_both_adapters() {
        let script = Script::new();
        let snapshot = capture_from(&script, [1; 16]).unwrap();
        assert_eq!(script.calls.get(), 7);
        assert_eq!(snapshot.assessment(), &script.assessment);
        assert_eq!(snapshot.span_ns(), 30);
        assert_eq!(snapshot.boot_id(), [1; 16]);
        let binding = snapshot
            .origin_binding(OriginClockDomain::Boottime, 1100)
            .unwrap();
        assert_eq!(binding.sample_origin_ns, 1010);
        assert_eq!(binding.sample_utc_ns, 10_010);
        assert_eq!(binding.valid_until_utc_ns, 10_100);
        assert_eq!(binding.clock_uncertainty_ns, 2);
        assert_eq!(binding.sample_span_ns, 30);
        let receiver = snapshot.receiver_sample().unwrap();
        let lease = crate::freshness::FreshnessLease::admit_in_domain(
            &binding,
            [1; 16],
            OriginClockDomain::Boottime,
            1100,
            &receiver,
            [7; 32],
        )
        .unwrap();
        // Independent interval arithmetic: 90 - (2+30) - (2+30) = 26ns.
        let encoded = lease.into_checkpoint().encode();
        assert_eq!(
            u64::from_le_bytes(encoded[88..96].try_into().unwrap()),
            1036
        );
        let mono = snapshot
            .origin_binding(OriginClockDomain::Monotonic, 900)
            .unwrap();
        assert_eq!(mono.sample_origin_ns, 810);
        assert_eq!(mono.valid_until_utc_ns, 10_100);
    }

    #[test]
    fn every_clock_read_failure_is_preserved_and_no_later_read_occurs() {
        for fail in 0..7 {
            let mut script = Script::new();
            script.fail = Some(fail);
            assert!(
                matches!(capture_from(&script,[1;16]),Err(ClockSampleError::Io(error)) if error.kind()==io::ErrorKind::Interrupted)
            );
            assert_eq!(script.calls.get(), fail + 1);
        }
        let script = Script::new();
        assert!(capture_from(&script, [0; 16]).is_err());
        assert_eq!(script.calls.get(), 0);
    }

    #[test]
    fn invalid_outside_rollback_and_excessive_utc_step_snapshots_refuse() {
        for field in 0..6 {
            for value in [0, 10_000_000_000_000_000_000, u64::MAX] {
                let mut script = Script::new();
                script.times[field] = value;
                assert!(
                    capture_from(&script, [1; 16]).is_err(),
                    "field={field} value={value}"
                );
            }
        }
        for (field, value) in [
            (5, 1000),
            (5, 999),
            (4, 799),
            (4, 900),
            (3, 9999),
            (3, 10_035),
        ] {
            let mut script = Script::new();
            script.times[field] = value;
            assert!(matches!(
                capture_from(&script, [1; 16]),
                Err(ClockSampleError::Inconsistent)
            ));
        }
        for (field, value) in [
            (0, 799),
            (0, 821),
            (1, 999),
            (1, 1031),
            (2, 9999),
            (2, 10_021),
        ] {
            let mut script = Script::new();
            match field {
                0 => script.assessment.monotonic_ns = value,
                1 => script.assessment.boottime_ns = value,
                _ => script.assessment.wall_unix_ns = value,
            };
            assert!(matches!(
                capture_from(&script, [1; 16]),
                Err(ClockSampleError::Inconsistent)
            ));
        }
        let mut script = Script::new();
        script.times[3] = 10_034;
        assert!(
            capture_from(&script, [1; 16]).is_ok(),
            "exact UTC bracket uncertainty bound must remain valid"
        );
    }

    #[test]
    fn degraded_unknown_or_excessive_quality_never_becomes_certified() {
        for (quality, uncertainty) in [
            (ClockSyncState::Unsynchronized, 0),
            (ClockSyncState::Degraded { uncertainty_ns: 2 }, 2),
            (ClockSyncState::Synchronized, 50_000_001),
            (ClockSyncState::Synchronized, u64::MAX),
        ] {
            let mut script = Script::new();
            script.assessment.sync_state = quality;
            script.assessment.uncertainty_ns = uncertainty;
            assert!(matches!(
                capture_from(&script, [1; 16]),
                Err(ClockSampleError::Freshness(FreshnessError::ClockQuality))
            ));
        }
        let mut script = Script::new();
        script.assessment.uncertainty_ns = 50_000_000;
        assert!(capture_from(&script, [1; 16]).is_ok());
    }

    #[test]
    fn suspend_time_is_charged_to_the_sample_and_cannot_create_a_fresh_budget() {
        let mut script = Script::new();
        for t in &mut script.times {
            *t *= 1_000_000_000;
        }
        script.assessment.monotonic_ns *= 1_000_000_000;
        script.assessment.boottime_ns *= 1_000_000_000;
        script.assessment.wall_unix_ns *= 1_000_000_000;
        // MONOTONIC advances20s while BOOTTIME captures30s including suspend.
        let snapshot = capture_from(&script, [1; 16]).unwrap();
        assert_eq!(snapshot.span_ns(), 30_000_000_000);
        let validity = snapshot.assessment().boottime_ns + 1_000_000_000;
        let binding = snapshot
            .origin_binding(OriginClockDomain::Boottime, validity)
            .unwrap();
        assert!(matches!(
            crate::freshness::FreshnessLease::admit_in_domain(
                &binding,
                [1; 16],
                OriginClockDomain::Boottime,
                validity,
                &snapshot.receiver_sample().unwrap(),
                [7; 32]
            ),
            Err(FreshnessError::Expired)
        ));
    }
}
