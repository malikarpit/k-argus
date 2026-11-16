// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
// Copyright (c) 2026 Arpit. All rights reserved.

//! T04 conservative cross-host freshness arithmetic under explicit trusted clock
//! bounds. This module neither authenticates a binding nor certifies UTC accuracy.
//! The receiving gate must verify the original signature, boot/observation binding
//! and all temporal/schema contracts before using it. V1 clocks are not remapped.
//! A persisted checkpoint must be selected by the durable admission owner; copying
//! or rolling back an old checkpoint is not a supported recovery protocol.

use kargus_common::{ClockAssessment, ClockSyncState};
use thiserror::Error;

const MAX_TIME_NS: u64 = 10_000_000_000_000_000_000;
// Existing ClockSyncState::Synchronized contract (kargus-common/clock.rs).
const MAX_SYNCHRONIZED_UNCERTAINTY_NS: u64 = 50_000_000;
pub const ORIGIN_CLOCK_MONOTONIC: u32 = 1;
pub const CLOCK_QUALITY_SYNCHRONIZED: u32 = 1;

/// Mesh binding values. Local-v2's payload value 1 means BOOTTIME; adapters
/// must translate that scoped enum instead of copying its integer value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum OriginClockDomain {
    Monotonic = 1,
    Boottime = 2,
}

#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
pub enum FreshnessError {
    #[error("freshness timing facts are missing, unsupported or contradictory")]
    InvalidTiming,
    #[error("freshness requires synchronized clocks with bounded uncertainty")]
    ClockQuality,
    #[error("freshness arithmetic overflow")]
    Overflow,
    #[error("origin timing binding does not match the validated observation")]
    OriginBinding,
    #[error("freshness lease does not match the exact evidence identity")]
    EvidenceMismatch,
    #[error("freshness clock rollback; retain historical work")]
    ClockRollback,
    #[error("receiver boot changed; durable recovery is required")]
    ReceiverBootChanged,
    #[error("evidence freshness expired")]
    Expired,
    #[error("freshness lease was invalidated; retain historical work")]
    Invalidated,
    #[error("freshness checkpoint is malformed, corrupt or unsupported")]
    InvalidCheckpoint,
}

/// Fields to be covered by the selected v2 origin signature. Public fields allow
/// strict wire decoding later; construction alone is not signature verification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OriginTimingBinding {
    pub origin_boot_id: [u8; 16],
    pub origin_clock_domain: u32,
    pub sample_origin_ns: u64,
    pub sample_utc_ns: u64,
    pub clock_uncertainty_ns: u64,
    pub sample_span_ns: u64,
    pub valid_until_utc_ns: u64,
    pub clock_quality: u32,
}

impl OriginTimingBinding {
    /// For an explicitly MONOTONIC original coordinate. V1 MIME alone does not
    /// declare that domain; current observer builds also emit BOOTTIME in v1.
    /// Use `from_assessment_in_domain` for the actual declared producer domain.
    pub fn from_assessment(
        origin_boot_id: [u8; 16],
        assessment: &ClockAssessment,
        original_validity_monotonic_ns: u64,
        sample_span_ns: u64,
    ) -> Result<Self, FreshnessError> {
        Self::from_assessment_in_domain(
            origin_boot_id,
            OriginClockDomain::Monotonic,
            assessment,
            original_validity_monotonic_ns,
            sample_span_ns,
        )
    }

    pub fn from_assessment_in_domain(
        origin_boot_id: [u8; 16],
        domain: OriginClockDomain,
        assessment: &ClockAssessment,
        original_validity_ns: u64,
        sample_span_ns: u64,
    ) -> Result<Self, FreshnessError> {
        validate_assessment(origin_boot_id, assessment, sample_span_ns)?;
        let sample_origin_ns = match domain {
            OriginClockDomain::Monotonic => assessment.monotonic_ns,
            OriginClockDomain::Boottime => assessment.boottime_ns,
        };
        let remaining = original_validity_ns
            .checked_sub(sample_origin_ns)
            .filter(|remaining| *remaining > 0)
            .ok_or(FreshnessError::Expired)?;
        let valid_until_utc_ns = assessment
            .wall_unix_ns
            .checked_add(remaining)
            .ok_or(FreshnessError::Overflow)?;
        let binding = Self {
            origin_boot_id,
            origin_clock_domain: domain as u32,
            sample_origin_ns,
            sample_utc_ns: assessment.wall_unix_ns,
            clock_uncertainty_ns: assessment.uncertainty_ns,
            sample_span_ns,
            valid_until_utc_ns,
            clock_quality: CLOCK_QUALITY_SYNCHRONIZED,
        };
        binding.validate(origin_boot_id, domain, original_validity_ns)?;
        Ok(binding)
    }

    pub(crate) fn validate(
        &self,
        expected_boot: [u8; 16],
        expected_domain: OriginClockDomain,
        validity: u64,
    ) -> Result<u64, FreshnessError> {
        if self.origin_boot_id != expected_boot
            || expected_boot == [0; 16]
            || self.origin_clock_domain != expected_domain as u32
            || !valid_time(self.sample_origin_ns)
            || !valid_time(self.sample_utc_ns)
            || !valid_time(validity)
            || !valid_time(self.valid_until_utc_ns)
            || self.sample_span_ns > self.sample_origin_ns
        {
            return Err(FreshnessError::OriginBinding);
        }
        if self.clock_quality != CLOCK_QUALITY_SYNCHRONIZED
            || self.clock_uncertainty_ns > MAX_SYNCHRONIZED_UNCERTAINTY_NS
        {
            return Err(FreshnessError::ClockQuality);
        }
        let remaining = validity
            .checked_sub(self.sample_origin_ns)
            .filter(|remaining| *remaining > 0)
            .ok_or(FreshnessError::Expired)?;
        if self.sample_utc_ns.checked_add(remaining) != Some(self.valid_until_utc_ns) {
            return Err(FreshnessError::OriginBinding);
        }
        self.clock_uncertainty_ns
            .checked_add(self.sample_span_ns)
            .ok_or(FreshnessError::Overflow)
    }
}

/// A fresh, bracketed receiver sample supplied by the clock-quality owner. A
/// cached startup/display offset is not a replacement for this sample.
#[derive(Debug)]
pub struct ReceiverSample {
    boot_id: [u8; 16],
    utc_ns: u64,
    boottime_ns: u64,
    bound_ns: u64,
}

impl ReceiverSample {
    pub fn from_assessment(
        boot_id: [u8; 16],
        assessment: &ClockAssessment,
        sample_span_ns: u64,
    ) -> Result<Self, FreshnessError> {
        validate_assessment(boot_id, assessment, sample_span_ns)?;
        Ok(Self {
            boot_id,
            utc_ns: assessment.wall_unix_ns,
            boottime_ns: assessment.boottime_ns,
            bound_ns: assessment
                .uncertainty_ns
                .checked_add(sample_span_ns)
                .ok_or(FreshnessError::Overflow)?,
        })
    }
}

/// Immutable first BOOTTIME deadline plus conservative UTC/uncertainty floors.
/// Neither queueing nor a same-boot restart grants a new duration.
#[derive(Debug)]
pub struct FreshnessLease {
    evidence_digest: [u8; 32],
    receiver_boot_id: [u8; 16],
    expiry_utc_ns: u64,
    origin_bound_ns: u64,
    max_receiver_bound_ns: u64,
    deadline_boottime_ns: u64,
    last_boottime_ns: u64,
    utc_floor_ns: u64,
    invalidated: bool,
}

/// Move-only in-memory checkpoint. A versioned durable codec and journal
/// generation selection remain integration requirements before runtime use.
/// The fixed-size codec below now supplies the representation; selection of the
/// current durable journal generation remains the admission owner's obligation.
#[derive(Debug)]
pub struct LeaseCheckpoint(FreshnessLease);

impl LeaseCheckpoint {
    /// Fixed V1 storage representation. The admission owner must select the
    /// current committed record before decoding: a checksum cannot detect a
    /// complete valid rollback or authenticate a caller-supplied checkpoint.
    pub fn encode(&self) -> [u8; 160] {
        let lease = &self.0;
        let mut output = [0; 160];
        output[..8].copy_from_slice(b"KGMFRC01");
        output[8..12].copy_from_slice(&1u32.to_le_bytes());
        output[16..48].copy_from_slice(&lease.evidence_digest);
        output[48..64].copy_from_slice(&lease.receiver_boot_id);
        let values = [
            lease.expiry_utc_ns,
            lease.origin_bound_ns,
            lease.max_receiver_bound_ns,
            lease.deadline_boottime_ns,
            lease.last_boottime_ns,
            lease.utc_floor_ns,
        ];
        for (slot, value) in output[64..112].chunks_exact_mut(8).zip(values) {
            slot.copy_from_slice(&value.to_le_bytes());
        }
        output[112] = u8::from(lease.invalidated);
        let checksum = blake3::hash(&output[..128]);
        output[128..].copy_from_slice(checksum.as_bytes());
        output
    }

    pub fn decode(raw: &[u8]) -> Result<Self, FreshnessError> {
        if raw.len() != 160
            || &raw[..8] != b"KGMFRC01"
            || raw[8..12] != 1u32.to_le_bytes()
            || raw[12..16] != [0; 4]
            || raw[113..128] != [0; 15]
            || raw[112] > 1
            || raw[128..] != *blake3::hash(&raw[..128]).as_bytes()
        {
            return Err(FreshnessError::InvalidCheckpoint);
        }
        let value = |offset| u64::from_le_bytes(raw[offset..offset + 8].try_into().unwrap());
        let lease = FreshnessLease {
            evidence_digest: raw[16..48].try_into().unwrap(),
            receiver_boot_id: raw[48..64].try_into().unwrap(),
            expiry_utc_ns: value(64),
            origin_bound_ns: value(72),
            max_receiver_bound_ns: value(80),
            deadline_boottime_ns: value(88),
            last_boottime_ns: value(96),
            utc_floor_ns: value(104),
            invalidated: raw[112] != 0,
        };
        if lease.receiver_boot_id == [0; 16]
            || !valid_time(lease.expiry_utc_ns)
            || !valid_time(lease.deadline_boottime_ns)
            || !valid_time(lease.last_boottime_ns)
            || !valid_time(lease.utc_floor_ns)
            || lease.origin_bound_ns >= MAX_TIME_NS
            || lease.max_receiver_bound_ns >= MAX_TIME_NS
            || (!lease.invalidated
                && (lease.last_boottime_ns >= lease.deadline_boottime_ns
                    || remaining(
                        lease.expiry_utc_ns,
                        lease.utc_floor_ns,
                        lease.origin_bound_ns,
                        lease.max_receiver_bound_ns,
                    )
                    .is_err()))
        {
            return Err(FreshnessError::InvalidCheckpoint);
        }
        Ok(Self(lease))
    }
}

impl FreshnessLease {
    /// For an independently established MONOTONIC original coordinate only.
    /// A wire encoding without a domain is not evidence of this precondition.
    pub fn admit(
        origin: &OriginTimingBinding,
        expected_origin_boot: [u8; 16],
        original_validity_monotonic_ns: u64,
        receiver: &ReceiverSample,
        evidence_digest: [u8; 32],
    ) -> Result<Self, FreshnessError> {
        Self::admit_in_domain(
            origin,
            expected_origin_boot,
            OriginClockDomain::Monotonic,
            original_validity_monotonic_ns,
            receiver,
            evidence_digest,
        )
    }

    pub fn admit_in_domain(
        origin: &OriginTimingBinding,
        expected_origin_boot: [u8; 16],
        expected_domain: OriginClockDomain,
        original_validity_ns: u64,
        receiver: &ReceiverSample,
        evidence_digest: [u8; 32],
    ) -> Result<Self, FreshnessError> {
        let origin_bound_ns =
            origin.validate(expected_origin_boot, expected_domain, original_validity_ns)?;
        let budget = remaining(
            origin.valid_until_utc_ns,
            receiver.utc_ns,
            origin_bound_ns,
            receiver.bound_ns,
        )?;
        let deadline_boottime_ns = deadline(receiver.boottime_ns, budget)?;
        Ok(Self {
            evidence_digest,
            receiver_boot_id: receiver.boot_id,
            expiry_utc_ns: origin.valid_until_utc_ns,
            origin_bound_ns,
            max_receiver_bound_ns: receiver.bound_ns,
            deadline_boottime_ns,
            last_boottime_ns: receiver.boottime_ns,
            utc_floor_ns: receiver.utc_ns,
            invalidated: false,
        })
    }

    pub fn deadline_boottime_ns(&self) -> u64 {
        self.deadline_boottime_ns
    }

    pub fn into_checkpoint(self) -> LeaseCheckpoint {
        LeaseCheckpoint(self)
    }

    pub fn resume(
        checkpoint: LeaseCheckpoint,
        receiver: &ReceiverSample,
        evidence_digest: [u8; 32],
    ) -> Result<Self, FreshnessError> {
        let mut lease = checkpoint.0;
        if lease.invalidated {
            return Err(FreshnessError::Invalidated);
        }
        if lease.evidence_digest != evidence_digest {
            return Err(FreshnessError::EvidenceMismatch);
        }
        if receiver.utc_ns < lease.utc_floor_ns {
            return Err(FreshnessError::ClockRollback);
        }
        if lease.receiver_boot_id != receiver.boot_id {
            // Reboot discards only the unusable old clock coordinate. It does
            // not increase the original expiry or recover an earlier bound.
            lease.max_receiver_bound_ns = lease.max_receiver_bound_ns.max(receiver.bound_ns);
            let budget = remaining(
                lease.expiry_utc_ns,
                receiver.utc_ns,
                lease.origin_bound_ns,
                lease.max_receiver_bound_ns,
            )?;
            lease.deadline_boottime_ns = deadline(receiver.boottime_ns, budget)?;
            lease.receiver_boot_id = receiver.boot_id;
            lease.last_boottime_ns = receiver.boottime_ns;
        }
        lease.check_live(receiver, evidence_digest)?;
        Ok(lease)
    }

    pub fn check_live(
        &mut self,
        receiver: &ReceiverSample,
        evidence_digest: [u8; 32],
    ) -> Result<(), FreshnessError> {
        if self.invalidated {
            return Err(FreshnessError::Invalidated);
        }
        if self.evidence_digest != evidence_digest {
            return Err(FreshnessError::EvidenceMismatch);
        }
        let result = (|| {
            if receiver.boot_id != self.receiver_boot_id {
                return Err(FreshnessError::ReceiverBootChanged);
            }
            if receiver.utc_ns < self.utc_floor_ns || receiver.boottime_ns < self.last_boottime_ns {
                return Err(FreshnessError::ClockRollback);
            }
            if receiver.boottime_ns >= self.deadline_boottime_ns {
                return Err(FreshnessError::Expired);
            }
            let max_bound = self.max_receiver_bound_ns.max(receiver.bound_ns);
            remaining(
                self.expiry_utc_ns,
                receiver.utc_ns,
                self.origin_bound_ns,
                max_bound,
            )?;
            self.max_receiver_bound_ns = max_bound;
            self.last_boottime_ns = receiver.boottime_ns;
            self.utc_floor_ns = receiver.utc_ns;
            Ok(())
        })();
        if result.is_err() {
            self.invalidated = true;
        }
        result
    }
}

fn validate_assessment(
    boot_id: [u8; 16],
    assessment: &ClockAssessment,
    sample_span_ns: u64,
) -> Result<(), FreshnessError> {
    if boot_id == [0; 16]
        || !valid_time(assessment.wall_unix_ns)
        || !valid_time(assessment.monotonic_ns)
        || !valid_time(assessment.boottime_ns)
        || assessment.boottime_ns < assessment.monotonic_ns
        || sample_span_ns > assessment.monotonic_ns
    {
        return Err(FreshnessError::InvalidTiming);
    }
    if assessment.sync_state != ClockSyncState::Synchronized
        || assessment.uncertainty_ns > MAX_SYNCHRONIZED_UNCERTAINTY_NS
    {
        return Err(FreshnessError::ClockQuality);
    }
    assessment
        .uncertainty_ns
        .checked_add(sample_span_ns)
        .ok_or(FreshnessError::Overflow)?;
    Ok(())
}

fn valid_time(value: u64) -> bool {
    value > 0 && value < MAX_TIME_NS
}

fn remaining(
    expiry: u64,
    now: u64,
    origin_bound: u64,
    receiver_bound: u64,
) -> Result<u64, FreshnessError> {
    expiry
        .checked_sub(now)
        .and_then(|v| v.checked_sub(origin_bound))
        .and_then(|v| v.checked_sub(receiver_bound))
        .filter(|v| *v > 0)
        .ok_or(FreshnessError::Expired)
}

fn deadline(now: u64, remaining: u64) -> Result<u64, FreshnessError> {
    now.checked_add(remaining)
        .filter(|v| valid_time(*v))
        .ok_or(FreshnessError::Overflow)
}
