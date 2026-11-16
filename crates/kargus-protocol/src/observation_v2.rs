// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
// Copyright (c) 2026 Arpit. All rights reserved.

//! Canonical, bounded outer codec for proto/kargus/v2/mesh_observation.proto.
//! Decoding borrows exact inner bytes. It is not signature verification, inner
//! observation admission, clock certification or permission to execute an action.
//! The complete mesh frame must still fit MAX_FRAME_SIZE after DSSE/transport.

use crate::freshness::{OriginClockDomain, OriginTimingBinding};
use crate::MAX_FRAME_SIZE;
use thiserror::Error;

pub use crate::observation_context::{LocalProducerContext, ObservationContext};

pub const PAYLOAD_TYPE: &str = "application/vnd.kargus.observation.v2+proto";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum ObservationEncoding {
    V1Proto = 1,
    V1Json = 2,
    LocalV2Proto = 3,
}

#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
pub enum WireError {
    #[error("unsupported observation payload type")]
    UnsupportedPayloadType,
    #[error("unsupported observation envelope version")]
    UnsupportedVersion,
    #[error("unsupported observation encoding")]
    UnsupportedEncoding,
    #[error("observation envelope exceeds its resource bound")]
    ResourceLimit,
    #[error("observation envelope has a missing or empty required field")]
    MissingField,
    #[error("observation envelope is malformed")]
    Malformed,
    #[error("observation envelope is not canonical")]
    NonCanonical,
    #[error("observation envelope has an unsupported field or wire type")]
    UnsupportedField,
    #[error("observation timing shape or clock domain is invalid")]
    InvalidTiming,
}

#[derive(Debug)]
pub struct ObservationEnvelope<'a> {
    pub encoding: ObservationEncoding,
    pub observation: &'a [u8],
    pub timing: OriginTimingBinding,
}

impl ObservationEnvelope<'_> {
    /// Validate the preserved normalized observation's origin/clock context.
    /// This does not authenticate its DSSE signature, certify a clock sample,
    /// admit evidence, validate all event-specific semantics or grant authority.
    pub fn validate_observation(&self) -> Result<ObservationContext, WireError> {
        let context = crate::observation_context::decode(self.encoding, self.observation)?;
        let domain = if context.local_producer.is_some() {
            OriginClockDomain::Boottime
        } else {
            match self.timing.origin_clock_domain {
                1 => OriginClockDomain::Monotonic,
                2 => OriginClockDomain::Boottime,
                _ => return Err(WireError::InvalidTiming),
            }
        };
        self.timing
            .validate(context.origin_boot_id, domain, context.validity_time_ns)
            .map_err(|_| WireError::InvalidTiming)?;
        // The origin sample follows completed normalization in the same boot
        // and declared domain. It cannot precede any immutable inner stamp.
        if self.timing.sample_origin_ns < context.process_time_ns {
            return Err(WireError::InvalidTiming);
        }
        Ok(context)
    }
}

pub fn decode<'a>(payload_type: &str, raw: &'a [u8]) -> Result<ObservationEnvelope<'a>, WireError> {
    if payload_type != PAYLOAD_TYPE {
        return Err(WireError::UnsupportedPayloadType);
    }
    if raw.len() > MAX_FRAME_SIZE {
        return Err(WireError::ResourceLimit);
    }
    let mut cursor = Cursor(raw);
    let mut last = 0;
    let mut version = false;
    let mut encoding = None;
    let mut observation = None;
    let mut timing = None;
    while !cursor.0.is_empty() {
        match cursor.key(&mut last)? {
            8 => {
                if cursor.integer()? != 2 {
                    return Err(WireError::UnsupportedVersion);
                }
                version = true;
            }
            16 => {
                encoding = Some(match cursor.integer()? {
                    1 => ObservationEncoding::V1Proto,
                    2 => ObservationEncoding::V1Json,
                    3 => ObservationEncoding::LocalV2Proto,
                    _ => return Err(WireError::UnsupportedEncoding),
                });
            }
            26 => observation = Some(cursor.bytes()?),
            34 => timing = Some(decode_timing(cursor.bytes()?)?),
            _ => return Err(WireError::UnsupportedField),
        }
    }
    if !version {
        return Err(WireError::MissingField);
    }
    let encoding = encoding.ok_or(WireError::MissingField)?;
    let observation = observation
        .filter(|v| !v.is_empty())
        .ok_or(WireError::MissingField)?;
    let timing = timing.ok_or(WireError::MissingField)?;
    validate_shape(encoding, &timing)?;
    Ok(ObservationEnvelope {
        encoding,
        observation,
        timing,
    })
}

/// All validation/capacity checks precede mutation of the caller's output bytes.
/// Reuses caller capacity; allocation failure returns a bounded resource refusal.
pub fn encode(
    encoding: ObservationEncoding,
    observation: &[u8],
    timing: &OriginTimingBinding,
    output: &mut Vec<u8>,
) -> Result<(), WireError> {
    if observation.is_empty() {
        return Err(WireError::MissingField);
    }
    if observation.len() > MAX_FRAME_SIZE {
        return Err(WireError::ResourceLimit);
    }
    validate_shape(encoding, timing)?;
    let values = timing_values(timing);
    let timing_len = 38
        + values
            .iter()
            .map(|value| 1 + integer_len(*value))
            .sum::<usize>();
    let needed = 4
        + 1
        + integer_len(observation.len() as u64)
        + observation.len()
        + 1
        + integer_len(timing_len as u64)
        + timing_len;
    if needed > MAX_FRAME_SIZE {
        return Err(WireError::ResourceLimit);
    }
    if output.capacity() < needed {
        output
            .try_reserve_exact(needed.saturating_sub(output.len()))
            .map_err(|_| WireError::ResourceLimit)?;
    }
    let uuid = format_boot(timing.origin_boot_id);
    output.clear();
    output.extend_from_slice(&[8, 2, 16, encoding as u8, 26]);
    write_integer(observation.len() as u64, output);
    output.extend_from_slice(observation);
    output.push(34);
    write_integer(timing_len as u64, output);
    output.extend_from_slice(&[10, 36]);
    output.extend_from_slice(&uuid);
    for (index, value) in values.into_iter().enumerate() {
        output.push(((index + 2) << 3) as u8);
        write_integer(value, output);
    }
    debug_assert_eq!(output.len(), needed);
    Ok(())
}

fn timing_values(timing: &OriginTimingBinding) -> [u64; 7] {
    [
        u64::from(timing.origin_clock_domain),
        timing.sample_origin_ns,
        timing.sample_utc_ns,
        timing.clock_uncertainty_ns,
        timing.sample_span_ns,
        timing.valid_until_utc_ns,
        u64::from(timing.clock_quality),
    ]
}

fn decode_timing(raw: &[u8]) -> Result<OriginTimingBinding, WireError> {
    let mut cursor = Cursor(raw);
    let mut last = 0;
    let mut seen = 0u8;
    let mut timing = OriginTimingBinding {
        origin_boot_id: [0; 16],
        origin_clock_domain: 0,
        sample_origin_ns: 0,
        sample_utc_ns: 0,
        clock_uncertainty_ns: 0,
        sample_span_ns: 0,
        valid_until_utc_ns: 0,
        clock_quality: 0,
    };
    while !cursor.0.is_empty() {
        let key = cursor.key(&mut last)?;
        if !(1..=8).contains(&last) {
            return Err(WireError::UnsupportedField);
        }
        seen |= 1 << (last - 1);
        match key {
            10 => timing.origin_boot_id = parse_boot(cursor.bytes()?)?,
            16 => {
                timing.origin_clock_domain =
                    u32::try_from(cursor.integer()?).map_err(|_| WireError::InvalidTiming)?
            }
            24 => timing.sample_origin_ns = cursor.integer()?,
            32 => timing.sample_utc_ns = cursor.integer()?,
            40 => timing.clock_uncertainty_ns = cursor.integer()?,
            48 => timing.sample_span_ns = cursor.integer()?,
            56 => timing.valid_until_utc_ns = cursor.integer()?,
            64 => {
                timing.clock_quality =
                    u32::try_from(cursor.integer()?).map_err(|_| WireError::InvalidTiming)?
            }
            _ => return Err(WireError::UnsupportedField),
        }
    }
    if seen != 0xff {
        return Err(WireError::MissingField);
    }
    Ok(timing)
}

fn validate_shape(
    encoding: ObservationEncoding,
    timing: &OriginTimingBinding,
) -> Result<(), WireError> {
    let domain = match timing.origin_clock_domain {
        1 => OriginClockDomain::Monotonic,
        2 => OriginClockDomain::Boottime,
        _ => return Err(WireError::InvalidTiming),
    };
    if encoding == ObservationEncoding::LocalV2Proto && domain != OriginClockDomain::Boottime {
        return Err(WireError::InvalidTiming);
    }
    // Derive only a shape check. The real admission gate must independently
    // compare with the inner observation's actual boot/domain/validity tuple.
    let duration = timing
        .valid_until_utc_ns
        .checked_sub(timing.sample_utc_ns)
        .filter(|value| *value > 0)
        .ok_or(WireError::InvalidTiming)?;
    let validity = timing
        .sample_origin_ns
        .checked_add(duration)
        .ok_or(WireError::InvalidTiming)?;
    timing
        .validate(timing.origin_boot_id, domain, validity)
        .map(|_| ())
        .map_err(|_| WireError::InvalidTiming)
}

/// Bounded canonical wire reader, shared by receiving adapters; no admission.
#[doc(hidden)]
pub struct Cursor<'a>(pub &'a [u8]);
impl<'a> Cursor<'a> {
    pub fn integer(&mut self) -> Result<u64, WireError> {
        let mut value = 0u64;
        for index in 0..10 {
            let (&byte, rest) = self.0.split_first().ok_or(WireError::Malformed)?;
            self.0 = rest;
            if index == 9 && byte > 1 {
                return Err(WireError::Malformed);
            }
            value |= u64::from(byte & 0x7f) << (index * 7);
            if byte & 0x80 == 0 {
                if index > 0 && byte == 0 {
                    return Err(WireError::NonCanonical);
                }
                return Ok(value);
            }
        }
        Err(WireError::Malformed)
    }

    fn key(&mut self, last: &mut u64) -> Result<u64, WireError> {
        let key = self.integer()?;
        let field = key >> 3;
        if field == 0 || key > u64::from(u32::MAX) {
            return Err(WireError::UnsupportedField);
        }
        if field <= *last {
            return Err(WireError::NonCanonical);
        }
        *last = field;
        Ok(key)
    }

    pub fn bytes(&mut self) -> Result<&'a [u8], WireError> {
        let length = usize::try_from(self.integer()?).map_err(|_| WireError::ResourceLimit)?;
        if length > MAX_FRAME_SIZE {
            return Err(WireError::ResourceLimit);
        }
        if length > self.0.len() {
            return Err(WireError::Malformed);
        }
        let (value, rest) = self.0.split_at(length);
        self.0 = rest;
        Ok(value)
    }
}

fn integer_len(mut value: u64) -> usize {
    let mut count = 1;
    while value > 0x7f {
        value >>= 7;
        count += 1;
    }
    count
}

fn write_integer(mut value: u64, output: &mut Vec<u8>) {
    while value > 0x7f {
        output.push((value as u8 & 0x7f) | 0x80);
        value >>= 7;
    }
    output.push(value as u8);
}

fn format_boot(boot: [u8; 16]) -> [u8; 36] {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut output = [b'-'; 36];
    for (index, byte) in boot.into_iter().enumerate() {
        let separators = match index {
            0..=3 => 0,
            4..=5 => 1,
            6..=7 => 2,
            8..=9 => 3,
            _ => 4,
        };
        output[index * 2 + separators] = HEX[(byte >> 4) as usize];
        output[index * 2 + separators + 1] = HEX[(byte & 15) as usize];
    }
    output
}

pub(super) fn parse_boot(raw: &[u8]) -> Result<[u8; 16], WireError> {
    if raw.len() != 36 {
        return Err(WireError::InvalidTiming);
    }
    let mut result = [0; 16];
    let mut nibble = 0;
    for (index, &byte) in raw.iter().enumerate() {
        if matches!(index, 8 | 13 | 18 | 23) {
            if byte != b'-' {
                return Err(WireError::InvalidTiming);
            }
            continue;
        }
        let digit = match byte {
            b'0'..=b'9' => byte - b'0',
            b'a'..=b'f' => byte - b'a' + 10,
            _ => return Err(WireError::InvalidTiming),
        };
        result[nibble / 2] |= digit << (if nibble % 2 == 0 { 4 } else { 0 });
        nibble += 1;
    }
    Ok(result)
}
