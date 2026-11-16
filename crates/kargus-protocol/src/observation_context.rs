// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
// Copyright (c) 2026 Arpit. All rights reserved.

//! Origin-binding facts from exact normalized observation bytes. Event-specific
//! path/lineage/policy semantics still belong to the authenticated receiving
//! gate. Unknown non-context protobuf fields are preserved, never reserialized.

use crate::observation_v2::{parse_boot, Cursor, ObservationEncoding, WireError};
use crate::MAX_FRAME_SIZE;
use kargus_common::parse_cgroup_id;
use serde::Deserialize;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LocalProducerContext {
    pub epoch: u64,
    pub sequence: u64,
    /// Scoped local-v2 value: 1 = BOOTTIME; not the mesh domain enum.
    pub clock_domain: u32,
    pub entry_kind: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ObservationContext {
    pub origin_boot_id: [u8; 16],
    pub event_time_ns: u64,
    pub observe_time_ns: u64,
    pub receive_time_ns: u64,
    pub process_time_ns: u64,
    pub validity_time_ns: u64,
    pub syscall_type: u32,
    pub kernel_sequence: u64,
    pub local_producer: Option<LocalProducerContext>,
}

/// Decode origin facts only; callers still authenticate and admit the evidence.
pub fn decode(encoding: ObservationEncoding, raw: &[u8]) -> Result<ObservationContext, WireError> {
    if raw.is_empty() || raw.len() > MAX_FRAME_SIZE {
        return Err(WireError::ResourceLimit);
    }
    match encoding {
        ObservationEncoding::V1Proto => event_proto(raw),
        ObservationEncoding::V1Json => event_json(raw),
        ObservationEncoding::LocalV2Proto => {
            let mut fields = Fields(Cursor(raw));
            let mut seen = 0;
            let mut observation = None;
            let mut values = [0; 4];
            while let Some((tag, value)) = fields.next()? {
                if (1..=5).contains(&tag) {
                    unique(&mut seen, tag)?;
                    if tag == 1 {
                        observation = Some(value.bytes()?);
                    } else {
                        values[(tag - 2) as usize] = value.integer()?;
                    }
                }
            }
            if seen != 31 || values[0] == 0 || values[1] == 0 || values[2] != 1 {
                return Err(WireError::InvalidTiming);
            }
            let mut context = event_proto(observation.ok_or(WireError::MissingField)?)?;
            let entry = if context.syscall_type == 4 { 2 } else { 1 };
            if values[1] != context.kernel_sequence || values[3] != entry {
                return Err(WireError::InvalidTiming);
            }
            context.local_producer = Some(LocalProducerContext {
                epoch: values[0],
                sequence: values[1],
                clock_domain: 1,
                entry_kind: entry as u32,
            });
            Ok(context)
        }
    }
}

enum Value<'a> {
    Integer(u64),
    Bytes(&'a [u8]),
    Ignored,
}
impl<'a> Value<'a> {
    fn integer(self) -> Result<u64, WireError> {
        match self {
            Self::Integer(n) => Ok(n),
            _ => Err(WireError::Malformed),
        }
    }
    fn bytes(self) -> Result<&'a [u8], WireError> {
        match self {
            Self::Bytes(b) => Ok(b),
            _ => Err(WireError::Malformed),
        }
    }
}
struct Fields<'a>(Cursor<'a>);
impl<'a> Fields<'a> {
    fn next(&mut self) -> Result<Option<(u32, Value<'a>)>, WireError> {
        if self.0 .0.is_empty() {
            return Ok(None);
        }
        let key = self.0.integer()?;
        if key > u64::from(u32::MAX) || key >> 3 == 0 {
            return Err(WireError::Malformed);
        }
        let value = match key & 7 {
            0 => Value::Integer(self.0.integer()?),
            2 => Value::Bytes(self.0.bytes()?),
            wire @ (1 | 5) => {
                let width = if wire == 1 { 8 } else { 4 };
                self.0 .0 = self.0 .0.get(width..).ok_or(WireError::Malformed)?;
                Value::Ignored
            }
            _ => return Err(WireError::Malformed),
        };
        Ok(Some(((key >> 3) as u32, value)))
    }
}

fn unique(seen: &mut u16, tag: u32) -> Result<(), WireError> {
    let bit = 1u16.checked_shl(tag - 1).ok_or(WireError::Malformed)?;
    if *seen & bit != 0 {
        return Err(WireError::NonCanonical);
    }
    *seen |= bit;
    Ok(())
}

fn event_proto(raw: &[u8]) -> Result<ObservationContext, WireError> {
    let mut fields = Fields(Cursor(raw));
    let mut seen = 0;
    let (mut times, mut kind, mut sequence, mut body) = (None, 0, 0, None);
    while let Some((tag, value)) = fields.next()? {
        match tag {
            1 => {
                unique(&mut seen, tag)?;
                if std::str::from_utf8(value.bytes()?)
                    .map_err(|_| WireError::Malformed)?
                    .is_empty()
                {
                    return Err(WireError::MissingField);
                }
            }
            2 => {
                unique(&mut seen, tag)?;
                times = Some(temporal(value.bytes()?)?);
            }
            3 => {
                unique(&mut seen, tag)?;
                kind = value.integer()?;
            }
            4 => {
                unique(&mut seen, tag)?;
                sequence = value.integer()?;
            }
            5..=9 => {
                if body.is_some() {
                    return Err(WireError::NonCanonical);
                }
                body = Some((tag - 4, value.bytes()?));
            }
            _ => {}
        }
    }
    let (body_kind, body) = body.ok_or(WireError::MissingField)?;
    if seen & 7 != 7 || kind != u64::from(body_kind) {
        return Err(WireError::Malformed);
    }
    let boot = body_boot(body, body_kind)?;
    make_context(
        boot,
        times.ok_or(WireError::MissingField)?,
        body_kind,
        sequence,
    )
}

fn temporal(raw: &[u8]) -> Result<[u64; 5], WireError> {
    let mut fields = Fields(Cursor(raw));
    let mut seen = 0;
    let mut times = [0; 5];
    while let Some((tag, value)) = fields.next()? {
        if (1..=6).contains(&tag) {
            unique(&mut seen, tag)?;
            let n = value.integer()?;
            if tag <= 5 {
                times[(tag - 1) as usize] = n;
            } else if n > u64::from(u32::MAX) {
                return Err(WireError::Malformed);
            }
        }
    }
    if seen & 31 != 31 {
        return Err(WireError::MissingField);
    }
    Ok(times)
}

fn anchor_boot(raw: &[u8], allow_incomplete_parent_hint: bool) -> Result<[u8; 16], WireError> {
    let mut fields = Fields(Cursor(raw));
    let mut seen = 0;
    let mut boot = None;
    let mut cgroup = None;
    let mut pidfd_birth_nsec = None;
    let mut host_pid = None;
    let mut mnt_ns_id = None;
    while let Some((tag, value)) = fields.next()? {
        if (1..=5).contains(&tag) {
            unique(&mut seen, tag)?;
            match tag {
                1 => boot = Some(nonzero_uuid(value.bytes()?)?),
                2 => cgroup = Some(value.bytes()?),
                _ => {
                    let n = value.integer()?;
                    if tag == 3 {
                        pidfd_birth_nsec = Some(n);
                    } else if tag == 4 {
                        host_pid = Some(u32::try_from(n).map_err(|_| WireError::Malformed)?);
                    } else {
                        mnt_ns_id = Some(n);
                    }
                }
            }
        }
    }
    let cgroup_text = cgroup
        .map(|raw| std::str::from_utf8(raw).map_err(|_| WireError::InvalidTiming))
        .transpose()?;
    let cgroup_id = cgroup_text
        .filter(|text| !text.is_empty())
        .map(|text| parse_cgroup_id(text).ok_or(WireError::InvalidTiming))
        .transpose()?;
    let pidfd_birth_nsec = pidfd_birth_nsec.unwrap_or(0);
    let host_pid = host_pid.unwrap_or(0);
    let mnt_ns_id = mnt_ns_id.unwrap_or(0);
    let complete = seen & 31 == 31
        && cgroup_id.is_some()
        && pidfd_birth_nsec != 0
        && host_pid != 0
        && mnt_ns_id != 0;
    let incomplete_parent_hint = allow_incomplete_parent_hint
        && seen & 9 == 9
        && cgroup_id.is_none()
        && cgroup_text.is_none_or(str::is_empty)
        && host_pid != 0
        && mnt_ns_id == 0;
    if !complete && !incomplete_parent_hint {
        return Err(WireError::MissingField);
    }
    boot.ok_or(WireError::MissingField)
}

fn body_boot(raw: &[u8], kind: u32) -> Result<[u8; 16], WireError> {
    let mut fields = Fields(Cursor(raw));
    let mut seen = 0;
    let mut boot = None;
    while let Some((tag, value)) = fields.next()? {
        if tag == 1 || (kind == 1 && tag == 10) || (kind == 4 && tag == 7) {
            unique(&mut seen, tag)?;
            let candidate = anchor_boot(value.bytes()?, kind == 1 && tag == 10)?;
            if boot.is_some_and(|boot| boot != candidate) {
                return Err(WireError::InvalidTiming);
            }
            boot = Some(candidate);
        }
    }
    if seen & 1 == 0 {
        return Err(WireError::MissingField);
    }
    boot.ok_or(WireError::MissingField)
}

fn nonzero_uuid(raw: &[u8]) -> Result<[u8; 16], WireError> {
    let id = parse_boot(raw)?;
    if id == [0; 16] {
        return Err(WireError::InvalidTiming);
    }
    Ok(id)
}

fn make_context(
    boot: [u8; 16],
    times: [u64; 5],
    kind: u32,
    sequence: u64,
) -> Result<ObservationContext, WireError> {
    if times
        .iter()
        .any(|t| *t == 0 || *t >= 10_000_000_000_000_000_000)
        || !times.windows(2).all(|p| p[0] <= p[1])
        || times[3] >= times[4]
    {
        return Err(WireError::InvalidTiming);
    }
    Ok(ObservationContext {
        origin_boot_id: boot,
        event_time_ns: times[0],
        observe_time_ns: times[1],
        receive_time_ns: times[2],
        process_time_ns: times[3],
        validity_time_ns: times[4],
        syscall_type: kind,
        kernel_sequence: sequence,
        local_producer: None,
    })
}

#[derive(Deserialize)]
struct JsonAnchor<'a> {
    host_boot_uuid: &'a str,
    #[serde(default)]
    cgroup_uuid: &'a str,
    #[serde(default)]
    pidfd_birth_nsec: u64,
    host_pid: u32,
    #[serde(default)]
    mnt_ns_id: u64,
}
impl JsonAnchor<'_> {
    fn boot(&self, allow_incomplete_parent_hint: bool) -> Result<[u8; 16], WireError> {
        let boot = nonzero_uuid(self.host_boot_uuid.as_bytes())?;
        let complete = parse_cgroup_id(self.cgroup_uuid).is_some()
            && self.pidfd_birth_nsec != 0
            && self.host_pid != 0
            && self.mnt_ns_id != 0;
        let incomplete_parent_hint = allow_incomplete_parent_hint
            && self.cgroup_uuid.is_empty()
            && self.host_pid != 0
            && self.mnt_ns_id == 0;
        if !complete && !incomplete_parent_hint {
            return Err(WireError::Malformed);
        }
        Ok(boot)
    }
}
#[derive(Deserialize)]
struct JsonBody<'a> {
    #[serde(borrow)]
    anchor: JsonAnchor<'a>,
    #[serde(default, borrow)]
    parent_anchor: Option<JsonAnchor<'a>>,
    #[serde(default, borrow)]
    child_anchor: Option<JsonAnchor<'a>>,
}
#[derive(Deserialize)]
enum JsonPayload<'a> {
    Exec(#[serde(borrow)] JsonBody<'a>),
    Connect(#[serde(borrow)] JsonBody<'a>),
    File(#[serde(borrow)] JsonBody<'a>),
    Lifecycle(#[serde(borrow)] JsonBody<'a>),
    Mmap(#[serde(borrow)] JsonBody<'a>),
}
#[derive(Deserialize)]
struct JsonTemporal {
    event_time_ns: u64,
    observe_time_ns: u64,
    receive_time_ns: u64,
    process_time_ns: u64,
    validity_time_ns: u64,
    #[serde(default, rename = "clock_dispersion_ns")]
    _dispersion: u32,
}
#[derive(Deserialize)]
struct JsonEvent<'a> {
    event_id: &'a str,
    temporal: JsonTemporal,
    syscall_type: u32,
    #[serde(default)]
    kernel_sequence: u64,
    #[serde(borrow)]
    payload: JsonPayload<'a>,
}
fn event_json(raw: &[u8]) -> Result<ObservationContext, WireError> {
    let event: JsonEvent<'_> = serde_json::from_slice(raw).map_err(|_| WireError::Malformed)?;
    if event.event_id.is_empty() {
        return Err(WireError::MissingField);
    }
    let (kind, body) = match event.payload {
        JsonPayload::Exec(body) => (1, body),
        JsonPayload::Connect(body) => (2, body),
        JsonPayload::File(body) => (3, body),
        JsonPayload::Lifecycle(body) => (4, body),
        JsonPayload::Mmap(body) => (5, body),
    };
    if event.syscall_type != kind {
        return Err(WireError::Malformed);
    }
    let boot = body.anchor.boot(false)?;
    if let Some(parent) = body.parent_anchor {
        if parent.boot(kind == 1)? != boot {
            return Err(WireError::InvalidTiming);
        }
    }
    if let Some(child) = body.child_anchor {
        if child.boot(false)? != boot {
            return Err(WireError::InvalidTiming);
        }
    }
    let t = event.temporal;
    make_context(
        boot,
        [
            t.event_time_ns,
            t.observe_time_ns,
            t.receive_time_ns,
            t.process_time_ns,
            t.validity_time_ns,
        ],
        kind,
        event.kernel_sequence,
    )
}
