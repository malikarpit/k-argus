// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
// Copyright (c) 2026 Arpit. All rights reserved.

//! Versioned immutable per-recipient outbound attempts.
//!
//! Attempt rows are ordinary opaque admission-work records in the same WAL as
//! their parent evidence. The frame embeds the original DSSE bytes verbatim.

use crate::admission_work::MAX_CONTEXT_BYTES;
use crate::types::proto::MeshHeader;
use prost::Message;
use std::fs::File;
use std::io::{self, Read};

pub(crate) const MAGIC: &[u8; 8] = b"KGMATT01";
pub(crate) const FIXED: usize = 168;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OutboundAttempt {
    pub work_id: [u8; 32],
    pub recipient_identity: String,
    pub message_id: String,
    pub sequence_dot: u64,
    pub sender_incarnation: u64,
    pub evidence_digest: [u8; 32],
    pub send_timestamp_ns: u64,
    pub frame_bytes: Vec<u8>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AckOutcome {
    Recorded,
    AlreadyRecorded,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct AttemptContext {
    pub work_id: [u8; 32],
    pub recipient_index: u16,
    pub recipient_identity: String,
    pub policy_hash: [u8; 32],
    pub evidence_digest: [u8; 32],
    pub sequence_dot: u64,
    pub sender_incarnation: u64,
    pub message_id: String,
    pub send_timestamp_ns: u64,
}

pub(crate) fn attempt_id(work_id: [u8; 32], recipient: &str) -> [u8; 32] {
    let mut hash = blake3::Hasher::new();
    hash.update(b"kargus outbound recipient attempt v1\0");
    hash.update(&work_id);
    hash.update(&(recipient.len() as u64).to_le_bytes());
    hash.update(recipient.as_bytes());
    *hash.finalize().as_bytes()
}

pub(crate) fn encode_context(value: &AttemptContext, out: &mut [u8]) -> io::Result<usize> {
    let id = value.recipient_identity.as_bytes();
    let message = value.message_id.as_bytes();
    let needed = FIXED.checked_add(id.len()).ok_or_else(invalid)?;
    if id.is_empty()
        || id.len() > u16::MAX as usize
        || message.len() != 36
        || needed > MAX_CONTEXT_BYTES
        || out.len() < needed
        || value.sequence_dot == 0
        || value.sender_incarnation == 0
        || value.send_timestamp_ns == 0
        || value.work_id == [0; 32]
        || value.policy_hash == [0; 32]
        || value.evidence_digest == [0; 32]
    {
        return Err(invalid());
    }
    out[..8].copy_from_slice(MAGIC);
    out[8..40].copy_from_slice(&value.work_id);
    out[40..42].copy_from_slice(&value.recipient_index.to_le_bytes());
    out[42..44].copy_from_slice(&(id.len() as u16).to_le_bytes());
    out[44..76].copy_from_slice(&value.policy_hash);
    out[76..108].copy_from_slice(&value.evidence_digest);
    out[108..116].copy_from_slice(&value.sequence_dot.to_le_bytes());
    out[116..124].copy_from_slice(&value.sender_incarnation.to_le_bytes());
    // The UUID and send timestamp end the fixed header; recipient identity follows.
    let uuid_start = FIXED - 44;
    out[uuid_start..uuid_start + 36].copy_from_slice(message);
    out[uuid_start + 36..FIXED].copy_from_slice(&value.send_timestamp_ns.to_le_bytes());
    out[FIXED..needed].copy_from_slice(id);
    Ok(needed)
}

pub(crate) fn decode_context(raw: &[u8]) -> io::Result<AttemptContext> {
    if raw.len() < FIXED || &raw[..8] != MAGIC {
        return Err(invalid());
    }
    let id_len = u16::from_le_bytes(raw[42..44].try_into().unwrap()) as usize;
    if id_len == 0 || id_len > MAX_CONTEXT_BYTES - FIXED || raw.len() != FIXED + id_len {
        return Err(invalid());
    }
    let uuid_start = FIXED - 44;
    let message_id = std::str::from_utf8(&raw[uuid_start..uuid_start + 36])
        .map_err(|_| invalid())?
        .to_owned();
    if !uuid_shape(&message_id) {
        return Err(invalid());
    }
    let recipient_identity = std::str::from_utf8(&raw[FIXED..])
        .map_err(|_| invalid())?
        .to_owned();
    let value = AttemptContext {
        work_id: raw[8..40].try_into().unwrap(),
        recipient_index: u16::from_le_bytes(raw[40..42].try_into().unwrap()),
        recipient_identity,
        policy_hash: raw[44..76].try_into().unwrap(),
        evidence_digest: raw[76..108].try_into().unwrap(),
        sequence_dot: u64::from_le_bytes(raw[108..116].try_into().unwrap()),
        sender_incarnation: u64::from_le_bytes(raw[116..124].try_into().unwrap()),
        message_id,
        send_timestamp_ns: u64::from_le_bytes(raw[uuid_start + 36..FIXED].try_into().unwrap()),
    };
    if value.work_id == [0; 32]
        || value.policy_hash == [0; 32]
        || value.evidence_digest == [0; 32]
        || value.sequence_dot == 0
        || value.sender_incarnation == 0
        || value.send_timestamp_ns == 0
    {
        return Err(invalid());
    }
    Ok(value)
}

pub(crate) fn message_id() -> io::Result<String> {
    let mut bytes = [0u8; 16];
    File::open("/dev/urandom")?.read_exact(&mut bytes)?;
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    Ok(format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15]
    ))
}

pub(crate) fn incarnation() -> io::Result<u64> {
    let mut bytes = [0u8; 8];
    File::open("/dev/urandom")?.read_exact(&mut bytes)?;
    let value = u64::from_le_bytes(bytes);
    Ok(if value == 0 { 1 } else { value })
}

pub(crate) fn build_frame(
    header: &MeshHeader,
    raw_dsse: &[u8],
    payload_digest: &[u8; 32],
    trace_id: &str,
) -> io::Result<Vec<u8>> {
    let header_bytes = header.encode_to_vec();
    let capacity = 128usize.checked_add(raw_dsse.len()).ok_or_else(invalid)?;
    let mut out = Vec::new();
    out.try_reserve_exact(capacity).map_err(|_| invalid())?;
    field_bytes(1, &header_bytes, &mut out)?;
    field_bytes(2, raw_dsse, &mut out)?;
    field_bytes(3, payload_digest, &mut out)?;
    field_bytes(4, trace_id.as_bytes(), &mut out)?;
    Ok(out)
}

pub(crate) fn validate_frame(
    frame: &[u8],
    expected_header: &MeshHeader,
    raw_dsse: &[u8],
    payload_digest: &[u8; 32],
    trace_id: &str,
) -> io::Result<()> {
    // This parser is intentionally independent from prost decoding and compares
    // the embedded DSSE field as raw bytes, including retained unknown fields.
    let mut cursor = 0;
    let mut fields = [None, None, None, None];
    while cursor < frame.len() {
        let key = read_varint(frame, &mut cursor)?;
        let number = (key >> 3) as usize;
        let wire = key & 7;
        if !(1..=4).contains(&number) || wire != 2 || fields[number - 1].is_some() {
            return Err(invalid());
        }
        let len = usize::try_from(read_varint(frame, &mut cursor)?).map_err(|_| invalid())?;
        let end = cursor.checked_add(len).ok_or_else(invalid)?;
        let part = frame.get(cursor..end).ok_or_else(invalid)?;
        fields[number - 1] = Some(part);
        cursor = end;
    }
    if fields.iter().any(Option::is_none)
        || fields[0].unwrap() != expected_header.encode_to_vec()
        || fields[1].unwrap() != raw_dsse
        || fields[2].unwrap() != payload_digest
        || fields[3].unwrap() != trace_id.as_bytes()
    {
        return Err(invalid());
    }
    if build_frame(expected_header, raw_dsse, payload_digest, trace_id)? != frame {
        return Err(invalid());
    }
    Ok(())
}

fn field_bytes(number: u64, bytes: &[u8], out: &mut Vec<u8>) -> io::Result<()> {
    write_varint((number << 3) | 2, out);
    write_varint(u64::try_from(bytes.len()).map_err(|_| invalid())?, out);
    out.extend_from_slice(bytes);
    Ok(())
}

fn write_varint(mut value: u64, out: &mut Vec<u8>) {
    while value >= 0x80 {
        out.push((value as u8) | 0x80);
        value >>= 7;
    }
    out.push(value as u8);
}

fn read_varint(bytes: &[u8], cursor: &mut usize) -> io::Result<u64> {
    let mut value = 0u64;
    for shift in (0..70).step_by(7) {
        let byte = *bytes.get(*cursor).ok_or_else(invalid)?;
        *cursor += 1;
        if shift == 63 && byte > 1 {
            return Err(invalid());
        }
        value |= u64::from(byte & 0x7f)
            .checked_shl(shift)
            .ok_or_else(invalid)?;
        if byte & 0x80 == 0 {
            return Ok(value);
        }
    }
    Err(invalid())
}

fn uuid_shape(value: &str) -> bool {
    value.len() == 36
        && [8, 13, 18, 23]
            .into_iter()
            .all(|index| value.as_bytes().get(index) == Some(&b'-'))
        && value
            .bytes()
            .enumerate()
            .all(|(index, byte)| [8, 13, 18, 23].contains(&index) || byte.is_ascii_hexdigit())
        && value.as_bytes()[14] == b'4'
        && matches!(
            value.as_bytes()[19],
            b'8' | b'9' | b'a' | b'b' | b'A' | b'B'
        )
}

fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid outbound attempt")
}
