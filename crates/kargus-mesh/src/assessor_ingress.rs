// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
// Copyright (c) 2026 Arpit. All rights reserved.

//! Bounded gateway -> assessor contract. Parsing does not authenticate the
//! gateway, verify the original DSSE, establish freshness or grant authority.
//! The receiver must authenticate the UDS UID and retain the exact request before
//! issuing a custody receipt. Local-observation receipts are never accepted here.
use crate::codec::MAX_FRAME_SIZE;
use crate::observation_v2::{Cursor, WireError};

pub const RECEIPT_BYTES: usize = 88;
pub const MAX_ID_BYTES: usize = 512;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MeshIngress<'a> {
    pub work_identity: [u8; 32],
    pub receiver_boot_id: [u8; 16],
    pub receiver_arrival_monotonic_ns: u64,
    pub transport_sender_spiffe_id: &'a str,
    pub original_observer_id: &'a str,
    pub original_mesh_frame: &'a [u8],
}

impl<'a> MeshIngress<'a> {
    fn validate(&self) -> Result<(), WireError> {
        if self.work_identity == [0; 32]
            || self.receiver_boot_id == [0; 16]
            || self.receiver_arrival_monotonic_ns == 0
            || self.receiver_arrival_monotonic_ns >= 10_000_000_000_000_000_000
            || !valid_id(self.transport_sender_spiffe_id)
            || !valid_id(self.original_observer_id)
            || self.original_mesh_frame.is_empty()
        {
            return Err(WireError::Malformed);
        }
        if self.original_mesh_frame.len() > MAX_FRAME_SIZE {
            return Err(WireError::ResourceLimit);
        }
        Ok(())
    }

    /// Exact original frame bytes are borrowed. Every tag/value is required,
    /// including false authority; unknown, repeated and reordered fields reject.
    pub fn decode(raw: &'a [u8]) -> Result<Self, WireError> {
        if raw.len() > MAX_FRAME_SIZE {
            return Err(WireError::ResourceLimit);
        }
        let mut cursor = Cursor(raw);
        tag(&mut cursor, 8)?;
        if cursor.integer()? != 2 {
            return Err(WireError::UnsupportedVersion);
        }
        tag(&mut cursor, 18)?;
        let work_identity = cursor
            .bytes()?
            .try_into()
            .map_err(|_| WireError::Malformed)?;
        tag(&mut cursor, 26)?;
        let receiver_boot_id = cursor
            .bytes()?
            .try_into()
            .map_err(|_| WireError::Malformed)?;
        tag(&mut cursor, 32)?;
        let receiver_arrival_monotonic_ns = cursor.integer()?;
        tag(&mut cursor, 42)?;
        let transport_sender_spiffe_id =
            std::str::from_utf8(cursor.bytes()?).map_err(|_| WireError::Malformed)?;
        tag(&mut cursor, 50)?;
        let original_observer_id =
            std::str::from_utf8(cursor.bytes()?).map_err(|_| WireError::Malformed)?;
        tag(&mut cursor, 58)?;
        let original_mesh_frame = cursor.bytes()?;
        tag(&mut cursor, 64)?;
        if cursor.integer()? != 1 {
            return Err(WireError::Malformed);
        }
        tag(&mut cursor, 72)?;
        if cursor.integer()? != 0 || !cursor.0.is_empty() {
            return Err(WireError::Malformed);
        }
        let result = Self {
            work_identity,
            receiver_boot_id,
            receiver_arrival_monotonic_ns,
            transport_sender_spiffe_id,
            original_observer_id,
            original_mesh_frame,
        };
        result.validate()?;
        Ok(result)
    }

    /// Check the complete BODY size before changing output or allocating it.
    pub fn required_body_size(&self) -> Result<usize, WireError> {
        self.validate()?;
        let size = 2
            + 34
            + 18
            + 1
            + integer_len(self.receiver_arrival_monotonic_ns)
            + 4
            + blob_len(self.transport_sender_spiffe_id.len())
            + blob_len(self.original_observer_id.len())
            + blob_len(self.original_mesh_frame.len());
        Ok(size)
    }

    fn encoded_size(&self) -> Result<usize, WireError> {
        let size = self.required_body_size()?;
        if size > MAX_FRAME_SIZE {
            return Err(WireError::ResourceLimit);
        }
        Ok(size)
    }

    pub fn encode(&self, output: &mut Vec<u8>) -> Result<(), WireError> {
        let size = self.encoded_size()?;
        output
            .try_reserve(size.saturating_sub(output.len()))
            .map_err(|_| WireError::ResourceLimit)?;
        output.clear();
        output.extend([8, 2]);
        blob(18, &self.work_identity, output);
        blob(26, &self.receiver_boot_id, output);
        output.push(32);
        integer(self.receiver_arrival_monotonic_ns, output);
        blob(42, self.transport_sender_spiffe_id.as_bytes(), output);
        blob(50, self.original_observer_id.as_bytes(), output);
        blob(58, self.original_mesh_frame, output);
        output.extend([64, 1, 72, 0]);
        Ok(())
    }
}

fn valid_id(value: &str) -> bool {
    value.len() > "spiffe://".len()
        && value.len() <= MAX_ID_BYTES
        && value.starts_with("spiffe://")
        && !value.bytes().any(|b| b <= 0x20 || b >= 0x7f)
}
fn tag(cursor: &mut Cursor<'_>, expected: u64) -> Result<(), WireError> {
    if cursor.integer()? != expected {
        return Err(WireError::NonCanonical);
    }
    Ok(())
}
fn integer_len(mut n: u64) -> usize {
    let mut len = 1;
    while n > 127 {
        len += 1;
        n >>= 7;
    }
    len
}
fn blob_len(size: usize) -> usize {
    1 + integer_len(size as u64) + size
}
fn integer(mut n: u64, out: &mut Vec<u8>) {
    while n > 127 {
        out.push((n as u8 & 127) | 128);
        n >>= 7;
    }
    out.push(n as u8);
}
fn blob(key: u8, bytes: &[u8], out: &mut Vec<u8>) {
    out.push(key);
    integer(bytes.len() as u64, out);
    out.extend_from_slice(bytes);
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ReceiptOutcome {
    Retained = 1,
    AlreadyRetained = 2,
    Rejected = 3,
    Unknown = 4,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ReceiptReason {
    None = 0,
    Invalid = 1,
    Unauthenticated = 2,
    ResourceLimit = 3,
    Unavailable = 4,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MeshReceipt {
    pub outcome: ReceiptOutcome,
    pub reason: ReceiptReason,
    pub receiver_boot_id: [u8; 16],
    pub work_identity: [u8; 32],
    pub request_digest: [u8; 32],
}
impl MeshReceipt {
    pub fn encode(&self) -> [u8; RECEIPT_BYTES] {
        let mut out = [0; RECEIPT_BYTES];
        out[..4].copy_from_slice(b"KMR2");
        out[4] = self.outcome as u8;
        out[5] = self.reason as u8;
        out[8..24].copy_from_slice(&self.receiver_boot_id);
        out[24..56].copy_from_slice(&self.work_identity);
        out[56..].copy_from_slice(&self.request_digest);
        out
    }
    pub fn decode(raw: &[u8]) -> Result<Self, WireError> {
        if raw.len() != RECEIPT_BYTES || &raw[..4] != b"KMR2" || raw[6..8] != [0, 0] {
            return Err(WireError::Malformed);
        }
        let outcome = match raw[4] {
            1 => ReceiptOutcome::Retained,
            2 => ReceiptOutcome::AlreadyRetained,
            3 => ReceiptOutcome::Rejected,
            4 => ReceiptOutcome::Unknown,
            _ => return Err(WireError::Malformed),
        };
        let reason = match raw[5] {
            0 => ReceiptReason::None,
            1 => ReceiptReason::Invalid,
            2 => ReceiptReason::Unauthenticated,
            3 => ReceiptReason::ResourceLimit,
            4 => ReceiptReason::Unavailable,
            _ => return Err(WireError::Malformed),
        };
        if !valid_result(outcome, reason) {
            return Err(WireError::Malformed);
        }
        let result = Self {
            outcome,
            reason,
            receiver_boot_id: raw[8..24].try_into().unwrap(),
            work_identity: raw[24..56].try_into().unwrap(),
            request_digest: raw[56..88].try_into().unwrap(),
        };
        if result.receiver_boot_id == [0; 16]
            || result.work_identity == [0; 32]
            || result.request_digest == [0; 32]
        {
            return Err(WireError::Malformed);
        }
        Ok(result)
    }
    /// Both identities and the exact request digest must match. A retained
    /// receipt is custody only, never live admission or assessment completion.
    pub fn confirms_custody(&self, request: &MeshIngress<'_>, digest: &[u8; 32]) -> bool {
        request.encoded_size().is_ok()
            && self.reason == ReceiptReason::None
            && matches!(
                self.outcome,
                ReceiptOutcome::Retained | ReceiptOutcome::AlreadyRetained
            )
            && self.receiver_boot_id == request.receiver_boot_id
            && self.work_identity == request.work_identity
            && self.request_digest == *digest
            && *digest != [0; 32]
    }
}
fn valid_result(outcome: ReceiptOutcome, reason: ReceiptReason) -> bool {
    match outcome {
        ReceiptOutcome::Retained | ReceiptOutcome::AlreadyRetained => reason == ReceiptReason::None,
        ReceiptOutcome::Rejected => reason != ReceiptReason::None,
        ReceiptOutcome::Unknown => reason == ReceiptReason::Unavailable,
    }
}
