// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
// Copyright (c) 2026 Arpit. All rights reserved.

//! # kargus-auth::presenter
//! Autonomous Capability Presenter Orchestrator for Zone 3E PEP Presentation.
//! Implements DPoP (Demonstrating Proof-of-Possession) signing and length-delimited UDS framing.
//! Conforms to ADR-0004, ADR-0005, ADR-0006, ADR-0007, ADR-0020, and INV-AUTH-04.

use std::io::{self, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

use ed25519_dalek::{Signer, SigningKey};
use kargus_common::{
    ActionAuditRecord, CapabilityEnvelope, ConfirmationLevel, ContainmentExecutionRequest,
    ExecutionOutcome,
};
use prost::Message;

/// Computes the 64-byte Ed25519 DPoP signature over H(O_5) || t_exec_ns
/// where H(O_5) is the 32-byte BLAKE3 hash of envelope.payload and t_exec_ns
/// is the 8-byte big-endian presenter monotonic timestamp (INV-AUTH-04).
pub fn sign_dpop(presenter_key: &SigningKey, payload: &[u8], execution_time_ns: u64) -> Vec<u8> {
    let payload_hash = blake3::hash(payload);
    let mut msg = [0u8; 40];
    msg[..32].copy_from_slice(payload_hash.as_bytes());
    msg[32..40].copy_from_slice(&execution_time_ns.to_be_bytes());
    presenter_key.sign(&msg).to_bytes().to_vec()
}

/// Constructs a signed `ContainmentExecutionRequest` ready for PEP UDS presentation.
pub fn build_execution_request(
    envelope: CapabilityEnvelope,
    presenter_key: &SigningKey,
    execution_time_ns: u64,
) -> ContainmentExecutionRequest {
    let pop_sig = sign_dpop(presenter_key, &envelope.payload, execution_time_ns);
    ContainmentExecutionRequest {
        envelope: Some(envelope),
        presenter_public_key: presenter_key.verifying_key().to_bytes().to_vec(),
        proof_of_possession_sig: pop_sig,
        execution_time_ns,
    }
}

/// Presents a capability execution request to the target PEP daemon over Unix Domain Socket.
/// Transmits 4-byte big-endian length prefix followed by encoded Protobuf bytes.
/// Awaits and parses the response, returning outcome, confirmation level, latency, and
pub const MAX_PEP_RESPONSE_LEN: usize = 65_536;

/// Presents an execution request on an established Unix Domain Socket stream, validating response framing.
pub fn present_capability_on_stream(
    stream: &mut UnixStream,
    request: &ContainmentExecutionRequest,
) -> io::Result<(
    ExecutionOutcome,
    ConfirmationLevel,
    u64,
    Option<ActionAuditRecord>,
)> {
    let mut buf = Vec::new();
    request.encode(&mut buf).map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("Protobuf encode error: {}", e),
        )
    })?;

    let len_bytes = (buf.len() as u32).to_be_bytes();
    stream.write_all(&len_bytes)?;
    stream.write_all(&buf)?;
    stream.flush()?;

    let mut resp_len_buf = [0u8; 4];
    stream.read_exact(&mut resp_len_buf)?;
    let resp_len = u32::from_be_bytes(resp_len_buf) as usize;
    if !(16..=MAX_PEP_RESPONSE_LEN).contains(&resp_len) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "PEP response length {} is outside valid bounds [16, {}]",
                resp_len, MAX_PEP_RESPONSE_LEN
            ),
        ));
    }

    let mut resp_buf = vec![0u8; resp_len];
    stream.read_exact(&mut resp_buf)?;

    let outcome_raw = i32::from_be_bytes(resp_buf[0..4].try_into().unwrap());
    let conf_raw = i32::from_be_bytes(resp_buf[4..8].try_into().unwrap());
    let latency_ns = u64::from_be_bytes(resp_buf[8..16].try_into().unwrap());

    let outcome = ExecutionOutcome::try_from(outcome_raw).unwrap_or(ExecutionOutcome::Unspecified);
    let conf_level =
        ConfirmationLevel::try_from(conf_raw).unwrap_or(ConfirmationLevel::Unspecified);

    let audit_record = if resp_buf.len() > 16 {
        ActionAuditRecord::decode(&resp_buf[16..]).ok()
    } else {
        None
    };

    Ok((outcome, conf_level, latency_ns, audit_record))
}

/// Presents a capability to the Zone 3E Target PEP over Unix Domain Socket and returns
/// the decoded tamper-evident ActionAuditRecord receipt if attached.
pub fn present_capability_with_receipt(
    pep_socket_path: &Path,
    request: &ContainmentExecutionRequest,
) -> io::Result<(
    ExecutionOutcome,
    ConfirmationLevel,
    u64,
    Option<ActionAuditRecord>,
)> {
    let mut stream = UnixStream::connect(pep_socket_path)?;
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    stream.set_write_timeout(Some(Duration::from_secs(5)))?;
    present_capability_on_stream(&mut stream, request)
}

pub fn present_capability_to_pep(
    pep_socket_path: &Path,
    request: &ContainmentExecutionRequest,
) -> io::Result<(ExecutionOutcome, ConfirmationLevel, u64)> {
    let (outcome, conf, lat, _) = present_capability_with_receipt(pep_socket_path, request)?;
    Ok((outcome, conf, lat))
}

/// Issues a `CHALLENGE_REQUEST` (opcode 0x01) to the Zone 3E PEP over UDS and returns the fresh 16-byte challenge nonce.
pub fn request_target_challenge(pep_socket_path: &Path) -> io::Result<[u8; 16]> {
    let mut stream = UnixStream::connect(pep_socket_path)?;
    stream.set_read_timeout(Some(Duration::from_secs(2)))?;
    stream.set_write_timeout(Some(Duration::from_secs(2)))?;

    // Send 4-byte length prefix (1) + 1-byte opcode (0x01)
    stream.write_all(&1u32.to_be_bytes())?;
    stream.write_all(&[0x01])?;
    stream.flush()?;

    let mut len_buf = [0u8; 4];
    stream.read_exact(&mut len_buf)?;
    let resp_len = u32::from_be_bytes(len_buf) as usize;
    if resp_len != 16 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("Expected 16-byte challenge nonce, got {}", resp_len),
        ));
    }

    let mut nonce = [0u8; 16];
    stream.read_exact(&mut nonce)?;
    Ok(nonce)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_resp_len_exceeding_max_is_rejected() {
        let (mut client, mut server) = UnixStream::pair().unwrap();

        let handle = std::thread::spawn(move || {
            let mut len_buf = [0u8; 4];
            server.read_exact(&mut len_buf).unwrap();
            let req_len = u32::from_be_bytes(len_buf) as usize;
            let mut req_buf = vec![0u8; req_len];
            server.read_exact(&mut req_buf).unwrap();

            // Send an oversized resp_len: 65_537 (> MAX_PEP_RESPONSE_LEN 65_536)
            let bad_len = (65_537u32).to_be_bytes();
            server.write_all(&bad_len).unwrap();
            server.flush().unwrap();
        });

        let req = ContainmentExecutionRequest::default();
        let err = present_capability_on_stream(&mut client, &req).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(err.to_string().contains("outside valid bounds"));
        handle.join().unwrap();
    }

    #[test]
    fn test_resp_len_less_than_minimum_is_rejected() {
        let (mut client, mut server) = UnixStream::pair().unwrap();

        let handle = std::thread::spawn(move || {
            let mut len_buf = [0u8; 4];
            server.read_exact(&mut len_buf).unwrap();
            let req_len = u32::from_be_bytes(len_buf) as usize;
            let mut req_buf = vec![0u8; req_len];
            server.read_exact(&mut req_buf).unwrap();

            // Send resp_len less than 16: 15
            let bad_len = (15u32).to_be_bytes();
            server.write_all(&bad_len).unwrap();
            server.flush().unwrap();
        });

        let req = ContainmentExecutionRequest::default();
        let err = present_capability_on_stream(&mut client, &req).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(err.to_string().contains("outside valid bounds"));
        handle.join().unwrap();
    }

    #[test]
    fn test_valid_resp_len_boundary_is_accepted() {
        let (mut client, mut server) = UnixStream::pair().unwrap();

        let handle = std::thread::spawn(move || {
            let mut len_buf = [0u8; 4];
            server.read_exact(&mut len_buf).unwrap();
            let req_len = u32::from_be_bytes(len_buf) as usize;
            let mut req_buf = vec![0u8; req_len];
            server.read_exact(&mut req_buf).unwrap();

            // Send valid resp_len = 16 bytes
            let resp_len = (16u32).to_be_bytes();
            server.write_all(&resp_len).unwrap();
            // Outcome: AdmittedAndEnforced (1), Conf: EnforcedInHardware (3), Latency: 42ns
            let mut payload = [0u8; 16];
            payload[0..4].copy_from_slice(&(1i32).to_be_bytes());
            payload[4..8].copy_from_slice(&(3i32).to_be_bytes());
            payload[8..16].copy_from_slice(&(42u64).to_be_bytes());
            server.write_all(&payload).unwrap();
            server.flush().unwrap();
        });

        let req = ContainmentExecutionRequest::default();
        let (outcome, conf, latency, audit) =
            present_capability_on_stream(&mut client, &req).unwrap();
        assert_eq!(outcome, ExecutionOutcome::AdmittedAndEnforced);
        assert_eq!(conf, ConfirmationLevel::Observed);
        assert_eq!(latency, 42);
        assert!(audit.is_none());
        handle.join().unwrap();
    }
}
