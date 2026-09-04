use std::collections::HashMap;
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use prost::Message;
use thiserror::Error;
use crate::codec::MAX_FRAME_SIZE;
use crate::equivocation::AntiEquivocationTracker;
use crate::types::proto::MeshEvidenceMessage;
use crate::types::*;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ValidationError {
    #[error("Frame size {size} exceeds wire ceiling {ceiling} (INV-E07)")]
    FrameExceedsCeiling { size: usize, ceiling: usize },
    #[error("Malformed protobuf payload: {0}")]
    MalformedProtobuf(String),
    #[error("Schema violation: {0}")]
    SchemaViolation(String),
    #[error("Unauthenticated peer: {0}")]
    UnauthenticatedPeer(String),
    #[error("Temporal drift exceeded: diff={diff_ns}ns, max={max_drift_ns}ns (INV-E03)")]
    TemporalDriftExceeded { diff_ns: i64, max_drift_ns: u64 },
    #[error("Replay detected for frame hash")]
    ReplayDetected { hash: [u8; 32] },
    #[error("Invalid DSSE signature: {0}")]
    InvalidSignature(String),
    #[error("Queue saturated ({current}/{capacity}) (REQ-FAIL-001)")]
    QueueSaturated { current: usize, capacity: usize },
    #[error("Equivocation detected: producer={producer_spiffe_id}, dot={sequence_dot} (P6.7-03)")]
    EquivocationDetected { producer_spiffe_id: String, sequence_dot: u64 },
}

pub fn compute_dsse_pae(payload_type: &str, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(7 + 10 + payload_type.len() + 10 + payload.len() + 4);
    out.extend_from_slice(b"DSSEv1 ");
    out.extend_from_slice(payload_type.len().to_string().as_bytes());
    out.push(b' ');
    out.extend_from_slice(payload_type.as_bytes());
    out.push(b' ');
    out.extend_from_slice(payload.len().to_string().as_bytes());
    out.push(b' ');
    out.extend_from_slice(payload);
    out
}

pub struct ReceiverValidator {
    pub local_spiffe_id: String,
    pub enrolled_keys: HashMap<String, VerifyingKey>,
    pub anti_replay: ShardedReplayCache,
    pub equivocation_tracker: AntiEquivocationTracker,
    pub max_drift_ns: u64, // Default: 5,000,000,000 ns (5.0s)
}

impl ReceiverValidator {
    pub fn new(
        local_spiffe_id: String,
        enrolled_keys: HashMap<String, VerifyingKey>,
        max_drift_ns: u64,
    ) -> Self {
        Self {
            local_spiffe_id,
            enrolled_keys,
            anti_replay: ShardedReplayCache::default(),
            equivocation_tracker: AntiEquivocationTracker::default(),
            max_drift_ns,
        }
    }

    /// Evaluates the ordered 8-stage receiver admission gate Φ_rx(M).
    /// Executes the cheapest checks first (O(1) frame ceiling before O(Crypto) DSSE verify)
    /// protecting CPU and memory arenas from DoS.
    pub fn validate_frame(
        &self,
        raw_bytes: &[u8],
        peer_session_svid: &str,
        current_time_ns: u64,
    ) -> Result<AdmittedEvidence, ValidationError> {
        // Stage 1: Wire Frame Ceiling Check O(1) [INV-E07]
        if raw_bytes.len() > MAX_FRAME_SIZE {
            return Err(ValidationError::FrameExceedsCeiling {
                size: raw_bytes.len(),
                ceiling: MAX_FRAME_SIZE,
            });
        }

        // Stage 2: Protobuf Wire Deserialization O(N) [ADR-0004]
        let msg = MeshEvidenceMessage::decode(raw_bytes)
            .map_err(|e| ValidationError::MalformedProtobuf(e.to_string()))?;

        // Stage 3: RFC 4122 Schema Check O(1) [REQ-EVID-003]
        let header = msg
            .header
            .as_ref()
            .ok_or_else(|| ValidationError::SchemaViolation("Missing header".into()))?;

        if header.message_id.len() != 36
            || header.message_id.as_bytes().get(8) != Some(&b'-')
            || header.message_id.as_bytes().get(13) != Some(&b'-')
            || header.message_id.as_bytes().get(18) != Some(&b'-')
            || header.message_id.as_bytes().get(23) != Some(&b'-')
        {
            return Err(ValidationError::SchemaViolation(
                "Invalid RFC 4122 UUIDv4 format in message_id".into(),
            ));
        }

        if header.sender_spiffe_id.is_empty() || header.recipient_spiffe_id.is_empty() {
            return Err(ValidationError::SchemaViolation(
                "Sender or recipient SPIFFE ID is empty".into(),
            ));
        }

        if header.recipient_spiffe_id != self.local_spiffe_id {
            return Err(ValidationError::SchemaViolation(format!(
                "Recipient mismatch: expected {}, got {}",
                self.local_spiffe_id, header.recipient_spiffe_id
            )));
        }

        // Stage 4: Peer Identity & Active Enrollment Gate O(1) [REQ-ID-001]
        if header.sender_spiffe_id != peer_session_svid {
            return Err(ValidationError::UnauthenticatedPeer(format!(
                "Sender header ({}) does not match authenticated session SVID ({})",
                header.sender_spiffe_id, peer_session_svid
            )));
        }

        let pubkey = self
            .enrolled_keys
            .get(peer_session_svid)
            .ok_or_else(|| {
                ValidationError::UnauthenticatedPeer(format!(
                    "Peer {} is not present in enrolled key directory",
                    peer_session_svid
                ))
            })?;

        // Stage 5: 5-Point Temporal Freshness & Non-Inversion O(1) [INV-E03, P6.5]
        let send_time = header.send_timestamp_ns;
        // Clock skew guard: Reject frames claiming to be sent >500ms in the future
        if send_time > current_time_ns + 500_000_000 {
            return Err(ValidationError::TemporalDriftExceeded {
                diff_ns: (send_time - current_time_ns) as i64,
                max_drift_ns: self.max_drift_ns,
            });
        }
        // Max delay guard: Reject stale telemetry exceeding max drift
        if current_time_ns > send_time && (current_time_ns - send_time) > self.max_drift_ns {
            return Err(ValidationError::TemporalDriftExceeded {
                diff_ns: (current_time_ns - send_time) as i64,
                max_drift_ns: self.max_drift_ns,
            });
        }

        // Stage 6: Sharded Anti-Replay Ring Cache Check O(1) [INV-E05]
        let frame_hash = blake3::hash(raw_bytes);
        if !self.anti_replay.insert_if_absent(*frame_hash.as_bytes()) {
            return Err(ValidationError::ReplayDetected {
                hash: *frame_hash.as_bytes(),
            });
        }

        // Anti-Equivocation Dot Binding (P6.6-14, P6.7-03)
        let evidence = msg
            .evidence
            .as_ref()
            .ok_or_else(|| ValidationError::SchemaViolation("Missing evidence envelope".into()))?;

        let expected_digest = blake3::hash(&evidence.payload);
        if msg.payload_digest != expected_digest.as_bytes() {
            return Err(ValidationError::SchemaViolation(
                "Payload digest does not match BLAKE3(evidence.payload)".into(),
            ));
        }

        if let Err(proof) = self.equivocation_tracker.observe(
            peer_session_svid,
            header.sequence_dot,
            expected_digest.into(),
            &msg,
        ) {
            return Err(ValidationError::EquivocationDetected {
                producer_spiffe_id: proof.producer_spiffe_id,
                sequence_dot: proof.sequence_dot,
            });
        }

        // Stage 7: In-Toto DSSE Signature Verification O(Crypto) [ADR-0005, INV-E01]
        let pae_bytes = compute_dsse_pae(&evidence.payload_type, &evidence.payload);
        let sig_entry = evidence
            .signatures
            .first()
            .ok_or_else(|| ValidationError::InvalidSignature("Evidence envelope contains zero signatures".into()))?;

        let sig = Signature::from_slice(&sig_entry.sig)
            .map_err(|e| ValidationError::InvalidSignature(format!("Malformed Ed25519 signature bytes: {}", e)))?;

        pubkey
            .verify(&pae_bytes, &sig)
            .map_err(|e| ValidationError::InvalidSignature(format!("Ed25519 signature verification failed: {}", e)))?;

        // Stage 8: Epistemic Distrust Gate O(1) [REQ-ID-001, ADR-0020]
        // Authentication != Trust, Evidence != Authority
        // Admitted evidence is tagged as REMOTE_OBSERVATION with ZERO local action authority
        Ok(AdmittedEvidence {
            message_id: header.message_id.clone(),
            sender_spiffe_id: peer_session_svid.to_string(),
            sequence_dot: header.sequence_dot,
            payload: evidence.payload.clone(),
            trust_status: TrustStatus::RemoteObservationOnly,
            grants_local_action_authority: false,
        })
    }
}
