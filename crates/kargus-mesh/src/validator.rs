use std::collections::HashMap;
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use prost::Message;
use thiserror::Error;
use crate::codec::MAX_FRAME_SIZE;
use crate::equivocation::{AntiEquivocationTracker, EquivocationError};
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
    #[error("Forward sequence jump {slot} exceeds ceiling {high_watermark}+{max_jump} (anti-state-wipe)")]
    ForwardJumpExceeded { slot: u64, high_watermark: u64, max_jump: u64 },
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AckHeaderMetadata {
    pub message_id: String,
    pub sequence_dot: u64,
}

#[derive(Debug)]
pub enum ValidationOutcome {
    Admitted(AdmittedEvidence),
    Rejected {
        error: ValidationError,
        authenticated_header: Option<AckHeaderMetadata>,
    },
}

impl ValidationOutcome {
    pub fn is_admitted(&self) -> bool {
        matches!(self, ValidationOutcome::Admitted(_))
    }

    pub fn is_rejected(&self) -> bool {
        matches!(self, ValidationOutcome::Rejected { .. })
    }

    pub fn is_ok(&self) -> bool {
        self.is_admitted()
    }

    pub fn is_err(&self) -> bool {
        self.is_rejected()
    }

    pub fn unwrap(self) -> AdmittedEvidence {
        match self {
            ValidationOutcome::Admitted(ev) => ev,
            ValidationOutcome::Rejected { error, .. } => {
                panic!("called unwrap() on Rejected validation outcome: {:?}", error)
            }
        }
    }

    pub fn into_result(self) -> Result<AdmittedEvidence, ValidationError> {
        match self {
            ValidationOutcome::Admitted(ev) => Ok(ev),
            ValidationOutcome::Rejected { error, .. } => Err(error),
        }
    }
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

#[derive(serde::Deserialize, Default)]
struct TemporalFields {
    #[serde(default, alias = "eventTimeNs")]
    event_time_ns: Option<u64>,
    #[serde(default, alias = "observeTimeNs")]
    observe_time_ns: Option<u64>,
}

#[derive(serde::Deserialize, Default)]
struct TemporalEnvelope {
    #[serde(default, alias = "eventTimeNs")]
    event_time_ns: Option<u64>,
    #[serde(default, alias = "observeTimeNs")]
    observe_time_ns: Option<u64>,
    #[serde(default)]
    temporal: Option<TemporalFields>,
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
    /// Executes cheapest checks first (O(1) wire ceiling before O(Crypto) DSSE verify)
    /// protecting CPU and memory arenas from DoS.
    /// Returns a structured `ValidationOutcome` that binds authenticated header metadata
    /// without requiring redundant downstream protobuf deserializations.
    pub fn validate_frame(
        &self,
        raw_bytes: &[u8],
        peer_session_svid: &str,
        current_time_ns: u64,
    ) -> ValidationOutcome {
        // Stage 1: Wire Frame Ceiling Check O(1) [INV-E07]
        if raw_bytes.len() > MAX_FRAME_SIZE {
            return ValidationOutcome::Rejected {
                error: ValidationError::FrameExceedsCeiling {
                    size: raw_bytes.len(),
                    ceiling: MAX_FRAME_SIZE,
                },
                authenticated_header: None,
            };
        }

        // Stage 2: Protobuf Wire Deserialization O(N) [ADR-0004]
        let msg = match MeshEvidenceMessage::decode(raw_bytes) {
            Ok(m) => m,
            Err(e) => {
                return ValidationOutcome::Rejected {
                    error: ValidationError::MalformedProtobuf(e.to_string()),
                    authenticated_header: None,
                };
            }
        };

        // Stage 3: RFC 4122 Schema Check O(1) [REQ-EVID-003]
        let header = match msg.header.as_ref() {
            Some(h) => h,
            None => {
                return ValidationOutcome::Rejected {
                    error: ValidationError::SchemaViolation("Missing header".into()),
                    authenticated_header: None,
                };
            }
        };

        if header.message_id.len() != 36
            || header.message_id.as_bytes().get(8) != Some(&b'-')
            || header.message_id.as_bytes().get(13) != Some(&b'-')
            || header.message_id.as_bytes().get(18) != Some(&b'-')
            || header.message_id.as_bytes().get(23) != Some(&b'-')
        {
            return ValidationOutcome::Rejected {
                error: ValidationError::SchemaViolation(
                    "Invalid RFC 4122 UUIDv4 format in message_id".into(),
                ),
                authenticated_header: None,
            };
        }

        if header.sender_spiffe_id.is_empty() || header.recipient_spiffe_id.is_empty() {
            return ValidationOutcome::Rejected {
                error: ValidationError::SchemaViolation(
                    "Sender or recipient SPIFFE ID is empty".into(),
                ),
                authenticated_header: None,
            };
        }

        if header.recipient_spiffe_id != self.local_spiffe_id {
            return ValidationOutcome::Rejected {
                error: ValidationError::SchemaViolation(format!(
                    "Recipient mismatch: expected {}, got {}",
                    self.local_spiffe_id, header.recipient_spiffe_id
                )),
                authenticated_header: None,
            };
        }

        let evidence = match msg.evidence.as_ref() {
            Some(ev) => ev,
            None => {
                return ValidationOutcome::Rejected {
                    error: ValidationError::SchemaViolation("Missing evidence envelope".into()),
                    authenticated_header: None,
                };
            }
        };

        // Stage 4: Peer Identity & Active Enrollment Gate O(1) [REQ-ID-001]
        if header.sender_spiffe_id != peer_session_svid {
            return ValidationOutcome::Rejected {
                error: ValidationError::UnauthenticatedPeer(format!(
                    "Sender header ({}) does not match authenticated session SVID ({})",
                    header.sender_spiffe_id, peer_session_svid
                )),
                authenticated_header: None,
            };
        }

        let pubkey = match self.enrolled_keys.get(peer_session_svid) {
            Some(pk) => pk,
            None => {
                return ValidationOutcome::Rejected {
                    error: ValidationError::UnauthenticatedPeer(format!(
                        "Peer {} is not present in enrolled key directory",
                        peer_session_svid
                    )),
                    authenticated_header: None,
                };
            }
        };

        // Peer identity is now verified and header is validated!
        // Future rejections are bound to this authenticated header metadata.
        let auth_header = AckHeaderMetadata {
            message_id: header.message_id.clone(),
            sequence_dot: header.sequence_dot,
        };

        // Stage 5: 5-Point Temporal Freshness & Non-Inversion O(1) [INV-E03, P6.5]
        let send_time = header.send_timestamp_ns;
        // Clock skew guard: Reject frames claiming to be sent >500ms in the future
        if send_time > current_time_ns + 500_000_000 {
            return ValidationOutcome::Rejected {
                error: ValidationError::TemporalDriftExceeded {
                    diff_ns: (send_time - current_time_ns) as i64,
                    max_drift_ns: self.max_drift_ns,
                },
                authenticated_header: Some(auth_header),
            };
        }
        // Max delay guard: Reject stale telemetry exceeding max drift
        if current_time_ns > send_time && (current_time_ns - send_time) > self.max_drift_ns {
            return ValidationOutcome::Rejected {
                error: ValidationError::TemporalDriftExceeded {
                    diff_ns: (current_time_ns - send_time) as i64,
                    max_drift_ns: self.max_drift_ns,
                },
                authenticated_header: Some(auth_header),
            };
        }

        // Zero-allocation stack temporal non-inversion check within payload (t_e <= t_o <= t_s + 10ms) [INV-E03]
        if let Ok(temporal_env) = serde_json::from_slice::<TemporalEnvelope>(&evidence.payload) {
            let t_e = temporal_env
                .event_time_ns
                .or_else(|| temporal_env.temporal.as_ref().and_then(|t| t.event_time_ns));
            let t_o = temporal_env
                .observe_time_ns
                .or_else(|| temporal_env.temporal.as_ref().and_then(|t| t.observe_time_ns));

            if let (Some(te), Some(to)) = (t_e, t_o) {
                if te > to {
                    return ValidationOutcome::Rejected {
                        error: ValidationError::TemporalDriftExceeded {
                            diff_ns: (te - to) as i64,
                            max_drift_ns: self.max_drift_ns,
                        },
                        authenticated_header: Some(auth_header),
                    };
                }
                // Strict causality bound: observation must happen at or before transmission (+10ms jitter tolerance)
                if to > send_time + 10_000_000 {
                    return ValidationOutcome::Rejected {
                        error: ValidationError::TemporalDriftExceeded {
                            diff_ns: (to - send_time) as i64,
                            max_drift_ns: self.max_drift_ns,
                        },
                        authenticated_header: Some(auth_header),
                    };
                }
            }
        }

        // Stage 6: In-Toto DSSE Signature Verification O(Crypto) [ADR-0005, INV-E01]
        // SECURITY INVARIANT (FIX-001): Signature verification MUST execute before ANY
        // state mutation (anti-replay insertion, equivocation tracking). Otherwise, an
        // attacker can forge frames that pollute the replay cache and equivocation tracker,
        // causing DoS amplification against legitimate peers.
        let pae_bytes = compute_dsse_pae(&evidence.payload_type, &evidence.payload);
        let sig_entry = match evidence.signatures.first() {
            Some(s) => s,
            None => {
                return ValidationOutcome::Rejected {
                    error: ValidationError::InvalidSignature(
                        "Evidence envelope contains zero signatures".into(),
                    ),
                    authenticated_header: Some(auth_header),
                };
            }
        };

        let sig = match Signature::from_slice(&sig_entry.sig) {
            Ok(s) => s,
            Err(e) => {
                return ValidationOutcome::Rejected {
                    error: ValidationError::InvalidSignature(format!(
                        "Malformed Ed25519 signature bytes: {}",
                        e
                    )),
                    authenticated_header: Some(auth_header),
                };
            }
        };

        if let Err(e) = pubkey.verify(&pae_bytes, &sig) {
            return ValidationOutcome::Rejected {
                error: ValidationError::InvalidSignature(format!(
                    "Ed25519 signature verification failed: {}",
                    e
                )),
                authenticated_header: Some(auth_header),
            };
        }

        // Stage 7: Sharded Anti-Replay Ring Cache Check O(1) [INV-E05]
        // NOTE: This stage intentionally follows signature verification (Stage 6).
        // The anti-replay insert is a state mutation — only authenticated frames may
        // occupy cache slots (FIX-001).
        let frame_hash = blake3::hash(raw_bytes);
        if !self.anti_replay.insert_if_absent(*frame_hash.as_bytes()) {
            return ValidationOutcome::Rejected {
                error: ValidationError::ReplayDetected {
                    hash: *frame_hash.as_bytes(),
                },
                authenticated_header: Some(auth_header),
            };
        }

        // Anti-Equivocation Dot Binding (P6.6-14, P6.7-03)
        // NOTE: Equivocation state mutation is gated by successful signature verification
        // above. Only cryptographically authenticated frames may update the equivocation
        // tracker state (FIX-001).
        let expected_digest = blake3::hash(&evidence.payload);
        if msg.payload_digest != expected_digest.as_bytes() {
            return ValidationOutcome::Rejected {
                error: ValidationError::SchemaViolation(
                    "Payload digest does not match BLAKE3(evidence.payload)".into(),
                ),
                authenticated_header: Some(auth_header),
            };
        }

        match self.equivocation_tracker.observe(
            peer_session_svid,
            header.sequence_dot,
            expected_digest.into(),
            &msg,
        ) {
            Ok(()) => {}
            Err(EquivocationError::EquivocationDetected(proof)) => {
                return ValidationOutcome::Rejected {
                    error: ValidationError::EquivocationDetected {
                        producer_spiffe_id: proof.producer_spiffe_id,
                        sequence_dot: proof.sequence_dot,
                    },
                    authenticated_header: Some(auth_header),
                };
            }
            Err(EquivocationError::ForwardJumpExceeded {
                slot,
                high_watermark,
                max_jump,
            }) => {
                return ValidationOutcome::Rejected {
                    error: ValidationError::ForwardJumpExceeded {
                        slot,
                        high_watermark,
                        max_jump,
                    },
                    authenticated_header: Some(auth_header),
                };
            }
        }

        // Stage 8: Epistemic Distrust Gate O(1) [REQ-ID-001, ADR-0020]
        // Authentication != Trust, Evidence != Authority
        // Admitted evidence is tagged as REMOTE_OBSERVATION with ZERO local action authority
        ValidationOutcome::Admitted(AdmittedEvidence {
            message_id: header.message_id.clone(),
            sender_spiffe_id: peer_session_svid.to_string(),
            sequence_dot: header.sequence_dot,
            payload: evidence.payload.clone(),
            trust_status: TrustStatus::RemoteObservationOnly,
            grants_local_action_authority: false,
        })
    }
}
