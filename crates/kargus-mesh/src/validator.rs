use crate::codec::MAX_FRAME_SIZE;
use crate::equivocation::{
    mesh_content_digest, mesh_replay_digest, AntiEquivocationTracker, AuthenticatedAdmission,
    EquivocationError, WorkCommitOutcome,
};
use crate::types::proto::MeshEvidenceMessage;
use crate::types::*;
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use prost::Message;
use std::collections::HashMap;
use thiserror::Error;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ValidationError {
    #[error("Frame size {size} exceeds wire ceiling {ceiling} (INV-E07)")]
    FrameExceedsCeiling { size: usize, ceiling: usize },
    #[error("Required assessor BODY size {size}, including provenance context, exceeds ceiling {ceiling}")]
    AssessorFrameExceedsCeiling { size: usize, ceiling: usize },
    #[error("Malformed protobuf payload: {0}")]
    MalformedProtobuf(String),
    #[error("Schema violation: {0}")]
    SchemaViolation(String),
    #[error("Forward sequence jump {slot} exceeds ceiling {high_watermark}+{max_jump} (anti-state-wipe)")]
    ForwardJumpExceeded {
        slot: u64,
        high_watermark: u64,
        max_jump: u64,
    },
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
    EquivocationDetected {
        producer_spiffe_id: String,
        sequence_dot: u64,
    },
    #[error("Equivocation content-digest conflict detected without retained signed proof: producer={producer_spiffe_id}, dot={sequence_dot}, first={first_content_digest:?}, second={second_content_digest:?}")]
    EquivocationEvidenceUnavailable {
        producer_spiffe_id: String,
        sequence_dot: u64,
        first_content_digest: [u8; 32],
        second_content_digest: [u8; 32],
    },
    #[error("Durable mesh replay state is unavailable; frame admission is fail-closed")]
    ReplayStateUnavailable,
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
                panic!(
                    "called unwrap() on Rejected validation outcome: {:?}",
                    error
                )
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

#[allow(dead_code)]
#[derive(serde::Deserialize, Default, Debug, Clone)]
struct TemporalFields {
    #[serde(default, alias = "eventTimeNs", alias = "event_time", alias = "t_e")]
    event_time_ns: Option<u64>,
    #[serde(
        default,
        alias = "observeTimeNs",
        alias = "observe_time",
        alias = "t_o"
    )]
    observe_time_ns: Option<u64>,
    #[serde(
        default,
        alias = "receiveTimeNs",
        alias = "receive_time",
        alias = "t_r"
    )]
    receive_time_ns: Option<u64>,
    #[serde(
        default,
        alias = "processTimeNs",
        alias = "process_time",
        alias = "t_p"
    )]
    process_time_ns: Option<u64>,
    #[serde(
        default,
        alias = "validityTimeNs",
        alias = "validity_time",
        alias = "t_v"
    )]
    validity_time_ns: Option<u64>,
    #[serde(default, alias = "clockDispersionNs", alias = "clock_dispersion")]
    clock_dispersion_ns: Option<u32>,
}

#[allow(dead_code)]
#[derive(serde::Deserialize, Default, Debug, Clone)]
struct TemporalEnvelope {
    #[serde(default, alias = "eventTimeNs", alias = "event_time", alias = "t_e")]
    event_time_ns: Option<u64>,
    #[serde(
        default,
        alias = "observeTimeNs",
        alias = "observe_time",
        alias = "t_o"
    )]
    observe_time_ns: Option<u64>,
    #[serde(
        default,
        alias = "receiveTimeNs",
        alias = "receive_time",
        alias = "t_r"
    )]
    receive_time_ns: Option<u64>,
    #[serde(
        default,
        alias = "processTimeNs",
        alias = "process_time",
        alias = "t_p"
    )]
    process_time_ns: Option<u64>,
    #[serde(
        default,
        alias = "validityTimeNs",
        alias = "validity_time",
        alias = "t_v"
    )]
    validity_time_ns: Option<u64>,
    #[serde(default)]
    temporal: Option<TemporalFields>,
}

#[derive(Clone, PartialEq, ::prost::Message)]
pub struct ObservationTemporalProto {
    #[prost(string, tag = "1")]
    pub event_id: String,
    #[prost(message, optional, tag = "2")]
    pub temporal: Option<TemporalCoordinateProto>,
}

#[derive(Clone, PartialEq, ::prost::Message)]
pub struct TemporalCoordinateProto {
    #[prost(uint64, tag = "1")]
    pub event_time_ns: u64,
    #[prost(uint64, tag = "2")]
    pub observe_time_ns: u64,
    #[prost(uint64, tag = "3")]
    pub receive_time_ns: u64,
    #[prost(uint64, tag = "4")]
    pub process_time_ns: u64,
    #[prost(uint64, tag = "5")]
    pub validity_time_ns: u64,
    #[prost(uint32, tag = "6")]
    pub clock_dispersion_ns: u32,
}

fn signed_delta(value: u64) -> i64 {
    i64::try_from(value).unwrap_or(i64::MAX)
}

/// Maximum sane monotonic timestamp in nanoseconds (~317 years).
/// Defends against signed-to-unsigned conversion underflow (SEC-FLOW-02, SEC-FLOW-DATA-01).
pub const MAX_SANE_MONOTONIC_TIMESTAMP_NS: u64 = 10_000_000_000_000_000_000;

/// Extracts the declared validity expiry timestamp (t_v) from a JSON or Protobuf observation payload.
pub fn extract_payload_validity_ns(payload: &[u8]) -> u64 {
    if let Ok(env) = serde_json::from_slice::<TemporalEnvelope>(payload) {
        if let Some(tv) = env
            .validity_time_ns
            .or_else(|| env.temporal.as_ref().and_then(|t| t.validity_time_ns))
        {
            if tv > 0 {
                return tv;
            }
        }
    }
    if let Ok(obs) = ObservationTemporalProto::decode(payload) {
        if let Some(temp) = obs.temporal {
            if temp.validity_time_ns > 0 {
                return temp.validity_time_ns;
            }
        }
    }
    if let Ok(v2) = crate::observation_v2::decode(crate::observation_v2::PAYLOAD_TYPE, payload) {
        if let Ok(ctx) = v2.validate_observation() {
            if ctx.validity_time_ns > 0 {
                return ctx.validity_time_ns;
            }
        }
    }
    if let Ok(ctx) = crate::observation_context::decode(
        crate::observation_v2::ObservationEncoding::LocalV2Proto,
        payload,
    ) {
        if ctx.validity_time_ns > 0 {
            return ctx.validity_time_ns;
        }
    }
    0
}

/// Extracts the declared TTL duration (t_v - t_o) from a JSON, Protobuf, or V2 observation payload.
/// Returns Some(ttl_ns) if t_v > t_o > 0, or None if temporal coordinates are invalid/missing.
pub fn extract_payload_ttl_ns(payload: &[u8]) -> Option<u64> {
    if let Ok(env) = serde_json::from_slice::<TemporalEnvelope>(payload) {
        let to = env
            .observe_time_ns
            .or_else(|| env.temporal.as_ref().and_then(|t| t.observe_time_ns));
        let tv = env
            .validity_time_ns
            .or_else(|| env.temporal.as_ref().and_then(|t| t.validity_time_ns));
        if let (Some(to_val), Some(tv_val)) = (to, tv) {
            if tv_val > to_val && to_val > 0 {
                return Some(tv_val - to_val);
            }
        }
    }
    if let Ok(obs) = ObservationTemporalProto::decode(payload) {
        if let Some(temp) = obs.temporal {
            if temp.validity_time_ns > temp.observe_time_ns && temp.observe_time_ns > 0 {
                return Some(temp.validity_time_ns - temp.observe_time_ns);
            }
        }
    }
    if let Ok(v2) = crate::observation_v2::decode(crate::observation_v2::PAYLOAD_TYPE, payload) {
        if let Ok(ctx) = v2.validate_observation() {
            if ctx.validity_time_ns > ctx.observe_time_ns && ctx.observe_time_ns > 0 {
                return Some(ctx.validity_time_ns - ctx.observe_time_ns);
            }
        }
    }
    if let Ok(ctx) = crate::observation_context::decode(
        crate::observation_v2::ObservationEncoding::LocalV2Proto,
        payload,
    ) {
        if ctx.validity_time_ns > ctx.observe_time_ns && ctx.observe_time_ns > 0 {
            return Some(ctx.validity_time_ns - ctx.observe_time_ns);
        }
    }
    None
}

pub const DEFAULT_MAX_RELAY_HOPS: u32 = 8;

/// Parses the relay hop counter encoded in `MeshEvidenceMessage.trace_id`
/// (`"<message_id>-relay;hop=<N>"` or legacy `"<message_id>-relay"`).
pub fn parse_relay_hop_count(trace_id: &str) -> Result<u32, String> {
    let mut parsed: Option<u32> = None;
    for part in trace_id.split(';') {
        if let Some(raw_hop) = part.strip_prefix("hop=") {
            if parsed.is_some() {
                return Err("Duplicate relay hop counter in trace_id".into());
            }
            let value = raw_hop
                .parse::<u32>()
                .map_err(|_| format!("Malformed relay hop counter '{raw_hop}' in trace_id"))?;
            parsed = Some(value);
        }
    }
    if let Some(value) = parsed {
        return Ok(value);
    }
    if trace_id.ends_with("-relay") {
        Ok(1)
    } else {
        Ok(0)
    }
}

/// Formats a relay `trace_id` carrying an explicit monotonically incremented hop counter.
pub fn format_relay_trace_id(message_id: &str, hop: u32) -> String {
    format!("{message_id}-relay;hop={hop}")
}

pub struct ReceiverValidator {
    pub local_spiffe_id: String,
    enrolled_keys: HashMap<String, VerifyingKey>,
    enrolled_key_hash_ids: HashMap<String, String>,
    equivocation_tracker: AntiEquivocationTracker,
    pub max_drift_ns: u64, // Default: 5,000,000,000 ns (5.0s)
    pub max_relay_hops: Option<u32>,
}

impl ReceiverValidator {
    pub fn new(
        local_spiffe_id: String,
        enrolled_keys: HashMap<String, VerifyingKey>,
        max_drift_ns: u64,
    ) -> Self {
        Self::new_with_tracker(
            local_spiffe_id,
            enrolled_keys,
            max_drift_ns,
            AntiEquivocationTracker::default(),
        )
    }

    /// Constructs a validator with explicit replay state. The production mesh
    /// listener requires a durable tracker; `new()` remains useful for direct,
    /// isolated validation in unit/integration harnesses.
    pub fn new_with_tracker(
        local_spiffe_id: String,
        enrolled_keys: HashMap<String, VerifyingKey>,
        max_drift_ns: u64,
        equivocation_tracker: AntiEquivocationTracker,
    ) -> Self {
        // Compute the P1 public-key-hash key-id aliases once at enrollment, not
        // on every evidence frame in the hot validation path.
        let enrolled_key_hash_ids = enrolled_keys
            .iter()
            .map(|(peer_id, key)| {
                (
                    peer_id.clone(),
                    format!("blake3:{}", blake3::hash(key.as_bytes()).to_hex()),
                )
            })
            .collect();
        Self {
            local_spiffe_id,
            enrolled_keys,
            enrolled_key_hash_ids,
            equivocation_tracker,
            max_drift_ns,
            max_relay_hops: None,
        }
    }

    pub fn with_max_relay_hops(mut self, max_hops: u32) -> Self {
        self.max_relay_hops = Some(max_hops);
        self
    }

    pub fn durable_replay_ready(&self) -> bool {
        self.equivocation_tracker.durable_backend_ready()
    }

    /// Rolls back an observation sequence dot from the replay/equivocation tracker
    /// if downstream durable spooling or delivery failed.
    pub fn rollback_admission(&self, peer_id: &str, sequence_dot: u64) -> std::io::Result<()> {
        self.equivocation_tracker.rollback(peer_id, sequence_dot)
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
        self.validate_frame_with_commit(raw_bytes, peer_session_svid, current_time_ns, |_| Ok(()))
    }

    /// Validates all evidence before invoking the durable work owner under the
    /// replay transaction. The owner must commit exact work before returning Ok;
    /// uncertainty must preserve its input and refuse publication until recovery.
    pub fn validate_frame_with_commit(
        &self,
        raw_bytes: &[u8],
        peer_session_svid: &str,
        current_time_ns: u64,
        commit_work: impl FnOnce(&MeshEvidenceMessage) -> std::io::Result<()>,
    ) -> ValidationOutcome {
        self.validate_frame_with_retained_commit(
            raw_bytes,
            peer_session_svid,
            current_time_ns,
            |message, _observer| commit_work(message).map(|()| WorkCommitOutcome::Committed),
        )
    }

    /// Internal durable-owner gate. RetainedReplay is a refusal of a newly
    /// numbered copy, not proof that the exact network attempt is already owned.
    pub(crate) fn validate_frame_with_retained_commit(
        &self,
        raw_bytes: &[u8],
        peer_session_svid: &str,
        current_time_ns: u64,
        commit_work: impl FnOnce(&MeshEvidenceMessage, &str) -> std::io::Result<WorkCommitOutcome>,
    ) -> ValidationOutcome {
        self.validate_inner(
            raw_bytes,
            peer_session_svid,
            current_time_ns,
            Some(commit_work),
        )
    }

    /// Reauthenticates retained history under the current enrollment. This
    /// deliberately grants neither a new replay admission nor live freshness.
    pub(crate) fn authenticate_retained_frame(
        &self,
        raw_bytes: &[u8],
        peer: &str,
        arrival: u64,
    ) -> ValidationOutcome {
        self.validate_inner(
            raw_bytes,
            peer,
            arrival,
            None::<fn(&MeshEvidenceMessage, &str) -> std::io::Result<WorkCommitOutcome>>,
        )
    }

    pub(crate) fn enrollment_binding(&self) -> [u8; 32] {
        let mut entries: Vec<_> = self.enrolled_keys.iter().collect();
        entries.sort_unstable_by_key(|(peer, _)| *peer);
        let mut hash = blake3::Hasher::new();
        hash.update(b"kargus mesh enrollment v1\0");
        for (peer, key) in entries {
            hash.update(&(peer.len() as u64).to_le_bytes());
            hash.update(peer.as_bytes());
            hash.update(key.as_bytes());
        }
        *hash.finalize().as_bytes()
    }

    pub fn held_legacy_replay_peer_count(&self) -> usize {
        self.equivocation_tracker.held_legacy_peer_count()
    }

    pub(crate) fn peer_requires_legacy_recovery(&self, peer: &str) -> bool {
        self.equivocation_tracker
            .peer_requires_legacy_recovery(peer)
    }

    pub(crate) fn certify_owned_replay(
        &self,
        raw: &[u8],
        peer: &str,
        arrival: u64,
    ) -> std::io::Result<crate::equivocation::OwnedReplayDot> {
        let admitted = match self.authenticate_retained_frame(raw, peer, arrival) {
            ValidationOutcome::Admitted(admitted) => admitted,
            ValidationOutcome::Rejected { error, .. } => {
                return Err(std::io::Error::other(format!(
                    "retained legacy admission authentication failed: {error}"
                )))
            }
        };
        let message = MeshEvidenceMessage::decode(raw).map_err(std::io::Error::other)?;
        let evidence = message
            .evidence
            .as_ref()
            .expect("authenticated original frame has evidence");
        Ok(crate::equivocation::OwnedReplayDot {
            peer: admitted.transport_sender_spiffe_id,
            incarnation: admitted.sender_incarnation,
            slot: admitted.sequence_dot,
            content_digest: mesh_content_digest(&evidence.payload_type, &evidence.payload),
        })
    }

    pub(crate) fn reconcile_legacy_owned_history(
        &self,
        history: &[crate::equivocation::OwnedReplayDot],
    ) -> std::io::Result<()> {
        self.equivocation_tracker.reconcile_legacy_history(history)
    }

    pub(crate) fn reconcile_owned_frame(
        &self,
        raw: &[u8],
        peer: &str,
        arrival: u64,
    ) -> std::io::Result<AdmittedEvidence> {
        let admitted = match self.authenticate_retained_frame(raw, peer, arrival) {
            ValidationOutcome::Admitted(admitted) => admitted,
            ValidationOutcome::Rejected { error, .. } => {
                return Err(std::io::Error::other(format!(
                    "retained admission authentication failed: {error}"
                )));
            }
        };
        let message = MeshEvidenceMessage::decode(raw).map_err(std::io::Error::other)?;
        let evidence = message.evidence.as_ref().expect("authenticated above");
        let content_digest = mesh_content_digest(&evidence.payload_type, &evidence.payload);
        self.equivocation_tracker
            .reconcile_owned(AuthenticatedAdmission {
                peer_id: peer,
                slot: admitted.sequence_dot,
                content_digest,
                replay_digest: mesh_replay_digest(&content_digest),
                message: &message,
                detected_timestamp_ns: arrival,
            })
            .map_err(|error| {
                std::io::Error::other(format!("retained replay reconciliation failed: {error:?}"))
            })?;
        Ok(admitted)
    }

    fn validate_inner(
        &self,
        raw_bytes: &[u8],
        peer_session_svid: &str,
        current_time_ns: u64,
        commit_work: Option<
            impl FnOnce(&MeshEvidenceMessage, &str) -> std::io::Result<WorkCommitOutcome>,
        >,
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

        if header.sequence_dot == 0 {
            return ValidationOutcome::Rejected {
                error: ValidationError::SchemaViolation("sequence_dot must be nonzero".into()),
                authenticated_header: None,
            };
        }
        if header.sender_incarnation == 0 {
            return ValidationOutcome::Rejected {
                error: ValidationError::SchemaViolation(
                    "sender_incarnation must be nonzero".into(),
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

        // Stage 5: sender-local temporal binding [INV-E03, P6.5]. Monotonic
        // timestamps from different hosts have unrelated origins; never compare
        // the sender's timestamp with this receiver's monotonic clock.
        let send_time = header.send_timestamp_ns;
        if send_time == 0 {
            return ValidationOutcome::Rejected {
                error: ValidationError::SchemaViolation(
                    "Sender monotonic timestamp must be nonzero".into(),
                ),
                authenticated_header: Some(auth_header),
            };
        }
        if send_time >= MAX_SANE_MONOTONIC_TIMESTAMP_NS {
            return ValidationOutcome::Rejected {
                error: ValidationError::SchemaViolation(
                    "Sender monotonic timestamp exceeds maximum sane ceiling (potential signed underflow)".into()
                ),
                authenticated_header: Some(auth_header),
            };
        }

        // Check event/observation/transmit ordering only within the sender's
        // single monotonic domain. Receiver-side age requires a challenge or a
        // separately specified synchronized-clock uncertainty contract.
        let (t_e, t_o, t_v);

        if evidence.payload_type == "application/vnd.kargus.observation.v1+proto" {
            match ObservationTemporalProto::decode(&evidence.payload[..]) {
                Ok(obs_proto) => {
                    let temp_coord = obs_proto
                        .temporal
                        .or_else(|| TemporalCoordinateProto::decode(&evidence.payload[..]).ok());
                    if let Some(temp) = temp_coord {
                        if temp.event_time_ns == 0 || temp.observe_time_ns == 0 {
                            return ValidationOutcome::Rejected {
                                error: ValidationError::SchemaViolation("Protobuf observation payload missing mandatory temporal coordinates (event_time_ns, observe_time_ns)".into()),
                                authenticated_header: Some(auth_header),
                            };
                        }
                        if temp.validity_time_ns == 0 {
                            return ValidationOutcome::Rejected {
                                error: ValidationError::SchemaViolation("Protobuf observation payload missing mandatory validity_time_ns (validity expiry omission forbidden)".into()),
                                authenticated_header: Some(auth_header),
                            };
                        }
                        if temp.event_time_ns >= MAX_SANE_MONOTONIC_TIMESTAMP_NS
                            || temp.observe_time_ns >= MAX_SANE_MONOTONIC_TIMESTAMP_NS
                            || temp.validity_time_ns >= MAX_SANE_MONOTONIC_TIMESTAMP_NS
                        {
                            return ValidationOutcome::Rejected {
                                error: ValidationError::SchemaViolation(
                                    "Protobuf observation payload temporal coordinates exceed maximum sane ceiling (potential signed underflow)".into(),
                                ),
                                authenticated_header: Some(auth_header),
                            };
                        }
                        t_e = Some(temp.event_time_ns);
                        t_o = Some(temp.observe_time_ns);
                        t_v = Some(temp.validity_time_ns);
                    } else {
                        return ValidationOutcome::Rejected {
                            error: ValidationError::SchemaViolation(
                                "Protobuf observation payload missing temporal coordinate".into(),
                            ),
                            authenticated_header: Some(auth_header),
                        };
                    }
                }
                Err(e) => {
                    return ValidationOutcome::Rejected {
                        error: ValidationError::MalformedProtobuf(format!(
                            "Failed to decode Protobuf observation payload: {e}"
                        )),
                        authenticated_header: Some(auth_header),
                    };
                }
            }
        } else if evidence.payload_type == "application/vnd.kargus.observation.v1+json" {
            match serde_json::from_slice::<TemporalEnvelope>(&evidence.payload) {
                Ok(temporal_env) => {
                    let te_cand = temporal_env
                        .event_time_ns
                        .or_else(|| temporal_env.temporal.as_ref().and_then(|t| t.event_time_ns));
                    let to_cand = temporal_env.observe_time_ns.or_else(|| {
                        temporal_env
                            .temporal
                            .as_ref()
                            .and_then(|t| t.observe_time_ns)
                    });
                    let tv_cand = temporal_env.validity_time_ns.or_else(|| {
                        temporal_env
                            .temporal
                            .as_ref()
                            .and_then(|t| t.validity_time_ns)
                    });

                    match (te_cand, to_cand, tv_cand) {
                        (Some(te_val), Some(to_val), Some(tv_val))
                            if te_val > 0 && to_val > 0 && tv_val > 0 =>
                        {
                            if te_val >= MAX_SANE_MONOTONIC_TIMESTAMP_NS
                                || to_val >= MAX_SANE_MONOTONIC_TIMESTAMP_NS
                                || tv_val >= MAX_SANE_MONOTONIC_TIMESTAMP_NS
                            {
                                return ValidationOutcome::Rejected {
                                    error: ValidationError::SchemaViolation(
                                        "JSON observation payload temporal coordinates exceed maximum sane ceiling (potential signed underflow)".into(),
                                    ),
                                    authenticated_header: Some(auth_header),
                                };
                            }
                            t_e = Some(te_val);
                            t_o = Some(to_val);
                            t_v = Some(tv_val);
                        }
                        (Some(_), Some(_), None) | (Some(_), Some(_), Some(0)) => {
                            return ValidationOutcome::Rejected {
                                error: ValidationError::SchemaViolation(
                                    "JSON observation payload missing mandatory validity_time_ns (validity expiry omission forbidden)".into()
                                ),
                                authenticated_header: Some(auth_header),
                            };
                        }
                        _ => {
                            return ValidationOutcome::Rejected {
                                error: ValidationError::SchemaViolation(
                                    "JSON observation payload missing mandatory temporal coordinates (event_time_ns, observe_time_ns, validity_time_ns)".into()
                                ),
                                authenticated_header: Some(auth_header),
                            };
                        }
                    }
                }
                Err(e) => {
                    return ValidationOutcome::Rejected {
                        error: ValidationError::SchemaViolation(format!(
                            "Failed to parse JSON observation payload: {e}"
                        )),
                        authenticated_header: Some(auth_header),
                    };
                }
            }
        } else if evidence.payload_type == crate::observation_v2::PAYLOAD_TYPE {
            match crate::observation_v2::decode(
                crate::observation_v2::PAYLOAD_TYPE,
                &evidence.payload,
            ) {
                Ok(envelope) => match envelope.validate_observation() {
                    Ok(ctx) => {
                        if ctx.event_time_ns == 0 || ctx.observe_time_ns == 0 {
                            return ValidationOutcome::Rejected {
                                error: ValidationError::SchemaViolation(
                                    "V2 observation payload missing mandatory temporal coordinates (event_time_ns, observe_time_ns)".into()
                                ),
                                authenticated_header: Some(auth_header),
                            };
                        }
                        if ctx.validity_time_ns == 0 {
                            return ValidationOutcome::Rejected {
                                error: ValidationError::SchemaViolation(
                                    "V2 observation payload missing mandatory validity_time_ns (validity expiry omission forbidden)".into()
                                ),
                                authenticated_header: Some(auth_header),
                            };
                        }
                        if ctx.event_time_ns >= MAX_SANE_MONOTONIC_TIMESTAMP_NS
                            || ctx.observe_time_ns >= MAX_SANE_MONOTONIC_TIMESTAMP_NS
                            || ctx.validity_time_ns >= MAX_SANE_MONOTONIC_TIMESTAMP_NS
                        {
                            return ValidationOutcome::Rejected {
                                error: ValidationError::SchemaViolation(
                                    "V2 observation payload temporal coordinates exceed maximum sane ceiling (potential signed underflow)".into()
                                ),
                                authenticated_header: Some(auth_header),
                            };
                        }
                        t_e = Some(ctx.event_time_ns);
                        t_o = Some(ctx.observe_time_ns);
                        t_v = Some(ctx.validity_time_ns);
                    }
                    Err(e) => {
                        return ValidationOutcome::Rejected {
                            error: ValidationError::SchemaViolation(format!(
                                "Failed to validate V2 observation context: {e}"
                            )),
                            authenticated_header: Some(auth_header),
                        };
                    }
                },
                Err(e) => {
                    return ValidationOutcome::Rejected {
                        error: ValidationError::MalformedProtobuf(format!(
                            "Failed to decode V2 observation payload: {e}"
                        )),
                        authenticated_header: Some(auth_header),
                    };
                }
            }
        } else if evidence.payload_type == "application/vnd.kargus.local-observation.v2+proto" {
            match crate::observation_context::decode(
                crate::observation_v2::ObservationEncoding::LocalV2Proto,
                &evidence.payload,
            ) {
                Ok(ctx) => {
                    if ctx.event_time_ns == 0 || ctx.observe_time_ns == 0 {
                        return ValidationOutcome::Rejected {
                            error: ValidationError::SchemaViolation(
                                "Local V2 observation payload missing mandatory temporal coordinates".into()
                            ),
                            authenticated_header: Some(auth_header),
                        };
                    }
                    if ctx.validity_time_ns == 0 {
                        return ValidationOutcome::Rejected {
                            error: ValidationError::SchemaViolation(
                                "Local V2 observation payload missing mandatory validity_time_ns"
                                    .into(),
                            ),
                            authenticated_header: Some(auth_header),
                        };
                    }
                    if ctx.event_time_ns >= MAX_SANE_MONOTONIC_TIMESTAMP_NS
                        || ctx.observe_time_ns >= MAX_SANE_MONOTONIC_TIMESTAMP_NS
                        || ctx.validity_time_ns >= MAX_SANE_MONOTONIC_TIMESTAMP_NS
                    {
                        return ValidationOutcome::Rejected {
                            error: ValidationError::SchemaViolation(
                                "Local V2 observation payload temporal coordinates exceed maximum sane ceiling".into()
                            ),
                            authenticated_header: Some(auth_header),
                        };
                    }
                    t_e = Some(ctx.event_time_ns);
                    t_o = Some(ctx.observe_time_ns);
                    t_v = Some(ctx.validity_time_ns);
                }
                Err(e) => {
                    return ValidationOutcome::Rejected {
                        error: ValidationError::MalformedProtobuf(format!(
                            "Failed to decode Local V2 observation payload: {e}"
                        )),
                        authenticated_header: Some(auth_header),
                    };
                }
            }
        } else {
            return ValidationOutcome::Rejected {
                error: ValidationError::SchemaViolation(format!(
                    "Unsupported or unadmitted evidence payload type: {}",
                    evidence.payload_type
                )),
                authenticated_header: Some(auth_header),
            };
        }

        let (te, to) = match (t_e, t_o) {
            (Some(te), Some(to)) => (te, to),
            _ => {
                return ValidationOutcome::Rejected {
                    error: ValidationError::SchemaViolation(
                        "Observation payload missing mandatory temporal coordinates".into(),
                    ),
                    authenticated_header: Some(auth_header),
                };
            }
        };

        if te > to {
            return ValidationOutcome::Rejected {
                error: ValidationError::TemporalDriftExceeded {
                    diff_ns: signed_delta(te - to),
                    max_drift_ns: self.max_drift_ns,
                },
                authenticated_header: Some(auth_header),
            };
        }

        // Determine if transport sender is the original observer that signed the envelope.
        // For forwarded / relayed observations, transport sender and origin observer operate
        // in different monotonic clock domains (CLOCK_MONOTONIC); cross-host subtraction
        // between header.send_timestamp_ns and payload observe_time_ns is mathematically invalid.
        let is_direct_observation = evidence
            .signatures
            .first()
            .map(|sig| {
                let enrolled_key_id = self.enrolled_key_hash_ids.get(peer_session_svid);
                sig.key_id.as_str() == peer_session_svid
                    || enrolled_key_id.is_some_and(|expected| {
                        sig.key_id.as_str() == expected.as_str()
                            || expected.strip_prefix("blake3:").is_some_and(|hex| {
                                sig.key_id.as_str() == hex
                                    || (hex.len() >= 32 && sig.key_id.as_str() == &hex[..32])
                            })
                    })
            })
            .unwrap_or(false);

        // ObservationEnvelopeV2 declares its original clock domain explicitly.
        // The transport header is MONOTONIC, while the observer can use BOOTTIME
        // even on this same host. Strict inner ordering/context is checked above;
        // selected durable UTC leases, not cross-domain subtraction, gate live V2
        // release in the admission owner. Historical authentication grants none.
        let legacy_direct_clock =
            is_direct_observation && evidence.payload_type != crate::observation_v2::PAYLOAD_TYPE;
        if legacy_direct_clock {
            // Direct origin observation: observation must not postdate transmission,
            // and origin cannot transmit evidence that was already stale in its own
            // clock domain by more than the configured drift bound.
            if to > send_time {
                return ValidationOutcome::Rejected {
                    error: ValidationError::TemporalDriftExceeded {
                        diff_ns: signed_delta(to - send_time),
                        max_drift_ns: self.max_drift_ns,
                    },
                    authenticated_header: Some(auth_header),
                };
            }
            if send_time - to > self.max_drift_ns {
                return ValidationOutcome::Rejected {
                    error: ValidationError::TemporalDriftExceeded {
                        diff_ns: signed_delta(send_time - to),
                        max_drift_ns: self.max_drift_ns,
                    },
                    authenticated_header: Some(auth_header),
                };
            }
        }

        if let Some(tv) = t_v {
            if to > tv {
                return ValidationOutcome::Rejected {
                    error: ValidationError::TemporalDriftExceeded {
                        diff_ns: signed_delta(to - tv),
                        max_drift_ns: self.max_drift_ns,
                    },
                    authenticated_header: Some(auth_header),
                };
            }
            if legacy_direct_clock && send_time > tv {
                return ValidationOutcome::Rejected {
                    error: ValidationError::TemporalDriftExceeded {
                        diff_ns: signed_delta(send_time - tv),
                        max_drift_ns: self.max_drift_ns,
                    },
                    authenticated_header: Some(auth_header),
                };
            }
        } else {
            return ValidationOutcome::Rejected {
                error: ValidationError::SchemaViolation(
                    "Observation payload missing mandatory validity_time_ns (validity expiry omission forbidden)".into(),
                ),
                authenticated_header: Some(auth_header),
            };
        }

        // Stage 6: In-Toto DSSE Signature Verification O(Crypto) [ADR-0005, INV-E01]
        // SECURITY INVARIANT (FIX-001): Signature verification MUST execute before ANY
        // state mutation (anti-replay insertion, equivocation tracking). Otherwise, an
        // attacker can forge frames that pollute the replay cache and equivocation tracker,
        // causing DoS amplification against legitimate peers.
        let pae_bytes = compute_dsse_pae(&evidence.payload_type, &evidence.payload);
        let sig_entry = match evidence.signatures.as_slice() {
            [signature] => signature,
            [] => {
                return ValidationOutcome::Rejected {
                    error: ValidationError::InvalidSignature(
                        "Evidence envelope contains zero signatures".into(),
                    ),
                    authenticated_header: Some(auth_header),
                };
            }
            _ => {
                return ValidationOutcome::Rejected {
                    error: ValidationError::InvalidSignature(
                        "Evidence envelope contains multiple signatures; this protocol requires exactly one enrolled signer".into(),
                    ),
                    authenticated_header: Some(auth_header),
                };
            }
        };

        let enrolled_key_id = self.enrolled_key_hash_ids.get(peer_session_svid);
        let key_id_matches_peer = sig_entry.key_id.as_str() == peer_session_svid;
        let key_id_matches_hash = enrolled_key_id.is_some_and(|expected| {
            sig_entry.key_id.as_str() == expected.as_str()
                || expected.strip_prefix("blake3:").is_some_and(|hex| {
                    sig_entry.key_id.as_str() == hex
                        || (hex.len() >= 32 && sig_entry.key_id.as_str() == &hex[..32])
                })
        });

        // Resolve authoritative verifying key: either direct peer observation or
        // forwarded observation from an enrolled observer in the trust bundle.
        let (observer_id, observer_pubkey) = if key_id_matches_peer || key_id_matches_hash {
            (peer_session_svid.to_string(), pubkey)
        } else if let Some(forwarded_pubkey) = self.enrolled_keys.get(&sig_entry.key_id) {
            (sig_entry.key_id.clone(), forwarded_pubkey)
        } else if let Some((forwarded_id, forwarded_pubkey)) =
            self.enrolled_keys.iter().find(|(id, _)| {
                self.enrolled_key_hash_ids.get(*id).is_some_and(|expected| {
                    sig_entry.key_id.as_str() == expected.as_str()
                        || expected.strip_prefix("blake3:").is_some_and(|hex| {
                            sig_entry.key_id.as_str() == hex
                                || (hex.len() >= 32 && sig_entry.key_id.as_str() == &hex[..32])
                        })
                })
            })
        {
            (forwarded_id.clone(), forwarded_pubkey)
        } else {
            return ValidationOutcome::Rejected {
                error: ValidationError::InvalidSignature(
                    "DSSE key_id does not identify the authenticated peer or its enrolled public key".into(),
                ),
                authenticated_header: Some(auth_header),
            };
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

        if let Err(e) = observer_pubkey.verify(&pae_bytes, &sig) {
            return ValidationOutcome::Rejected {
                error: ValidationError::InvalidSignature(format!(
                    "Ed25519 signature verification failed: {}",
                    e
                )),
                authenticated_header: Some(auth_header),
            };
        }

        let incoming_hops = match parse_relay_hop_count(&msg.trace_id) {
            Ok(hops) => {
                if !is_direct_observation {
                    hops.max(1)
                } else {
                    hops
                }
            }
            Err(reason) => {
                return ValidationOutcome::Rejected {
                    error: ValidationError::SchemaViolation(reason),
                    authenticated_header: Some(auth_header),
                };
            }
        };
        if let Some(limit) = self.max_relay_hops {
            if incoming_hops > limit {
                return ValidationOutcome::Rejected {
                    error: ValidationError::SchemaViolation(format!(
                        "Relay hop budget exceeded: {incoming_hops} > {limit}"
                    )),
                    authenticated_header: Some(auth_header),
                };
            }
        }

        // Verify every semantic integrity binding before mutating any receiver
        // state.  A valid signer may still submit a malformed envelope; that
        // envelope must not consume replay-cache capacity.
        let expected_digest = blake3::hash(&evidence.payload);
        if msg.payload_digest.as_slice() != expected_digest.as_bytes() {
            return ValidationOutcome::Rejected {
                error: ValidationError::SchemaViolation(
                    "Payload digest does not match BLAKE3(evidence.payload)".into(),
                ),
                authenticated_header: Some(auth_header),
            };
        }

        // Stage 7: Replay + anti-equivocation transaction (INV-E05, P6.6-14,
        // P6.7-03). The per-peer tracker checks both identities before committing
        // either one. Rejected equivocation, stale, or duplicate frames cannot
        // consume one cache while leaving the other unchanged.
        let content_digest = mesh_content_digest(&evidence.payload_type, &evidence.payload);
        let replay_digest = mesh_replay_digest(&content_digest);
        if let Some(commit_work) = commit_work {
            match self
                .equivocation_tracker
                .observe_authenticated_with_retained_commit(
                    AuthenticatedAdmission {
                        peer_id: peer_session_svid,
                        slot: header.sequence_dot,
                        content_digest,
                        replay_digest,
                        message: &msg,
                        detected_timestamp_ns: current_time_ns,
                    },
                    || commit_work(&msg, &observer_id),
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
                Err(EquivocationError::EquivocationEvidenceUnavailable {
                    producer_spiffe_id,
                    sequence_dot,
                    first_content_digest,
                    second_content_digest,
                }) => {
                    return ValidationOutcome::Rejected {
                        error: ValidationError::EquivocationEvidenceUnavailable {
                            producer_spiffe_id,
                            sequence_dot,
                            first_content_digest,
                            second_content_digest,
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
                Err(EquivocationError::PeerCapacityExceeded { max_peers }) => {
                    return ValidationOutcome::Rejected {
                        error: ValidationError::QueueSaturated {
                            current: max_peers,
                            capacity: max_peers,
                        },
                        authenticated_header: Some(auth_header),
                    };
                }
                Err(EquivocationError::ReplayDetected(_))
                | Err(EquivocationError::StaleSequence { .. }) => {
                    return ValidationOutcome::Rejected {
                        error: ValidationError::ReplayDetected {
                            hash: replay_digest,
                        },
                        authenticated_header: Some(auth_header),
                    };
                }
                Err(EquivocationError::InvalidSequence) => {
                    return ValidationOutcome::Rejected {
                        error: ValidationError::SchemaViolation(
                            "sequence_dot must be nonzero".into(),
                        ),
                        authenticated_header: Some(auth_header),
                    };
                }
                Err(EquivocationError::PersistenceUnavailable) => {
                    return ValidationOutcome::Rejected {
                        error: ValidationError::ReplayStateUnavailable,
                        authenticated_header: Some(auth_header),
                    };
                }
                Err(EquivocationError::FrameTooLarge { size, ceiling }) => {
                    return ValidationOutcome::Rejected {
                        error: ValidationError::AssessorFrameExceedsCeiling { size, ceiling },
                        authenticated_header: Some(auth_header),
                    };
                }
                Err(EquivocationError::PeerIdentityTooLong { max_bytes }) => {
                    return ValidationOutcome::Rejected {
                        error: ValidationError::SchemaViolation(format!(
                        "authenticated peer identity exceeds durable bound of {max_bytes} bytes"
                    )),
                        authenticated_header: Some(auth_header),
                    };
                }
            }
        }

        // Stage 8: Epistemic Distrust Gate O(1) [REQ-ID-001, ADR-0020]
        // Authentication != Trust, Evidence != Authority
        // Admitted evidence is tagged as REMOTE_OBSERVATION with ZERO local action authority
        let mut dsse_bytes = Vec::new();
        let _ = evidence.encode(&mut dsse_bytes);
        let payload_digest = *blake3::hash(&evidence.payload).as_bytes();

        ValidationOutcome::Admitted(AdmittedEvidence {
            message_id: header.message_id.clone(),
            sender_spiffe_id: peer_session_svid.to_string(),
            sequence_dot: header.sequence_dot,
            payload: evidence.payload.clone(),
            dsse_envelope: dsse_bytes,
            trust_status: TrustStatus::RemoteObservationOnly,
            grants_local_action_authority: false,
            transport_sender_spiffe_id: peer_session_svid.to_string(),
            original_observer_id: observer_id,
            sender_incarnation: header.sender_incarnation,
            receiver_arrival_timestamp_ns: current_time_ns,
            payload_digest,
        })
    }
}

#[cfg(test)]
mod relay_hop_tests {
    use super::*;

    #[test]
    fn parse_relay_hop_count_handles_direct_legacy_and_explicit_hops() {
        assert_eq!(parse_relay_hop_count("trace-001").unwrap(), 0);
        assert_eq!(parse_relay_hop_count("msg-1-relay").unwrap(), 1);
        assert_eq!(
            parse_relay_hop_count(&format_relay_trace_id("msg-1", 3)).unwrap(),
            3
        );
        assert!(parse_relay_hop_count("msg-1-relay;hop=abc").is_err());
        assert!(parse_relay_hop_count("msg-1-relay;hop=1;hop=2").is_err());
    }
}
