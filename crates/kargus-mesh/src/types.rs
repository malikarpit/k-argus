// Re-export generated protobuf contracts
pub mod proto {
    include!(concat!(env!("OUT_DIR"), "/kargus.v1.rs"));
}
pub use proto::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrustStatus {
    RemoteObservationOnly,
    LocalCorroborated,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdmittedEvidence {
    pub message_id: String,
    pub sender_spiffe_id: String,
    pub sequence_dot: u64,
    pub payload: Vec<u8>,
    pub dsse_envelope: Vec<u8>,
    pub trust_status: TrustStatus,
    pub grants_local_action_authority: bool,
    /// Transport-layer authenticated sender (mTLS SVID)
    pub transport_sender_spiffe_id: String,
    /// Authoritative original observer that signed the in-toto DSSE envelope
    pub original_observer_id: String,
    /// Sender node boot/incarnation epoch counter
    pub sender_incarnation: u64,
    /// Local monotonic timestamp recorded by receiver upon wire arrival (t_r)
    pub receiver_arrival_timestamp_ns: u64,
    /// BLAKE3 digest of the evidence payload
    pub payload_digest: [u8; 32],
}

impl AdmittedEvidence {
    pub fn new(
        message_id: String,
        sender_spiffe_id: String,
        sequence_dot: u64,
        payload: Vec<u8>,
        dsse_envelope: Vec<u8>,
        trust_status: TrustStatus,
        grants_local_action_authority: bool,
    ) -> Self {
        let digest = *blake3::hash(&payload).as_bytes();
        Self {
            message_id,
            transport_sender_spiffe_id: sender_spiffe_id.clone(),
            original_observer_id: sender_spiffe_id.clone(),
            sender_spiffe_id,
            sequence_dot,
            payload,
            dsse_envelope,
            trust_status,
            grants_local_action_authority,
            sender_incarnation: 1,
            receiver_arrival_timestamp_ns: 0,
            payload_digest: digest,
        }
    }
}
