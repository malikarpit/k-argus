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

#[derive(Debug, Clone)]
pub struct AdmittedEvidence {
    pub message_id: String,
    pub sender_spiffe_id: String,
    pub sequence_dot: u64,
    pub payload: Vec<u8>,
    pub dsse_envelope: Vec<u8>,
    pub trust_status: TrustStatus,
    pub grants_local_action_authority: bool,
}
