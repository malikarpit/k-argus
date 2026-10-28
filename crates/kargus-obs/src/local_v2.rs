//! Explicit local IPC v2 wire contracts. Receipts carry no execution authority.
use crate::normalizer::ObservationEvent;
use prost::Message;

pub const PAYLOAD_TYPE: &str = "application/vnd.kargus.local-observation.v2+proto";
pub const RECEIPT_BYTES: usize = 88;
pub const MAX_WINDOW: u16 = 64;

#[derive(Clone, PartialEq, Message)]
pub struct LocalObservation {
    #[prost(message, optional, tag = "1")]
    pub observation: Option<ObservationEvent>,
    #[prost(uint64, tag = "2")]
    pub producer_epoch: u64,
    #[prost(uint64, tag = "3")]
    pub producer_sequence: u64,
    #[prost(uint32, tag = "4")]
    pub clock_domain: u32,
    #[prost(uint32, tag = "5")]
    pub entry_kind: u32,
}

pub fn encode_observation(observation: &ObservationEvent, epoch: u64, out: &mut Vec<u8>) {
    out.clear();
    prost::encoding::message::encode(1, observation, out);
    prost::encoding::uint64::encode(2, &epoch, out);
    prost::encoding::uint64::encode(3, &observation.kernel_sequence, out);
    prost::encoding::uint32::encode(4, &1, out);
    prost::encoding::uint32::encode(5, &(if observation.syscall_type == 4 { 2 } else { 1 }), out);
}

pub fn preface(window: u16) -> Option<[u8; 8]> {
    if !(1..=MAX_WINDOW).contains(&window) {
        return None;
    }
    let mut bytes = *b"KARG\0\x02\0\0";
    bytes[6..].copy_from_slice(&window.to_be_bytes());
    Some(bytes)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Outcome {
    Admitted = 1,
    Rejected = 2,
    Unknown = 3,
    AlreadyCommitted = 4,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Reason {
    None = 0,
    Invalid = 1,
    Expired = 2,
    Replayed = 3,
    Unauthenticated = 4,
    ResourceLimit = 5,
    InvalidCausality = 6,
    Unavailable = 7,
    Conflict = 8,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Binding {
    pub epoch: u64,
    pub sequence: u64,
    pub signer: [u8; 32],
    pub payload: [u8; 32],
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Receipt {
    pub outcome: Outcome,
    pub reason: Reason,
    pub binding: Binding,
}
impl Receipt {
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != RECEIPT_BYTES || bytes[..4] != *b"KAR2" || bytes[6..8] != [0, 0] {
            return None;
        }
        let outcome = match bytes[4] {
            1 => Outcome::Admitted,
            2 => Outcome::Rejected,
            3 => Outcome::Unknown,
            4 => Outcome::AlreadyCommitted,
            _ => return None,
        };
        let reason = match bytes[5] {
            0 => Reason::None,
            1 => Reason::Invalid,
            2 => Reason::Expired,
            3 => Reason::Replayed,
            4 => Reason::Unauthenticated,
            5 => Reason::ResourceLimit,
            6 => Reason::InvalidCausality,
            7 => Reason::Unavailable,
            8 => Reason::Conflict,
            _ => return None,
        };
        if matches!(outcome, Outcome::Admitted | Outcome::AlreadyCommitted)
            && reason != Reason::None
        {
            return None;
        }
        Some(Self {
            outcome,
            reason,
            binding: Binding {
                epoch: u64::from_be_bytes(bytes[8..16].try_into().ok()?),
                sequence: u64::from_be_bytes(bytes[16..24].try_into().ok()?),
                signer: bytes[24..56].try_into().ok()?,
                payload: bytes[56..88].try_into().ok()?,
            },
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn negotiated_preface_is_distinct_from_legacy_length_and_strictly_bounded() {
        let bytes = preface(32).unwrap();
        assert_eq!(&bytes, b"KARG\0\x02\0\x20");
        assert!(u32::from_be_bytes(bytes[..4].try_into().unwrap()) > 65536);
        assert!(preface(0).is_none());
        assert!(preface(65).is_none());
    }
    #[test]
    fn typed_receipts_reject_unknown_versions_and_contradictory_success() {
        let mut bytes = [0u8; RECEIPT_BYTES];
        bytes[..4].copy_from_slice(b"KAR2");
        bytes[4] = 1;
        bytes[15] = 7;
        bytes[23] = 9;
        bytes[24..56].fill(0x11);
        bytes[56..].fill(0x22);
        let receipt = Receipt::decode(&bytes).unwrap();
        assert_eq!(receipt.binding.epoch, 7);
        assert_eq!(receipt.binding.sequence, 9);
        assert_eq!(receipt.outcome, Outcome::Admitted);
        bytes[5] = Reason::Replayed as u8;
        assert!(Receipt::decode(&bytes).is_none());
        bytes[4] = 2;
        assert_eq!(Receipt::decode(&bytes).unwrap().reason, Reason::Replayed);
        bytes[7] = 1;
        assert!(Receipt::decode(&bytes).is_none());
        bytes[7] = 0;
        bytes[0] = b'X';
        assert!(Receipt::decode(&bytes).is_none());
    }
}

#[cfg(test)]
mod observation_tests {
    use super::*;
    #[test]
    fn signed_context_encoding_round_trips_without_relabeling_hook_entry() {
        let obs = ObservationEvent {
            event_id: "owned-v2".into(),
            kernel_sequence: 7,
            syscall_type: 4,
            ..Default::default()
        };
        let mut wire = Vec::with_capacity(65536);
        encode_observation(&obs, 9, &mut wire);
        let decoded = LocalObservation::decode(wire.as_slice()).unwrap();
        assert_eq!(decoded.observation.as_ref().unwrap(), &obs);
        assert_eq!(decoded.producer_epoch, 9);
        assert_eq!(decoded.producer_sequence, 7);
        assert_eq!(decoded.clock_domain, 1);
        assert_eq!(decoded.entry_kind, 2);
    }
}
