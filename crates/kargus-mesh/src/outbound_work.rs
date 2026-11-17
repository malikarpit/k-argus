// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
// Copyright (c) 2026 Arpit. All rights reserved.

//! Durable local observer custody, not remote delivery or semantic assessment.
//! The exact signed envelope and explicit frozen recipient obligations precede
//! local ACK. No recipient is inferred from an inbound allowlist. Transmission,
//! selected freshness, per-recipient completion and reclamation are separate.

use crate::admission_work::{
    AdmissionJournal, Disposition, WorkIdentity, WorkState, MAX_CONTEXT_BYTES,
};
use crate::clock_sample::SystemClockSampler;
use crate::codec::MAX_FRAME_SIZE;
use crate::durable_freshness::{DurableFreshnessError, DurableFreshnessOwner};
use crate::equivocation::{mesh_content_digest, MAX_TRACKED_PEERS};
use crate::freshness::FreshnessError;
use crate::observation_v2;
use crate::observation_v2::Cursor;
use crate::outbound_attempt::{self, AckOutcome, AttemptContext, OutboundAttempt};
use crate::types::proto::{MeshEvidenceMessage, MeshHeader};
use ed25519_dalek::{Signature, VerifyingKey};
use kargus_protocol::freshness::OriginClockDomain;
use prost::Message;
use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};
use thiserror::Error;

const MAGIC: &[u8; 8] = b"KGMOUT01";
const DELIVERY_MAGIC: &[u8; 8] = b"KGMOUT02";
const FIXED: usize = 108;
const MAX_ID_BYTES: usize = 512;
const MAX_TIME_NS: u64 = 10_000_000_000_000_000_000;

#[derive(Clone, Debug)]
pub struct OutboundPeer {
    pub identity: String,
    pub address: SocketAddr,
    pub public_key: VerifyingKey,
}

#[derive(Clone, Debug)]
pub struct LocalObserverIdentity {
    pub identity: String,
    pub uid: u32,
    pub public_key: VerifyingKey,
}

#[derive(Debug, Error)]
pub enum OutboundError {
    #[error("local observer identity mismatch")]
    Unauthenticated,
    #[error("invalid or unsupported local evidence envelope")]
    InvalidEnvelope,
    #[error("evidence cannot fit the unchanged full mesh-frame ceiling")]
    FrameCeiling,
    #[error("local evidence signature does not match its enrolled origin")]
    InvalidSignature,
    #[error("same retained evidence under a different envelope is not a new admission")]
    Replayed,
    #[error("outbound ownership capacity exhausted")]
    ResourceLimit,
    #[error("durable outbound ownership unavailable: {0}")]
    Storage(io::Error),
    #[error("outbound operation requires delivery mode")]
    DeliveryUnavailable,
    #[error("downstream ACK does not match one pending authenticated recipient attempt")]
    InvalidAcknowledgement,
    #[error("selected origin evidence is expired")]
    OriginExpired,
    #[error("selected origin freshness is unavailable: {0}")]
    OriginFreshness(String),
}
impl OutboundError {
    pub fn local_ack_status(&self) -> u32 {
        match self {
            Self::Unauthenticated => 5,
            Self::InvalidEnvelope => 4,
            Self::FrameCeiling => 2,
            Self::InvalidSignature => 8,
            Self::Replayed => 7,
            Self::ResourceLimit => 9,
            Self::Storage(_) => 11,
            Self::DeliveryUnavailable => 11,
            Self::InvalidAcknowledgement => 4,
            Self::OriginExpired => 6,
            Self::OriginFreshness(_) => 11,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OutboundFreshness {
    Legacy,
    Live { deadline_boottime_ns: u64 },
    Expired,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OutboundAdmission {
    pub identity: [u8; 32],
    pub already_owned: bool,
    pub state: WorkState,
}

struct State {
    journal: AdmissionJournal,
    frame: Vec<u8>,
    pae: Vec<u8>,
    delivery_rows: Option<HashMap<[u8; 32], DeliveryRow>>,
    recipient_dots: HashMap<String, u64>,
    sender_incarnation: Option<u64>,
    origin_clock: Option<SystemClockSampler>,
    origin_freshness: Option<DurableFreshnessOwner>,
}
struct PreparedAttempt {
    id: [u8; 32],
    context: Vec<u8>,
    frame: Vec<u8>,
    attempt: AttemptContext,
}
struct RecoveryConfig {
    mesh_id: String,
    observer_id: String,
    key_hash: String,
    observer_key: VerifyingKey,
    context: Vec<u8>,
    max_wire_overhead: usize,
    policy_hash: [u8; 32],
    peers: Vec<OutboundPeer>,
    origin_freshness_root: PathBuf,
    max_bytes: usize,
}
#[derive(Clone, Debug)]
enum DeliveryRow {
    Parent {
        state: WorkState,
        content: [u8; 32],
        frame_len: usize,
    },
    Attempt {
        state: WorkState,
        context: AttemptContext,
    },
}
pub struct OutboundWorkOwner {
    state: Mutex<State>,
    mesh_id: String,
    observer_id: String,
    observer_uid: u32,
    observer_key: VerifyingKey,
    key_hash: String,
    context: Vec<u8>,
    max_wire_overhead: usize,
    policy_hash: [u8; 32],
    peers: Vec<OutboundPeer>,
    delivery_mode: bool,
    origin_freshness_root: PathBuf,
    max_bytes: usize,
}

impl OutboundWorkOwner {
    /// Configuration changes need an audited migration. Original pending and
    /// terminal records are preserved and reauthenticated before ingress binds.
    pub fn open(
        root: &Path,
        local_id: &str,
        observer: LocalObserverIdentity,
        peers: Vec<OutboundPeer>,
        boot: [u8; 16],
        max_bytes: usize,
    ) -> io::Result<Self> {
        Self::open_mode(root, local_id, observer, peers, boot, max_bytes, false)
    }

    /// Opens the versioned per-recipient delivery owner over the existing
    /// admission-work WAL. No sender worker or freshness lease is activated.
    pub fn open_for_delivery(
        root: &Path,
        local_id: &str,
        observer: LocalObserverIdentity,
        peers: Vec<OutboundPeer>,
        boot: [u8; 16],
        max_bytes: usize,
    ) -> io::Result<Self> {
        Self::open_mode(root, local_id, observer, peers, boot, max_bytes, true)
    }

    fn open_mode(
        root: &Path,
        local_id: &str,
        observer: LocalObserverIdentity,
        mut peers: Vec<OutboundPeer>,
        boot: [u8; 16],
        max_bytes: usize,
        delivery_mode: bool,
    ) -> io::Result<Self> {
        if !valid_id(local_id)
            || !valid_id(&observer.identity)
            || boot == [0; 16]
            || peers.is_empty()
            || peers.len() > MAX_TRACKED_PEERS
        {
            return Err(invalid(
                "outbound owner requires a bounded explicit origin/recipient set and boot",
            ));
        }
        peers.sort_unstable_by(|a, b| a.identity.cmp(&b.identity));
        let mut policy = blake3::Hasher::new();
        policy.update(b"mesh local outbound policy v1\0");
        policy.update(&(local_id.len() as u64).to_le_bytes());
        policy.update(local_id.as_bytes());
        policy.update(&(observer.identity.len() as u64).to_le_bytes());
        policy.update(observer.identity.as_bytes());
        policy.update(&observer.uid.to_le_bytes());
        policy.update(observer.public_key.as_bytes());
        let mut context = vec![0; FIXED];
        let mut max_wire_overhead = 0;
        for (index, peer) in peers.iter().enumerate() {
            if !valid_id(&peer.identity)
                || peer.identity == local_id
                || peer.address.port() == 0
                || peer.address.ip().is_unspecified()
                || peer.address.ip().is_multicast()
                || (index > 0 && peers[index - 1].identity == peer.identity)
            {
                return Err(invalid("invalid or duplicate outbound recipient/endpoint"));
            }
            policy.update(&(peer.identity.len() as u64).to_le_bytes());
            policy.update(peer.identity.as_bytes());
            let address = peer.address.to_string();
            policy.update(&(address.len() as u64).to_le_bytes());
            policy.update(address.as_bytes());
            policy.update(peer.public_key.as_bytes());
            context.extend_from_slice(&(peer.identity.len() as u16).to_le_bytes());
            context.extend_from_slice(peer.identity.as_bytes());
            let message = MeshEvidenceMessage {
                header: Some(MeshHeader {
                    message_id: "ffffffff-ffff-4fff-bfff-ffffffffffff".into(),
                    sender_spiffe_id: local_id.into(),
                    recipient_spiffe_id: peer.identity.clone(),
                    sequence_dot: u64::MAX,
                    sender_incarnation: u64::MAX,
                    send_timestamp_ns: u64::MAX,
                }),
                evidence: None,
                payload_digest: vec![0; 32],
                trace_id: "0".repeat(64),
            };
            // Raw evidence field tag plus largest length varint at this ceiling.
            max_wire_overhead = max_wire_overhead.max(message.encoded_len() + 1 + 3);
        }
        if context.len() > MAX_CONTEXT_BYTES {
            return Err(invalid("frozen outbound roster exceeds context bound"));
        }
        let policy_hash = *policy.finalize().as_bytes();
        context[..8].copy_from_slice(if delivery_mode { DELIVERY_MAGIC } else { MAGIC });
        context[8..12].copy_from_slice(&observer.uid.to_le_bytes());
        context[16..32].copy_from_slice(&boot);
        context[32..64].copy_from_slice(&policy_hash);
        context[104..106].copy_from_slice(&(peers.len() as u16).to_le_bytes());
        let mut binding = blake3::Hasher::new();
        binding.update(b"mesh local outbound journal v1\0");
        binding.update(local_id.as_bytes());
        let journal = AdmissionJournal::open(root, *binding.finalize().as_bytes(), max_bytes)?;
        let mut owner = Self {
            state: Mutex::new(State {
                journal,
                frame: vec![0; MAX_FRAME_SIZE],
                pae: Vec::with_capacity(MAX_FRAME_SIZE + 128),
                delivery_rows: delivery_mode.then(HashMap::new),
                recipient_dots: HashMap::with_capacity(peers.len()),
                sender_incarnation: None,
                origin_clock: None,
                origin_freshness: None,
            }),
            mesh_id: local_id.into(),
            observer_id: observer.identity,
            observer_uid: observer.uid,
            observer_key: observer.public_key,
            key_hash: format!(
                "blake3:{}",
                blake3::hash(observer.public_key.as_bytes()).to_hex()
            ),
            context,
            max_wire_overhead,
            policy_hash,
            peers,
            delivery_mode,
            origin_freshness_root: root.join("origin-freshness"),
            max_bytes,
        };
        let recovery = RecoveryConfig {
            mesh_id: owner.mesh_id.clone(),
            observer_id: owner.observer_id.clone(),
            key_hash: owner.key_hash.clone(),
            observer_key: owner.observer_key,
            context: owner.context.clone(),
            max_wire_overhead: owner.max_wire_overhead,
            policy_hash: owner.policy_hash,
            peers: owner.peers.clone(),
            origin_freshness_root: owner.origin_freshness_root.clone(),
            max_bytes: owner.max_bytes,
        };
        let state = owner
            .state
            .get_mut()
            .map_err(|_| invalid("outbound owner poisoned"))?;
        let mut inventory = vec![
            WorkIdentity {
                identity: [0; 32],
                state: WorkState::Pending
            };
            state.journal.entry_count()
        ];
        state.journal.inventory_into(&mut inventory)?;
        let mut context = [0; MAX_CONTEXT_BYTES];
        if delivery_mode {
            Self::recover_delivery(&recovery, state, &inventory, &mut context)?;
        } else {
            for entry in inventory {
                let read =
                    state
                        .journal
                        .read_into(entry.identity, &mut context, &mut state.frame)?;
                let evidence = verify_envelope(
                    &owner.observer_id,
                    &owner.key_hash,
                    &owner.observer_key,
                    &state.frame[..read.frame_len],
                    owner.max_wire_overhead,
                    &mut state.pae,
                )
                .map_err(|_| {
                    invalid("retained outbound evidence authentication failed; input preserved")
                })?;
                let content = mesh_content_digest(evidence.mime, evidence.payload);
                verify_context(&owner.context, &context[..read.context_len], content)?;
                if identity(&owner.observer_id, content) != entry.identity {
                    return Err(invalid("outbound evidence identity mismatch"));
                }
            }
        }
        Ok(owner)
    }

    fn prepare_new_delivery(
        &self,
        state: &mut State,
        work_id: [u8; 32],
        content: [u8; 32],
        raw: &[u8],
        payload: &[u8],
        arrival_boottime_ns: u64,
    ) -> Result<(), OutboundError> {
        self.finish_incomplete(state)?;
        let mut parent_context = vec![0; self.context.len()];
        parent_context.copy_from_slice(&self.context);
        parent_context[64..72].copy_from_slice(&arrival_boottime_ns.to_le_bytes());
        parent_context[72..104].copy_from_slice(&content);
        let prepared = self.prepare_attempts(state, work_id, content, raw, payload)?;
        let parent_cost = record_cost(parent_context.len(), raw.len())?;
        let attempt_cost = prepared.iter().try_fold(0usize, |sum, item| {
            sum.checked_add(record_cost(item.context.len(), item.frame.len())?)
                .ok_or(OutboundError::ResourceLimit)
        })?;
        self.check_capacity(
            state,
            parent_cost
                .checked_add(attempt_cost)
                .ok_or(OutboundError::ResourceLimit)?,
            1 + prepared.len(),
        )?;
        state
            .journal
            .append(work_id, &parent_context, raw)
            .map_err(storage)?;
        state.delivery_rows.as_mut().unwrap().insert(
            work_id,
            DeliveryRow::Parent {
                state: WorkState::Pending,
                content,
                frame_len: raw.len(),
            },
        );
        self.append_attempts(state, prepared)?;
        Ok(())
    }

    fn prepare_attempts(
        &self,
        state: &State,
        work_id: [u8; 32],
        content: [u8; 32],
        raw: &[u8],
        payload: &[u8],
    ) -> Result<Vec<PreparedAttempt>, OutboundError> {
        let rows = state
            .delivery_rows
            .as_ref()
            .ok_or(OutboundError::DeliveryUnavailable)?;
        let incarnation = match state.sender_incarnation {
            Some(value) => value,
            None => outbound_attempt::incarnation().map_err(storage)?,
        };
        let mut prepared = Vec::new();
        prepared
            .try_reserve_exact(self.peers.len())
            .map_err(|_| OutboundError::ResourceLimit)?;
        let payload_digest = *blake3::hash(payload).as_bytes();
        for (index, peer) in self.peers.iter().enumerate() {
            let id = outbound_attempt::attempt_id(work_id, &peer.identity);
            if rows.contains_key(&id) {
                continue;
            }
            let dot = state
                .recipient_dots
                .get(&peer.identity)
                .copied()
                .unwrap_or(0)
                .checked_add(1)
                .ok_or(OutboundError::ResourceLimit)?;
            let message_id = outbound_attempt::message_id().map_err(storage)?;
            if rows.values().any(|row| match row {
                DeliveryRow::Attempt { context, .. } => context.message_id == message_id,
                DeliveryRow::Parent { .. } => false,
            }) || prepared
                .iter()
                .any(|item: &PreparedAttempt| item.attempt.message_id == message_id)
            {
                return Err(OutboundError::Storage(invalid(
                    "duplicate outbound message identifier",
                )));
            }
            let send_timestamp_ns = kargus_common::try_monotonic_now_ns()
                .map_err(|error| OutboundError::Storage(io::Error::other(error.to_string())))?;
            if send_timestamp_ns == 0 || send_timestamp_ns >= MAX_TIME_NS {
                return Err(OutboundError::InvalidEnvelope);
            }
            let header = MeshHeader {
                message_id: message_id.clone(),
                sender_spiffe_id: self.mesh_id.clone(),
                recipient_spiffe_id: peer.identity.clone(),
                sequence_dot: dot,
                sender_incarnation: incarnation,
                send_timestamp_ns,
            };
            let trace = trace_id(dot);
            let frame = outbound_attempt::build_frame(&header, raw, &payload_digest, &trace)
                .map_err(storage)?;
            if frame.len() > MAX_FRAME_SIZE {
                return Err(OutboundError::FrameCeiling);
            }
            let value = AttemptContext {
                work_id,
                recipient_index: index as u16,
                recipient_identity: peer.identity.clone(),
                policy_hash: self.policy_hash,
                evidence_digest: content,
                sequence_dot: dot,
                sender_incarnation: incarnation,
                message_id,
                send_timestamp_ns,
            };
            let mut context = vec![0; outbound_attempt::FIXED + peer.identity.len()];
            let context_len =
                outbound_attempt::encode_context(&value, &mut context).map_err(storage)?;
            context.truncate(context_len);
            prepared.push(PreparedAttempt {
                id,
                context,
                frame,
                attempt: value,
            });
        }
        Ok(prepared)
    }

    fn append_attempts(
        &self,
        state: &mut State,
        prepared: Vec<PreparedAttempt>,
    ) -> Result<(), OutboundError> {
        for item in prepared {
            state
                .journal
                .append(item.id, &item.context, &item.frame)
                .map_err(storage)?;
            state.recipient_dots.insert(
                item.attempt.recipient_identity.clone(),
                item.attempt.sequence_dot,
            );
            state.sender_incarnation = Some(item.attempt.sender_incarnation);
            state.delivery_rows.as_mut().unwrap().insert(
                item.id,
                DeliveryRow::Attempt {
                    state: WorkState::Pending,
                    context: item.attempt,
                },
            );
        }
        Ok(())
    }

    fn check_capacity(
        &self,
        state: &mut State,
        required_bytes: usize,
        required_slots: usize,
    ) -> Result<(), OutboundError> {
        let (bytes, slots) = state.journal.remaining_capacity().map_err(storage)?;
        if required_bytes > bytes || required_slots > slots {
            return Err(OutboundError::ResourceLimit);
        }
        Ok(())
    }

    fn finish_incomplete(&self, state: &mut State) -> Result<(), OutboundError> {
        let work_ids: Vec<[u8; 32]> = state
            .delivery_rows
            .as_ref()
            .ok_or(OutboundError::DeliveryUnavailable)?
            .iter()
            .filter_map(|(id, row)| match row {
                DeliveryRow::Parent {
                    state: WorkState::Pending,
                    ..
                } if self.missing_child_count(state, *id) > 0 => Some(*id),
                _ => None,
            })
            .collect();
        for work_id in work_ids {
            self.finish_children_from_journal(state, work_id)?;
        }
        Ok(())
    }

    fn missing_child_count(&self, state: &State, work_id: [u8; 32]) -> usize {
        self.peers
            .iter()
            .filter(|peer| {
                !state.delivery_rows.as_ref().is_some_and(|rows| {
                    rows.contains_key(&outbound_attempt::attempt_id(work_id, &peer.identity))
                })
            })
            .count()
    }

    fn finish_children_from_journal(
        &self,
        state: &mut State,
        work_id: [u8; 32],
    ) -> Result<(), OutboundError> {
        let mut context = [0; MAX_CONTEXT_BYTES];
        let read = state
            .journal
            .read_into(work_id, &mut context, &mut state.frame)
            .map_err(storage)?;
        let content = match state
            .delivery_rows
            .as_ref()
            .and_then(|rows| rows.get(&work_id))
        {
            Some(DeliveryRow::Parent { content, .. }) => *content,
            _ => return Err(OutboundError::Storage(invalid("outbound parent missing"))),
        };
        let raw = state.frame[..read.frame_len].to_vec();
        let (mime, payload) = {
            let evidence = verify_envelope(
                &self.observer_id,
                &self.key_hash,
                &self.observer_key,
                &raw,
                self.max_wire_overhead,
                &mut state.pae,
            )?;
            (evidence.mime.to_owned(), evidence.payload.to_vec())
        };
        self.finish_children(state, work_id, &raw, &mime, &payload)?;
        if mesh_content_digest(&mime, &payload) != content {
            return Err(OutboundError::Storage(invalid(
                "outbound parent content changed",
            )));
        }
        Ok(())
    }

    fn finish_children(
        &self,
        state: &mut State,
        work_id: [u8; 32],
        raw: &[u8],
        mime: &str,
        payload: &[u8],
    ) -> Result<(), OutboundError> {
        let prepared = self.prepare_attempts(
            state,
            work_id,
            mesh_content_digest(mime, payload),
            raw,
            payload,
        )?;
        let required = prepared.iter().try_fold(0usize, |sum, item| {
            sum.checked_add(record_cost(item.context.len(), item.frame.len())?)
                .ok_or(OutboundError::ResourceLimit)
        })?;
        let (reserved_bytes, reserved_slots) = self.missing_reservation(state, Some(work_id))?;
        self.check_capacity(
            state,
            required
                .checked_add(reserved_bytes)
                .ok_or(OutboundError::ResourceLimit)?,
            prepared
                .len()
                .checked_add(reserved_slots)
                .ok_or(OutboundError::ResourceLimit)?,
        )?;
        self.append_attempts(state, prepared)
    }

    fn missing_reservation(
        &self,
        state: &State,
        exclude: Option<[u8; 32]>,
    ) -> Result<(usize, usize), OutboundError> {
        let mut bytes = 0usize;
        let mut slots = 0usize;
        let rows = state
            .delivery_rows
            .as_ref()
            .ok_or(OutboundError::DeliveryUnavailable)?;
        for (work_id, row) in rows {
            if Some(*work_id) == exclude {
                continue;
            }
            let DeliveryRow::Parent {
                state: WorkState::Pending,
                frame_len,
                ..
            } = row
            else {
                continue;
            };
            for peer in &self.peers {
                if !rows.contains_key(&outbound_attempt::attempt_id(*work_id, &peer.identity)) {
                    let worst_frame = frame_len
                        .checked_add(self.max_wire_overhead)
                        .ok_or(OutboundError::ResourceLimit)?
                        .min(MAX_FRAME_SIZE);
                    let context_len = outbound_attempt::FIXED
                        .checked_add(peer.identity.len())
                        .ok_or(OutboundError::ResourceLimit)?;
                    bytes = bytes
                        .checked_add(record_cost(context_len, worst_frame)?)
                        .ok_or(OutboundError::ResourceLimit)?;
                    slots = slots.checked_add(1).ok_or(OutboundError::ResourceLimit)?;
                }
            }
        }
        Ok((bytes, slots))
    }

    fn parent_state(&self, state: &State, work_id: [u8; 32]) -> Result<WorkState, OutboundError> {
        match state
            .delivery_rows
            .as_ref()
            .and_then(|rows| rows.get(&work_id))
        {
            Some(DeliveryRow::Parent { state, .. }) => Ok(*state),
            _ => Err(OutboundError::Storage(invalid("outbound parent missing"))),
        }
    }

    /// Lists only durable, immutable attempts. Returning bytes does not send
    /// them, refresh time, or prove the caller's TLS peer identity.
    pub fn pending_attempts(
        &self,
        work_id: [u8; 32],
    ) -> Result<Vec<OutboundAttempt>, OutboundError> {
        if !self.delivery_mode {
            return Err(OutboundError::DeliveryUnavailable);
        }
        let mut state = self.lock()?;
        self.finish_children_from_journal(&mut state, work_id)?;
        self.retire_parent_if_ready(&mut state, work_id)?;
        let rows = state.delivery_rows.as_ref().unwrap();
        let mut ids: Vec<_> = rows
            .iter()
            .filter_map(|(id, row)| match row {
                DeliveryRow::Attempt {
                    state: WorkState::Pending,
                    context,
                } if context.work_id == work_id => Some((*id, context.recipient_index)),
                _ => None,
            })
            .collect();
        ids.sort_unstable_by_key(|(_, index)| *index);
        let mut output = Vec::with_capacity(ids.len());
        let mut context = [0; MAX_CONTEXT_BYTES];
        for (id, _) in ids {
            let (context_len, frame_bytes) = {
                let State { journal, frame, .. } = &mut *state;
                let read = journal
                    .read_into(id, &mut context, frame)
                    .map_err(storage)?;
                (read.context_len, frame[..read.frame_len].to_vec())
            };
            let decoded =
                outbound_attempt::decode_context(&context[..context_len]).map_err(storage)?;
            output.push(OutboundAttempt {
                work_id: decoded.work_id,
                recipient_identity: decoded.recipient_identity,
                message_id: decoded.message_id,
                sequence_dot: decoded.sequence_dot,
                sender_incarnation: decoded.sender_incarnation,
                evidence_digest: decoded.evidence_digest,
                send_timestamp_ns: decoded.send_timestamp_ns,
                frame_bytes,
            });
        }
        Ok(output)
    }

    /// Returns the enrolled outbound peers.
    pub fn peers(&self) -> &[OutboundPeer] {
        &self.peers
    }

    /// Queries the lowest unresolved sequence dot across all retained parents for each peer.
    /// Used on startup to log outstanding replication debt and audit recovery state.
    pub fn lowest_unresolved_dots_per_peer(&self) -> Result<HashMap<String, u64>, OutboundError> {
        if !self.delivery_mode {
            return Err(OutboundError::DeliveryUnavailable);
        }
        let mut state = self.lock()?;
        self.finish_incomplete(&mut state)?;
        let rows = state.delivery_rows.as_ref().unwrap();

        let mut min_dots = HashMap::new();
        for row in rows.values() {
            if let DeliveryRow::Attempt {
                state: WorkState::Pending,
                context,
            } = row
            {
                min_dots
                    .entry(context.recipient_identity.clone())
                    .and_modify(|dot: &mut u64| *dot = (*dot).min(context.sequence_dot))
                    .or_insert(context.sequence_dot);
            }
        }
        Ok(min_dots)
    }

    /// Allocates the next sequence dot for a recipient peer.
    /// Synchronizes dot sequences between direct outbound delivery and mesh relaying.
    pub fn allocate_sequence_dot(&self, recipient_id: &str) -> io::Result<u64> {
        let mut state = self
            .lock()
            .map_err(|e| io::Error::other(format!("{e:?}")))?;
        let dot = state
            .recipient_dots
            .get(recipient_id)
            .copied()
            .unwrap_or(0)
            .checked_add(1)
            .ok_or_else(|| io::Error::other("sequence dot overflow"))?;
        state.recipient_dots.insert(recipient_id.to_string(), dot);
        Ok(dot)
    }

    /// Returns the highest known sequence dot allocated for a recipient peer.
    pub fn current_recipient_dot(&self, recipient_id: &str) -> u64 {
        if let Ok(state) = self.lock() {
            state.recipient_dots.get(recipient_id).copied().unwrap_or(0)
        } else {
            0
        }
    }

    /// Returns the single next unresolved attempt for the specified peer, ordered by
    /// sequence dot ascending. Releases the mutex lock immediately after reading the frame.
    pub fn next_pending_attempt_for_peer(
        &self,
        peer_identity: &str,
    ) -> Result<Option<OutboundAttempt>, OutboundError> {
        if !self.delivery_mode {
            return Err(OutboundError::DeliveryUnavailable);
        }
        let mut state = self.lock()?;
        self.finish_incomplete(&mut state)?;
        let rows = state.delivery_rows.as_ref().unwrap();

        let mut candidate: Option<([u8; 32], u64)> = None;
        for (id, row) in rows.iter() {
            if let DeliveryRow::Attempt {
                state: WorkState::Pending,
                context,
            } = row
            {
                if context.recipient_identity == peer_identity {
                    match candidate {
                        None => candidate = Some((*id, context.sequence_dot)),
                        Some((_, min_dot)) if context.sequence_dot < min_dot => {
                            candidate = Some((*id, context.sequence_dot));
                        }
                        _ => {}
                    }
                }
            }
        }

        let Some((attempt_id, _)) = candidate else {
            return Ok(None);
        };

        let mut context = [0; MAX_CONTEXT_BYTES];
        let (context_len, frame_bytes) = {
            let State { journal, frame, .. } = &mut *state;
            let read = journal
                .read_into(attempt_id, &mut context, frame)
                .map_err(storage)?;
            (read.context_len, frame[..read.frame_len].to_vec())
        };
        let decoded = outbound_attempt::decode_context(&context[..context_len]).map_err(storage)?;
        Ok(Some(OutboundAttempt {
            work_id: decoded.work_id,
            recipient_identity: decoded.recipient_identity,
            message_id: decoded.message_id,
            sequence_dot: decoded.sequence_dot,
            sender_incarnation: decoded.sender_incarnation,
            evidence_digest: decoded.evidence_digest,
            send_timestamp_ns: decoded.send_timestamp_ns,
            frame_bytes,
        }))
    }

    /// Records a positive ACK after the caller authenticates the TLS peer.
    /// The string is only a claimed peer identity here; it is not OS/TLS proof.
    pub fn record_authenticated_ack(
        &self,
        authenticated_peer_identity: &str,
        message_id: &str,
        sequence_dot: u64,
        status: i32,
    ) -> Result<AckOutcome, OutboundError> {
        if !self.delivery_mode || status != crate::types::proto::MeshStatus::Accepted as i32 {
            return Err(OutboundError::InvalidAcknowledgement);
        }
        let mut state = self.lock()?;
        let candidate = state
            .delivery_rows
            .as_ref()
            .unwrap()
            .iter()
            .find_map(|(id, row)| match row {
                DeliveryRow::Attempt { state, context }
                    if context.recipient_identity == authenticated_peer_identity
                        && context.message_id == message_id
                        && context.sequence_dot == sequence_dot =>
                {
                    Some((*id, *state, context.work_id))
                }
                _ => None,
            })
            .ok_or(OutboundError::InvalidAcknowledgement)?;
        let (attempt_id, current, work_id) = candidate;
        if current == WorkState::Terminal(crate::admission_work::Disposition::DownstreamOwned) {
            state
                .journal
                .retire(
                    attempt_id,
                    crate::admission_work::Disposition::DownstreamOwned,
                )
                .map_err(storage)?;
            self.retire_parent_if_ready(&mut state, work_id)?;
            return Ok(AckOutcome::AlreadyRecorded);
        }
        if current != WorkState::Pending {
            return Err(OutboundError::InvalidAcknowledgement);
        }
        state
            .journal
            .retire(
                attempt_id,
                crate::admission_work::Disposition::DownstreamOwned,
            )
            .map_err(storage)?;
        if let Some(DeliveryRow::Attempt { state, .. }) = state
            .delivery_rows
            .as_mut()
            .and_then(|rows| rows.get_mut(&attempt_id))
        {
            *state = WorkState::Terminal(crate::admission_work::Disposition::DownstreamOwned);
        }
        self.retire_parent_if_ready(&mut state, work_id)?;
        Ok(AckOutcome::Recorded)
    }

    /// Retires an attempt whose validity deadline expired while waiting in the outbox.
    /// The attempt is retired with `Disposition::Expired` and never delivered live.
    pub fn record_attempt_expired(
        &self,
        peer_identity: &str,
        message_id: &str,
        sequence_dot: u64,
    ) -> Result<AckOutcome, OutboundError> {
        if !self.delivery_mode {
            return Err(OutboundError::DeliveryUnavailable);
        }
        let mut state = self.lock()?;
        self.finish_incomplete(&mut state)?;
        let rows = state.delivery_rows.as_ref().unwrap();
        let candidate = rows
            .iter()
            .find_map(|(id, row)| match row {
                DeliveryRow::Attempt { state, context, .. }
                    if context.recipient_identity == peer_identity
                        && context.message_id == message_id
                        && context.sequence_dot == sequence_dot =>
                {
                    Some((*id, *state, context.work_id))
                }
                _ => None,
            })
            .ok_or(OutboundError::InvalidAcknowledgement)?;
        let (attempt_id, current, work_id) = candidate;
        if current == WorkState::Terminal(crate::admission_work::Disposition::Expired) {
            state
                .journal
                .retire(attempt_id, crate::admission_work::Disposition::Expired)
                .map_err(storage)?;
            self.retire_parent_if_ready(&mut state, work_id)?;
            return Ok(AckOutcome::AlreadyRecorded);
        }
        if current != WorkState::Pending {
            return Err(OutboundError::InvalidAcknowledgement);
        }
        state
            .journal
            .retire(attempt_id, crate::admission_work::Disposition::Expired)
            .map_err(storage)?;
        if let Some(DeliveryRow::Attempt { state, .. }) = state
            .delivery_rows
            .as_mut()
            .and_then(|rows| rows.get_mut(&attempt_id))
        {
            *state = WorkState::Terminal(crate::admission_work::Disposition::Expired);
        }
        self.retire_parent_if_ready(&mut state, work_id)?;
        Ok(AckOutcome::Recorded)
    }

    fn retire_parent_if_ready(
        &self,
        state: &mut State,
        work_id: [u8; 32],
    ) -> Result<(), OutboundError> {
        let rows = state
            .delivery_rows
            .as_ref()
            .ok_or(OutboundError::DeliveryUnavailable)?;
        let children: Vec<([u8; 32], WorkState)> = rows
            .iter()
            .filter_map(|(id, row)| match row {
                DeliveryRow::Attempt { state, context } if context.work_id == work_id => {
                    Some((*id, *state))
                }
                _ => None,
            })
            .collect();
        if children.len() == self.peers.len()
            && matches!(
                rows.get(&work_id),
                Some(DeliveryRow::Parent {
                    state: WorkState::Pending,
                    ..
                })
            )
        {
            let Some(parent_disp) =
                Self::completed_parent_disposition(children.iter().map(|(_, state)| *state))
                    .map_err(storage)?
            else {
                return Ok(());
            };
            for (child_id, child_state) in &children {
                if let WorkState::Terminal(disp) = child_state {
                    state.journal.retire(*child_id, *disp).map_err(storage)?;
                }
            }
            state
                .journal
                .retire(work_id, parent_disp)
                .map_err(storage)?;
            if let Some(DeliveryRow::Parent { state, .. }) = state
                .delivery_rows
                .as_mut()
                .and_then(|rows| rows.get_mut(&work_id))
            {
                *state = WorkState::Terminal(parent_disp);
            }
        }
        Ok(())
    }

    // Keep live retirement and cold recovery on the same existing journal rules.
    // A mixed result is a completed obligation set, not delivery to every peer;
    // individual child receipts retain the exact delivered/expired outcomes.
    fn completed_parent_disposition(
        children: impl Iterator<Item = WorkState>,
    ) -> io::Result<Option<Disposition>> {
        let mut any = false;
        let mut pending = false;
        let mut all_expired = true;
        for child in children {
            any = true;
            match child {
                WorkState::Pending => pending = true,
                WorkState::Terminal(Disposition::Expired) => {}
                WorkState::Terminal(Disposition::DownstreamOwned) => all_expired = false,
                WorkState::Terminal(Disposition::Revoked) => {
                    return Err(invalid(
                        "unhandled outbound revocation disposition; input retained",
                    ));
                }
            }
        }
        Ok(if pending || !any {
            None
        } else if all_expired {
            Some(Disposition::Expired)
        } else {
            Some(Disposition::DownstreamOwned)
        })
    }

    fn recover_delivery(
        config: &RecoveryConfig,
        state: &mut State,
        inventory: &[WorkIdentity],
        context: &mut [u8; MAX_CONTEXT_BYTES],
    ) -> io::Result<()> {
        let rows = state
            .delivery_rows
            .as_mut()
            .ok_or_else(|| invalid("delivery index missing"))?;
        let mut event_frame = vec![0; MAX_FRAME_SIZE];
        let mut parent_frame = vec![0; MAX_FRAME_SIZE];
        for entry in inventory {
            let read = state
                .journal
                .read_into(entry.identity, context, &mut state.frame)?;
            if read.context_len < 8 {
                return Err(invalid("outbound context too short; input retained"));
            }
            let magic: [u8; 8] = context[..8].try_into().unwrap();
            if magic == *outbound_attempt::MAGIC {
                continue;
            }
            if magic != *MAGIC && magic != *DELIVERY_MAGIC {
                return Err(invalid("unknown outbound journal context; input retained"));
            }
            let (content, selected_origin_timing) = {
                let evidence = verify_envelope(
                    &config.observer_id,
                    &config.key_hash,
                    &config.observer_key,
                    &state.frame[..read.frame_len],
                    config.max_wire_overhead,
                    &mut state.pae,
                )
                .map_err(|_| {
                    invalid("retained outbound evidence authentication failed; input preserved")
                })?;
                let selected = if evidence.mime == observation_v2::PAYLOAD_TYPE {
                    observation_v2::decode(observation_v2::PAYLOAD_TYPE, evidence.payload)
                        .and_then(|envelope| envelope.validate_observation().map(|_| ()))
                        .map_err(|_| {
                            invalid("retained origin timing envelope invalid; input preserved")
                        })?;
                    true
                } else {
                    false
                };
                (
                    mesh_content_digest(evidence.mime, evidence.payload),
                    selected,
                )
            };
            verify_context(&config.context, &context[..read.context_len], content)?;
            if identity(&config.observer_id, content) != entry.identity {
                return Err(invalid(
                    "outbound evidence identity mismatch; input preserved",
                ));
            }
            if selected_origin_timing {
                if state.origin_freshness.is_none() {
                    state.origin_freshness = Some(DurableFreshnessOwner::open(
                        &config.origin_freshness_root,
                        config.policy_hash,
                        config.max_bytes,
                    )?);
                }
                if !state
                    .origin_freshness
                    .as_mut()
                    .expect("origin freshness owner initialized")
                    .verify_retained_binding(&state.frame[..read.frame_len])?
                {
                    return Err(invalid(
                        "retained selected origin timing has no durable first lease; input retained",
                    ));
                }
            }
            rows.insert(
                entry.identity,
                DeliveryRow::Parent {
                    state: entry.state,
                    content,
                    frame_len: read.frame_len,
                },
            );
        }
        for entry in inventory {
            let read = state
                .journal
                .read_into(entry.identity, context, &mut event_frame)?;
            if read.context_len < 8 {
                return Err(invalid("outbound context too short; input retained"));
            }
            if context[..8] == *MAGIC || context[..8] == *DELIVERY_MAGIC {
                continue;
            }
            if context[..8] != *outbound_attempt::MAGIC {
                return Err(invalid("unknown outbound journal context; input retained"));
            }
            let attempt = outbound_attempt::decode_context(&context[..read.context_len])?;
            if entry.identity
                != outbound_attempt::attempt_id(attempt.work_id, &attempt.recipient_identity)
                || attempt.policy_hash != config.policy_hash
            {
                return Err(invalid(
                    "outbound attempt identity or policy mismatch; input retained",
                ));
            }
            let parent = rows.get(&attempt.work_id).ok_or_else(|| {
                invalid("outbound attempt has no retained parent; input retained")
            })?;
            let (parent_content, parent_frame_len) = match parent {
                DeliveryRow::Parent {
                    content, frame_len, ..
                } => (*content, *frame_len),
                DeliveryRow::Attempt { .. } => {
                    return Err(invalid(
                        "outbound attempt parent is an attempt; input retained",
                    ));
                }
            };
            let peer = config
                .peers
                .get(attempt.recipient_index as usize)
                .ok_or_else(|| invalid("outbound attempt recipient index invalid"))?;
            if peer.identity != attempt.recipient_identity
                || attempt.evidence_digest != parent_content
            {
                return Err(invalid(
                    "outbound attempt parent/recipient mismatch; input retained",
                ));
            }
            let parent_read =
                state
                    .journal
                    .read_into(attempt.work_id, context, &mut parent_frame)?;
            if parent_read.frame_len != parent_frame_len {
                return Err(invalid("outbound parent frame changed; input retained"));
            }
            let parent_evidence = verify_envelope(
                &config.observer_id,
                &config.key_hash,
                &config.observer_key,
                &parent_frame[..parent_read.frame_len],
                config.max_wire_overhead,
                &mut state.pae,
            )
            .map_err(|_| invalid("parent DSSE invalid; input retained"))?;
            if mesh_content_digest(parent_evidence.mime, parent_evidence.payload) != parent_content
            {
                return Err(invalid("outbound parent content changed; input retained"));
            }
            let mut payload_digest = [0; 32];
            payload_digest.copy_from_slice(blake3::hash(parent_evidence.payload).as_bytes());
            let header = MeshHeader {
                message_id: attempt.message_id.clone(),
                sender_spiffe_id: config.mesh_id.clone(),
                recipient_spiffe_id: peer.identity.clone(),
                sequence_dot: attempt.sequence_dot,
                sender_incarnation: attempt.sender_incarnation,
                send_timestamp_ns: attempt.send_timestamp_ns,
            };
            let trace_id = trace_id(attempt.sequence_dot);
            outbound_attempt::validate_frame(
                &event_frame[..read.frame_len],
                &header,
                &parent_frame[..parent_read.frame_len],
                &payload_digest,
                &trace_id,
            )?;
            for row in rows.values() {
                if let DeliveryRow::Attempt {
                    context: existing, ..
                } = row
                {
                    if (existing.recipient_identity == attempt.recipient_identity
                        && existing.sequence_dot == attempt.sequence_dot)
                        || existing.message_id == attempt.message_id
                        || existing.sender_incarnation != attempt.sender_incarnation
                    {
                        return Err(invalid(
                            "duplicate or conflicting outbound attempt tuple; input retained",
                        ));
                    }
                }
            }
            state
                .recipient_dots
                .entry(attempt.recipient_identity.clone())
                .and_modify(|dot| *dot = (*dot).max(attempt.sequence_dot))
                .or_insert(attempt.sequence_dot);
            match state.sender_incarnation {
                Some(value) if value != attempt.sender_incarnation => {
                    return Err(invalid(
                        "outbound sender incarnation changed; input retained",
                    ))
                }
                None => state.sender_incarnation = Some(attempt.sender_incarnation),
                _ => {}
            }
            rows.insert(
                entry.identity,
                DeliveryRow::Attempt {
                    state: entry.state,
                    context: attempt,
                },
            );
        }
        let mut completed_parents = Vec::new();
        for (work_id, row) in rows.iter() {
            let DeliveryRow::Parent {
                state: parent_state,
                ..
            } = row
            else {
                continue;
            };
            let children: Vec<_> = rows
                .values()
                .filter_map(|row| match row {
                    DeliveryRow::Attempt { state, context } if context.work_id == *work_id => {
                        Some(*state)
                    }
                    _ => None,
                })
                .collect();
            let completion = Self::completed_parent_disposition(children.iter().copied())?;
            let completion = if children.len() == config.peers.len() {
                completion
            } else {
                None
            };
            if let WorkState::Terminal(disposition) = parent_state {
                if completion != Some(*disposition) {
                    return Err(invalid(
                        "outbound parent terminal contradicts recipient receipts; input retained",
                    ));
                }
            }
            if *parent_state == WorkState::Pending {
                if let Some(disposition) = completion {
                    completed_parents.push((*work_id, disposition));
                }
            }
        }
        for (work_id, disposition) in completed_parents {
            for (child_id, row) in rows.iter() {
                if let DeliveryRow::Attempt {
                    state: WorkState::Terminal(child_disposition),
                    context,
                } = row
                {
                    if context.work_id == work_id {
                        state.journal.retire(*child_id, *child_disposition)?;
                    }
                }
            }
            state.journal.retire(work_id, disposition)?;
            if let Some(DeliveryRow::Parent { state, .. }) = rows.get_mut(&work_id) {
                *state = WorkState::Terminal(disposition);
            }
        }
        Ok(())
    }

    /// Socket credentials must be independently authenticated by ingress. This
    /// API records custody only; caller-provided metadata creates no OS identity,
    /// present freshness, semantic admission or actuation authority by itself.
    pub fn admit(
        &self,
        uid: u32,
        raw: &[u8],
        arrival_boottime_ns: u64,
    ) -> Result<OutboundAdmission, OutboundError> {
        if uid != self.observer_uid {
            return Err(OutboundError::Unauthenticated);
        }
        if arrival_boottime_ns == 0 || arrival_boottime_ns >= MAX_TIME_NS {
            return Err(OutboundError::InvalidEnvelope);
        }
        let mut state = self.lock()?;
        let evidence = verify_envelope(
            &self.observer_id,
            &self.key_hash,
            &self.observer_key,
            raw,
            self.max_wire_overhead,
            &mut state.pae,
        )?;
        let content = mesh_content_digest(evidence.mime, evidence.payload);
        let id = identity(&self.observer_id, content);
        let mut context = [0; MAX_CONTEXT_BYTES];
        let existing = {
            let State { journal, frame, .. } = &mut *state;
            journal
                .read_optional_into(id, &mut context, frame)
                .map_err(storage)?
        };
        if let Some(read) = existing {
            verify_context(&self.context, &context[..read.context_len], content)
                .map_err(storage)?;
            if &state.frame[..read.frame_len] != raw {
                return Err(OutboundError::Replayed);
            }
            if self.delivery_mode {
                self.finish_children(&mut state, id, raw, evidence.mime, evidence.payload)?;
                self.retire_parent_if_ready(&mut state, id)?;
                return Ok(OutboundAdmission {
                    identity: id,
                    already_owned: true,
                    state: self.parent_state(&state, id)?,
                });
            }
            return Ok(OutboundAdmission {
                identity: id,
                already_owned: true,
                state: read.state,
            });
        }
        if self.delivery_mode {
            if self.check_origin_timing(&mut state, raw, &evidence)? == OutboundFreshness::Expired {
                return Err(OutboundError::OriginExpired);
            }
            self.prepare_new_delivery(
                &mut state,
                id,
                content,
                raw,
                evidence.payload,
                arrival_boottime_ns,
            )?;
            return Ok(OutboundAdmission {
                identity: id,
                already_owned: false,
                state: WorkState::Pending,
            });
        }
        context[..self.context.len()].copy_from_slice(&self.context);
        context[64..72].copy_from_slice(&arrival_boottime_ns.to_le_bytes());
        context[72..104].copy_from_slice(&content);
        state
            .journal
            .append(id, &context[..self.context.len()], raw)
            .map_err(storage)?;
        Ok(OutboundAdmission {
            identity: id,
            already_owned: false,
            state: WorkState::Pending,
        })
    }

    /// Reauthenticate one retained parent and exact pending recipient attempt,
    /// then persist/recheck its selected origin lease before the caller sends.
    /// Legacy MIME keeps its historical deadline path without clock sampling.
    pub fn check_attempt_freshness(
        &self,
        attempt: &OutboundAttempt,
    ) -> Result<OutboundFreshness, OutboundError> {
        if !self.delivery_mode {
            return Err(OutboundError::DeliveryUnavailable);
        }
        let mut state = self.lock()?;
        let attempt_id = outbound_attempt::attempt_id(attempt.work_id, &attempt.recipient_identity);
        let expected_context = match state
            .delivery_rows
            .as_ref()
            .and_then(|rows| rows.get(&attempt_id))
        {
            Some(DeliveryRow::Attempt {
                state: WorkState::Pending,
                context,
            }) => context.clone(),
            _ => return Err(OutboundError::InvalidEnvelope),
        };
        let mut attempt_context_bytes = [0; MAX_CONTEXT_BYTES];
        let (attempt_context_len, attempt_frame) = {
            let State { journal, frame, .. } = &mut *state;
            let read = journal
                .read_into(attempt_id, &mut attempt_context_bytes, frame)
                .map_err(storage)?;
            (read.context_len, frame[..read.frame_len].to_vec())
        };
        let persisted_context =
            outbound_attempt::decode_context(&attempt_context_bytes[..attempt_context_len])
                .map_err(storage)?;
        if persisted_context != expected_context {
            return Err(OutboundError::InvalidEnvelope);
        }
        let persisted_attempt = OutboundAttempt {
            work_id: persisted_context.work_id,
            recipient_identity: persisted_context.recipient_identity.clone(),
            message_id: persisted_context.message_id.clone(),
            sequence_dot: persisted_context.sequence_dot,
            sender_incarnation: persisted_context.sender_incarnation,
            evidence_digest: persisted_context.evidence_digest,
            send_timestamp_ns: persisted_context.send_timestamp_ns,
            frame_bytes: attempt_frame.clone(),
        };
        if &persisted_attempt != attempt
            || persisted_context.policy_hash != self.policy_hash
            || self
                .peers
                .get(usize::from(persisted_context.recipient_index))
                .is_none_or(|peer| peer.identity != persisted_context.recipient_identity)
        {
            return Err(OutboundError::InvalidEnvelope);
        }

        let (parent_content, parent_frame_len, parent_state) = match state
            .delivery_rows
            .as_ref()
            .and_then(|rows| rows.get(&attempt.work_id))
        {
            Some(DeliveryRow::Parent {
                state,
                content,
                frame_len,
            }) => (*content, *frame_len, *state),
            _ => return Err(OutboundError::InvalidEnvelope),
        };
        if parent_state != WorkState::Pending
            || persisted_context.work_id != attempt.work_id
            || persisted_context.evidence_digest != parent_content
        {
            return Err(OutboundError::InvalidEnvelope);
        }
        let mut parent_context = [0; MAX_CONTEXT_BYTES];
        let parent_raw = {
            let State { journal, frame, .. } = &mut *state;
            let read = journal
                .read_into(attempt.work_id, &mut parent_context, frame)
                .map_err(storage)?;
            if read.context_len != self.context.len() || read.frame_len != parent_frame_len {
                return Err(OutboundError::Storage(invalid(
                    "retained outbound parent length changed",
                )));
            }
            verify_context(
                &self.context,
                &parent_context[..read.context_len],
                parent_content,
            )
            .map_err(storage)?;
            frame[..read.frame_len].to_vec()
        };
        let evidence = verify_envelope(
            &self.observer_id,
            &self.key_hash,
            &self.observer_key,
            &parent_raw,
            self.max_wire_overhead,
            &mut state.pae,
        )?;
        if mesh_content_digest(evidence.mime, evidence.payload) != parent_content {
            return Err(OutboundError::Storage(invalid(
                "retained outbound parent identity changed",
            )));
        }
        let payload_digest = *blake3::hash(evidence.payload).as_bytes();
        let header = MeshHeader {
            message_id: persisted_context.message_id.clone(),
            sender_spiffe_id: self.mesh_id.clone(),
            recipient_spiffe_id: persisted_context.recipient_identity.clone(),
            sequence_dot: persisted_context.sequence_dot,
            sender_incarnation: persisted_context.sender_incarnation,
            send_timestamp_ns: persisted_context.send_timestamp_ns,
        };
        outbound_attempt::validate_frame(
            &attempt_frame,
            &header,
            &parent_raw,
            &payload_digest,
            &trace_id(persisted_context.sequence_dot),
        )
        .map_err(storage)?;
        self.check_origin_timing(&mut state, &parent_raw, &evidence)
    }

    fn check_origin_timing(
        &self,
        state: &mut State,
        raw: &[u8],
        evidence: &Evidence<'_>,
    ) -> Result<OutboundFreshness, OutboundError> {
        if evidence.mime != observation_v2::PAYLOAD_TYPE {
            return Ok(OutboundFreshness::Legacy);
        }
        let envelope = observation_v2::decode(observation_v2::PAYLOAD_TYPE, evidence.payload)
            .map_err(|_| OutboundError::InvalidEnvelope)?;
        let context = envelope
            .validate_observation()
            .map_err(|_| OutboundError::InvalidEnvelope)?;
        let domain = match envelope.timing.origin_clock_domain {
            1 => OriginClockDomain::Monotonic,
            2 => OriginClockDomain::Boottime,
            _ => return Err(OutboundError::InvalidEnvelope),
        };

        if state.origin_clock.is_none() {
            state.origin_clock = Some(
                SystemClockSampler::new()
                    .map_err(|error| OutboundError::OriginFreshness(error.to_string()))?,
            );
        }
        let snapshot = state
            .origin_clock
            .as_ref()
            .expect("origin sampler initialized")
            .capture()
            .map_err(|error| OutboundError::OriginFreshness(error.to_string()))?;
        let expected_receiver_boot: [u8; 16] = self.context[16..32].try_into().unwrap();
        if snapshot.boot_id() != expected_receiver_boot {
            return Err(OutboundError::OriginFreshness(
                "sampled kernel boot does not match outbound owner boot".into(),
            ));
        }
        let receiver = snapshot
            .receiver_sample()
            .map_err(|error| OutboundError::OriginFreshness(error.to_string()))?;

        if state.origin_freshness.is_none() {
            use std::os::unix::fs::DirBuilderExt;
            let mut builder = std::fs::DirBuilder::new();
            builder.mode(0o700);
            match builder.create(&self.origin_freshness_root) {
                Ok(()) => {}
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
                Err(error) => return Err(storage(error)),
            }
            state.origin_freshness = Some(
                DurableFreshnessOwner::open(
                    &self.origin_freshness_root,
                    self.policy_hash,
                    self.max_bytes,
                )
                .map_err(storage)?,
            );
        }
        let owner = state
            .origin_freshness
            .as_mut()
            .expect("origin freshness owner initialized");
        match owner.check_authenticated(
            raw,
            &envelope.timing,
            context.origin_boot_id,
            domain,
            context.validity_time_ns,
            &receiver,
        ) {
            Ok(deadline_boottime_ns) => Ok(OutboundFreshness::Live {
                deadline_boottime_ns,
            }),
            Err(DurableFreshnessError::Closed)
            | Err(DurableFreshnessError::Freshness(FreshnessError::Expired)) => {
                Ok(OutboundFreshness::Expired)
            }
            Err(error) => Err(OutboundError::OriginFreshness(error.to_string())),
        }
    }

    pub fn pending_count(&self) -> io::Result<usize> {
        let state = self
            .state
            .lock()
            .map_err(|_| invalid("outbound owner poisoned"))?;
        if let Some(rows) = &state.delivery_rows {
            return Ok(rows
                .values()
                .filter(|row| {
                    matches!(
                        row,
                        DeliveryRow::Parent {
                            state: WorkState::Pending,
                            ..
                        }
                    )
                })
                .count());
        }
        Ok(state.journal.pending_count())
    }
    fn lock(&self) -> Result<MutexGuard<'_, State>, OutboundError> {
        self.state
            .lock()
            .map_err(|_| storage(invalid("outbound owner poisoned")))
    }
}

fn valid_id(id: &str) -> bool {
    id.starts_with("spiffe://")
        && id.len() > 9
        && id.len() <= MAX_ID_BYTES
        && id.bytes().all(|b| b.is_ascii_graphic())
}
fn identity(local_id: &str, content: [u8; 32]) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(b"mesh outbound retained evidence v1\0");
    h.update(&(local_id.len() as u64).to_le_bytes());
    h.update(local_id.as_bytes());
    h.update(&content);
    *h.finalize().as_bytes()
}
fn verify_context(expected: &[u8], raw: &[u8], content: [u8; 32]) -> io::Result<()> {
    if raw.len() != expected.len()
        || !(raw[..8] == expected[..8] || (expected[..8] == *DELIVERY_MAGIC && raw[..8] == *MAGIC))
        || raw[8..16] != expected[8..16]
        || raw[16..32] == [0; 16]
        || raw[32..64] != expected[32..64]
        || raw[64..72] == [0; 8]
        || u64::from_le_bytes(raw[64..72].try_into().unwrap()) >= MAX_TIME_NS
        || raw[72..104] != content
        || raw[104..] != expected[104..]
    {
        return Err(invalid(
            "unsupported or changed outbound custody/configuration; input retained",
        ));
    }
    Ok(())
}
fn trace_id(dot: u64) -> String {
    format!("kargus-outbound-{dot:016x}")
}
fn record_cost(context_len: usize, frame_len: usize) -> Result<usize, OutboundError> {
    crate::admission_work::RECORD_HEADER_LEN
        .checked_mul(2)
        .and_then(|value| value.checked_add(context_len))
        .and_then(|value| value.checked_add(frame_len))
        .ok_or(OutboundError::ResourceLimit)
}
fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
fn storage(error: io::Error) -> OutboundError {
    if error.kind() == io::ErrorKind::OutOfMemory {
        OutboundError::ResourceLimit
    } else {
        OutboundError::Storage(error)
    }
}

struct Evidence<'a> {
    mime: &'a str,
    payload: &'a [u8],
}
fn verify_envelope<'a>(
    local_id: &str,
    key_hash: &str,
    key: &VerifyingKey,
    raw: &'a [u8],
    overhead: usize,
    pae: &mut Vec<u8>,
) -> Result<Evidence<'a>, OutboundError> {
    if raw.is_empty() {
        return Err(OutboundError::InvalidEnvelope);
    }
    if raw.len() > MAX_FRAME_SIZE.saturating_sub(overhead) {
        return Err(OutboundError::FrameCeiling);
    }
    let [mime, payload, signature] = three_fields(raw)?;
    let mime = std::str::from_utf8(mime).map_err(|_| OutboundError::InvalidEnvelope)?;
    if !matches!(
        mime,
        "application/vnd.kargus.observation.v1+proto"
            | "application/vnd.kargus.observation.v1+json"
            | "application/vnd.kargus.local-observation.v2+proto"
            | "application/vnd.kargus.observation.v2+proto"
    ) || payload.is_empty()
    {
        return Err(OutboundError::InvalidEnvelope);
    }
    let [key_id, sig, _] = signature_fields(signature)?;
    let key_id = std::str::from_utf8(key_id).map_err(|_| OutboundError::InvalidSignature)?;
    let hash = key_hash.strip_prefix("blake3:").unwrap();
    if key_id != local_id && key_id != key_hash && key_id != hash && key_id != &hash[..32] {
        return Err(OutboundError::InvalidSignature);
    }
    let signature = Signature::from_slice(sig).map_err(|_| OutboundError::InvalidSignature)?;
    pae.clear();
    pae.extend_from_slice(b"DSSEv1 ");
    decimal(mime.len(), pae);
    pae.push(b' ');
    pae.extend_from_slice(mime.as_bytes());
    pae.push(b' ');
    decimal(payload.len(), pae);
    pae.push(b' ');
    pae.extend_from_slice(payload);
    key.verify_strict(pae, &signature)
        .map_err(|_| OutboundError::InvalidSignature)?;
    Ok(Evidence { mime, payload })
}
fn decimal(mut n: usize, out: &mut Vec<u8>) {
    let mut digits = [0; 20];
    let mut position = digits.len();
    loop {
        position -= 1;
        digits[position] = b'0' + (n % 10) as u8;
        n /= 10;
        if n == 0 {
            break;
        }
    }
    out.extend_from_slice(&digits[position..]);
}
fn three_fields(raw: &[u8]) -> Result<[&[u8]; 3], OutboundError> {
    fields(raw, 3)
}
fn signature_fields(raw: &[u8]) -> Result<[&[u8]; 3], OutboundError> {
    fields(raw, 2)
}
fn fields(raw: &[u8], required: u32) -> Result<[&[u8]; 3], OutboundError> {
    let mut cursor = Cursor(raw);
    let mut seen = 0u8;
    let mut fields = [&[][..]; 3];
    while !cursor.0.is_empty() {
        let key = cursor
            .integer()
            .map_err(|_| OutboundError::InvalidEnvelope)?;
        let field = key >> 3;
        if field == 0 || key > u64::from(u32::MAX) {
            return Err(OutboundError::InvalidEnvelope);
        }
        if field <= u64::from(required) {
            let bit = 1 << (field - 1);
            if key & 7 != 2 || seen & bit != 0 {
                return Err(OutboundError::InvalidEnvelope);
            }
            seen |= bit;
            fields[field as usize - 1] =
                cursor.bytes().map_err(|_| OutboundError::InvalidEnvelope)?;
        } else {
            match key & 7 {
                0 => {
                    cursor
                        .integer()
                        .map_err(|_| OutboundError::InvalidEnvelope)?;
                }
                2 => {
                    cursor.bytes().map_err(|_| OutboundError::InvalidEnvelope)?;
                }
                wire @ (1 | 5) => {
                    cursor.0 = cursor
                        .0
                        .get(if wire == 1 { 8 } else { 4 }..)
                        .ok_or(OutboundError::InvalidEnvelope)?;
                }
                _ => return Err(OutboundError::InvalidEnvelope),
            }
        }
    }
    if seen != (1 << required) - 1 {
        return Err(OutboundError::InvalidEnvelope);
    }
    Ok(fields)
}
