// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
// Copyright (c) 2026 Arpit. All rights reserved.

//! Peer admission ownership. The journal is authoritative; the legacy replay
//! WAL is a materialized rejection index. A work commit may survive a failed
//! replay-index update and is reconciled before opening the next listener.
//! This does not qualify cross-host freshness, retention compaction or effects.

use crate::admission_work::{
    AdmissionJournal, AppendOutcome, Disposition, WorkIdentity, WorkState, MAX_CONTEXT_BYTES,
};
use crate::codec::MAX_FRAME_SIZE;
use crate::equivocation::{mesh_content_digest, WorkCommitOutcome};
use crate::outbox::DEFAULT_MAX_OUTBOX_BYTES;
use crate::types::proto::MeshEvidenceMessage;
use crate::validator::{ReceiverValidator, ValidationOutcome};
use prost::Message;
use std::collections::{HashSet, VecDeque};
use std::io;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};

const CONTEXT_MAGIC: &[u8; 8] = b"KGMINB01";
const FIXED_CONTEXT: usize = 100;
const MAX_PEER_BYTES: usize = 512;

struct State {
    journal: AdmissionJournal,
    origin_owner: Option<crate::durable_freshness::DurableFreshnessOwner>,
    origin_sampler: Option<crate::clock_sample::SystemClockSampler>,
    origin_frames: std::collections::HashMap<[u8; 32], [u8; 32]>,
    // Only current-receiver-boot work is runnable. Uncertain old-boot work
    // remains Pending in the journal without occupying this delivery queue.
    pending: VecDeque<[u8; 32]>,
    held_for_assessor_contract: usize,
    held_for_legacy_replay: usize,
    // Exact-frame ownership and semantic replay have different identities.
    // Keep peer-scoped content bindings for all retained admissions, including
    // terminal/held history, after the bounded transport window advances.
    retained_evidence: HashSet<[u8; 32]>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InboundWorkCounts {
    pub retained_pending: usize,
    pub runnable: usize,
    pub held_without_current_boot_proof: usize,
    pub held_for_assessor_contract: usize,
    pub held_for_legacy_replay: usize,
}

pub struct InboundWorkOwner {
    state: Mutex<State>,
    enrollment: [u8; 32],
    destination: [u8; 32],
    boot: [u8; 16],
    requires_assessor_context: bool,
    origin_root: PathBuf,
}

#[derive(Debug)]
pub struct InboundDelivery {
    pub identity: [u8; 32],
    pub envelope: Vec<u8>,
    pub validity_time_ns: u64,
    /// Exact remote context + journaled frame for the distinct assessor family.
    pub assessor_request: Vec<u8>,
    /// Receiver-local transport lifetime only; never proof of origin freshness.
    pub receiver_delivery_deadline_ns: Option<u64>,
    /// Selected V2 live deadline in this receiver's BOOTTIME; zero = expired.
    pub origin_delivery_deadline_boottime_ns: Option<u64>,
}

struct Context<'a> {
    peer: &'a str,
    arrival: u64,
    boot: [u8; 16],
}

impl InboundWorkOwner {
    /// All retained records, including terminal history, must authenticate and
    /// reconcile before this owner is handed to a running listener. Configuration
    /// changes requiring migration refuse startup and preserve original bytes.
    pub fn open(
        root: &Path,
        validator: &ReceiverValidator,
        destination_socket: Option<&str>,
        destination_uid: u32,
        boot: [u8; 16],
    ) -> io::Result<Self> {
        if boot == [0; 16] {
            return Err(invalid("missing receiver boot identity"));
        }
        let binding = blake3::hash(validator.local_spiffe_id.as_bytes());
        let journal = AdmissionJournal::open(root, *binding.as_bytes(), DEFAULT_MAX_OUTBOX_BYTES)?;
        let mut destination = blake3::Hasher::new();
        destination.update(b"mesh inbound assessor destination v1\0");
        destination.update(&destination_uid.to_le_bytes());
        if let Some(socket) = destination_socket {
            destination.update(socket.as_bytes());
        }
        let owner = Self {
            state: Mutex::new(State {
                journal,
                origin_owner: None,
                origin_sampler: None,
                origin_frames: std::collections::HashMap::new(),
                pending: VecDeque::new(),
                held_for_assessor_contract: 0,
                held_for_legacy_replay: 0,
                retained_evidence: HashSet::new(),
            }),
            enrollment: validator.enrollment_binding(),
            destination: *destination.finalize().as_bytes(),
            boot,
            requires_assessor_context: destination_socket.is_some(),
            origin_root: root.join("origin-freshness"),
        };
        let mut state = owner.lock()?;
        let mut inventory = vec![
            WorkIdentity {
                identity: [0; 32],
                state: WorkState::Pending
            };
            state.journal.entry_count()
        ];
        state
            .journal
            .inventory_in_commit_order_into(&mut inventory)?;
        // Preserve actual local ownership-commit order, not HashMap iteration
        // or sorted transport dots. Out-of-order accepted dots must not turn
        // into an impossible forward jump during replay reconstruction.
        let mut ordered = Vec::with_capacity(inventory.len());
        let mut legacy_history = Vec::new();
        state
            .retained_evidence
            .try_reserve(inventory.len())
            .map_err(io::Error::other)?;
        let mut runnable_count = 0;
        let mut context = [0; MAX_CONTEXT_BYTES];
        let mut frame = vec![0; MAX_FRAME_SIZE];
        for entry in inventory {
            let read = state
                .journal
                .read_into(entry.identity, &mut context, &mut frame)?;
            let parsed = owner.decode_context(&context[..read.context_len])?;
            if entry.state == WorkState::Pending && parsed.boot == owner.boot {
                runnable_count += 1;
            }
            if identity(parsed.peer, &frame[..read.frame_len]) != entry.identity {
                return Err(invalid("inbound work exact-frame identity mismatch"));
            }
            let message =
                MeshEvidenceMessage::decode(&frame[..read.frame_len]).map_err(io::Error::other)?;
            if validator.peer_requires_legacy_recovery(parsed.peer) {
                legacy_history.try_reserve(1).map_err(io::Error::other)?;
                legacy_history.push(validator.certify_owned_replay(
                    &frame[..read.frame_len],
                    parsed.peer,
                    parsed.arrival,
                )?);
            }
            ordered.push((retained_key(parsed.peer, &message)?, entry));
        }
        if validator.held_legacy_replay_peer_count() > 0 {
            validator.reconcile_legacy_owned_history(&legacy_history)?;
        }
        state
            .pending
            .try_reserve(runnable_count)
            .map_err(io::Error::other)?;
        for (key, entry) in ordered {
            let read = state
                .journal
                .read_into(entry.identity, &mut context, &mut frame)?;
            let parsed = owner.decode_context(&context[..read.context_len])?;
            if validator.peer_requires_legacy_recovery(parsed.peer) {
                // Authentication above does not supply missing legacy history.
                // Keep this ownership record, without making it runnable or
                // changing the ambiguous replay fences for its peer.
                state.retained_evidence.insert(key);
                if entry.state == WorkState::Pending && parsed.boot == owner.boot {
                    state.held_for_legacy_replay += 1;
                }
                continue;
            }
            let admitted = validator.reconcile_owned_frame(
                &frame[..read.frame_len],
                parsed.peer,
                parsed.arrival,
            )?;
            state.retained_evidence.insert(key);
            let message =
                MeshEvidenceMessage::decode(&frame[..read.frame_len]).map_err(io::Error::other)?;
            if let Some(raw) = exact_v2_dsse(&frame[..read.frame_len], &message)? {
                owner.ensure_origin_owner(&mut state, true)?;
                if !state
                    .origin_owner
                    .as_mut()
                    .unwrap()
                    .verify_retained_binding(raw)?
                {
                    return Err(invalid("retained V2 custody is missing its selected first lease; historical bytes retained"));
                }
                state
                    .origin_frames
                    .insert(*blake3::hash(raw).as_bytes(), entry.identity);
            }
            if entry.state == WorkState::Pending && parsed.boot == owner.boot {
                let request = crate::assessor_ingress::MeshIngress {
                    work_identity: entry.identity,
                    receiver_boot_id: parsed.boot,
                    receiver_arrival_monotonic_ns: parsed.arrival,
                    transport_sender_spiffe_id: &admitted.transport_sender_spiffe_id,
                    original_observer_id: &admitted.original_observer_id,
                    original_mesh_frame: &frame[..read.frame_len],
                };
                if owner.requires_assessor_context
                    && !request
                        .required_body_size()
                        .is_ok_and(|size| size <= MAX_FRAME_SIZE)
                {
                    // Legacy accepted bytes remain authoritative Pending work,
                    // held for migration without blocking representable records.
                    state.held_for_assessor_contract += 1;
                } else {
                    state.pending.push_back(entry.identity);
                }
            }
        }
        drop(state);
        Ok(owner)
    }

    /// Called only by the authenticated validator while it exclusively owns the
    /// replay reservation. No socket I/O occurs under either transaction lock.
    pub(crate) fn commit(
        &self,
        peer: &str,
        arrival: u64,
        frame: &[u8],
        message: &MeshEvidenceMessage,
        original_observer: &str,
    ) -> io::Result<WorkCommitOutcome> {
        if peer.is_empty() || peer.len() > MAX_PEER_BYTES || arrival == 0 {
            return Err(invalid("inbound admission context exceeds bounds"));
        }
        let mut context = [0; MAX_CONTEXT_BYTES];
        context[..8].copy_from_slice(CONTEXT_MAGIC);
        context[8..10].copy_from_slice(&(peer.len() as u16).to_le_bytes());
        // 10..12 reserved, explicit zero.
        context[12..20].copy_from_slice(&arrival.to_le_bytes());
        context[20..36].copy_from_slice(&self.boot);
        context[36..68].copy_from_slice(&self.enrollment);
        context[68..100].copy_from_slice(&self.destination);
        context[FIXED_CONTEXT..FIXED_CONTEXT + peer.len()].copy_from_slice(peer.as_bytes());
        let mut state = self.lock()?;
        let key = retained_key(peer, message)?;
        if state.retained_evidence.contains(&key) {
            return Ok(WorkCommitOutcome::RetainedReplay);
        }
        let id = identity(peer, frame);
        if self.requires_assessor_context {
            let size = crate::assessor_ingress::MeshIngress {
                work_identity: id,
                receiver_boot_id: self.boot,
                receiver_arrival_monotonic_ns: arrival,
                transport_sender_spiffe_id: peer,
                original_observer_id: original_observer,
                original_mesh_frame: frame,
            }
            .required_body_size()
            .map_err(io::Error::other)?;
            if size > MAX_FRAME_SIZE {
                return Ok(WorkCommitOutcome::FrameTooLarge {
                    size,
                    ceiling: MAX_FRAME_SIZE,
                });
            }
        }
        let origin_raw = exact_v2_dsse(frame, message)?;
        if let Some(raw) = origin_raw {
            if self.check_origin(&mut state, raw)? == 0 {
                return Err(invalid(
                    "selected original expiry has elapsed; no new custody receipt",
                ));
            }
            state
                .origin_frames
                .try_reserve(1)
                .map_err(io::Error::other)?;
        }
        state
            .retained_evidence
            .try_reserve(1)
            .map_err(io::Error::other)?;
        state.pending.try_reserve(1).map_err(io::Error::other)?;
        if state
            .journal
            .append(id, &context[..FIXED_CONTEXT + peer.len()], frame)?
            == AppendOutcome::Committed
        {
            state.pending.push_back(id);
        }
        state.retained_evidence.insert(key);
        if let Some(raw) = origin_raw {
            state
                .origin_frames
                .insert(*blake3::hash(raw).as_bytes(), id);
        }
        Ok(WorkCommitOutcome::Committed)
    }

    /// Reauthenticate retained bytes outside the owner lock. Boot changes cannot
    /// turn receiver-local monotonic metadata into a new live freshness proof.
    /// Such work stays pending until the versioned cross-boot proof is integrated.
    pub fn next_delivery(
        &self,
        validator: &ReceiverValidator,
    ) -> io::Result<Option<InboundDelivery>> {
        let mut state = self.lock()?;
        let Some(&id) = state.pending.front() else {
            return Ok(None);
        };
        let mut context = [0; MAX_CONTEXT_BYTES];
        let mut frame = vec![0; MAX_FRAME_SIZE];
        let read = state.journal.read_into(id, &mut context, &mut frame)?;
        drop(state);
        let parsed = self.decode_context(&context[..read.context_len])?;
        if parsed.boot != self.boot {
            return Err(invalid(
                "retained work has no current-boot freshness proof; bytes retained",
            ));
        }
        let admitted = match validator.authenticate_retained_frame(
            &frame[..read.frame_len],
            parsed.peer,
            parsed.arrival,
        ) {
            ValidationOutcome::Admitted(admitted) => admitted,
            ValidationOutcome::Rejected { error, .. } => {
                return Err(invalid(&format!(
                    "pending work no longer authenticates: {error}"
                )))
            }
        };
        let mut assessor_request = Vec::new();
        crate::assessor_ingress::MeshIngress {
            work_identity: id,
            receiver_boot_id: parsed.boot,
            receiver_arrival_monotonic_ns: parsed.arrival,
            transport_sender_spiffe_id: &admitted.transport_sender_spiffe_id,
            original_observer_id: &admitted.original_observer_id,
            original_mesh_frame: &frame[..read.frame_len],
        }
        .encode(&mut assessor_request)
        .map_err(io::Error::other)?;
        let receiver_delivery_deadline_ns =
            crate::validator::extract_payload_ttl_ns(&admitted.payload)
                .and_then(|ttl| parsed.arrival.checked_add(ttl));
        let origin_delivery_deadline_boottime_ns = if let Some(raw) = exact_v2_dsse(
            &frame[..read.frame_len],
            &MeshEvidenceMessage::decode(&frame[..read.frame_len]).map_err(io::Error::other)?,
        )? {
            let mut state = self.lock()?;
            if state.pending.front() != Some(&id) {
                return Err(invalid("inbound delivery head changed"));
            }
            Some(self.check_origin(&mut state, raw)?)
        } else {
            None
        };
        Ok(Some(InboundDelivery {
            origin_delivery_deadline_boottime_ns,
            identity: id,
            validity_time_ns: crate::validator::extract_payload_validity_ns(&admitted.payload),
            envelope: admitted.dsse_envelope,
            assessor_request,
            receiver_delivery_deadline_ns,
        }))
    }

    /// Recheck exact already-owned original evidence for live relay/assessor I/O.
    /// Caller-supplied bytes cannot create custody or a first lease here.
    pub fn check_retained_origin_freshness(
        &self,
        raw: &[u8],
        validator: &ReceiverValidator,
    ) -> io::Result<Option<u64>> {
        if raw.is_empty() || raw.len() > MAX_FRAME_SIZE {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "retained origin envelope exceeds unchanged frame bounds",
            ));
        }
        let evidence =
            crate::types::proto::EvidenceObject::decode(raw).map_err(io::Error::other)?;
        if evidence.payload_type != crate::observation_v2::PAYLOAD_TYPE {
            return Ok(None);
        }
        let mut state = self.lock()?;
        let digest = *blake3::hash(raw).as_bytes();
        let id = *state
            .origin_frames
            .get(&digest)
            .ok_or_else(|| invalid("V2 origin has no retained admission/lease"))?;
        let mut context = [0; MAX_CONTEXT_BYTES];
        let mut frame = vec![0; MAX_FRAME_SIZE];
        let read = state.journal.read_into(id, &mut context, &mut frame)?;
        let parsed = self.decode_context(&context[..read.context_len])?;
        let peer = parsed.peer.to_owned();
        let arrival = parsed.arrival;
        drop(state);
        let admitted = validator
            .authenticate_retained_frame(&frame[..read.frame_len], &peer, arrival)
            .into_result()
            .map_err(io::Error::other)?;
        let message =
            MeshEvidenceMessage::decode(&frame[..read.frame_len]).map_err(io::Error::other)?;
        if exact_v2_dsse(&frame[..read.frame_len], &message)? != Some(raw)
            || admitted.dsse_envelope != raw
        {
            return Err(invalid("retained original envelope changed"));
        }
        let mut state = self.lock()?;
        Ok(Some(self.check_origin(&mut state, raw)?))
    }

    fn ensure_origin_owner(&self, state: &mut State, required: bool) -> io::Result<()> {
        if state.origin_owner.is_some() {
            return Ok(());
        }
        if required {
            std::fs::symlink_metadata(&self.origin_root)?;
        } else {
            match std::fs::DirBuilder::new()
                .mode(0o700)
                .create(&self.origin_root)
            {
                Ok(()) => {}
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
                Err(error) => return Err(error),
            }
        }
        let mut binding = blake3::Hasher::new();
        binding.update(b"kargus inbound origin freshness owner v1\0");
        binding.update(&self.enrollment);
        binding.update(&self.destination);
        state.origin_owner = Some(crate::durable_freshness::DurableFreshnessOwner::open(
            &self.origin_root,
            *binding.finalize().as_bytes(),
            DEFAULT_MAX_OUTBOX_BYTES,
        )?);
        Ok(())
    }

    fn check_origin(&self, state: &mut State, raw: &[u8]) -> io::Result<u64> {
        let evidence =
            crate::types::proto::EvidenceObject::decode(raw).map_err(io::Error::other)?;
        let outer = crate::observation_v2::decode(&evidence.payload_type, &evidence.payload)
            .map_err(io::Error::other)?;
        let context = outer.validate_observation().map_err(io::Error::other)?;
        if state.origin_sampler.is_none() {
            state.origin_sampler = Some(crate::clock_sample::SystemClockSampler::new()?);
        }
        let sample = state
            .origin_sampler
            .as_ref()
            .unwrap()
            .capture()
            .map_err(io::Error::other)?;
        if sample.boot_id() != self.boot {
            return Err(invalid(
                "actual receiver boot does not match admission owner",
            ));
        }
        let receiver = sample.receiver_sample().map_err(io::Error::other)?;
        self.ensure_origin_owner(state, false)?;
        let domain = match outer.timing.origin_clock_domain {
            1 => crate::freshness::OriginClockDomain::Monotonic,
            2 => crate::freshness::OriginClockDomain::Boottime,
            _ => return Err(invalid("unsupported signed origin domain")),
        };
        match state.origin_owner.as_mut().unwrap().check_authenticated(
            raw,
            &outer.timing,
            context.origin_boot_id,
            domain,
            context.validity_time_ns,
            &receiver,
        ) {
            Ok(deadline) => Ok(deadline),
            Err(crate::durable_freshness::DurableFreshnessError::Freshness(
                crate::freshness::FreshnessError::Expired
                | crate::freshness::FreshnessError::Invalidated,
            ))
            | Err(crate::durable_freshness::DurableFreshnessError::Closed) => Ok(0),
            Err(error) => Err(io::Error::other(error)),
        }
    }

    pub fn retire(&self, identity: [u8; 32], disposition: Disposition) -> io::Result<()> {
        let mut state = self.lock()?;
        if state.pending.front() != Some(&identity) {
            return Err(invalid(
                "inbound work completion does not match the reserved head",
            ));
        }
        state.journal.retire(identity, disposition)?;
        state.pending.pop_front();
        Ok(())
    }

    pub fn pending_count(&self) -> io::Result<usize> {
        Ok(self.lock()?.journal.pending_count())
    }

    /// Operational accounting only, not a freshness or downstream-effect proof.
    pub fn counts(&self) -> io::Result<InboundWorkCounts> {
        let state = self.lock()?;
        let retained_pending = state.journal.pending_count();
        let runnable = state.pending.len();
        let held_without_current_boot_proof = retained_pending
            .checked_sub(runnable + state.held_for_assessor_contract + state.held_for_legacy_replay)
            .ok_or_else(|| invalid("runnable work exceeds retained ownership"))?;
        Ok(InboundWorkCounts {
            retained_pending,
            runnable,
            held_without_current_boot_proof,
            held_for_assessor_contract: state.held_for_assessor_contract,
            held_for_legacy_replay: state.held_for_legacy_replay,
        })
    }

    /// Only after the full authenticated receiving gate reports a replay.
    /// This proves a historical exact attempt is owned; it neither admits new
    /// evidence nor establishes present freshness or downstream completion.
    pub(crate) fn owned_state(&self, peer: &str, raw: &[u8]) -> io::Result<Option<WorkState>> {
        let mut context = [0; MAX_CONTEXT_BYTES];
        let mut frame = vec![0; MAX_FRAME_SIZE];
        let read = self.lock()?.journal.read_optional_into(
            identity(peer, raw),
            &mut context,
            &mut frame,
        )?;
        let Some(read) = read else {
            return Ok(None);
        };
        let parsed = self.decode_context(&context[..read.context_len])?;
        if parsed.peer != peer || &frame[..read.frame_len] != raw {
            return Err(invalid(
                "exact retry ownership proof mismatch; input retained",
            ));
        }
        Ok(Some(read.state))
    }

    fn decode_context<'a>(&self, raw: &'a [u8]) -> io::Result<Context<'a>> {
        if raw.len() < FIXED_CONTEXT
            || &raw[..8] != CONTEXT_MAGIC
            || raw[10..12] != [0; 2]
            || raw[36..68] != self.enrollment
            || raw[68..100] != self.destination
        {
            return Err(invalid(
                "unsupported or changed inbound work context; migration required",
            ));
        }
        let length = u16::from_le_bytes(raw[8..10].try_into().unwrap()) as usize;
        if !(1..=MAX_PEER_BYTES).contains(&length) || raw.len() != FIXED_CONTEXT + length {
            return Err(invalid("inbound work context length mismatch"));
        }
        let arrival = u64::from_le_bytes(raw[12..20].try_into().unwrap());
        let boot = raw[20..36].try_into().unwrap();
        if arrival == 0 || boot == [0; 16] {
            return Err(invalid("inbound work lacks temporal context"));
        }
        Ok(Context {
            peer: std::str::from_utf8(&raw[FIXED_CONTEXT..]).map_err(io::Error::other)?,
            arrival,
            boot,
        })
    }

    fn lock(&self) -> io::Result<MutexGuard<'_, State>> {
        self.state
            .lock()
            .map_err(|_| io::Error::other("inbound work owner lock poisoned"))
    }
}

// The selected observer emits canonical DSSE protobuf. Refuse a selected V2
// envelope whose framing would be changed by the existing relay serializer,
// rather than silently dropping original envelope fields on a live path.
fn exact_v2_dsse<'a>(
    frame: &'a [u8],
    message: &MeshEvidenceMessage,
) -> io::Result<Option<&'a [u8]>> {
    let evidence = message
        .evidence
        .as_ref()
        .ok_or_else(|| invalid("missing original evidence"))?;
    if evidence.payload_type != crate::observation_v2::PAYLOAD_TYPE {
        return Ok(None);
    }
    let mut cursor = crate::observation_v2::Cursor(frame);
    let mut original = None;
    while !cursor.0.is_empty() {
        let key = cursor.integer().map_err(io::Error::other)?;
        if key >> 3 == 0 {
            return Err(invalid("invalid mesh field"));
        }
        if key >> 3 == 2 {
            if key & 7 != 2 || original.is_some() {
                return Err(invalid("ambiguous original envelope"));
            }
            original = Some(cursor.bytes().map_err(io::Error::other)?);
        } else {
            match key & 7 {
                0 => {
                    cursor.integer().map_err(io::Error::other)?;
                }
                2 => {
                    cursor.bytes().map_err(io::Error::other)?;
                }
                1 | 5 => {
                    let n = if key & 7 == 1 { 8 } else { 4 };
                    if cursor.0.len() < n {
                        return Err(invalid("truncated mesh field"));
                    }
                    cursor.0 = &cursor.0[n..];
                }
                _ => return Err(invalid("unsupported mesh field")),
            }
        }
    }
    let original = original.ok_or_else(|| invalid("missing original envelope bytes"))?;
    if original != evidence.encode_to_vec() {
        return Err(invalid(
            "selected V2 envelope must preserve canonical original DSSE bytes",
        ));
    }
    Ok(Some(original))
}

fn identity(peer: &str, frame: &[u8]) -> [u8; 32] {
    let mut hash = blake3::Hasher::new();
    hash.update(b"mesh inbound work exact frame v1\0");
    hash.update(&(peer.len() as u64).to_le_bytes());
    hash.update(peer.as_bytes());
    hash.update(frame);
    *hash.finalize().as_bytes()
}

fn retained_key(peer: &str, message: &MeshEvidenceMessage) -> io::Result<[u8; 32]> {
    let evidence = message
        .evidence
        .as_ref()
        .ok_or_else(|| invalid("retained evidence missing"))?;
    let content = mesh_content_digest(&evidence.payload_type, &evidence.payload);
    let mut hash = blake3::Hasher::new();
    hash.update(b"mesh retained peer evidence v1\0");
    hash.update(&(peer.len() as u64).to_le_bytes());
    hash.update(peer.as_bytes());
    hash.update(&content);
    Ok(*hash.finalize().as_bytes())
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

// Preserve the existing public path while sharing OS boot identity with the
// clock sampler; no receiver/work ownership is needed to read that identity.
pub use crate::clock_sample::current_boot_identity;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::equivocation::AntiEquivocationTracker;
    use crate::types::{EvidenceObject, MeshHeader, SignatureEntry, TrustStatus};
    use crate::validator::ValidationError;
    use ed25519_dalek::VerifyingKey;
    use std::collections::HashMap;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    const PEER: &str = "spiffe://kargus.mesh/node/remote-b";
    const LOCAL: &str = "spiffe://kargus.mesh/node/local-a";
    // Independently signed Python cryptography/OpenSSL fixture also used by
    // test_persistent_receiver_restart. No production signer in this oracle.
    const PAYLOAD: &str = r#"{"action_request":"NONE","event_time_ns":100,"grants_local_action_authority":false,"local_corroborated":false,"observe_time_ns":110,"receiver_context":"RemotePeer","source_origin":"Userspace","trust_status":"RemoteObservationOnly","validity_time_ns":500}"#;
    fn hex(text: &str) -> Vec<u8> {
        text.as_bytes()
            .chunks_exact(2)
            .map(|pair| {
                let digit = |byte: u8| (byte as char).to_digit(16).unwrap() as u8;
                digit(pair[0]) * 16 + digit(pair[1])
            })
            .collect()
    }
    fn frame() -> Vec<u8> {
        MeshEvidenceMessage {
            header: Some(MeshHeader {
                message_id: "01234567-89ab-4cde-8fab-0123456789ab".into(),
                sender_spiffe_id: PEER.into(), recipient_spiffe_id: LOCAL.into(),
                sequence_dot: 1, sender_incarnation: 7, send_timestamp_ns: 120,
            }),
            evidence: Some(EvidenceObject {
                payload_type: "application/vnd.kargus.observation.v1+json".into(),
                payload: PAYLOAD.as_bytes().to_vec(),
                signatures: vec![SignatureEntry {
                    key_id: PEER.into(),
                    sig: hex("7cad33870057903d4048826a5c3ed25618794d24a8b9b72e351d52892c0a311d444052dd4fcc207210791131360ca9a5c738fc8908868e45d24189a10498fd05"),
                }],
            }),
            payload_digest: blake3::hash(PAYLOAD.as_bytes()).as_bytes().to_vec(), trace_id: "independent-vector".into(),
        }.encode_to_vec()
    }
    fn validator(path: &Path) -> ReceiverValidator {
        ReceiverValidator::new_with_tracker(
            LOCAL.into(),
            HashMap::from([(
                PEER.into(),
                VerifyingKey::from_bytes(
                    &hex("d04ab232742bb4ab3a1368bd4615e4e6d0224ab71a016baf8520a332c9778737")
                        .try_into()
                        .unwrap(),
                )
                .unwrap(),
            )]),
            50,
            AntiEquivocationTracker::open_persistent(path).unwrap(),
        )
    }
    fn private_dir() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        dir
    }

    fn padded_frame() -> Vec<u8> {
        use ed25519_dalek::{Signer, SigningKey};
        let key = SigningKey::from_bytes(&[0x11; 32]);
        assert_eq!(
            key.verifying_key().as_bytes().as_slice(),
            hex("d04ab232742bb4ab3a1368bd4615e4e6d0224ab71a016baf8520a332c9778737")
        );
        let mut message = MeshEvidenceMessage::decode(frame().as_slice()).unwrap();
        let mut value: serde_json::Value = serde_json::from_str(PAYLOAD).unwrap();
        value["padding"] = serde_json::Value::String(String::new());
        message.evidence.as_mut().unwrap().payload = serde_json::to_vec(&value).unwrap();
        // Leave four bytes for the two protobuf length-prefix width changes.
        let padding = MAX_FRAME_SIZE - message.encoded_len() - 4;
        value["padding"] = serde_json::Value::String("x".repeat(padding));
        let evidence = message.evidence.as_mut().unwrap();
        evidence.payload = serde_json::to_vec(&value).unwrap();
        let mut pae = format!(
            "DSSEv1 {} {} {} ",
            evidence.payload_type.len(),
            evidence.payload_type,
            evidence.payload.len()
        )
        .into_bytes();
        pae.extend(&evidence.payload);
        evidence.signatures[0].sig = key.sign(&pae).to_bytes().to_vec();
        message.payload_digest = blake3::hash(&evidence.payload).as_bytes().to_vec();
        message.encode_to_vec()
    }

    #[test]
    fn unrepresentable_frame_never_obtains_gateway_custody() {
        let replay = private_dir();
        let work = private_dir();
        let validator = validator(replay.path());
        let owner = open(work.path(), &validator, 1);
        let raw = padded_frame();
        assert!(raw.len() <= MAX_FRAME_SIZE);
        assert!(matches!(
            validator.authenticate_retained_frame(&raw, PEER, 130),
            ValidationOutcome::Admitted(_)
        ));
        let before = fs::read(work.path().join("admission-work.wal")).unwrap();
        let outcome =
            validator.validate_frame_with_retained_commit(&raw, PEER, 130, |message, observer| {
                owner.commit(PEER, 130, &raw, message, observer)
            });
        assert!(
            matches!(outcome,ValidationOutcome::Rejected{error:ValidationError::AssessorFrameExceedsCeiling{size,ceiling},..}
            if size>ceiling&&ceiling==MAX_FRAME_SIZE)
        );
        assert_eq!(owner.pending_count().unwrap(), 0);
        assert_eq!(
            fs::read(work.path().join("admission-work.wal")).unwrap(),
            before
        );
        let control = frame();
        assert!(matches!(
            validator.validate_frame_with_retained_commit(
                &control,
                PEER,
                131,
                |message, observer| owner.commit(PEER, 131, &control, message, observer)
            ),
            ValidationOutcome::Admitted(_)
        ));
    }

    #[test]
    fn rejected_higher_incarnation_cannot_reset_existing_peer_history() {
        let replay = private_dir();
        let work = private_dir();
        let validator = validator(replay.path());
        let owner = open(work.path(), &validator, 1);
        let first = frame();
        assert!(matches!(
            validator.validate_frame_with_retained_commit(
                &first,
                PEER,
                130,
                |message, observer| owner.commit(PEER, 130, &first, message, observer)
            ),
            ValidationOutcome::Admitted(_)
        ));
        let before = fs::read(replay.path().join("mesh-replay.wal")).unwrap();
        let mut higher = MeshEvidenceMessage::decode(padded_frame().as_slice()).unwrap();
        higher.header.as_mut().unwrap().sender_incarnation = 8;
        let rejected = higher.encode_to_vec();
        assert!(matches!(
            validator.validate_frame_with_retained_commit(
                &rejected,
                PEER,
                131,
                |message, observer| owner.commit(PEER, 131, &rejected, message, observer)
            ),
            ValidationOutcome::Rejected {
                error: ValidationError::AssessorFrameExceedsCeiling { .. },
                ..
            }
        ));
        assert_eq!(
            fs::read(replay.path().join("mesh-replay.wal")).unwrap(),
            before
        );
        let mut control = MeshEvidenceMessage::decode(frame().as_slice()).unwrap();
        control.header.as_mut().unwrap().sequence_dot = 2;
        let evidence = control.evidence.as_mut().unwrap();
        evidence.payload = PAYLOAD.replace("\"NONE\"", "\"OBSERVE_NEXT\"").into_bytes();
        evidence.signatures[0].sig=hex("a1cdfd34fb3778491040eabdaf37644728574f2f360c42e0ed9e27190d513ce3e413d1fbbdf25742b0029a48748c066cc1483a03ceab17b63f4dc6604135800f");
        control.payload_digest = blake3::hash(&evidence.payload).as_bytes().to_vec();
        let control = control.encode_to_vec();
        assert!(matches!(
            validator.validate_frame_with_retained_commit(
                &control,
                PEER,
                132,
                |message, observer| owner.commit(PEER, 132, &control, message, observer)
            ),
            ValidationOutcome::Admitted(_)
        ));
    }

    #[test]
    fn legacy_unrepresentable_work_is_held_without_starving_fresh_delivery() {
        let replay = private_dir();
        let work = private_dir();
        let validator = validator(replay.path());
        let legacy = padded_frame();
        assert!(legacy.len() <= MAX_FRAME_SIZE);
        // Construct the prior documented context format with the public journal
        // writer. This fixture represents work accepted before size preflight.
        let mut context = Vec::new();
        context.extend(b"KGMINB01");
        context.extend((PEER.len() as u16).to_le_bytes());
        context.extend([0, 0]);
        context.extend(130u64.to_le_bytes());
        context.extend([1; 16]);
        context.extend(validator.enrollment_binding());
        let mut destination = blake3::Hasher::new();
        destination.update(b"mesh inbound assessor destination v1\0");
        destination.update(&501u32.to_le_bytes());
        destination.update(b"/owned/assessor.sock");
        context.extend(destination.finalize().as_bytes());
        context.extend(PEER.as_bytes());
        {
            let mut journal = AdmissionJournal::open(
                work.path(),
                *blake3::hash(LOCAL.as_bytes()).as_bytes(),
                DEFAULT_MAX_OUTBOX_BYTES,
            )
            .unwrap();
            assert_eq!(
                journal
                    .append(identity(PEER, &legacy), &context, &legacy)
                    .unwrap(),
                AppendOutcome::Committed
            );
        }
        let original = fs::read(work.path().join("admission-work.wal")).unwrap();
        let owner = open(work.path(), &validator, 1);
        assert_eq!(
            owner.counts().unwrap(),
            InboundWorkCounts {
                retained_pending: 1,
                runnable: 0,
                held_without_current_boot_proof: 0,
                held_for_assessor_contract: 1,
                held_for_legacy_replay: 0,
            }
        );
        let mut message = MeshEvidenceMessage::decode(frame().as_slice()).unwrap();
        message.header.as_mut().unwrap().sequence_dot = 2;
        message.header.as_mut().unwrap().message_id = "01234567-89ab-4cde-8fab-0123456789ac".into();
        let fresh = message.encode_to_vec();
        assert!(matches!(
            validator.validate_frame_with_retained_commit(
                &fresh,
                PEER,
                140,
                |message, observer| owner.commit(PEER, 140, &fresh, message, observer)
            ),
            ValidationOutcome::Admitted(_)
        ));
        assert_eq!(
            owner.counts().unwrap(),
            InboundWorkCounts {
                retained_pending: 2,
                runnable: 1,
                held_without_current_boot_proof: 0,
                held_for_assessor_contract: 1,
                held_for_legacy_replay: 0,
            }
        );
        let delivery = owner.next_delivery(&validator).unwrap().unwrap();
        assert_eq!(delivery.identity, identity(PEER, &fresh));
        assert_eq!(
            owner.owned_state(PEER, &legacy).unwrap(),
            Some(WorkState::Pending)
        );
        assert!(fs::read(work.path().join("admission-work.wal"))
            .unwrap()
            .starts_with(&original));
        drop(owner);
        let recovered = open(work.path(), &validator, 1);
        assert_eq!(recovered.counts().unwrap().held_for_assessor_contract, 1);
        assert_eq!(
            recovered
                .next_delivery(&validator)
                .unwrap()
                .unwrap()
                .identity,
            delivery.identity
        );
    }

    #[test]
    fn receiver_delivery_window_is_local_and_exact_context_survives_restart() {
        let replay = private_dir();
        let work = private_dir();
        let validator = validator(replay.path());
        let raw = frame();
        let arrival = 1_000_000_000_000;
        let owner = open(work.path(), &validator, 1);
        assert!(matches!(
            validator.validate_frame_with_retained_commit(
                &raw,
                PEER,
                arrival,
                |message, observer| owner.commit(PEER, arrival, &raw, message, observer)
            ),
            ValidationOutcome::Admitted(_)
        ));
        let first = owner.next_delivery(&validator).unwrap().unwrap();
        assert_eq!(first.validity_time_ns, 500); // Sender-local coordinate, never receiver expiry.
        assert_eq!(first.receiver_delivery_deadline_ns, Some(arrival + 390));
        let context =
            crate::assessor_ingress::MeshIngress::decode(&first.assessor_request).unwrap();
        assert_eq!(context.original_mesh_frame, raw);
        assert_eq!(context.transport_sender_spiffe_id, PEER);
        assert_eq!(context.original_observer_id, PEER);
        assert_eq!(context.receiver_arrival_monotonic_ns, arrival);
        assert_eq!(context.work_identity, first.identity);
        drop(owner);
        let reopened = open(work.path(), &validator, 1);
        let retained = reopened.next_delivery(&validator).unwrap().unwrap();
        assert_eq!(retained.assessor_request, first.assessor_request);
        assert_eq!(
            retained.receiver_delivery_deadline_ns,
            first.receiver_delivery_deadline_ns
        );
    }

    #[test]
    fn replay_index_alone_cannot_prove_work_ownership_and_terminal_proof_does_not_renew_work() {
        let replay = private_dir();
        let work = private_dir();
        let validator = validator(replay.path());
        let raw = frame();
        assert!(matches!(
            validator.validate_frame(&raw, PEER, 130),
            ValidationOutcome::Admitted(_)
        ));
        let owner = open(work.path(), &validator, 1);
        assert_eq!(
            owner.owned_state(PEER, &raw).unwrap(),
            None,
            "legacy replay was treated as full work ownership"
        );
        drop(owner);
        let fresh_replay = private_dir();
        let fresh_work = private_dir();
        let validator = self::validator(fresh_replay.path());
        let owner = open(fresh_work.path(), &validator, 1);
        assert!(matches!(
            validator
                .validate_frame_with_retained_commit(&raw, PEER, 130, |message, observer| owner
                    .commit(PEER, 130, &raw, message, observer)),
            ValidationOutcome::Admitted(_)
        ));
        assert_eq!(
            owner.owned_state(PEER, &raw).unwrap(),
            Some(WorkState::Pending)
        );
        owner
            .retire(identity(PEER, &raw), Disposition::Expired)
            .unwrap();
        let before = fs::read(fresh_work.path().join("admission-work.wal")).unwrap();
        assert_eq!(
            owner.owned_state(PEER, &raw).unwrap(),
            Some(WorkState::Terminal(Disposition::Expired))
        );
        assert!(owner.next_delivery(&validator).unwrap().is_none());
        assert_eq!(
            fs::read(fresh_work.path().join("admission-work.wal")).unwrap(),
            before
        );
    }
    fn open(path: &Path, validator: &ReceiverValidator, boot: u8) -> InboundWorkOwner {
        InboundWorkOwner::open(
            path,
            validator,
            Some("/owned/assessor.sock"),
            501,
            [boot; 16],
        )
        .unwrap()
    }

    #[test]
    fn retained_evidence_cannot_be_reissued_after_the_transport_replay_window_advances() {
        use crate::equivocation::{mesh_content_digest, mesh_replay_digest};
        for terminal in [false, true] {
            let replay = private_dir();
            let work = private_dir();
            let receiver = validator(replay.path());
            let owner = open(work.path(), &receiver, 1);
            let raw = frame();
            assert!(matches!(
                receiver.validate_frame_with_retained_commit(
                    &raw,
                    PEER,
                    130,
                    |message, observer| { owner.commit(PEER, 130, &raw, message, observer) }
                ),
                ValidationOutcome::Admitted(_)
            ));
            if terminal {
                owner
                    .retire(identity(PEER, &raw), Disposition::DownstreamOwned)
                    .unwrap();
            }
            drop(owner);
            drop(receiver);

            // Synthetic, explicitly preauthenticated tracker inputs advance
            // the actual durable window; they make no signature/E2E claim.
            // The retained frame and the later fresh control below use the
            // independent valid DSSE fixtures and the full receiving gate.
            let tracker = AntiEquivocationTracker::open_persistent(replay.path()).unwrap();
            // Content fences now use accepted-admission ordinals across epochs;
            // three large slot jumps cannot age out their 2,049-entry horizon.
            // Advance that real horizon while preserving every rejection,
            // unchanged-journal and fresh-control assertion below.
            for dot in 2..=2_051_u64 {
                let mut control = MeshEvidenceMessage::decode(raw.as_slice()).unwrap();
                control.header.as_mut().unwrap().sequence_dot = dot;
                let content = mesh_content_digest("synthetic-window-control", &dot.to_le_bytes());
                tracker
                    .observe_authenticated(
                        PEER,
                        dot,
                        content,
                        mesh_replay_digest(&content),
                        &control,
                        130,
                    )
                    .unwrap();
            }
            drop(tracker);

            let mut candidate = MeshEvidenceMessage::decode(raw.as_slice()).unwrap();
            let header = candidate.header.as_mut().unwrap();
            header.sequence_dot = 2_052;
            header.message_id = "11234567-89ab-4cde-8fab-0123456789ab".into();
            let reissued = candidate.encode_to_vec();
            let work_path = work.path().join("admission-work.wal");
            let replay_path = replay.path().join("mesh-replay.wal");
            let work_before = fs::read(&work_path).unwrap();
            let replay_before = fs::read(&replay_path).unwrap();
            for _ in 0..2 {
                let receiver = validator(replay.path());
                let owner = open(work.path(), &receiver, 1);
                let before = owner.counts().unwrap();
                let mut called = false;
                let outcome = receiver.validate_frame_with_retained_commit(
                    &reissued,
                    PEER,
                    140,
                    |message, observer| {
                        called = true;
                        owner.commit(PEER, 140, &reissued, message, observer)
                    },
                );
                assert!(
                    called,
                    "control did not reach the durable retained-work gate"
                );
                assert!(
                    matches!(
                        outcome,
                        ValidationOutcome::Rejected {
                            error: ValidationError::ReplayDetected { .. },
                            ..
                        }
                    ),
                    "retained signed evidence was reissued as new work: {outcome:?}"
                );
                assert_eq!(owner.counts().unwrap(), before);
                assert_eq!(fs::read(&work_path).unwrap(), work_before);
                assert_eq!(fs::read(&replay_path).unwrap(), replay_before);
            }

            // The refused new dot remains available for genuinely new signed
            // evidence; retaining history must not turn into blanket refusal.
            let receiver = validator(replay.path());
            let owner = open(work.path(), &receiver, 1);
            let evidence = candidate.evidence.as_mut().unwrap();
            evidence.payload = PAYLOAD.replace("\"NONE\"", "\"OBSERVE_NEXT\"").into_bytes();
            evidence.signatures[0].sig = hex("a1cdfd34fb3778491040eabdaf37644728574f2f360c42e0ed9e27190d513ce3e413d1fbbdf25742b0029a48748c066cc1483a03ceab17b63f4dc6604135800f");
            candidate.payload_digest = blake3::hash(&evidence.payload).as_bytes().to_vec();
            let fresh = candidate.encode_to_vec();
            assert!(matches!(
                receiver.validate_frame_with_retained_commit(
                    &fresh,
                    PEER,
                    140,
                    |message, observer| { owner.commit(PEER, 140, &fresh, message, observer) }
                ),
                ValidationOutcome::Admitted(_)
            ));
        }
    }

    #[test]
    fn held_and_runnable_ownership_counts_survive_completion_and_reopen() {
        let replay = private_dir();
        let work = private_dir();
        let validator = validator(replay.path());
        let old = frame();
        let owner = open(work.path(), &validator, 1);
        assert!(matches!(
            validator
                .validate_frame_with_retained_commit(&old, PEER, 130, |message, observer| owner
                    .commit(PEER, 130, &old, message, observer)),
            ValidationOutcome::Admitted(_)
        ));
        drop(owner);
        let owner = open(work.path(), &validator, 2);
        let mut message = MeshEvidenceMessage::decode(old.as_slice()).unwrap();
        message.header.as_mut().unwrap().sequence_dot = 2;
        let evidence = message.evidence.as_mut().unwrap();
        evidence.payload = PAYLOAD.replace("\"NONE\"", "\"OBSERVE_NEXT\"").into_bytes();
        // Second independent Python cryptography/OpenSSL signature from the
        // established persistent-receiver fixture set, not a production signer.
        evidence.signatures[0].sig = hex("a1cdfd34fb3778491040eabdaf37644728574f2f360c42e0ed9e27190d513ce3e413d1fbbdf25742b0029a48748c066cc1483a03ceab17b63f4dc6604135800f");
        message.payload_digest = blake3::hash(&evidence.payload).as_bytes().to_vec();
        let expected = evidence.encode_to_vec();
        let fresh = message.encode_to_vec();
        assert!(matches!(
            validator.validate_frame_with_retained_commit(
                &fresh,
                PEER,
                140,
                |message, observer| owner.commit(PEER, 140, &fresh, message, observer)
            ),
            ValidationOutcome::Admitted(_)
        ));
        assert_eq!(
            owner.counts().unwrap(),
            InboundWorkCounts {
                retained_pending: 2,
                runnable: 1,
                held_without_current_boot_proof: 1,
                held_for_assessor_contract: 0,
                held_for_legacy_replay: 0,
            }
        );
        let delivery = owner.next_delivery(&validator).unwrap().unwrap();
        assert_eq!(delivery.envelope, expected);
        assert_eq!(delivery.identity, identity(PEER, &fresh));
        owner
            .retire(delivery.identity, Disposition::DownstreamOwned)
            .unwrap();
        assert_eq!(
            owner.counts().unwrap(),
            InboundWorkCounts {
                retained_pending: 1,
                runnable: 0,
                held_without_current_boot_proof: 1,
                held_for_assessor_contract: 0,
                held_for_legacy_replay: 0,
            }
        );
        drop(owner);
        let owner = open(work.path(), &validator, 2);
        assert_eq!(
            owner.counts().unwrap(),
            InboundWorkCounts {
                retained_pending: 1,
                runnable: 0,
                held_without_current_boot_proof: 1,
                held_for_assessor_contract: 0,
                held_for_legacy_replay: 0,
            }
        );
        assert!(owner.next_delivery(&validator).unwrap().is_none());
        assert_eq!(
            owner.owned_state(PEER, &old).unwrap(),
            Some(WorkState::Pending)
        );
        assert_eq!(
            owner.owned_state(PEER, &fresh).unwrap(),
            Some(WorkState::Terminal(Disposition::DownstreamOwned))
        );
    }

    #[test]
    fn old_boot_classification_cannot_bypass_recovery_authentication() {
        let replay = private_dir();
        let work = private_dir();
        let validator = validator(replay.path());
        let owner = open(work.path(), &validator, 1);
        let mut message = MeshEvidenceMessage::decode(frame().as_slice()).unwrap();
        message.evidence.as_mut().unwrap().signatures[0].sig[0] ^= 1;
        // Inject a checksummed storage fault: valid journal bytes,
        // invalid origin signature. The recovery path must still reject it.
        owner
            .commit(PEER, 130, &message.encode_to_vec(), &message, PEER)
            .unwrap();
        let before_work = fs::read(work.path().join("admission-work.wal")).unwrap();
        let before_replay = fs::read(replay.path().join("mesh-replay.wal")).unwrap();
        drop(owner);
        assert!(InboundWorkOwner::open(
            work.path(),
            &validator,
            Some("/owned/assessor.sock"),
            501,
            [2; 16]
        )
        .is_err());
        assert_eq!(
            fs::read(work.path().join("admission-work.wal")).unwrap(),
            before_work
        );
        assert_eq!(
            fs::read(replay.path().join("mesh-replay.wal")).unwrap(),
            before_replay
        );
    }

    #[test]
    fn committed_work_before_replay_failure_recovers_and_terminal_history_remains() {
        let replay = private_dir();
        let work = private_dir();
        let validator = validator(replay.path());
        let owner = open(work.path(), &validator, 1);
        let raw = frame();
        let before = fs::read(replay.path().join("mesh-replay.wal")).unwrap();
        let outcome =
            validator.validate_frame_with_retained_commit(&raw, PEER, 130, |message, observer| {
                owner.commit(PEER, 130, &raw, message, observer)?;
                // Deterministic cut after work sync, before any replay WAL append.
                Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "injected admission cut",
                ))
            });
        assert!(matches!(
            outcome,
            ValidationOutcome::Rejected {
                error: ValidationError::ReplayStateUnavailable,
                ..
            }
        ));
        assert_eq!(
            fs::read(replay.path().join("mesh-replay.wal")).unwrap(),
            before
        );
        assert_eq!(owner.pending_count().unwrap(), 1);
        drop(owner);
        drop(validator);
        let validator = self::validator(replay.path());
        let owner = open(work.path(), &validator, 1);
        assert!(
            fs::metadata(replay.path().join("mesh-replay.wal"))
                .unwrap()
                .len()
                > before.len() as u64
        );
        assert!(matches!(
            validator.validate_frame(&raw, PEER, 140),
            ValidationOutcome::Rejected {
                error: ValidationError::ReplayDetected { .. },
                ..
            }
        ));
        let admitted = match validator.authenticate_retained_frame(&raw, PEER, 130) {
            ValidationOutcome::Admitted(admitted) => admitted,
            _ => panic!("retained signature failed"),
        };
        assert_eq!(admitted.trust_status, TrustStatus::RemoteObservationOnly);
        assert!(!admitted.grants_local_action_authority);
        let delivery = owner.next_delivery(&validator).unwrap().unwrap();
        let expected = MeshEvidenceMessage::decode(raw.as_slice())
            .unwrap()
            .evidence
            .unwrap()
            .encode_to_vec();
        assert_eq!(delivery.envelope, expected);
        let pending_bytes = fs::read(work.path().join("admission-work.wal")).unwrap();
        owner
            .retire(delivery.identity, Disposition::DownstreamOwned)
            .unwrap();
        assert!(fs::read(work.path().join("admission-work.wal"))
            .unwrap()
            .starts_with(&pending_bytes));
        drop(owner);
        drop(validator);
        let validator = self::validator(replay.path());
        let owner = open(work.path(), &validator, 1);
        assert_eq!(owner.pending_count().unwrap(), 0);
        assert!(owner.next_delivery(&validator).unwrap().is_none());
        assert!(matches!(
            validator.validate_frame(&raw, PEER, 150),
            ValidationOutcome::Rejected {
                error: ValidationError::ReplayDetected { .. },
                ..
            }
        ));
    }

    #[test]
    fn work_storage_refusal_precedes_replay_and_retry_recovers() {
        let replay = private_dir();
        let work = private_dir();
        let validator = validator(replay.path());
        let owner = open(work.path(), &validator, 1);
        let raw = frame();
        let wal = work.path().join("admission-work.wal");
        let before_work = fs::read(&wal).unwrap();
        let before_replay = fs::read(replay.path().join("mesh-replay.wal")).unwrap();
        fs::set_permissions(&wal, fs::Permissions::from_mode(0o400)).unwrap();
        assert!(matches!(
            validator
                .validate_frame_with_retained_commit(&raw, PEER, 130, |message, observer| owner
                    .commit(PEER, 130, &raw, message, observer)),
            ValidationOutcome::Rejected {
                error: ValidationError::ReplayStateUnavailable,
                ..
            }
        ));
        assert_eq!(fs::read(&wal).unwrap(), before_work);
        assert_eq!(
            fs::read(replay.path().join("mesh-replay.wal")).unwrap(),
            before_replay
        );
        drop(owner);
        fs::set_permissions(&wal, fs::Permissions::from_mode(0o600)).unwrap();
        let owner = open(work.path(), &validator, 1);
        assert!(matches!(
            validator
                .validate_frame_with_retained_commit(&raw, PEER, 140, |message, observer| owner
                    .commit(PEER, 140, &raw, message, observer)),
            ValidationOutcome::Admitted(_)
        ));
        assert_eq!(owner.pending_count().unwrap(), 1);
    }

    #[test]
    fn reboot_and_destination_changes_cannot_renew_or_discard_pending_work() {
        let replay = private_dir();
        let work = private_dir();
        let validator = validator(replay.path());
        let owner = open(work.path(), &validator, 1);
        let raw = frame();
        assert!(matches!(
            validator
                .validate_frame_with_retained_commit(&raw, PEER, 130, |message, observer| owner
                    .commit(PEER, 130, &raw, message, observer)),
            ValidationOutcome::Admitted(_)
        ));
        let before = fs::read(work.path().join("admission-work.wal")).unwrap();
        drop(owner);
        let owner = open(work.path(), &validator, 2);
        assert!(owner.next_delivery(&validator).unwrap().is_none());
        assert_eq!(owner.pending_count().unwrap(), 1);
        assert_eq!(
            owner.counts().unwrap(),
            InboundWorkCounts {
                retained_pending: 1,
                runnable: 0,
                held_without_current_boot_proof: 1,
                held_for_assessor_contract: 0,
                held_for_legacy_replay: 0,
            }
        );
        assert!(
            owner
                .retire(identity(PEER, &raw), Disposition::Expired)
                .is_err(),
            "missing current-boot proof was treated as a terminal expiry"
        );
        assert_eq!(
            owner.owned_state(PEER, &raw).unwrap(),
            Some(WorkState::Pending)
        );
        drop(owner);
        assert!(InboundWorkOwner::open(
            work.path(),
            &validator,
            Some("/different/assessor.sock"),
            501,
            [1; 16]
        )
        .is_err());
        assert!(InboundWorkOwner::open(
            work.path(),
            &validator,
            Some("/owned/assessor.sock"),
            502,
            [1; 16]
        )
        .is_err());
        assert_eq!(
            fs::read(work.path().join("admission-work.wal")).unwrap(),
            before
        );
    }
    fn v2_frame() -> Vec<u8> {
        use ed25519_dalek::{Signer, SigningKey};
        let key = SigningKey::from_bytes(&[0x11; 32]);
        let anchor = [
            b"\x0a\x24".as_slice(),
            b"01010101-0101-0101-0101-010101010101",
            b"\x12\x02",
            b"42",
            b"\x18\x01\x20\x2a\x28\x09",
        ]
        .concat();
        let mut exec = vec![];
        prost::encoding::bytes::encode(1, &anchor, &mut exec);
        prost::encoding::string::encode(2, &"/usr/bin/sleep".to_string(), &mut exec);
        let mut inner =
            b"\x0a\x01x\x12\x0a\x08\x01\x10\x02\x18\x03\x20\x04\x28\x09\x18\x01\x20\x01".to_vec();
        prost::encoding::bytes::encode(5, &exec, &mut inner);
        let timing = crate::freshness::OriginTimingBinding {
            origin_boot_id: [1; 16],
            origin_clock_domain: 2,
            sample_origin_ns: 7,
            sample_utc_ns: 18,
            clock_uncertainty_ns: 0,
            sample_span_ns: 0,
            valid_until_utc_ns: 20,
            clock_quality: 1,
        };
        let mut payload = vec![];
        crate::observation_v2::encode(
            crate::observation_v2::ObservationEncoding::V1Proto,
            &inner,
            &timing,
            &mut payload,
        )
        .unwrap();
        let mut message = MeshEvidenceMessage::decode(frame().as_slice()).unwrap();
        message.payload_digest = blake3::hash(&payload).as_bytes().to_vec();
        let evidence = message.evidence.as_mut().unwrap();
        evidence.payload_type = crate::observation_v2::PAYLOAD_TYPE.into();
        evidence.payload = payload;
        evidence.signatures[0].sig = key
            .sign(&crate::validator::compute_dsse_pae(
                &evidence.payload_type,
                &evidence.payload,
            ))
            .to_bytes()
            .to_vec();
        message.encode_to_vec()
    }
    #[test]
    fn explicit_origin_domain_never_subtracts_transport_monotonic_from_boottime() {
        let replay = private_dir();
        let receiver = validator(replay.path());
        let result = receiver.authenticate_retained_frame(&v2_frame(), PEER, 130);
        assert!(
            matches!(result, ValidationOutcome::Admitted(_)),
            "{result:?}"
        );
        let admitted = result.unwrap();
        assert_eq!(admitted.trust_status, TrustStatus::RemoteObservationOnly);
        assert!(!admitted.grants_local_action_authority);
    }

    #[cfg(not(target_os = "linux"))]
    #[test]
    fn unknown_actual_clock_cannot_commit_v2_custody_or_consume_replay() {
        let replay = private_dir();
        let work = private_dir();
        let receiver = validator(replay.path());
        let owner = open(work.path(), &receiver, 1);
        let raw = v2_frame();
        let before = fs::read(work.path().join("admission-work.wal")).unwrap();
        let result =
            receiver.validate_frame_with_retained_commit(&raw, PEER, 130, |message, observer| {
                owner.commit(PEER, 130, &raw, message, observer)
            });
        assert!(result.is_rejected(), "{result:?}");
        assert_eq!(owner.pending_count().unwrap(), 0);
        assert_eq!(
            fs::read(work.path().join("admission-work.wal")).unwrap(),
            before
        );
        // Public admission still accepts the same transport dot after the failed
        // custody transaction; historical authentication alone bypasses replay.
        assert!(receiver.validate_frame(&raw, PEER, 130).is_admitted());
    }

    #[test]
    fn historical_v2_custody_without_first_lease_cannot_be_promoted_on_reopen() {
        let replay = private_dir();
        let work = private_dir();
        let receiver = validator(replay.path());
        let owner = open(work.path(), &receiver, 1);
        let raw = v2_frame();
        let mut context = [0; MAX_CONTEXT_BYTES];
        context[..8].copy_from_slice(CONTEXT_MAGIC);
        context[8..10].copy_from_slice(&(PEER.len() as u16).to_le_bytes());
        context[12..20].copy_from_slice(&130u64.to_le_bytes());
        context[20..36].copy_from_slice(&[1; 16]);
        context[36..68].copy_from_slice(&owner.enrollment);
        context[68..100].copy_from_slice(&owner.destination);
        context[FIXED_CONTEXT..FIXED_CONTEXT + PEER.len()].copy_from_slice(PEER.as_bytes());
        owner
            .lock()
            .unwrap()
            .journal
            .append(
                identity(PEER, &raw),
                &context[..FIXED_CONTEXT + PEER.len()],
                &raw,
            )
            .unwrap();
        drop(owner);
        let before = fs::read(work.path().join("admission-work.wal")).unwrap();
        assert!(InboundWorkOwner::open(
            work.path(),
            &receiver,
            Some("/owned/assessor.sock"),
            501,
            [1; 16]
        )
        .is_err());
        assert_eq!(
            fs::read(work.path().join("admission-work.wal")).unwrap(),
            before
        );
        assert!(!work.path().join("origin-freshness").exists());
    }
    #[test]
    fn retained_relay_entry_refuses_empty_or_over_limit_before_decoding() {
        let replay = private_dir();
        let work = private_dir();
        let receiver = validator(replay.path());
        let owner = open(work.path(), &receiver, 1);
        let before = fs::read(work.path().join("admission-work.wal")).unwrap();
        let oversized = EvidenceObject {
            payload_type: "application/vnd.kargus.observation.v1+proto".into(),
            payload: vec![0; 65536],
            signatures: vec![],
        }
        .encode_to_vec();
        for raw in [vec![], oversized] {
            assert!(owner
                .check_retained_origin_freshness(&raw, &receiver)
                .is_err());
            assert_eq!(
                fs::read(work.path().join("admission-work.wal")).unwrap(),
                before
            );
        }
    }
}
