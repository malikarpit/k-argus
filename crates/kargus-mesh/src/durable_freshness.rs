// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
// Copyright (c) 2026 Arpit. All rights reserved.

//! Selected durable freshness generations over the existing private journal.
//! Caller authenticates exact DSSE/enrollment and supplies actual clock samples.
//! This owner neither authenticates a caller nor grants action authority.
//! The inherited selected head detects lost/truncated committed suffixes, not a
//! coherent rollback of every private WAL/head/guard file. External owner-cut
//! witnessing and retention/compaction remain separate qualification scopes.
use crate::admission_work::{AdmissionJournal, Disposition, WorkIdentity, WorkState};
use crate::codec::MAX_FRAME_SIZE;
use crate::freshness::{
    FreshnessError, FreshnessLease, LeaseCheckpoint, OriginClockDomain, OriginTimingBinding,
    ReceiverSample,
};
use std::{collections::HashMap, io, path::Path};
use thiserror::Error;

const MAGIC: &[u8; 8] = b"KGMFLW01";
const CONTEXT_LEN: usize = 240;
#[derive(Debug, Error)]
pub enum DurableFreshnessError {
    #[error("durable freshness ownership unavailable: {0}")]
    Storage(#[from] io::Error),
    #[error("origin freshness refused: {0}")]
    Freshness(#[from] FreshnessError),
    #[error("origin freshness was durably invalidated; historical bytes retained")]
    Closed,
}
struct Selected {
    id: [u8; 32],
    generation: u64,
    facts: [u8; 32],
    checkpoint: [u8; 160],
    closed: bool,
}
pub struct DurableFreshnessOwner {
    journal: AdmissionJournal,
    selected: HashMap<[u8; 32], Selected>,
    context: [u8; CONTEXT_LEN],
    frame: Vec<u8>,
}
impl DurableFreshnessOwner {
    pub fn open(root: &Path, enrollment: [u8; 32], max_bytes: usize) -> io::Result<Self> {
        let mut journal = AdmissionJournal::open(root, enrollment, max_bytes)?;
        let mut inventory = vec![
            WorkIdentity {
                identity: [0; 32],
                state: WorkState::Pending
            };
            journal.entry_count()
        ];
        let count = journal.inventory_in_commit_order_into(&mut inventory)?;
        let mut owner = Self {
            journal,
            selected: HashMap::new(),
            context: [0; CONTEXT_LEN],
            frame: vec![0; MAX_FRAME_SIZE],
        };
        for entry in &inventory[..count] {
            let read =
                owner
                    .journal
                    .read_into(entry.identity, &mut owner.context, &mut owner.frame)?;
            if read.context_len != CONTEXT_LEN || &owner.context[..8] != MAGIC {
                return Err(invalid("unsupported durable freshness generation"));
            }
            let digest = *blake3::hash(&owner.frame[..read.frame_len]).as_bytes();
            let generation = u64::from_le_bytes(owner.context[8..16].try_into().unwrap());
            let previous: [u8; 32] = owner.context[16..48].try_into().unwrap();
            let facts: [u8; 32] = owner.context[48..80].try_into().unwrap();
            let checkpoint: [u8; 160] = owner.context[80..].try_into().unwrap();
            LeaseCheckpoint::decode(&checkpoint).map_err(io::Error::other)?;
            if checkpoint[16..48] != digest
                || generation == 0
                || record_id(digest, &owner.context) != entry.identity
            {
                return Err(invalid("freshness generation identity/frame mismatch"));
            }
            match owner.selected.get(&digest) {
                None if generation == 1 && previous == [0; 32] => {}
                Some(old)
                    if !old.closed
                        && old.generation.checked_add(1) == Some(generation)
                        && old.id == previous
                        && old.facts == facts
                        && old.checkpoint[64..80] == checkpoint[64..80]
                        && value(&checkpoint, 80) >= value(&old.checkpoint, 80)
                        && value(&checkpoint, 104) >= value(&old.checkpoint, 104)
                        && (old.checkpoint[48..64] != checkpoint[48..64]
                            || (value(&checkpoint, 88) == value(&old.checkpoint, 88)
                                && value(&checkpoint, 96) >= value(&old.checkpoint, 96))) => {}
                _ => return Err(invalid("freshness generation chain changed or revived")),
            }
            if !matches!(
                entry.state,
                WorkState::Pending | WorkState::Terminal(Disposition::Revoked)
            ) {
                return Err(invalid("unsupported freshness disposition"));
            }
            owner.selected.insert(
                digest,
                Selected {
                    id: entry.identity,
                    generation,
                    facts,
                    checkpoint,
                    closed: entry.state != WorkState::Pending,
                },
            );
        }
        Ok(owner)
    }

    /// Verify selected historical custody only. This never issues a deadline.
    /// Recovery uses it to refuse a missing first lease instead of minting one.
    pub fn verify_retained_binding(&mut self, raw: &[u8]) -> io::Result<bool> {
        validate_frame_size(raw)?;
        let digest = *blake3::hash(raw).as_bytes();
        let Some(old) = self.selected.get(&digest) else {
            return Ok(false);
        };
        let read = self
            .journal
            .read_into(old.id, &mut self.context, &mut self.frame)?;
        if read.context_len != CONTEXT_LEN
            || &self.frame[..read.frame_len] != raw
            || self.context[80..] != old.checkpoint
        {
            return Err(invalid("selected freshness history changed"));
        }
        Ok(true)
    }

    /// Return a live BOOTTIME deadline only after committing its new generation.
    /// An unchanged original expiry is retained through retry/reopen/reboot.
    pub fn check_authenticated(
        &mut self,
        raw: &[u8],
        origin: &OriginTimingBinding,
        expected_boot: [u8; 16],
        domain: OriginClockDomain,
        validity: u64,
        receiver: &ReceiverSample,
    ) -> Result<u64, DurableFreshnessError> {
        validate_frame_size(raw)?;
        let digest = *blake3::hash(raw).as_bytes();
        let facts = facts_hash(origin, expected_boot, domain, validity);
        let (generation, previous, lease) = if let Some(old) = self.selected.get(&digest) {
            // Re-read through journal ownership/head checks, including closed
            // history: a memory cache never replaces selected durable bytes.
            let read = self
                .journal
                .read_into(old.id, &mut self.context, &mut self.frame)?;
            if read.context_len != CONTEXT_LEN
                || &self.frame[..read.frame_len] != raw
                || self.context[48..80] != facts
                || self.context[80..] != old.checkpoint
            {
                return Err(invalid("freshness input or selected bytes changed").into());
            }
            if old.closed {
                return Err(DurableFreshnessError::Closed);
            }
            let next = old
                .generation
                .checked_add(1)
                .ok_or_else(|| invalid("freshness generation overflow"))?;
            let previous = old.id;
            let checkpoint = LeaseCheckpoint::decode(&old.checkpoint)?;
            let lease = match FreshnessLease::resume(checkpoint, receiver, digest) {
                Ok(lease) => lease,
                Err(error) => {
                    // A durable terminal fact survives a later earlier-clock
                    // sample or reboot; the last valid checkpoint cannot revive.
                    self.journal.retire(previous, Disposition::Revoked)?;
                    self.selected.get_mut(&digest).unwrap().closed = true;
                    return Err(error.into());
                }
            };
            (next, previous, lease)
        } else {
            (
                1,
                [0; 32],
                FreshnessLease::admit_in_domain(
                    origin,
                    expected_boot,
                    domain,
                    validity,
                    receiver,
                    digest,
                )?,
            )
        };
        let checkpoint = lease.into_checkpoint().encode();
        // V1 checkpoint offsets are declared in the timing contract. The first
        // same-boot deadline stays immutable, but a wider current clock bound
        // must shorten the deadline released to an in-flight I/O operation.
        let budget = value(&checkpoint, 64)
            .checked_sub(value(&checkpoint, 104))
            .and_then(|n| n.checked_sub(value(&checkpoint, 72)))
            .and_then(|n| n.checked_sub(value(&checkpoint, 80)))
            .filter(|n| *n > 0)
            .ok_or(FreshnessError::Expired)?;
        let deadline = value(&checkpoint, 96)
            .checked_add(budget)
            .ok_or(FreshnessError::Overflow)?
            .min(value(&checkpoint, 88));
        self.context[..8].copy_from_slice(MAGIC);
        self.context[8..16].copy_from_slice(&generation.to_le_bytes());
        self.context[16..48].copy_from_slice(&previous);
        self.context[48..80].copy_from_slice(&facts);
        self.context[80..].copy_from_slice(&checkpoint);
        let id = record_id(digest, &self.context);
        self.journal.append(id, &self.context, raw)?;
        self.selected.insert(
            digest,
            Selected {
                id,
                generation,
                facts,
                checkpoint,
                closed: false,
            },
        );
        Ok(deadline)
    }
}
fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
fn record_id(digest: [u8; 32], context: &[u8]) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(b"kargus selected freshness generation v1\0");
    h.update(&digest);
    h.update(context);
    *h.finalize().as_bytes()
}
fn facts_hash(
    origin: &OriginTimingBinding,
    boot: [u8; 16],
    domain: OriginClockDomain,
    validity: u64,
) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(b"kargus authenticated original timing facts v1\0");
    h.update(&boot);
    h.update(&(domain as u32).to_le_bytes());
    h.update(&validity.to_le_bytes());
    h.update(&origin.origin_boot_id);
    h.update(&origin.origin_clock_domain.to_le_bytes());
    for n in [
        origin.sample_origin_ns,
        origin.sample_utc_ns,
        origin.clock_uncertainty_ns,
        origin.sample_span_ns,
        origin.valid_until_utc_ns,
    ] {
        h.update(&n.to_le_bytes());
    }
    h.update(&origin.clock_quality.to_le_bytes());
    *h.finalize().as_bytes()
}

fn value(checkpoint: &[u8; 160], offset: usize) -> u64 {
    u64::from_le_bytes(checkpoint[offset..offset + 8].try_into().unwrap())
}

fn validate_frame_size(raw: &[u8]) -> io::Result<()> {
    if raw.is_empty() || raw.len() > MAX_FRAME_SIZE {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "freshness evidence exceeds unchanged frame bounds",
        ));
    }
    Ok(())
}
