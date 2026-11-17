// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
// Copyright (c) 2026 Arpit. All rights reserved.

//! Bounded, single-writer admission/work journal (T05).
//!
//! The caller must authenticate, validate and exclusively reserve the admission
//! identity before append. A committed record owns exact context and frame bytes;
//! it does not authenticate them or grant authority. Replay/ACK coordination is a
//! separate integration step. Terminal records preserve the original bytes.
//!
//! V2 header: magic[8], version:u32, reserved[4], local binding[32], BLAKE3[32].
//! V2 record: magic[8], kind:u8, disposition:u8, context_len:u16, frame_len:u32,
//! identity[32], body BLAKE3[32], header BLAKE3[32], context, frame. Integers are
//! little-endian. Body checksums bind the first 48 header bytes and exact body;
//! header checksums bind the first 80 bytes before lengths are trusted. Accepted
//! kind=1; terminal=2. The unreleased V1 prototype is rejected without rewriting.
//! Compaction is deliberately not implemented here: quota exhaustion refuses new
//! work while preserving reserved terminal-record space and all existing history.
//! A versioned committed-head sidecar now precedes successful publication. It
//! protects the selected prefix and permits recovery of valid later appends; it
//! is not a compaction generation or a coherent multi-file rollback proof.

use crate::admission_head::{self, AdmissionHead, Checkpoint};
use crate::codec::MAX_FRAME_SIZE;
use crate::outbox::DEFAULT_MAX_OUTBOX_BYTES;
use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};

pub const HEADER_LEN: usize = 80;
pub const RECORD_HEADER_LEN: usize = 112;
pub const MAX_CONTEXT_BYTES: usize = 1024;
const HEADER_MAGIC: &[u8; 8] = b"KGMWAL02";
const RECORD_MAGIC: &[u8; 8] = b"KGMWREC2";
const SCRATCH_BYTES: usize = RECORD_HEADER_LEN + MAX_CONTEXT_BYTES + MAX_FRAME_SIZE;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Disposition {
    DownstreamOwned = 1,
    Expired = 2,
    Revoked = 3,
}

impl Disposition {
    fn decode(value: u8) -> io::Result<Self> {
        match value {
            1 => Ok(Self::DownstreamOwned),
            2 => Ok(Self::Expired),
            3 => Ok(Self::Revoked),
            _ => Err(invalid(
                "unknown admission-work disposition; input retained",
            )),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WorkState {
    Pending,
    Terminal(Disposition),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AppendOutcome {
    Committed,
    AlreadyCommitted,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AdmissionRead {
    pub context_len: usize,
    pub frame_len: usize,
    pub state: WorkState,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WorkIdentity {
    pub identity: [u8; 32],
    pub state: WorkState,
}

#[derive(Clone, Copy)]
struct Entry {
    offset: u64,
    context_len: usize,
    frame_len: usize,
    checksum: [u8; 32],
    state: WorkState,
    terminal_offset: Option<u64>,
}

pub struct AdmissionJournal {
    directory: File,
    path: PathBuf,
    file: File,
    _lock: File,
    header: [u8; HEADER_LEN],
    entries: HashMap<[u8; 32], Entry>,
    entry_limit: usize,
    pending: usize,
    length: u64,
    max_bytes: u64,
    scratch: Vec<u8>,
    poisoned: bool,
    head: AdmissionHead,
    checkpoint: Checkpoint,
    recovered_head: bool,
}

impl AdmissionJournal {
    pub fn open(root: &Path, binding: [u8; 32], max_bytes: usize) -> io::Result<Self> {
        if !(HEADER_LEN + 2 * RECORD_HEADER_LEN + 2..=DEFAULT_MAX_OUTBOX_BYTES).contains(&max_bytes)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid admission-work quota",
            ));
        }
        let directory = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_DIRECTORY)
            .open(root)?;
        let metadata = directory.metadata()?;
        if !metadata.is_dir()
            || metadata.uid() != unsafe { libc::geteuid() }
            || metadata.permissions().mode() & 0o7777 != 0o700
        {
            return Err(invalid(
                "admission-work directory must be private and service-owned",
            ));
        }
        let lock = private_options()
            .create(true)
            .truncate(false)
            .open(root.join("admission-work.lock"))?;
        validate_file(&lock)?;
        if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let path = root.join("admission-work.wal");
        AdmissionHead::preflight_data_path(root)?;
        let (mut file, created) = match private_options().create_new(true).open(&path) {
            Ok(file) => (file, true),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                (private_options().open(&path)?, false)
            }
            Err(error) => return Err(error),
        };
        validate_file(&file)?;
        // Lock the data inode too: replacing the lock pathname must not create
        // another live owner of this journal while the original FD is held.
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            return Err(io::Error::last_os_error());
        }
        if created {
            let mut header = [0; HEADER_LEN];
            header[..8].copy_from_slice(HEADER_MAGIC);
            header[8..12].copy_from_slice(&2u32.to_le_bytes());
            header[16..48].copy_from_slice(&binding);
            let checksum = blake3::hash(&header[..48]);
            header[48..].copy_from_slice(checksum.as_bytes());
            file.write_all(&header)?;
            file.sync_data()?;
            directory.sync_all()?;
        }
        let length = file.metadata()?.len();
        if length < HEADER_LEN as u64 || length > max_bytes as u64 {
            return Err(invalid("admission-work length invalid; input retained"));
        }
        file.seek(SeekFrom::Start(0))?;
        let mut header = [0; HEADER_LEN];
        file.read_exact(&mut header)?;
        if &header[..8] != HEADER_MAGIC
            || header[8..12] != 2u32.to_le_bytes()
            || header[12..16] != [0; 4]
            || header[16..48] != binding
            || header[48..] != *blake3::hash(&header[..48]).as_bytes()
        {
            return Err(invalid(
                "admission-work header/version/binding invalid; input retained",
            ));
        }
        let entry_limit = (max_bytes - HEADER_LEN) / (2 * RECORD_HEADER_LEN + 2);
        let initial_root = *blake3::hash(&header).as_bytes();
        let head = AdmissionHead::load(root, initial_root, length)?;
        let recovered_head = head.selected().is_none();
        let mut journal = Self {
            directory,
            path,
            file,
            _lock: lock,
            header,
            entries: HashMap::with_capacity(entry_limit),
            entry_limit,
            pending: 0,
            length,
            max_bytes: max_bytes as u64,
            scratch: vec![0; SCRATCH_BYTES],
            poisoned: false,
            head,
            checkpoint: Checkpoint {
                records: 0,
                length: HEADER_LEN as u64,
                root: initial_root,
            },
            recovered_head,
        };
        journal.recover()?;
        // A complete record whose earlier sync outcome was unknown becomes
        // exposed only after this reopen has established its durability.
        journal.file.sync_data()?;
        journal
            .head
            .initialize(journal.checkpoint, &journal.directory)?;
        Ok(journal)
    }

    pub fn pending_count(&self) -> usize {
        self.pending
    }

    pub fn entry_count(&self) -> usize {
        self.entries.len()
    }

    /// Healthy-store headroom after charging all retained bytes and every
    /// pending terminal receipt. This is a snapshot, not a durable reservation:
    /// the single owner must hold its admission lock while accounting for its
    /// additional future records. Each new entry also needs its own terminal
    /// reserve; append still checks the actual final limits before writing.
    pub fn remaining_capacity(&mut self) -> io::Result<(usize, usize)> {
        self.healthy()?;
        let reserved = (self.pending as u64)
            .checked_mul(RECORD_HEADER_LEN as u64)
            .and_then(|bytes| self.length.checked_add(bytes))
            .ok_or_else(|| invalid("admission-work capacity overflow"))?;
        let bytes = self
            .max_bytes
            .checked_sub(reserved)
            .ok_or_else(|| invalid("admission-work terminal reserve missing"))?;
        let entries = self
            .entry_limit
            .checked_sub(self.entries.len())
            .ok_or_else(|| invalid("admission-work entry limit exceeded"))?;
        Ok((bytes as usize, entries))
    }

    /// Cold-recovery inventory in unspecified order. Includes retained terminal
    /// identities for replay reconciliation; this is not an admission decision.
    /// Caller storage is unchanged unless every retained record verifies.
    pub fn inventory_into(&mut self, output: &mut [WorkIdentity]) -> io::Result<usize> {
        self.healthy()?;
        if output.len() < self.entries.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "admission-work inventory output capacity too small",
            ));
        }
        for (&identity, &entry) in &self.entries {
            if let Err(error) =
                verify_stored_entry(&mut self.file, &mut self.scratch, identity, entry)
            {
                self.poisoned = true;
                return Err(error);
            }
        }
        for (slot, (&identity, entry)) in output.iter_mut().zip(&self.entries) {
            *slot = WorkIdentity {
                identity,
                state: entry.state,
            };
        }
        Ok(self.entries.len())
    }

    /// Verified inventory in original ownership-commit order, including terminal
    /// history. Transport sequence numbers do not establish this local order.
    pub fn inventory_in_commit_order_into(
        &mut self,
        output: &mut [WorkIdentity],
    ) -> io::Result<usize> {
        let count = self.inventory_into(output)?;
        output[..count].sort_unstable_by_key(|work| {
            self.entries
                .get(&work.identity)
                .expect("verified inventory came from entries")
                .offset
        });
        Ok(count)
    }

    pub fn append(
        &mut self,
        identity: [u8; 32],
        context: &[u8],
        frame: &[u8],
    ) -> io::Result<AppendOutcome> {
        self.healthy()?;
        if context.is_empty()
            || context.len() > MAX_CONTEXT_BYTES
            || frame.is_empty()
            || frame.len() > MAX_FRAME_SIZE
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "admission-work body exceeds bounds",
            ));
        }
        let header = record_header(1, 0, identity, context, frame);
        if let Some(entry) = self.entries.get(&identity).copied() {
            if entry.checksum == header[48..80] {
                self.verify_entry(identity, entry)?;
                return Ok(AppendOutcome::AlreadyCommitted);
            }
            return Err(invalid(
                "admission-work identity reused with different bytes",
            ));
        }
        let needed = RECORD_HEADER_LEN as u64 + context.len() as u64 + frame.len() as u64;
        let terminal_reserve = (self.pending as u64 + 1) * RECORD_HEADER_LEN as u64;
        if self.entries.len() >= self.entry_limit
            || needed + terminal_reserve > self.max_bytes - self.length
        {
            return Err(io::Error::new(
                io::ErrorKind::OutOfMemory,
                "admission-work quota including terminal reserve exhausted",
            ));
        }
        let offset = self.length;
        self.write_record(&header, context, frame)?;
        self.entries.insert(
            identity,
            Entry {
                offset,
                context_len: context.len(),
                frame_len: frame.len(),
                checksum: header[48..80].try_into().unwrap(),
                state: WorkState::Pending,
                terminal_offset: None,
            },
        );
        self.pending += 1;
        Ok(AppendOutcome::Committed)
    }

    pub fn retire(&mut self, identity: [u8; 32], disposition: Disposition) -> io::Result<()> {
        self.healthy()?;
        let entry = self.entries.get(&identity).copied().ok_or_else(|| {
            io::Error::new(io::ErrorKind::NotFound, "unknown admission-work identity")
        })?;
        match entry.state {
            WorkState::Terminal(old) if old == disposition => {
                self.verify_entry(identity, entry)?;
                return Ok(());
            }
            WorkState::Terminal(_) => {
                return Err(invalid("admission-work terminal reason cannot change"))
            }
            WorkState::Pending => {}
        }
        self.verify_entry(identity, entry)?;
        let header = record_header(2, disposition as u8, identity, &[], &[]);
        let terminal_offset = self.length;
        self.write_record(&header, &[], &[])?;
        let entry = self.entries.get_mut(&identity).unwrap();
        entry.state = WorkState::Terminal(disposition);
        entry.terminal_offset = Some(terminal_offset);
        self.pending -= 1;
        Ok(())
    }

    pub fn read_into(
        &mut self,
        identity: [u8; 32],
        context: &mut [u8],
        frame: &mut [u8],
    ) -> io::Result<AdmissionRead> {
        self.healthy()?;
        let entry = *self.entries.get(&identity).ok_or_else(|| {
            io::Error::new(io::ErrorKind::NotFound, "unknown admission-work identity")
        })?;
        if context.len() < entry.context_len || frame.len() < entry.frame_len {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "admission-work output capacity too small",
            ));
        }
        let body_len = entry.context_len + entry.frame_len;
        self.verify_entry(identity, entry)?;
        context[..entry.context_len].copy_from_slice(&self.scratch[..entry.context_len]);
        frame[..entry.frame_len].copy_from_slice(&self.scratch[entry.context_len..body_len]);
        Ok(AdmissionRead {
            context_len: entry.context_len,
            frame_len: entry.frame_len,
            state: entry.state,
        })
    }

    /// Missing identity is distinct from a missing/unhealthy journal pathname.
    /// A negative ownership lookup is valid only after store health is proved.
    pub fn read_optional_into(
        &mut self,
        identity: [u8; 32],
        context: &mut [u8],
        frame: &mut [u8],
    ) -> io::Result<Option<AdmissionRead>> {
        self.healthy()?;
        if !self.entries.contains_key(&identity) {
            return Ok(None);
        }
        self.read_into(identity, context, frame).map(Some)
    }

    fn verify_entry(&mut self, identity: [u8; 32], entry: Entry) -> io::Result<()> {
        let result = verify_stored_entry(&mut self.file, &mut self.scratch, identity, entry);
        if result.is_err() {
            self.poisoned = true;
        }
        result
    }

    fn healthy(&mut self) -> io::Result<()> {
        if self.poisoned {
            return Err(invalid("admission-work state uncertain; reopen required"));
        }
        let result = (|| {
            self.head.check()?;
            validate_file(&self.file)?;
            validate_file(&self._lock)?;
            let held = self.file.metadata()?;
            let named = fs::symlink_metadata(&self.path)?;
            if !named.is_file()
                || held.dev() != named.dev()
                || held.ino() != named.ino()
                || held.len() != self.length
            {
                return Err(invalid(
                    "admission-work pathname or length changed; input retained",
                ));
            }
            let mut header = [0; HEADER_LEN];
            self.file.seek(SeekFrom::Start(0))?;
            self.file.read_exact(&mut header)?;
            if header != self.header {
                return Err(invalid(
                    "admission-work binding/header changed; input retained",
                ));
            }
            Ok(())
        })();
        if result.is_err() {
            self.poisoned = true;
        }
        result
    }

    fn write_record(
        &mut self,
        header: &[u8; RECORD_HEADER_LEN],
        context: &[u8],
        frame: &[u8],
    ) -> io::Result<()> {
        let next =
            self.length + RECORD_HEADER_LEN as u64 + context.len() as u64 + frame.len() as u64;
        if next > self.max_bytes {
            return Err(io::Error::new(
                io::ErrorKind::OutOfMemory,
                "admission-work quota exhausted",
            ));
        }
        let result = (|| {
            self.file.seek(SeekFrom::Start(self.length))?;
            self.file.write_all(header)?;
            self.file.write_all(context)?;
            self.file.write_all(frame)?;
            self.file.sync_data()?;
            self.head.advance(
                Checkpoint {
                    records: self
                        .checkpoint
                        .records
                        .checked_add(1)
                        .ok_or_else(|| invalid("committed head record count overflow"))?,
                    length: next,
                    root: admission_head::chain(self.checkpoint.root, header, context, frame),
                },
                &self.directory,
            )
        })();
        if let Err(error) = result {
            // A partial/unknown append is never rolled back in the live process.
            self.poisoned = true;
            return Err(error);
        }
        self.length = next;
        self.checkpoint = self.head.selected().expect("successful head publication");
        Ok(())
    }

    fn recover(&mut self) -> io::Result<()> {
        let mut offset = HEADER_LEN as u64;
        self.verify_recovery_checkpoint(offset)?;
        while offset < self.length {
            let remaining = self.length - offset;
            self.file.seek(SeekFrom::Start(offset))?;
            if remaining < RECORD_HEADER_LEN as u64 {
                return self.recover_torn_suffix(offset);
            }
            let mut header = [0; RECORD_HEADER_LEN];
            self.file.read_exact(&mut header)?;
            if header[80..] != *blake3::hash(&header[..80]).as_bytes() {
                return Err(invalid(
                    "admission-work header checksum invalid; input retained",
                ));
            }
            let kind = header[8];
            let reason = header[9];
            let context_len = u16::from_le_bytes(header[10..12].try_into().unwrap()) as usize;
            let frame_len = u32::from_le_bytes(header[12..16].try_into().unwrap()) as usize;
            if &header[..8] != RECORD_MAGIC
                || !matches!(kind, 1 | 2)
                || (kind == 1
                    && (reason != 0
                        || context_len == 0
                        || context_len > MAX_CONTEXT_BYTES
                        || frame_len == 0
                        || frame_len > MAX_FRAME_SIZE))
                || (kind == 2 && (context_len != 0 || frame_len != 0))
            {
                return Err(invalid("invalid admission-work record; input retained"));
            }
            if kind == 2 {
                Disposition::decode(reason)?;
            }
            let body_len = context_len + frame_len;
            let next = offset + RECORD_HEADER_LEN as u64 + body_len as u64;
            if next > self.length {
                return self.recover_torn_suffix(offset);
            }
            self.file.read_exact(&mut self.scratch[..body_len])?;
            let identity = header[16..48].try_into().unwrap();
            let expected = record_header(
                kind,
                reason,
                identity,
                &self.scratch[..context_len],
                &self.scratch[context_len..body_len],
            );
            if header != expected {
                return Err(invalid("admission-work checksum invalid; input retained"));
            }
            if kind == 1 {
                if self.entries.len() >= self.entry_limit || self.entries.contains_key(&identity) {
                    return Err(invalid(
                        "duplicate/excess admission-work identity; input retained",
                    ));
                }
                self.entries.insert(
                    identity,
                    Entry {
                        offset,
                        context_len,
                        frame_len,
                        checksum: header[48..80].try_into().unwrap(),
                        state: WorkState::Pending,
                        terminal_offset: None,
                    },
                );
                self.pending += 1;
            } else {
                let entry = self.entries.get_mut(&identity).ok_or_else(|| {
                    invalid("admission-work receipt has no admission; input retained")
                })?;
                if entry.state != WorkState::Pending {
                    return Err(invalid("duplicate admission-work receipt; input retained"));
                }
                entry.state = WorkState::Terminal(Disposition::decode(reason)?);
                entry.terminal_offset = Some(offset);
                self.pending -= 1;
            }
            self.checkpoint = Checkpoint {
                records: self
                    .checkpoint
                    .records
                    .checked_add(1)
                    .ok_or_else(|| invalid("committed head record count overflow"))?,
                length: next,
                root: admission_head::chain(
                    self.checkpoint.root,
                    &header,
                    &self.scratch[..context_len],
                    &self.scratch[context_len..body_len],
                ),
            };
            offset = next;
            self.verify_recovery_checkpoint(offset)?;
        }
        if !self.recovered_head {
            return Err(invalid("committed head prefix not proved; input retained"));
        }
        if self.length + self.pending as u64 * RECORD_HEADER_LEN as u64 > self.max_bytes {
            return Err(invalid(
                "admission-work terminal reserve missing; input retained",
            ));
        }
        Ok(())
    }

    fn recover_torn_suffix(&mut self, offset: u64) -> io::Result<()> {
        if !self.recovered_head {
            return Err(invalid(
                "cannot truncate before proving committed head; input retained",
            ));
        }
        let count = (self.length - offset) as usize;
        if count > self.scratch.len() {
            return Err(invalid("unbounded admission-work suffix; input retained"));
        }
        self.file.seek(SeekFrom::Start(offset))?;
        self.file.read_exact(&mut self.scratch[..count])?;
        let prefix = count.min(RECORD_MAGIC.len());
        if self.scratch[..prefix] != RECORD_MAGIC[..prefix]
            || (count > 8 && !matches!(self.scratch[8], 1 | 2))
        {
            return Err(invalid("unknown admission-work suffix; input retained"));
        }
        if count > 9
            && ((self.scratch[8] == 1 && self.scratch[9] != 0)
                || (self.scratch[8] == 2 && Disposition::decode(self.scratch[9]).is_err()))
        {
            return Err(invalid(
                "invalid admission-work suffix disposition; input retained",
            ));
        }
        if count >= 16 {
            let context_len = u16::from_le_bytes(self.scratch[10..12].try_into().unwrap()) as usize;
            let frame_len = u32::from_le_bytes(self.scratch[12..16].try_into().unwrap()) as usize;
            if (self.scratch[8] == 1
                && (context_len == 0
                    || context_len > MAX_CONTEXT_BYTES
                    || frame_len == 0
                    || frame_len > MAX_FRAME_SIZE))
                || (self.scratch[8] == 2 && (context_len != 0 || frame_len != 0))
            {
                return Err(invalid(
                    "invalid admission-work suffix bounds; input retained",
                ));
            }
        }
        if count > 80 {
            let available = (count - 80).min(32);
            let checksum = blake3::hash(&self.scratch[..80]);
            if self.scratch[80..80 + available] != checksum.as_bytes()[..available] {
                return Err(invalid(
                    "invalid admission-work suffix header checksum; input retained",
                ));
            }
        }
        if offset + self.pending as u64 * RECORD_HEADER_LEN as u64 > self.max_bytes {
            return Err(invalid(
                "admission-work terminal reserve missing; input retained",
            ));
        }
        // Preserve the exact failed append before truncating a known final tear.
        // An existing archive refuses recovery rather than overwriting evidence.
        let mut archive = private_options()
            .create_new(true)
            .open(self.path.with_extension("torn"))?;
        archive.write_all(&self.scratch[..count])?;
        archive.sync_data()?;
        self.directory.sync_all()?;
        self.file.set_len(offset)?;
        self.file.sync_data()?;
        self.length = offset;
        if self.length + self.pending as u64 * RECORD_HEADER_LEN as u64 > self.max_bytes {
            return Err(invalid(
                "admission-work terminal reserve missing; suffix retained",
            ));
        }
        Ok(())
    }

    fn verify_recovery_checkpoint(&mut self, offset: u64) -> io::Result<()> {
        if let Some(selected) = self.head.selected() {
            if offset == selected.length {
                if self.checkpoint != selected {
                    return Err(invalid(
                        "committed head prefix digest/count mismatch; input retained",
                    ));
                }
                self.recovered_head = true;
            } else if offset > selected.length && !self.recovered_head {
                return Err(invalid(
                    "committed head is not a valid record boundary; input retained",
                ));
            }
        }
        Ok(())
    }
}

fn verify_stored_entry(
    file: &mut File,
    scratch: &mut [u8],
    identity: [u8; 32],
    entry: Entry,
) -> io::Result<()> {
    let mut header = [0; RECORD_HEADER_LEN];
    let body_len = entry.context_len + entry.frame_len;
    file.seek(SeekFrom::Start(entry.offset))?;
    file.read_exact(&mut header)?;
    file.read_exact(&mut scratch[..body_len])?;
    if header
        != record_header(
            1,
            0,
            identity,
            &scratch[..entry.context_len],
            &scratch[entry.context_len..body_len],
        )
        || header[48..80] != entry.checksum
    {
        return Err(invalid(
            "admission-work changed after open; caller output retained",
        ));
    }
    if let WorkState::Terminal(reason) = entry.state {
        let offset = entry
            .terminal_offset
            .ok_or_else(|| invalid("admission-work terminal proof missing"))?;
        file.seek(SeekFrom::Start(offset))?;
        file.read_exact(&mut header)?;
        if header != record_header(2, reason as u8, identity, &[], &[]) {
            return Err(invalid(
                "admission-work terminal proof changed; caller output retained",
            ));
        }
    }
    Ok(())
}

fn record_header(
    kind: u8,
    reason: u8,
    identity: [u8; 32],
    context: &[u8],
    frame: &[u8],
) -> [u8; RECORD_HEADER_LEN] {
    let mut header = [0; RECORD_HEADER_LEN];
    header[..8].copy_from_slice(RECORD_MAGIC);
    header[8] = kind;
    header[9] = reason;
    header[10..12].copy_from_slice(&(context.len() as u16).to_le_bytes());
    header[12..16].copy_from_slice(&(frame.len() as u32).to_le_bytes());
    header[16..48].copy_from_slice(&identity);
    let mut hasher = blake3::Hasher::new();
    hasher.update(&header[..48]);
    hasher.update(context);
    hasher.update(frame);
    header[48..80].copy_from_slice(hasher.finalize().as_bytes());
    let header_checksum = blake3::hash(&header[..80]);
    header[80..].copy_from_slice(header_checksum.as_bytes());
    header
}

fn private_options() -> OpenOptions {
    let mut options = OpenOptions::new();
    options
        .read(true)
        .write(true)
        .mode(0o600)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK);
    options
}

fn validate_file(file: &File) -> io::Result<()> {
    let metadata = file.metadata()?;
    if !metadata.is_file()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.permissions().mode() & 0o7777 != 0o600
        || metadata.nlink() != 1
    {
        return Err(invalid(
            "admission-work file must be private, unshared and service-owned",
        ));
    }
    Ok(())
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[cfg(test)]
mod capacity_tests {
    use super::{AdmissionJournal, Disposition};
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn capacity_charges_pending_receipts_and_retains_terminal_history() {
        let root = tempfile::Builder::new()
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir()
            .unwrap();
        let path = root.path().join("admission-work.wal");
        let mut journal = AdmissionJournal::open(root.path(), [4; 32], 4096).unwrap();
        // Independent literal v2 record geometry: header80, record112. A new
        // one-byte context/frame also owes its future112-byte terminal receipt.
        assert_eq!(journal.remaining_capacity().unwrap(), (4016, 17));
        journal.append([1; 32], b"c", b"f").unwrap();
        assert_eq!(fs::metadata(&path).unwrap().len(), 194);
        assert_eq!(journal.remaining_capacity().unwrap(), (3790, 16));
        let wal = fs::read(&path).unwrap();
        let head = fs::read(root.path().join("admission-work.head")).unwrap();
        assert_eq!(journal.remaining_capacity().unwrap(), (3790, 16));
        assert_eq!(fs::read(&path).unwrap(), wal);
        assert_eq!(
            fs::read(root.path().join("admission-work.head")).unwrap(),
            head
        );
        journal
            .retire([1; 32], Disposition::DownstreamOwned)
            .unwrap();
        assert_eq!(journal.remaining_capacity().unwrap(), (3790, 16));
        journal.append([2; 32], b"x", &vec![7; 3565]).unwrap();
        assert_eq!(journal.remaining_capacity().unwrap(), (0, 15));
        assert_eq!(
            journal.append([3; 32], b"c", b"f").unwrap_err().kind(),
            std::io::ErrorKind::OutOfMemory
        );
        // An exhausted admission budget must still allow every owed receipt.
        journal
            .retire([2; 32], Disposition::DownstreamOwned)
            .unwrap();
        assert_eq!(fs::metadata(&path).unwrap().len(), 4096);
        assert_eq!(journal.remaining_capacity().unwrap(), (0, 15));
        drop(journal);
        let mut journal = AdmissionJournal::open(root.path(), [4; 32], 4096).unwrap();
        assert_eq!(journal.remaining_capacity().unwrap(), (0, 15));
        assert_eq!(journal.pending_count(), 0);
    }

    #[test]
    fn capacity_refuses_unhealthy_storage_without_mutating_evidence() {
        let root = tempfile::Builder::new()
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir()
            .unwrap();
        let mut journal = AdmissionJournal::open(root.path(), [4; 32], 4096).unwrap();
        journal.append([1; 32], b"c", b"f").unwrap();
        let path = root.path().join("admission-work.wal");
        let before = fs::read(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o400)).unwrap();
        assert!(journal.remaining_capacity().is_err());
        assert_eq!(fs::read(&path).unwrap(), before);
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(
            journal.remaining_capacity().is_err(),
            "uncertain owner needs reopen"
        );
        drop(journal);
        let mut journal = AdmissionJournal::open(root.path(), [4; 32], 4096).unwrap();
        assert_eq!(journal.remaining_capacity().unwrap(), (3790, 16));
    }
}
