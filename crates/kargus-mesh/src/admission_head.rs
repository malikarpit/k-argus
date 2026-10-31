// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
// Copyright (c) 2026 Arpit. All rights reserved.

//! Durable committed-prefix receipt for the admission journal. Atomic metadata
//! publication is not atomicity with the WAL: recovery may roll forward a valid
//! WAL suffix, but must never lose the prefix named by the selected receipt.
//! A coherent rollback of both WAL and its selected head is not detected by
//! this local proof. Missing both head and guard is indistinguishable from a
//! pre-head v2 migration. Independent witness/owner-cut binding and data
//! retention/reclamation remain separate obligations.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

const HEAD_BYTES: usize = 128;
const GUARD_BYTES: usize = 80;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Checkpoint {
    pub records: u64,
    pub length: u64,
    pub root: [u8; 32],
}

pub(crate) struct AdmissionHead {
    path: PathBuf,
    guard_path: PathBuf,
    stage_path: PathBuf,
    torn_path: PathBuf,
    guard_torn_path: PathBuf,
    binding: [u8; 32],
    selected: Option<Checkpoint>,
}

impl AdmissionHead {
    /// A missing previously used WAL must not be created as an empty journal.
    pub fn preflight_data_path(root: &Path) -> io::Result<()> {
        if exists(&root.join("admission-work.wal"))? {
            return Ok(());
        }
        for name in [
            "admission-work.head",
            "admission-work.head.guard",
            "admission-work.head.next",
            "admission-work.head.torn",
            "admission-work.head.guard.torn",
        ] {
            if exists(&root.join(name))? {
                return Err(invalid(
                    "committed head exists but admission journal is missing; input retained",
                ));
            }
        }
        Ok(())
    }

    pub fn load(root: &Path, binding: [u8; 32], wal_length: u64) -> io::Result<Self> {
        let head = read::<HEAD_BYTES>(&root.join("admission-work.head"))?;
        let guard = read::<GUARD_BYTES>(&root.join("admission-work.head.guard"))?;
        if guard.is_some() && head.is_none() {
            return Err(invalid(
                "selected committed head is missing after initialization; input retained",
            ));
        }
        if let Some((bytes, length)) = guard {
            let expected = guard_bytes(binding);
            if bytes[..length] != expected[..length] {
                return Err(invalid("committed head guard is invalid; input retained"));
            }
        }
        let selected = match head {
            None => None, // Existing v2 WALs migrate only after complete recovery.
            Some((bytes, length)) => {
                if length != HEAD_BYTES
                    || &bytes[..8] != b"KGMHEAD1"
                    || bytes[8..12] != 1u32.to_le_bytes()
                    || bytes[12..16] != [0; 4]
                    || bytes[16..48] != binding
                    || bytes[96..] != *blake3::hash(&bytes[..96]).as_bytes()
                {
                    return Err(invalid(
                        "selected committed head format/binding/checksum invalid; input retained",
                    ));
                }
                let checkpoint = Checkpoint {
                    records: u64::from_le_bytes(bytes[48..56].try_into().unwrap()),
                    length: u64::from_le_bytes(bytes[56..64].try_into().unwrap()),
                    root: bytes[64..96].try_into().unwrap(),
                };
                if checkpoint.length < 80
                    || checkpoint.length > wal_length
                    || checkpoint.records > (checkpoint.length - 80) / 112
                {
                    return Err(invalid(
                        "admission journal is behind its committed head; input retained",
                    ));
                }
                Some(checkpoint)
            }
        };
        Ok(Self {
            path: root.join("admission-work.head"),
            guard_path: root.join("admission-work.head.guard"),
            stage_path: root.join("admission-work.head.next"),
            torn_path: root.join("admission-work.head.torn"),
            guard_torn_path: root.join("admission-work.head.guard.torn"),
            binding,
            selected,
        })
    }

    pub fn selected(&self) -> Option<Checkpoint> {
        self.selected
    }

    pub fn check(&self) -> io::Result<()> {
        let selected = self
            .selected
            .ok_or_else(|| invalid("committed head not initialized"))?;
        if read::<HEAD_BYTES>(&self.path)? != Some((head_bytes(self.binding, selected), HEAD_BYTES))
            || read::<GUARD_BYTES>(&self.guard_path)?
                != Some((guard_bytes(self.binding), GUARD_BYTES))
        {
            return Err(invalid("committed head or guard changed; input retained"));
        }
        Ok(())
    }

    pub fn initialize(&mut self, checkpoint: Checkpoint, directory: &File) -> io::Result<()> {
        self.publish(checkpoint, directory)?;
        self.ensure_guard(directory)?;
        self.check()
    }

    pub fn advance(&mut self, checkpoint: Checkpoint, directory: &File) -> io::Result<()> {
        self.check()?;
        let old = self.selected.expect("check establishes initialization");
        if old.records.checked_add(1) != Some(checkpoint.records) || checkpoint.length <= old.length
        {
            return Err(invalid("non-successor committed head refused"));
        }
        self.publish(checkpoint, directory)?;
        self.check()
    }

    fn publish(&mut self, checkpoint: Checkpoint, directory: &File) -> io::Result<()> {
        if self
            .selected
            .is_some_and(|old| checkpoint.records < old.records || checkpoint.length < old.length)
        {
            return Err(invalid("committed head downgrade refused; input retained"));
        }
        let next_path = &self.stage_path;
        if self.selected == Some(checkpoint) {
            if exists(next_path)? {
                return Err(invalid("unexpected staged committed head; input retained"));
            }
            return Ok(());
        }
        let bytes = head_bytes(self.binding, checkpoint);
        match read::<HEAD_BYTES>(next_path)? {
            None => {}
            Some((staged, length)) if length == HEAD_BYTES && staged == bytes => {}
            Some((staged, length))
                if length < HEAD_BYTES && staged[..length] == bytes[..length] =>
            {
                archive_partial(next_path, &self.torn_path, &staged[..length], directory)?;
            }
            Some(_) => {
                return Err(invalid(
                    "unrecognized staged committed head; input retained",
                ))
            }
        }
        let mut next = match private_options().create_new(true).open(next_path) {
            Ok(mut file) => {
                validate(&file)?;
                file.write_all(&bytes)?;
                file
            }
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                let file = private_options().open(next_path)?;
                validate(&file)?;
                if read::<HEAD_BYTES>(next_path)? != Some((bytes, HEAD_BYTES)) {
                    return Err(invalid("staged committed head changed; input retained"));
                }
                file
            }
            Err(error) => return Err(error),
        };
        next.flush()?;
        next.sync_all()?;
        fs::rename(next_path, &self.path)?;
        directory.sync_all()?;
        self.selected = Some(checkpoint);
        Ok(())
    }

    fn ensure_guard(&self, directory: &File) -> io::Result<()> {
        let path = &self.guard_path;
        let expected = guard_bytes(self.binding);
        match read::<GUARD_BYTES>(path)? {
            Some((bytes, GUARD_BYTES)) if bytes == expected => return Ok(()),
            Some((bytes, length))
                if length < GUARD_BYTES && bytes[..length] == expected[..length] =>
            {
                archive_partial(path, &self.guard_torn_path, &bytes[..length], directory)?;
            }
            None => {}
            Some(_) => return Err(invalid("committed head guard invalid; input retained")),
        }
        let mut file = private_options().create_new(true).open(path)?;
        validate(&file)?;
        file.write_all(&expected)?;
        file.sync_all()?;
        directory.sync_all()
    }
}

pub(crate) fn chain(previous: [u8; 32], header: &[u8], context: &[u8], frame: &[u8]) -> [u8; 32] {
    let mut hash = blake3::Hasher::new();
    hash.update(b"kargus admission committed prefix v1\0");
    hash.update(&previous);
    hash.update(header);
    hash.update(context);
    hash.update(frame);
    *hash.finalize().as_bytes()
}

fn head_bytes(binding: [u8; 32], checkpoint: Checkpoint) -> [u8; HEAD_BYTES] {
    let mut bytes = [0; HEAD_BYTES];
    bytes[..8].copy_from_slice(b"KGMHEAD1");
    bytes[8..12].copy_from_slice(&1u32.to_le_bytes());
    bytes[16..48].copy_from_slice(&binding);
    bytes[48..56].copy_from_slice(&checkpoint.records.to_le_bytes());
    bytes[56..64].copy_from_slice(&checkpoint.length.to_le_bytes());
    bytes[64..96].copy_from_slice(&checkpoint.root);
    let hash = blake3::hash(&bytes[..96]);
    bytes[96..].copy_from_slice(hash.as_bytes());
    bytes
}
fn guard_bytes(binding: [u8; 32]) -> [u8; GUARD_BYTES] {
    let mut bytes = [0; GUARD_BYTES];
    bytes[..8].copy_from_slice(b"KGMHUSE1");
    bytes[8..12].copy_from_slice(&1u32.to_le_bytes());
    bytes[16..48].copy_from_slice(&binding);
    let hash = blake3::hash(&bytes[..48]);
    bytes[48..].copy_from_slice(hash.as_bytes());
    bytes
}
fn read<const N: usize>(path: &Path) -> io::Result<Option<([u8; N], usize)>> {
    let mut file = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(path)
    {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    validate(&file)?;
    let length = file.metadata()?.len();
    if length > N as u64 {
        return Err(invalid(
            "committed head metadata exceeds fixed bound; input retained",
        ));
    }
    let length = length as usize;
    let mut bytes = [0; N];
    file.read_exact(&mut bytes[..length])?;
    validate(&file)?;
    let held = file.metadata()?;
    let named = fs::symlink_metadata(path)?;
    if held.len() != length as u64
        || !named.is_file()
        || held.dev() != named.dev()
        || held.ino() != named.ino()
    {
        return Err(invalid(
            "committed head metadata changed during read; input retained",
        ));
    }
    Ok(Some((bytes, length)))
}
fn archive_partial(path: &Path, archive: &Path, bytes: &[u8], directory: &File) -> io::Result<()> {
    let (mut file, copied) = match private_options().create_new(true).open(archive) {
        Ok(file) => (file, 0),
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
            let (existing, length) = read::<HEAD_BYTES>(archive)?
                .ok_or_else(|| invalid("metadata archive disappeared"))?;
            if length > bytes.len() || existing[..length] != bytes[..length] {
                return Err(invalid(
                    "different metadata failure archive retained; refusing overwrite",
                ));
            }
            let file = private_options().append(true).open(archive)?;
            if file.metadata()?.len() != length as u64 {
                return Err(invalid("metadata archive changed before continuation"));
            }
            (file, length)
        }
        Err(error) => return Err(error),
    };
    validate(&file)?;
    // An interrupted archive copy can append only its proved missing suffix;
    // existing bytes are never overwritten or shortened.
    file.write_all(&bytes[copied..])?;
    file.sync_all()?;
    directory.sync_all()?;
    let archived = read::<HEAD_BYTES>(archive)?
        .ok_or_else(|| invalid("metadata archive disappeared before completion"))?;
    if archived.1 != bytes.len() || archived.0[..archived.1] != *bytes {
        return Err(invalid(
            "metadata archive changed before archival completion",
        ));
    }
    let expected =
        read::<HEAD_BYTES>(path)?.ok_or_else(|| invalid("staged metadata disappeared"))?;
    if expected.1 != bytes.len() || expected.0[..expected.1] != *bytes {
        return Err(invalid(
            "staged metadata changed before archival completion",
        ));
    }
    fs::remove_file(path)?;
    directory.sync_all()
}
fn private_options() -> OpenOptions {
    let mut options = OpenOptions::new();
    options
        .read(true)
        .write(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK);
    options
}
fn validate(file: &File) -> io::Result<()> {
    let metadata = file.metadata()?;
    if !metadata.is_file()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.nlink() != 1
        || metadata.permissions().mode() & 0o7777 != 0o600
    {
        return Err(invalid(
            "committed head metadata must be private service-owned regular files",
        ));
    }
    Ok(())
}
fn exists(path: &Path) -> io::Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}
fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
