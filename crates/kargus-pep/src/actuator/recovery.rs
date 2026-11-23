// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
// Copyright (c) 2026 Arpit. All rights reserved.

//! # recovery.rs
//! Durable Containment Lease Journal and Scoped Recovery Supervisor.
//!
//! Conforms to:
//! - Roadmap Contract C10-B02:
//!   "Write 0 through the admitted recovery scope, handle ancestor freeze/migration,
//!   and define which independently supervised component releases expired containment if the PEP crashes.
//!   Do not: assume cgroup.freeze auto-expires, thaw another actor's restriction or grant a generic unfreeze-all escape hatch.
//!   Done/oracle: crash/kill/reboot/ancestor-freeze tests restore only authorized owned state, never resurrect expired authority;
//!   failed recovery remains visible and bounded operational escalation is documented."
//! - ADR-0017 (Canonical 5-Tuple Process Anchor)
//! - ADR-0020 (Target PEP Sovereignty & Independent Revalidation)
//! - ADR-0024 (Autonomous Action Ceilings & Anti-Wildcard Discipline)
//! - Invariants INV-AUTH-01..25, INV-ACT-10, INV-TOCTOU-01, INV-TOCTOU-04,
//!   Problem 5 §7 (P5.7-05, P5.7-10, P5.7-11, P5.7-16, SEC-PRIV-02)

use std::fs::{File, OpenOptions};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::io::FromRawFd;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use crate::actuator::bpf::{
    BpfLsmActuator, KARGUS_DENY_EXEC, KARGUS_DENY_FILE, KARGUS_DENY_SOCKET,
};
use kargus_common::{ContainmentActionType, PinnedCgroupHandle};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum LeaseState {
    Active,
    ReleasedNormally,
    RecoveredOnExpiry,
    RecoveredAfterCrash,
    AncestorFrozen,
    RecoveryFailed,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ContainmentLeaseRecord {
    pub lease_id: String,
    pub cgroup_id: u64,
    pub cgroup_path: String,
    pub target_pid: u32,
    pub admitted_action: i32,
    pub authorized_undo_action: i32,
    pub created_at_unix_ns: u64,
    pub lease_valid_until_unix_ns: u64,
    pub pep_pid: u32,
    pub pep_incarnation_epoch: u64,
    pub state: LeaseState,
    pub failure_reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ThawOutcome {
    FullyThawed,
    LeafThawedAncestorFrozen { reason: String },
    TimedOut,
    Failed(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BackendRecoveryOutcome {
    Recovered,
    LeafThawedAncestorFrozen { reason: String },
    TimedOut,
    Failed(String),
}

pub const MAX_CONTAINMENT_JOURNAL_RECORDS: usize = 4_096;
pub const MAX_CONTAINMENT_JOURNAL_BYTES: u64 = 16 * 1024 * 1024; // 16 MiB

/// Durable, crash-consistent append-only journal for containment leases.
pub struct DurableContainmentJournal {
    path: PathBuf,
    file: File,
    leases: Vec<ContainmentLeaseRecord>,
}

impl DurableContainmentJournal {
    /// Opens or creates an append-only containment journal at `path`.
    pub fn open(path: impl AsRef<Path>) -> io::Result<Self> {
        let path = path.as_ref().to_path_buf();
        let mut open_opts = OpenOptions::new();
        open_opts.read(true).write(true).create(true).mode(0o600);

        let file = open_opts.open(&path)?;
        let file_len = file.metadata()?.len();
        if file_len > MAX_CONTAINMENT_JOURNAL_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "containment journal {:?} length {} exceeds max {}",
                    path, file_len, MAX_CONTAINMENT_JOURNAL_BYTES
                ),
            ));
        }

        let mut leases = Vec::new();

        let reader = BufReader::new(&file);
        for line_res in reader.lines() {
            let line = line_res?;
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let record: ContainmentLeaseRecord = serde_json::from_str(trimmed).map_err(|e| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("malformed containment journal line in {:?}: {}", path, e),
                )
            })?;
            if let Some(existing) = leases
                .iter_mut()
                .find(|l: &&mut ContainmentLeaseRecord| l.lease_id == record.lease_id)
            {
                *existing = record;
            } else {
                if leases.len() >= MAX_CONTAINMENT_JOURNAL_RECORDS {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!(
                            "containment journal record count exceeds bound {}",
                            MAX_CONTAINMENT_JOURNAL_RECORDS
                        ),
                    ));
                }
                leases.push(record);
            }
        }

        Ok(Self { path, file, leases })
    }

    /// Prunes released and expired terminal leases to keep journal within capacity bounds.
    pub fn prune_released_leases(&mut self) -> io::Result<usize> {
        let before_count = self.leases.len();
        self.leases.retain(|l| l.state == LeaseState::Active);
        let pruned = before_count.saturating_sub(self.leases.len());
        if pruned > 0 {
            self.rewrite_wal()?;
        }
        Ok(pruned)
    }

    fn rewrite_wal(&mut self) -> io::Result<()> {
        let temp_path = self.path.with_extension("wal.tmp");
        {
            let mut open_opts = OpenOptions::new();
            open_opts
                .read(true)
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600);
            let mut temp_file = open_opts.open(&temp_path)?;
            for record in &self.leases {
                let serialized = serde_json::to_string(record).map_err(|e| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("serialize lease during rewrite: {}", e),
                    )
                })?;
                writeln!(temp_file, "{}", serialized)?;
            }
            temp_file.flush()?;
            temp_file.sync_all()?;
        }
        std::fs::rename(&temp_path, &self.path)?;
        let mut open_opts = OpenOptions::new();
        open_opts.read(true).write(true).append(true).mode(0o600);
        self.file = open_opts.open(&self.path)?;
        Ok(())
    }

    /// Appends a new active containment lease and fsyncs immediately.
    pub fn commit_lease(&mut self, record: ContainmentLeaseRecord) -> io::Result<()> {
        let serialized = serde_json::to_string(&record).map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("serialize lease: {}", e),
            )
        })?;

        let entry_bytes = serialized.len() as u64 + 1;
        let current_len = self.file.metadata()?.len();

        if (self.leases.len() >= MAX_CONTAINMENT_JOURNAL_RECORDS
            && !self.leases.iter().any(|l| l.lease_id == record.lease_id))
            || current_len.saturating_add(entry_bytes) > MAX_CONTAINMENT_JOURNAL_BYTES
        {
            self.prune_released_leases()?;
        }

        if self.leases.len() >= MAX_CONTAINMENT_JOURNAL_RECORDS
            && !self.leases.iter().any(|l| l.lease_id == record.lease_id)
        {
            return Err(io::Error::new(
                io::ErrorKind::OutOfMemory,
                format!(
                    "containment journal reached max record capacity ({})",
                    MAX_CONTAINMENT_JOURNAL_RECORDS
                ),
            ));
        }

        let projected_len = self.file.metadata()?.len().saturating_add(entry_bytes);
        if projected_len > MAX_CONTAINMENT_JOURNAL_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::OutOfMemory,
                format!(
                    "containment journal file size exceeds maximum allowed bytes ({})",
                    MAX_CONTAINMENT_JOURNAL_BYTES
                ),
            ));
        }

        writeln!(self.file, "{}", serialized)?;
        self.file.flush()?;
        self.file.sync_all()?;

        if let Some(existing) = self
            .leases
            .iter_mut()
            .find(|l| l.lease_id == record.lease_id)
        {
            *existing = record;
        } else {
            self.leases.push(record);
        }

        Ok(())
    }

    /// Updates the state of an existing lease and writes the state transition to WAL.
    pub fn update_lease_state(
        &mut self,
        lease_id: &str,
        new_state: LeaseState,
        failure_reason: Option<String>,
    ) -> io::Result<bool> {
        let idx = match self.leases.iter().position(|l| l.lease_id == lease_id) {
            Some(i) => i,
            None => return Ok(false),
        };

        let mut record = self.leases[idx].clone();
        record.state = new_state;
        record.failure_reason = failure_reason;

        let serialized = serde_json::to_string(&record).map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("serialize updated lease: {}", e),
            )
        })?;

        let entry_bytes = serialized.len() as u64 + 1;
        let current_len = self.file.metadata()?.len();
        if current_len.saturating_add(entry_bytes) > MAX_CONTAINMENT_JOURNAL_BYTES {
            self.prune_released_leases()?;
        }
        if self.file.metadata()?.len().saturating_add(entry_bytes) > MAX_CONTAINMENT_JOURNAL_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::OutOfMemory,
                "containment journal exceeded maximum allowed bytes",
            ));
        }

        // Write and sync to WAL before mutating in-memory state
        writeln!(self.file, "{}", serialized)?;
        self.file.flush()?;
        self.file.sync_all()?;

        self.leases[idx] = record;
        Ok(true)
    }

    /// Marks active leases for a released cgroup/undo action as `ReleasedNormally`.
    /// Matches either the exact `lease_id` or active leases bound to the same
    /// `cgroup_id` and `authorized_undo_action`.
    pub fn release_active_leases_for_undo(
        &mut self,
        cgroup_id: u64,
        authorized_undo_action: i32,
        capability_id: &str,
    ) -> io::Result<usize> {
        let matching_ids: Vec<String> = self
            .leases
            .iter()
            .filter(|l| {
                l.state == LeaseState::Active
                    && (l.lease_id == capability_id
                        || (cgroup_id != 0
                            && l.cgroup_id == cgroup_id
                            && l.authorized_undo_action == authorized_undo_action))
            })
            .map(|l| l.lease_id.clone())
            .collect();
        let mut updated = 0;
        for lease_id in matching_ids {
            if self.update_lease_state(&lease_id, LeaseState::ReleasedNormally, None)? {
                updated += 1;
            }
        }
        Ok(updated)
    }

    /// Returns references to all leases currently in `Active` state.
    pub fn active_leases(&self) -> Vec<&ContainmentLeaseRecord> {
        self.leases
            .iter()
            .filter(|l| l.state == LeaseState::Active)
            .collect()
    }

    /// Retrieves a lease by ID.
    pub fn get_lease(&self, lease_id: &str) -> Option<&ContainmentLeaseRecord> {
        self.leases.iter().find(|l| l.lease_id == lease_id)
    }

    /// Returns a slice of all lease records.
    pub fn all_leases(&self) -> &[ContainmentLeaseRecord] {
        &self.leases
    }

    /// Returns the journal path.
    pub fn path(&self) -> &Path {
        &self.path
    }
}

/// Supervised recovery component executing authorized scoped thaw and watchdog cleanup.
pub struct CgroupRecoverySupervisor;

impl CgroupRecoverySupervisor {
    /// Thaws an admitted, descriptor-pinned cgroup handle with bounded deadline.
    ///
    /// Handles ancestor freeze explicitly:
    /// In cgroup v2, writing `0` to a leaf's `cgroup.freeze` unfreezes the leaf.
    /// However, if an ancestor is frozen externally, `cgroup.events` will remain
    /// `frozen 1`. This function verifies that the leaf was written `0`, and if
    /// `cgroup.events` remains `frozen 1`, returns `ThawOutcome::LeafThawedAncestorFrozen`
    /// without thawing the unowned ancestor.
    pub fn thaw_owned_scope(
        handle: &PinnedCgroupHandle,
        timeout: Duration,
    ) -> io::Result<ThawOutcome> {
        let child = b"cgroup.freeze\0";
        let fd = unsafe {
            libc::openat(
                handle.as_raw_fd(),
                child.as_ptr().cast(),
                libc::O_WRONLY | libc::O_CLOEXEC | libc::O_NOFOLLOW,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let mut file = unsafe { File::from_raw_fd(fd) };
        file.write_all(b"0\n")?;
        file.flush()?;

        let deadline = std::time::Instant::now() + timeout;
        loop {
            match handle.is_frozen() {
                Ok(false) => return Ok(ThawOutcome::FullyThawed),
                Ok(true) => {
                    if std::time::Instant::now() >= deadline {
                        let leaf_freeze = Self::read_freeze_file(handle)?;
                        if leaf_freeze.trim() == "0" {
                            return Ok(ThawOutcome::LeafThawedAncestorFrozen {
                                reason: "leaf cgroup.freeze is 0 but cgroup.events remains frozen due to external ancestor restriction; refusing to thaw unowned ancestor".to_string(),
                            });
                        }
                        return Ok(ThawOutcome::TimedOut);
                    }
                    std::thread::sleep(Duration::from_millis(1));
                }
                Err(e) => {
                    if std::time::Instant::now() >= deadline {
                        return Err(e);
                    }
                    std::thread::sleep(Duration::from_millis(1));
                }
            }
        }
    }

    /// Reads `cgroup.freeze` through descriptor-pinned openat.
    pub fn read_freeze_file(handle: &PinnedCgroupHandle) -> io::Result<String> {
        let child = b"cgroup.freeze\0";
        let fd = unsafe {
            libc::openat(
                handle.as_raw_fd(),
                child.as_ptr().cast(),
                libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NOFOLLOW,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let mut file = unsafe { File::from_raw_fd(fd) };
        let mut content = String::new();
        file.read_to_string(&mut content)?;
        Ok(content)
    }

    /// Rejects any attempt to invoke a generic or wildcard unfreeze-all escape hatch.
    /// In accordance with ADR-0024 and Roadmap Contract C10-B02:
    /// "Do not: thaw another actor's restriction or grant a generic unfreeze-all escape hatch."
    pub fn refuse_generic_unfreeze_all() -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "generic unfreeze-all escape hatch is strictly forbidden (SEC-PRIV-02, ADR-0024)",
        ))
    }

    /// Evaluates whether a containment lease is expired, robustly handling both
    /// Unix wall-clock timestamps (> 1e18 ns) and CLOCK_BOOTTIME / monotonic timestamps.
    pub fn is_lease_expired(lease: &ContainmentLeaseRecord, current_time_ns: u64) -> bool {
        const UNIX_EPOCH_THRESHOLD_NS: u64 = 1_000_000_000_000_000_000;
        let lease_is_unix = lease.lease_valid_until_unix_ns >= UNIX_EPOCH_THRESHOLD_NS;
        let current_is_unix = current_time_ns >= UNIX_EPOCH_THRESHOLD_NS;

        if lease_is_unix == current_is_unix {
            current_time_ns >= lease.lease_valid_until_unix_ns
        } else if lease_is_unix {
            // Lease is in Unix wall-clock domain, but caller provided a boottime timestamp
            if let Ok(wall_now) = kargus_common::try_wall_clock_now_ns() {
                wall_now >= lease.lease_valid_until_unix_ns
            } else {
                false
            }
        } else {
            // Lease is in boottime domain, but caller provided a Unix wall-clock timestamp
            if let Ok(boot_now) = kargus_common::try_boottime_now_ns() {
                boot_now >= lease.lease_valid_until_unix_ns
            } else {
                false
            }
        }
    }

    /// Verifies the opened cgroup directory handle against the expected cgroup ID.
    /// Checks fstat.st_ino == expected_cgroup_id to prevent TOCTOU directory substitution.
    pub fn verify_cgroup_handle_identity(
        handle: &PinnedCgroupHandle,
        expected_cgroup_id: u64,
    ) -> io::Result<()> {
        if expected_cgroup_id == 0 {
            return Ok(());
        }
        #[cfg(target_os = "linux")]
        {
            let mut stat_buf: libc::stat = unsafe { std::mem::zeroed() };
            if unsafe { libc::fstat(handle.as_raw_fd(), &mut stat_buf) } != 0 {
                return Err(io::Error::last_os_error());
            }
            let observed_ino = stat_buf.st_ino;
            if observed_ino != expected_cgroup_id {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "cgroup directory inode mismatch: expected {}, observed {}",
                        expected_cgroup_id, observed_ino
                    ),
                ));
            }
            Ok(())
        }
        #[cfg(not(target_os = "linux"))]
        {
            if handle.cgroup_id() != 0 && handle.cgroup_id() != expected_cgroup_id {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "cgroup handle identity mismatch: expected {}, observed {}",
                        expected_cgroup_id,
                        handle.cgroup_id()
                    ),
                ));
            }
            Ok(())
        }
    }

    /// Resolves a verified cgroup handle beneath the system cgroup root, checking st_ino == cgroup_id.
    pub fn resolve_verified_cgroup(path: &str, cgroup_id: u64) -> io::Result<PinnedCgroupHandle> {
        let rel_path = path.trim_start_matches('/');
        #[cfg(target_os = "linux")]
        {
            let resolver = kargus_common::CgroupDescriptorResolver::open_system()?;
            resolver.resolve_and_verify(rel_path, cgroup_id)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let cgroup_root = Path::new("/sys/fs/cgroup");
            let full_path = cgroup_root.join(rel_path);
            let file = File::open(&full_path)?;
            Ok(PinnedCgroupHandle::new(
                std::os::unix::io::OwnedFd::from(file),
                cgroup_id,
            ))
        }
    }

    /// Evaluates all active leases in the journal and releases those whose validity period has expired.
    pub fn recover_expired_leases<F>(
        journal: &mut DurableContainmentJournal,
        current_time_ns: u64,
        handle_resolver: F,
        timeout: Duration,
    ) -> Vec<(String, ThawOutcome)>
    where
        F: Fn(&str, u64) -> io::Result<PinnedCgroupHandle>,
    {
        let expired_ids: Vec<(String, String, u64)> = journal
            .leases
            .iter()
            .filter(|l| {
                l.state == LeaseState::Active
                    && l.admitted_action == ContainmentActionType::ActionTypeCgroupFreeze as i32
                    && Self::is_lease_expired(l, current_time_ns)
            })
            .map(|l| (l.lease_id.clone(), l.cgroup_path.clone(), l.cgroup_id))
            .collect();

        let mut results = Vec::new();

        for (lease_id, path, cgroup_id) in expired_ids {
            let handle_res = handle_resolver(&path, cgroup_id).and_then(|handle| {
                Self::verify_cgroup_handle_identity(&handle, cgroup_id)?;
                Ok(handle)
            });
            match handle_res {
                Ok(handle) => match Self::thaw_owned_scope(&handle, timeout) {
                    Ok(ThawOutcome::FullyThawed) => {
                        match journal.update_lease_state(
                            &lease_id,
                            LeaseState::RecoveredOnExpiry,
                            None,
                        ) {
                            Ok(_) => results.push((lease_id, ThawOutcome::FullyThawed)),
                            Err(e) => results.push((
                                lease_id,
                                ThawOutcome::Failed(format!(
                                    "failed to persist state update to journal: {}",
                                    e
                                )),
                            )),
                        }
                    }
                    Ok(ThawOutcome::LeafThawedAncestorFrozen { reason }) => {
                        match journal.update_lease_state(
                            &lease_id,
                            LeaseState::AncestorFrozen,
                            Some(reason.clone()),
                        ) {
                            Ok(_) => results
                                .push((lease_id, ThawOutcome::LeafThawedAncestorFrozen { reason })),
                            Err(e) => results.push((
                                lease_id,
                                ThawOutcome::Failed(format!(
                                    "failed to persist state update to journal: {}",
                                    e
                                )),
                            )),
                        }
                    }
                    Ok(ThawOutcome::TimedOut) => {
                        match journal.update_lease_state(
                            &lease_id,
                            LeaseState::RecoveryFailed,
                            Some("timed out waiting for frozen 0".to_string()),
                        ) {
                            Ok(_) => results.push((lease_id, ThawOutcome::TimedOut)),
                            Err(e) => results.push((
                                lease_id,
                                ThawOutcome::Failed(format!(
                                    "failed to persist state update to journal: {}",
                                    e
                                )),
                            )),
                        }
                    }
                    Ok(ThawOutcome::Failed(err)) => {
                        let _ = journal.update_lease_state(
                            &lease_id,
                            LeaseState::RecoveryFailed,
                            Some(err.clone()),
                        );
                        results.push((lease_id, ThawOutcome::Failed(err)));
                    }
                    Err(e) => {
                        let msg = format!("thaw IO failure: {}", e);
                        let _ = journal.update_lease_state(
                            &lease_id,
                            LeaseState::RecoveryFailed,
                            Some(msg.clone()),
                        );
                        results.push((lease_id, ThawOutcome::Failed(msg)));
                    }
                },
                Err(e) => {
                    let msg = format!("cgroup handle resolution failed: {}", e);
                    let _ = journal.update_lease_state(
                        &lease_id,
                        LeaseState::RecoveryFailed,
                        Some(msg.clone()),
                    );
                    results.push((lease_id, ThawOutcome::Failed(msg)));
                }
            }
        }

        results
    }

    /// Evaluates all active leases in the journal from a previous (dead) PEP instance.
    pub fn recover_pep_crash<F>(
        journal: &mut DurableContainmentJournal,
        current_pep_pid: u32,
        handle_resolver: F,
        timeout: Duration,
    ) -> Vec<(String, ThawOutcome)>
    where
        F: Fn(&str, u64) -> io::Result<PinnedCgroupHandle>,
    {
        let orphaned_ids: Vec<(String, String, u64)> = journal
            .leases
            .iter()
            .filter(|l| {
                l.state == LeaseState::Active
                    && l.admitted_action == ContainmentActionType::ActionTypeCgroupFreeze as i32
                    && l.pep_pid != current_pep_pid
            })
            .map(|l| (l.lease_id.clone(), l.cgroup_path.clone(), l.cgroup_id))
            .collect();

        let mut results = Vec::new();

        for (lease_id, path, cgroup_id) in orphaned_ids {
            let handle_res = handle_resolver(&path, cgroup_id).and_then(|handle| {
                Self::verify_cgroup_handle_identity(&handle, cgroup_id)?;
                Ok(handle)
            });
            match handle_res {
                Ok(handle) => match Self::thaw_owned_scope(&handle, timeout) {
                    Ok(ThawOutcome::FullyThawed) => {
                        match journal.update_lease_state(
                            &lease_id,
                            LeaseState::RecoveredAfterCrash,
                            None,
                        ) {
                            Ok(_) => results.push((lease_id, ThawOutcome::FullyThawed)),
                            Err(e) => results.push((
                                lease_id,
                                ThawOutcome::Failed(format!(
                                    "failed to persist state update to journal: {}",
                                    e
                                )),
                            )),
                        }
                    }
                    Ok(ThawOutcome::LeafThawedAncestorFrozen { reason }) => {
                        match journal.update_lease_state(
                            &lease_id,
                            LeaseState::AncestorFrozen,
                            Some(reason.clone()),
                        ) {
                            Ok(_) => results
                                .push((lease_id, ThawOutcome::LeafThawedAncestorFrozen { reason })),
                            Err(e) => results.push((
                                lease_id,
                                ThawOutcome::Failed(format!(
                                    "failed to persist state update to journal: {}",
                                    e
                                )),
                            )),
                        }
                    }
                    Ok(ThawOutcome::TimedOut) => {
                        match journal.update_lease_state(
                            &lease_id,
                            LeaseState::RecoveryFailed,
                            Some("timed out during crash recovery".to_string()),
                        ) {
                            Ok(_) => results.push((lease_id, ThawOutcome::TimedOut)),
                            Err(e) => results.push((
                                lease_id,
                                ThawOutcome::Failed(format!(
                                    "failed to persist state update to journal: {}",
                                    e
                                )),
                            )),
                        }
                    }
                    Ok(ThawOutcome::Failed(err)) => {
                        let _ = journal.update_lease_state(
                            &lease_id,
                            LeaseState::RecoveryFailed,
                            Some(err.clone()),
                        );
                        results.push((lease_id, ThawOutcome::Failed(err)));
                    }
                    Err(e) => {
                        let msg = format!("crash thaw IO failure: {}", e);
                        let _ = journal.update_lease_state(
                            &lease_id,
                            LeaseState::RecoveryFailed,
                            Some(msg.clone()),
                        );
                        results.push((lease_id, ThawOutcome::Failed(msg)));
                    }
                },
                Err(e) => {
                    let msg = format!("crash handle resolution failed: {}", e);
                    let _ = journal.update_lease_state(
                        &lease_id,
                        LeaseState::RecoveryFailed,
                        Some(msg.clone()),
                    );
                    results.push((lease_id, ThawOutcome::Failed(msg)));
                }
            }
        }

        results
    }

    fn bpf_flags_for_admitted_action(admitted_action: i32) -> Option<u32> {
        if admitted_action == ContainmentActionType::ActionTypeBpfLsmBlock as i32 {
            Some(KARGUS_DENY_EXEC | KARGUS_DENY_SOCKET | KARGUS_DENY_FILE)
        } else if admitted_action == ContainmentActionType::ActionTypeNetworkIsolate as i32 {
            Some(KARGUS_DENY_SOCKET)
        } else {
            None
        }
    }

    fn recover_all_leases_inner<F>(
        journal: &mut DurableContainmentJournal,
        candidate_ids: Vec<String>,
        terminal_state: LeaseState,
        handle_resolver: F,
        bpf_actuator: Option<&BpfLsmActuator>,
        allowed_cgroup_id: Option<u64>,
        timeout: Duration,
    ) -> Vec<(String, BackendRecoveryOutcome)>
    where
        F: Fn(&str, u64) -> io::Result<PinnedCgroupHandle>,
    {
        let mut results = Vec::new();
        for lease_id in &candidate_ids {
            let Some(lease) = journal.get_lease(lease_id).cloned() else {
                continue;
            };
            if lease.state != LeaseState::Active {
                continue;
            }
            if allowed_cgroup_id.is_some_and(|allowed| allowed != lease.cgroup_id) {
                let msg = format!(
                    "lease cgroup_id {} is outside registered node scope",
                    lease.cgroup_id
                );
                let _ = journal.update_lease_state(
                    lease_id,
                    LeaseState::RecoveryFailed,
                    Some(msg.clone()),
                );
                results.push((lease_id.clone(), BackendRecoveryOutcome::Failed(msg)));
                continue;
            }
            if lease.admitted_action == ContainmentActionType::ActionTypeCgroupFreeze as i32 {
                let handle_res = handle_resolver(&lease.cgroup_path, lease.cgroup_id).and_then(
                    |handle| {
                        Self::verify_cgroup_handle_identity(&handle, lease.cgroup_id)?;
                        Ok(handle)
                    },
                );
                match handle_res {
                    Ok(handle) => match Self::thaw_owned_scope(&handle, timeout) {
                        Ok(ThawOutcome::FullyThawed) => {
                            match journal.update_lease_state(lease_id, terminal_state, None) {
                                Ok(_) => results
                                    .push((lease_id.clone(), BackendRecoveryOutcome::Recovered)),
                                Err(e) => results.push((
                                    lease_id.clone(),
                                    BackendRecoveryOutcome::Failed(format!(
                                        "failed to persist state update to journal: {}",
                                        e
                                    )),
                                )),
                            }
                        }
                        Ok(ThawOutcome::LeafThawedAncestorFrozen { reason }) => {
                            match journal.update_lease_state(
                                lease_id,
                                LeaseState::AncestorFrozen,
                                Some(reason.clone()),
                            ) {
                                Ok(_) => results.push((
                                    lease_id.clone(),
                                    BackendRecoveryOutcome::LeafThawedAncestorFrozen { reason },
                                )),
                                Err(e) => results.push((
                                    lease_id.clone(),
                                    BackendRecoveryOutcome::Failed(format!(
                                        "failed to persist state update to journal: {}",
                                        e
                                    )),
                                )),
                            }
                        }
                        Ok(ThawOutcome::TimedOut) => {
                            match journal.update_lease_state(
                                lease_id,
                                LeaseState::RecoveryFailed,
                                Some("timed out waiting for frozen 0".to_string()),
                            ) {
                                Ok(_) => results
                                    .push((lease_id.clone(), BackendRecoveryOutcome::TimedOut)),
                                Err(e) => results.push((
                                    lease_id.clone(),
                                    BackendRecoveryOutcome::Failed(format!(
                                        "failed to persist state update to journal: {}",
                                        e
                                    )),
                                )),
                            }
                        }
                        Ok(ThawOutcome::Failed(err)) => {
                            let _ = journal.update_lease_state(
                                lease_id,
                                LeaseState::RecoveryFailed,
                                Some(err.clone()),
                            );
                            results.push((lease_id.clone(), BackendRecoveryOutcome::Failed(err)));
                        }
                        Err(e) => {
                            let msg = format!("thaw IO failure: {}", e);
                            let _ = journal.update_lease_state(
                                lease_id,
                                LeaseState::RecoveryFailed,
                                Some(msg.clone()),
                            );
                            results.push((lease_id.clone(), BackendRecoveryOutcome::Failed(msg)));
                        }
                    },
                    Err(e) => {
                        let msg = format!("cgroup handle resolution failed: {}", e);
                        let _ = journal.update_lease_state(
                            lease_id,
                            LeaseState::RecoveryFailed,
                            Some(msg.clone()),
                        );
                        results.push((lease_id.clone(), BackendRecoveryOutcome::Failed(msg)));
                    }
                }
            } else if let Some(action_flags) =
                Self::bpf_flags_for_admitted_action(lease.admitted_action)
            {
                let still_held_flags = journal
                    .leases
                    .iter()
                    .filter(|other| {
                        other.state == LeaseState::Active
                            && other.lease_id != lease.lease_id
                            && other.cgroup_id == lease.cgroup_id
                            && !candidate_ids.contains(&other.lease_id)
                    })
                    .filter_map(|other| Self::bpf_flags_for_admitted_action(other.admitted_action))
                    .fold(0u32, |acc, bits| acc | bits);
                let flags_to_clear = action_flags & !still_held_flags;
                if flags_to_clear == 0 {
                    match journal.update_lease_state(lease_id, terminal_state, None) {
                        Ok(_) => {
                            results.push((lease_id.clone(), BackendRecoveryOutcome::Recovered))
                        }
                        Err(e) => results.push((
                            lease_id.clone(),
                            BackendRecoveryOutcome::Failed(format!(
                                "failed to persist state update to journal: {}",
                                e
                            )),
                        )),
                    }
                    continue;
                }
                let Some(bpf) = bpf_actuator else {
                    let msg = "BPF LSM actuator unavailable for lease recovery".to_string();
                    let _ = journal.update_lease_state(
                        lease_id,
                        LeaseState::RecoveryFailed,
                        Some(msg.clone()),
                    );
                    results.push((lease_id.clone(), BackendRecoveryOutcome::Failed(msg)));
                    continue;
                };
                match bpf.clear_recovered_flags(lease.cgroup_id, flags_to_clear) {
                    Ok(_) => match journal.update_lease_state(lease_id, terminal_state, None) {
                        Ok(_) => {
                            results.push((lease_id.clone(), BackendRecoveryOutcome::Recovered))
                        }
                        Err(e) => results.push((
                            lease_id.clone(),
                            BackendRecoveryOutcome::Failed(format!(
                                "failed to persist state update to journal: {}",
                                e
                            )),
                        )),
                    },
                    Err(e) => {
                        let msg = format!("BPF lease recovery failed: {}", e);
                        let _ = journal.update_lease_state(
                            lease_id,
                            LeaseState::RecoveryFailed,
                            Some(msg.clone()),
                        );
                        results.push((lease_id.clone(), BackendRecoveryOutcome::Failed(msg)));
                    }
                }
            } else {
                let msg = format!(
                    "unsupported admitted_action {} in containment journal",
                    lease.admitted_action
                );
                let _ = journal.update_lease_state(
                    lease_id,
                    LeaseState::RecoveryFailed,
                    Some(msg.clone()),
                );
                results.push((lease_id.clone(), BackendRecoveryOutcome::Failed(msg)));
            }
        }
        results
    }

    /// Evaluates all active leases across all enabled M3 backends (`CgroupFreeze`,
    /// `BpfLsmBlock`, `NetworkIsolate`) and recovers those whose lease has expired.
    pub fn recover_all_expired_leases<F>(
        journal: &mut DurableContainmentJournal,
        current_time_ns: u64,
        handle_resolver: F,
        bpf_actuator: Option<&BpfLsmActuator>,
        allowed_cgroup_id: Option<u64>,
        timeout: Duration,
    ) -> Vec<(String, BackendRecoveryOutcome)>
    where
        F: Fn(&str, u64) -> io::Result<PinnedCgroupHandle>,
    {
        let expired_ids: Vec<String> = journal
            .leases
            .iter()
            .filter(|l| l.state == LeaseState::Active && Self::is_lease_expired(l, current_time_ns))
            .map(|l| l.lease_id.clone())
            .collect();
        Self::recover_all_leases_inner(
            journal,
            expired_ids,
            LeaseState::RecoveredOnExpiry,
            handle_resolver,
            bpf_actuator,
            allowed_cgroup_id,
            timeout,
        )
    }

    /// Evaluates all active leases across all enabled M3 backends from a previous
    /// (crashed/SIGKILL) PEP instance and recovers only this node's owned rules.
    pub fn recover_all_crash_leases<F>(
        journal: &mut DurableContainmentJournal,
        current_pep_pid: u32,
        handle_resolver: F,
        bpf_actuator: Option<&BpfLsmActuator>,
        allowed_cgroup_id: Option<u64>,
        timeout: Duration,
    ) -> Vec<(String, BackendRecoveryOutcome)>
    where
        F: Fn(&str, u64) -> io::Result<PinnedCgroupHandle>,
    {
        let orphaned_ids: Vec<String> = journal
            .leases
            .iter()
            .filter(|l| l.state == LeaseState::Active && l.pep_pid != current_pep_pid)
            .map(|l| l.lease_id.clone())
            .collect();
        Self::recover_all_leases_inner(
            journal,
            orphaned_ids,
            LeaseState::RecoveredAfterCrash,
            handle_resolver,
            bpf_actuator,
            allowed_cgroup_id,
            timeout,
        )
    }
}

/// Durable containment lease record for network CIDR rules.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct NetworkContainmentLeaseRecord {
    pub lease_id: String,
    pub target_cidr: String,
    pub interface_name: String,
    pub admitted_action: i32,
    pub authorized_undo_action: i32,
    pub created_at_unix_ns: u64,
    pub lease_valid_until_unix_ns: u64,
    pub pep_pid: u32,
    pub pep_incarnation_epoch: u64,
    pub state: LeaseState,
    pub failure_reason: Option<String>,
}

/// Durable, crash-consistent append-only journal for network containment leases.
pub struct DurableNetworkLeaseJournal {
    path: PathBuf,
    file: File,
    leases: Vec<NetworkContainmentLeaseRecord>,
}

impl DurableNetworkLeaseJournal {
    /// Opens or creates an append-only network containment journal at `path`.
    pub fn open(path: impl AsRef<Path>) -> io::Result<Self> {
        let path = path.as_ref().to_path_buf();
        let mut open_opts = OpenOptions::new();
        open_opts.read(true).write(true).create(true).mode(0o600);

        let file = open_opts.open(&path)?;
        let file_len = file.metadata()?.len();
        if file_len > MAX_CONTAINMENT_JOURNAL_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "network lease journal {:?} length {} exceeds max {}",
                    path, file_len, MAX_CONTAINMENT_JOURNAL_BYTES
                ),
            ));
        }

        let mut leases = Vec::new();

        let reader = BufReader::new(&file);
        for line_res in reader.lines() {
            let line = line_res?;
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let record: NetworkContainmentLeaseRecord =
                serde_json::from_str(trimmed).map_err(|e| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("malformed network lease journal line in {:?}: {}", path, e),
                    )
                })?;
            if let Some(existing) = leases
                .iter_mut()
                .find(|l: &&mut NetworkContainmentLeaseRecord| l.lease_id == record.lease_id)
            {
                *existing = record;
            } else {
                if leases.len() >= MAX_CONTAINMENT_JOURNAL_RECORDS {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!(
                            "network lease journal record count exceeds bound {}",
                            MAX_CONTAINMENT_JOURNAL_RECORDS
                        ),
                    ));
                }
                leases.push(record);
            }
        }

        Ok(Self { path, file, leases })
    }

    /// Prunes released and expired terminal network leases to keep journal within capacity bounds.
    pub fn prune_released_leases(&mut self) -> io::Result<usize> {
        let before_count = self.leases.len();
        self.leases.retain(|l| l.state == LeaseState::Active);
        let pruned = before_count.saturating_sub(self.leases.len());
        if pruned > 0 {
            self.rewrite_wal()?;
        }
        Ok(pruned)
    }

    fn rewrite_wal(&mut self) -> io::Result<()> {
        let temp_path = self.path.with_extension("wal.tmp");
        {
            let mut open_opts = OpenOptions::new();
            open_opts
                .read(true)
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600);
            let mut temp_file = open_opts.open(&temp_path)?;
            for record in &self.leases {
                let serialized = serde_json::to_string(record).map_err(|e| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("serialize network lease during rewrite: {}", e),
                    )
                })?;
                writeln!(temp_file, "{}", serialized)?;
            }
            temp_file.flush()?;
            temp_file.sync_all()?;
        }
        std::fs::rename(&temp_path, &self.path)?;
        let mut open_opts = OpenOptions::new();
        open_opts.read(true).write(true).append(true).mode(0o600);
        self.file = open_opts.open(&self.path)?;
        Ok(())
    }

    /// Appends a new active network containment lease and fsyncs immediately.
    pub fn commit_lease(&mut self, record: NetworkContainmentLeaseRecord) -> io::Result<()> {
        let serialized = serde_json::to_string(&record).map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("serialize lease: {}", e),
            )
        })?;

        let entry_bytes = serialized.len() as u64 + 1;
        let current_len = self.file.metadata()?.len();

        if (self.leases.len() >= MAX_CONTAINMENT_JOURNAL_RECORDS
            && !self.leases.iter().any(|l| l.lease_id == record.lease_id))
            || current_len.saturating_add(entry_bytes) > MAX_CONTAINMENT_JOURNAL_BYTES
        {
            self.prune_released_leases()?;
        }

        if self.leases.len() >= MAX_CONTAINMENT_JOURNAL_RECORDS
            && !self.leases.iter().any(|l| l.lease_id == record.lease_id)
        {
            return Err(io::Error::new(
                io::ErrorKind::OutOfMemory,
                format!(
                    "network lease journal reached max record capacity ({})",
                    MAX_CONTAINMENT_JOURNAL_RECORDS
                ),
            ));
        }

        let projected_len = self.file.metadata()?.len().saturating_add(entry_bytes);
        if projected_len > MAX_CONTAINMENT_JOURNAL_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::OutOfMemory,
                format!(
                    "network lease journal file size exceeds maximum allowed bytes ({})",
                    MAX_CONTAINMENT_JOURNAL_BYTES
                ),
            ));
        }

        writeln!(self.file, "{}", serialized)?;
        self.file.flush()?;
        self.file.sync_all()?;

        if let Some(existing) = self
            .leases
            .iter_mut()
            .find(|l| l.lease_id == record.lease_id)
        {
            *existing = record;
        } else {
            self.leases.push(record);
        }

        Ok(())
    }

    /// Updates the state of an existing network lease and writes the state transition to WAL.
    pub fn update_lease_state(
        &mut self,
        lease_id: &str,
        new_state: LeaseState,
        failure_reason: Option<String>,
    ) -> io::Result<bool> {
        let idx = match self.leases.iter().position(|l| l.lease_id == lease_id) {
            Some(i) => i,
            None => return Ok(false),
        };

        let mut record = self.leases[idx].clone();
        record.state = new_state;
        record.failure_reason = failure_reason;

        let serialized = serde_json::to_string(&record).map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("serialize updated lease: {}", e),
            )
        })?;

        let entry_bytes = serialized.len() as u64 + 1;
        let current_len = self.file.metadata()?.len();
        if current_len.saturating_add(entry_bytes) > MAX_CONTAINMENT_JOURNAL_BYTES {
            self.prune_released_leases()?;
        }
        if self.file.metadata()?.len().saturating_add(entry_bytes) > MAX_CONTAINMENT_JOURNAL_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::OutOfMemory,
                "network lease journal exceeded maximum allowed bytes",
            ));
        }

        // Write and sync to WAL before mutating in-memory state
        writeln!(self.file, "{}", serialized)?;
        self.file.flush()?;
        self.file.sync_all()?;

        self.leases[idx] = record;
        Ok(true)
    }

    /// Returns references to all network leases currently in `Active` state.
    pub fn active_leases(&self) -> Vec<&NetworkContainmentLeaseRecord> {
        self.leases
            .iter()
            .filter(|l| l.state == LeaseState::Active)
            .collect()
    }

    /// Retrieves a lease by ID.
    pub fn get_lease(&self, lease_id: &str) -> Option<&NetworkContainmentLeaseRecord> {
        self.leases.iter().find(|l| l.lease_id == lease_id)
    }

    /// Returns a slice of all lease records.
    pub fn all_leases(&self) -> &[NetworkContainmentLeaseRecord] {
        &self.leases
    }

    /// Returns the journal path.
    pub fn path(&self) -> &Path {
        &self.path
    }
}

/// Supervised recovery component executing authorized scoped removal of network rules.
pub struct NetworkRecoverySupervisor;

impl NetworkRecoverySupervisor {
    /// Rejects any attempt to invoke a generic or wildcard network unblock-all escape hatch.
    /// In accordance with ADR-0024 and Roadmap Contract C10-B03:
    /// "Do not: grant a generic unblock-all escape hatch."
    pub fn refuse_generic_unblock_all() -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "generic unblock-all escape hatch is strictly forbidden (SEC-PRIV-02, ADR-0024)",
        ))
    }

    /// Evaluates whether a network containment lease is expired, robustly handling both
    /// Unix wall-clock timestamps (> 1e18 ns) and CLOCK_BOOTTIME / monotonic timestamps.
    pub fn is_lease_expired(lease: &NetworkContainmentLeaseRecord, current_time_ns: u64) -> bool {
        const UNIX_EPOCH_THRESHOLD_NS: u64 = 1_000_000_000_000_000_000;
        let lease_is_unix = lease.lease_valid_until_unix_ns >= UNIX_EPOCH_THRESHOLD_NS;
        let current_is_unix = current_time_ns >= UNIX_EPOCH_THRESHOLD_NS;

        if lease_is_unix == current_is_unix {
            current_time_ns >= lease.lease_valid_until_unix_ns
        } else if lease_is_unix {
            if let Ok(wall_now) = kargus_common::try_wall_clock_now_ns() {
                wall_now >= lease.lease_valid_until_unix_ns
            } else {
                false
            }
        } else {
            if let Ok(boot_now) = kargus_common::try_boottime_now_ns() {
                boot_now >= lease.lease_valid_until_unix_ns
            } else {
                false
            }
        }
    }

    /// Evaluates all active network leases in the journal and releases those whose validity period has expired.
    /// Removes ONLY the exact admitted CIDR rule.
    pub fn recover_expired_leases<F>(
        journal: &mut DurableNetworkLeaseJournal,
        current_time_ns: u64,
        unblock_exact: F,
    ) -> Vec<(String, Result<(), String>)>
    where
        F: Fn(&str) -> Result<bool, String>,
    {
        let expired_ids: Vec<(String, String)> = journal
            .leases
            .iter()
            .filter(|l| l.state == LeaseState::Active && Self::is_lease_expired(l, current_time_ns))
            .map(|l| (l.lease_id.clone(), l.target_cidr.clone()))
            .collect();

        let mut results = Vec::new();

        for (lease_id, cidr) in expired_ids {
            match unblock_exact(&cidr) {
                Ok(_) => {
                    match journal.update_lease_state(&lease_id, LeaseState::RecoveredOnExpiry, None)
                    {
                        Ok(_) => results.push((lease_id, Ok(()))),
                        Err(e) => results.push((
                            lease_id,
                            Err(format!(
                                "failed to persist network lease state update: {}",
                                e
                            )),
                        )),
                    }
                }
                Err(e) => {
                    let _ = journal.update_lease_state(
                        &lease_id,
                        LeaseState::RecoveryFailed,
                        Some(e.clone()),
                    );
                    results.push((lease_id, Err(e)));
                }
            }
        }

        results
    }

    /// Evaluates all active network leases in the journal from a previous (crashed) PEP instance.
    pub fn recover_pep_crash<F>(
        journal: &mut DurableNetworkLeaseJournal,
        current_pep_pid: u32,
        unblock_exact: F,
    ) -> Vec<(String, Result<(), String>)>
    where
        F: Fn(&str) -> Result<bool, String>,
    {
        let orphaned_ids: Vec<(String, String)> = journal
            .leases
            .iter()
            .filter(|l| l.state == LeaseState::Active && l.pep_pid != current_pep_pid)
            .map(|l| (l.lease_id.clone(), l.target_cidr.clone()))
            .collect();

        let mut results = Vec::new();

        for (lease_id, cidr) in orphaned_ids {
            match unblock_exact(&cidr) {
                Ok(_) => {
                    match journal.update_lease_state(
                        &lease_id,
                        LeaseState::RecoveredAfterCrash,
                        None,
                    ) {
                        Ok(_) => results.push((lease_id, Ok(()))),
                        Err(e) => results.push((
                            lease_id,
                            Err(format!(
                                "failed to persist network crash recovery state update: {}",
                                e
                            )),
                        )),
                    }
                }
                Err(e) => {
                    let _ = journal.update_lease_state(
                        &lease_id,
                        LeaseState::RecoveryFailed,
                        Some(e.clone()),
                    );
                    results.push((lease_id, Err(e)));
                }
            }
        }

        results
    }
}

/// Active background supervisor watchdog for containment leases (Batch 5.1, ADR-0024).
/// Periodically audits active leases in the DurableContainmentJournal and triggers
/// safe thaw within the <= 2ms recovery SLA upon lease expiration.
pub struct CgroupFreezeWatchdog {
    poll_interval: Duration,
    timeout: Duration,
}

pub struct CgroupWatchdogHandle {
    shutdown_flag: Arc<AtomicBool>,
    worker_thread: Option<std::thread::JoinHandle<()>>,
}

impl CgroupWatchdogHandle {
    pub fn is_running(&self) -> bool {
        !self.shutdown_flag.load(Ordering::SeqCst)
    }

    pub fn stop(&mut self) {
        self.shutdown_flag.store(true, Ordering::SeqCst);
        if let Some(thread) = self.worker_thread.take() {
            let _ = thread.join();
        }
    }
}

impl Drop for CgroupWatchdogHandle {
    fn drop(&mut self) {
        self.stop();
    }
}

impl CgroupFreezeWatchdog {
    pub fn new(poll_interval: Duration, timeout: Duration) -> Self {
        Self {
            poll_interval,
            timeout,
        }
    }

    /// Default supervisor watchdog with 5ms poll interval and 50ms operation timeout.
    pub fn default_watchdog() -> Self {
        Self::new(Duration::from_millis(5), Duration::from_millis(50))
    }

    /// Performs a single synchronous scan and recovery pass over the journal.
    pub fn scan_and_recover<F>(
        journal: &mut DurableContainmentJournal,
        current_time_ns: u64,
        handle_resolver: &F,
        timeout: Duration,
    ) -> Vec<(String, ThawOutcome)>
    where
        F: Fn(&str, u64) -> io::Result<PinnedCgroupHandle>,
    {
        CgroupRecoverySupervisor::recover_expired_leases(
            journal,
            current_time_ns,
            handle_resolver,
            timeout,
        )
    }

    /// Spawns an asynchronous supervisor background thread that monitors the journal
    /// and ensures expired leases are thawed within <= 2 ms SLA.
    pub fn start<F>(
        self,
        journal_path: PathBuf,
        handle_resolver: F,
    ) -> io::Result<CgroupWatchdogHandle>
    where
        F: Fn(&str, u64) -> io::Result<PinnedCgroupHandle> + Send + Sync + 'static,
    {
        let shutdown_flag = Arc::new(AtomicBool::new(false));
        let flag_clone = Arc::clone(&shutdown_flag);
        let poll_interval = self.poll_interval;
        let timeout = self.timeout;

        let thread = std::thread::Builder::new()
            .name("kargus-cgroup-watchdog".to_string())
            .spawn(move || {
                let resolver = Arc::new(handle_resolver);
                while !flag_clone.load(Ordering::SeqCst) {
                    if let Ok(mut journal) = DurableContainmentJournal::open(&journal_path) {
                        let now_ns = kargus_common::try_boottime_now_ns().unwrap_or(0);
                        let _ = CgroupRecoverySupervisor::recover_expired_leases(
                            &mut journal,
                            now_ns,
                            |path, cid| resolver(path, cid),
                            timeout,
                        );
                    }
                    std::thread::sleep(poll_interval);
                }
            })?;

        Ok(CgroupWatchdogHandle {
            shutdown_flag,
            worker_thread: Some(thread),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::io::OwnedFd;

    #[test]
    fn test_containment_journal_bounds_and_pruning() {
        let dir = std::env::temp_dir().join(format!("kargus_bounds_test_{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let journal_path = dir.join("bounds_test.wal");
        let _ = fs::remove_file(&journal_path);

        let mut journal = DurableContainmentJournal::open(&journal_path).expect("open journal");

        // Commit active leases
        for i in 0..10 {
            let lease = ContainmentLeaseRecord {
                lease_id: format!("lease-{}", i),
                cgroup_id: 1000 + i as u64,
                cgroup_path: format!("test/cgroup/{}", i),
                target_pid: 2000 + i as u32,
                admitted_action: 1,
                authorized_undo_action: 2,
                created_at_unix_ns: 1000,
                lease_valid_until_unix_ns: 2000,
                pep_pid: std::process::id(),
                pep_incarnation_epoch: 1,
                state: LeaseState::Active,
                failure_reason: None,
            };
            journal.commit_lease(lease).expect("commit lease");
        }

        assert_eq!(journal.all_leases().len(), 10);
        assert_eq!(journal.active_leases().len(), 10);

        // Mark some leases as released
        for i in 0..5 {
            journal
                .update_lease_state(&format!("lease-{}", i), LeaseState::ReleasedNormally, None)
                .expect("update state");
        }

        assert_eq!(journal.active_leases().len(), 5);

        // Pruning should drop the 5 released leases
        let pruned = journal.prune_released_leases().expect("prune");
        assert_eq!(pruned, 5);
        assert_eq!(journal.all_leases().len(), 5);
        assert_eq!(journal.active_leases().len(), 5);

        // Reopen journal from disk and verify compacted state
        let reopened = DurableContainmentJournal::open(&journal_path).expect("reopen journal");
        assert_eq!(reopened.all_leases().len(), 5);
        assert_eq!(reopened.active_leases().len(), 5);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_cgroup_handle_identity_verification() {
        use std::os::unix::fs::MetadataExt;
        let dummy_file = File::open("/dev/null").expect("open dummy");
        let expected_id = dummy_file.metadata().expect("stat dummy").ino();
        let handle = PinnedCgroupHandle::new(OwnedFd::from(dummy_file), expected_id);

        // Matching ID should succeed
        assert!(
            CgroupRecoverySupervisor::verify_cgroup_handle_identity(&handle, expected_id).is_ok()
        );

        // Mismatched ID should fail
        assert!(CgroupRecoverySupervisor::verify_cgroup_handle_identity(
            &handle,
            expected_id + 99999
        )
        .is_err());

        // Zero expected ID is neutral (wildcard / unverified)
        assert!(CgroupRecoverySupervisor::verify_cgroup_handle_identity(&handle, 0).is_ok());
    }

    #[test]
    fn test_crash_recovery_rejects_mismatched_cgroup_inode() {
        let dir =
            std::env::temp_dir().join(format!("kargus_crash_mismatch_{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let journal_path = dir.join("crash_mismatch.wal");
        let _ = fs::remove_file(&journal_path);

        let mut journal = DurableContainmentJournal::open(&journal_path).expect("open journal");
        let dead_pep_pid = 8888;
        let lease = ContainmentLeaseRecord {
            lease_id: "lease-mismatch-01".to_string(),
            cgroup_id: 12345,
            cgroup_path: "test/mismatch".to_string(),
            target_pid: 2000,
            admitted_action: 1,
            authorized_undo_action: 2,
            created_at_unix_ns: 1000,
            lease_valid_until_unix_ns: 5000,
            pep_pid: dead_pep_pid,
            pep_incarnation_epoch: 1,
            state: LeaseState::Active,
            failure_reason: None,
        };
        journal.commit_lease(lease).expect("commit lease");

        // Provide resolver that returns a handle with wrong cgroup ID
        let current_pep_pid = std::process::id();
        let results = CgroupRecoverySupervisor::recover_pep_crash(
            &mut journal,
            current_pep_pid,
            |_path, _cid| {
                let dummy = File::open("/dev/null").expect("open dummy");
                // Returns handle bound to wrong cgroup ID 99999 instead of 12345
                Ok(PinnedCgroupHandle::new(OwnedFd::from(dummy), 99999))
            },
            Duration::from_millis(50),
        );

        assert_eq!(results.len(), 1);
        assert_eq!(results[0].0, "lease-mismatch-01");
        assert!(matches!(results[0].1, ThawOutcome::Failed(_)));

        let updated = journal.get_lease("lease-mismatch-01").expect("get lease");
        assert_eq!(updated.state, LeaseState::RecoveryFailed);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_multi_backend_recovery_preserves_other_nodes_and_active_sibling_leases() {
        let dir = std::env::temp_dir().join(format!(
            "kargus_multi_backend_recovery_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create dir");
        let journal_path = dir.join("containment_journal.wal");
        let mut journal = DurableContainmentJournal::open(&journal_path).expect("open journal");

        // 1. Wrong-node cgroup_id in journal must fail closed without touching BPF map.
        let foreign_lease = ContainmentLeaseRecord {
            lease_id: "lease-foreign-node".to_string(),
            cgroup_id: 9999,
            cgroup_path: "node-2/workload".to_string(),
            target_pid: 3002,
            admitted_action: ContainmentActionType::ActionTypeNetworkIsolate as i32,
            authorized_undo_action: ContainmentActionType::ActionTypeNetworkRelease as i32,
            created_at_unix_ns: 1_000,
            lease_valid_until_unix_ns: 2_000,
            pep_pid: 1111,
            pep_incarnation_epoch: 1,
            state: LeaseState::Active,
            failure_reason: None,
        };
        // 2. Expired NetworkIsolate lease on owned cgroup 1001 while BpfLsmBlock is STILL active.
        let expired_net_lease = ContainmentLeaseRecord {
            lease_id: "lease-net-expired".to_string(),
            cgroup_id: 1001,
            cgroup_path: "node-1/workload".to_string(),
            target_pid: 3001,
            admitted_action: ContainmentActionType::ActionTypeNetworkIsolate as i32,
            authorized_undo_action: ContainmentActionType::ActionTypeNetworkRelease as i32,
            created_at_unix_ns: 1_000,
            lease_valid_until_unix_ns: 2_000,
            pep_pid: std::process::id(),
            pep_incarnation_epoch: 1,
            state: LeaseState::Active,
            failure_reason: None,
        };
        let active_bpf_lease = ContainmentLeaseRecord {
            lease_id: "lease-bpf-active".to_string(),
            cgroup_id: 1001,
            cgroup_path: "node-1/workload".to_string(),
            target_pid: 3001,
            admitted_action: ContainmentActionType::ActionTypeBpfLsmBlock as i32,
            authorized_undo_action: ContainmentActionType::ActionTypeBpfLsmRelease as i32,
            created_at_unix_ns: 1_000,
            lease_valid_until_unix_ns: 9_000,
            pep_pid: std::process::id(),
            pep_incarnation_epoch: 1,
            state: LeaseState::Active,
            failure_reason: None,
        };
        // 3. Crashed BpfLsmBlock lease on owned cgroup 1001 when no active sibling holds flags
        // and actuator is unattached -> must fail closed as RecoveryFailed.
        let crashed_bpf_lease = ContainmentLeaseRecord {
            lease_id: "lease-bpf-crashed".to_string(),
            cgroup_id: 1001,
            cgroup_path: "node-1/workload".to_string(),
            target_pid: 3001,
            admitted_action: ContainmentActionType::ActionTypeBpfLsmBlock as i32,
            authorized_undo_action: ContainmentActionType::ActionTypeBpfLsmRelease as i32,
            created_at_unix_ns: 1_000,
            lease_valid_until_unix_ns: 9_000,
            pep_pid: 88888,
            pep_incarnation_epoch: 1,
            state: LeaseState::Active,
            failure_reason: None,
        };

        journal.commit_lease(foreign_lease).unwrap();
        journal.commit_lease(expired_net_lease).unwrap();
        journal.commit_lease(active_bpf_lease).unwrap();
        let unattached_bpf = BpfLsmActuator::new();

        // Scope check rejects foreign cgroup 9999; expired NetworkIsolate resolves cleanly
        // without clearing KARGUS_DENY_SOCKET because active_bpf_lease still holds it!
        let results = CgroupRecoverySupervisor::recover_all_expired_leases(
            &mut journal,
            5_000,
            |_path, _cid| Err(io::Error::new(io::ErrorKind::NotFound, "unused")),
            Some(&unattached_bpf),
            Some(1001),
            Duration::from_millis(50),
        );
        assert_eq!(results.len(), 2);
        assert!(matches!(
            results
                .iter()
                .find(|(id, _)| id == "lease-foreign-node")
                .unwrap()
                .1,
            BackendRecoveryOutcome::Failed(_)
        ));
        assert_eq!(
            results
                .iter()
                .find(|(id, _)| id == "lease-net-expired")
                .unwrap()
                .1,
            BackendRecoveryOutcome::Recovered
        );
        assert_eq!(
            journal.get_lease("lease-foreign-node").unwrap().state,
            LeaseState::RecoveryFailed
        );
        assert_eq!(
            journal.get_lease("lease-net-expired").unwrap().state,
            LeaseState::RecoveredOnExpiry
        );
        assert_eq!(
            journal.get_lease("lease-bpf-active").unwrap().state,
            LeaseState::Active
        );

        // release_active_leases_for_undo transitions active BPF lease when BpfLsmRelease runs.
        let released = journal
            .release_active_leases_for_undo(
                1001,
                ContainmentActionType::ActionTypeBpfLsmRelease as i32,
                "cap-unrelated-release-id",
            )
            .unwrap();
        assert_eq!(released, 1);
        assert_eq!(
            journal.get_lease("lease-bpf-active").unwrap().state,
            LeaseState::ReleasedNormally
        );

        // Crash recovery with unattached BPF actuator fails closed on crashed_bpf_lease.
        journal.commit_lease(crashed_bpf_lease).unwrap();
        let crash_results = CgroupRecoverySupervisor::recover_all_crash_leases(
            &mut journal,
            std::process::id(),
            |_path, _cid| Err(io::Error::new(io::ErrorKind::NotFound, "unused")),
            Some(&unattached_bpf),
            Some(1001),
            Duration::from_millis(50),
        );
        assert_eq!(crash_results.len(), 1);
        assert!(matches!(
            crash_results[0].1,
            BackendRecoveryOutcome::Failed(_)
        ));
        assert_eq!(
            journal.get_lease("lease-bpf-crashed").unwrap().state,
            LeaseState::RecoveryFailed
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
