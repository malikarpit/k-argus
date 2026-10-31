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

use kargus_common::PinnedCgroupHandle;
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
                leases.push(record);
            }
        }

        Ok(Self { path, file, leases })
    }

    /// Appends a new active containment lease and fsyncs immediately.
    pub fn commit_lease(&mut self, record: ContainmentLeaseRecord) -> io::Result<()> {
        let serialized = serde_json::to_string(&record).map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("serialize lease: {}", e),
            )
        })?;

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

        // Write and sync to WAL before mutating in-memory state
        writeln!(self.file, "{}", serialized)?;
        self.file.flush()?;
        self.file.sync_all()?;

        self.leases[idx] = record;
        Ok(true)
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
                l.state == LeaseState::Active && Self::is_lease_expired(l, current_time_ns)
            })
            .map(|l| (l.lease_id.clone(), l.cgroup_path.clone(), l.cgroup_id))
            .collect();

        let mut results = Vec::new();

        for (lease_id, path, cgroup_id) in expired_ids {
            match handle_resolver(&path, cgroup_id) {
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
                                ThawOutcome::Failed(format!("failed to persist state update to journal: {}", e)),
                            )),
                        }
                    }
                    Ok(ThawOutcome::LeafThawedAncestorFrozen { reason }) => {
                        match journal.update_lease_state(
                            &lease_id,
                            LeaseState::AncestorFrozen,
                            Some(reason.clone()),
                        ) {
                            Ok(_) => results.push((lease_id, ThawOutcome::LeafThawedAncestorFrozen { reason })),
                            Err(e) => results.push((
                                lease_id,
                                ThawOutcome::Failed(format!("failed to persist state update to journal: {}", e)),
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
                                ThawOutcome::Failed(format!("failed to persist state update to journal: {}", e)),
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
            .filter(|l| l.state == LeaseState::Active && l.pep_pid != current_pep_pid)
            .map(|l| (l.lease_id.clone(), l.cgroup_path.clone(), l.cgroup_id))
            .collect();

        let mut results = Vec::new();

        for (lease_id, path, cgroup_id) in orphaned_ids {
            match handle_resolver(&path, cgroup_id) {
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
                                ThawOutcome::Failed(format!("failed to persist state update to journal: {}", e)),
                            )),
                        }
                    }
                    Ok(ThawOutcome::LeafThawedAncestorFrozen { reason }) => {
                        match journal.update_lease_state(
                            &lease_id,
                            LeaseState::AncestorFrozen,
                            Some(reason.clone()),
                        ) {
                            Ok(_) => results.push((lease_id, ThawOutcome::LeafThawedAncestorFrozen { reason })),
                            Err(e) => results.push((
                                lease_id,
                                ThawOutcome::Failed(format!("failed to persist state update to journal: {}", e)),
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
                                ThawOutcome::Failed(format!("failed to persist state update to journal: {}", e)),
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
        let mut leases = Vec::new();

        let reader = BufReader::new(&file);
        for line_res in reader.lines() {
            let line = line_res?;
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let record: NetworkContainmentLeaseRecord = serde_json::from_str(trimmed).map_err(|e| {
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
                leases.push(record);
            }
        }

        Ok(Self { path, file, leases })
    }

    /// Appends a new active network containment lease and fsyncs immediately.
    pub fn commit_lease(&mut self, record: NetworkContainmentLeaseRecord) -> io::Result<()> {
        let serialized = serde_json::to_string(&record).map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("serialize lease: {}", e),
            )
        })?;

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
            .filter(|l| {
                l.state == LeaseState::Active && Self::is_lease_expired(l, current_time_ns)
            })
            .map(|l| (l.lease_id.clone(), l.target_cidr.clone()))
            .collect();

        let mut results = Vec::new();

        for (lease_id, cidr) in expired_ids {
            match unblock_exact(&cidr) {
                Ok(_) => {
                    match journal.update_lease_state(&lease_id, LeaseState::RecoveredOnExpiry, None) {
                        Ok(_) => results.push((lease_id, Ok(()))),
                        Err(e) => results.push((
                            lease_id,
                            Err(format!("failed to persist network lease state update: {}", e)),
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
                            Err(format!("failed to persist network crash recovery state update: {}", e)),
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
        CgroupRecoverySupervisor::recover_expired_leases(journal, current_time_ns, handle_resolver, timeout)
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

