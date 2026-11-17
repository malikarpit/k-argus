//! REQ-OPS-001 / D03-M2: one native Zone 1 collector per kernel.
//!
//! Keep this file descriptor alive until the broker exits. The kernel releases
//! its lock even after SIGKILL. A stopped owner leaves the file in place so a
//! second process cannot acquire a replacement inode during handoff.
use serde::{Deserialize, Serialize};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct OwnerRecord {
    schema: String,
    phase: String,
    boot_id: String,
    pid: u32,
    start_ticks: u64,
    lock_device: u64,
    lock_inode: u64,
}

#[derive(Debug)]
pub struct CollectorOwner {
    file: File,
    record: Option<OwnerRecord>,
}

impl CollectorOwner {
    /// Acquire the native service's private runtime lock before startup effects.
    pub fn acquire(path: &Path) -> io::Result<Self> {
        let parent = path.parent().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "collector lock requires a parent",
            )
        })?;
        let directory = fs::symlink_metadata(parent)?;
        // The service manager provisions this directory for the broker UID.
        let uid = unsafe { libc::geteuid() };
        if !directory.is_dir() || directory.uid() != uid || directory.mode() & 0o022 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "collector runtime directory is not protected and owned",
            ));
        }
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
            .open(path)?;
        let metadata = file.metadata()?;
        if !metadata.is_file() || metadata.uid() != uid || metadata.mode() & 0o077 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "collector lock is not a private owned regular file",
            ));
        }
        // Nonblocking startup refusal. No per-event lock or wait is introduced.
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let mut previous = Vec::new();
        Read::by_ref(&mut file)
            .take(2049)
            .read_to_end(&mut previous)?;
        if !previous.is_empty() {
            let old: OwnerRecord = serde_json::from_slice(&previous)
                .map_err(|_| io::Error::other("collector owner record requires reconciliation"))?;
            if previous.len() > 2048
                || old.schema != "kargus.collector.owner.v1"
                || old.phase != "CLEAN"
                || old.lock_device != metadata.dev()
                || old.lock_inode != metadata.ino()
            {
                return Err(io::Error::other(
                    "unfinished collector requires reconciliation",
                ));
            }
        }
        Ok(Self { file, record: None })
    }

    /// Persist the current owner before the first possible native attach.
    pub fn begin_native(&mut self, boot_id: &str, start_ticks: u64) -> io::Result<String> {
        if self.record.is_some()
            || boot_id.len() != 36
            || start_ticks == 0
            || !boot_id.bytes().enumerate().all(|(i, b)| {
                if matches!(i, 8 | 13 | 18 | 23) {
                    b == b'-'
                } else {
                    b.is_ascii_hexdigit()
                }
            })
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid collector identity",
            ));
        }
        let metadata = self.file.metadata()?;
        self.record = Some(OwnerRecord {
            schema: "kargus.collector.owner.v1".into(),
            phase: "ACTIVE".into(),
            boot_id: boot_id.into(),
            pid: std::process::id(),
            start_ticks,
            lock_device: metadata.dev(),
            lock_inode: metadata.ino(),
        });
        self.persist()
    }

    /// Called only after the native observer confirms that its links are gone.
    pub fn finish_clean(&mut self) -> io::Result<String> {
        let record = self.record.as_mut().ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "collector was not armed")
        })?;
        record.phase = "CLEAN".into();
        self.persist()
    }

    fn persist(&mut self) -> io::Result<String> {
        let data = serde_json::to_vec(self.record.as_ref().ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "collector has no identity")
        })?)?;
        self.file.seek(SeekFrom::Start(0))?;
        self.file.set_len(0)?;
        self.file.write_all(&data)?;
        self.file.sync_all()?;
        Ok(String::from_utf8(data).expect("serialized JSON is UTF-8"))
    }
}
