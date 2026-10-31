// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
// Copyright (c) 2026 Arpit. All rights reserved.

//! # outbox.rs
//! Durable Bounded Egress Spool for Zone 2 Mesh Delivery and Peer Fanout.
//!
//! Conforms to Phase C06 Batch C06-B03, ADR-0006, ADR-0008, ADR-0016, and INV-E07.
//!
//! Guarantees:
//! 1. Persist-before-ACK: Enqueued evidence is flushed and fsynced (`sync_data`)
//!    to non-volatile disk before delivery acknowledgment is emitted.
//! 2. Separation of Outbox vs Retry State: Outbound-to-peers outbox state and
//!    inbound-to-assessor retry state reside in independent spool domains.
//! 3. Crash-Safe Recovery: Partial appends from torn writes or sudden power loss
//!    are detected via checksums and automatically truncated on restart.
//! 4. Queue Expiry While Queued: Records whose validity has expired while queued
//!    are discarded with audit drops rather than retrying stale authority.
//! 5. Bounded Quotas: Per-spool byte quotas reject bursts when full without
//!    corrupting previously persisted history.

use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

pub const DEFAULT_MAX_OUTBOX_BYTES: usize = 16 * 1024 * 1024; // 16 MB bounded spool
pub const SPOOL_MAGIC: &[u8; 4] = b"KGSP"; // KaRGuS SPool
pub const SPOOL_RECORD_VERSION: u16 = 1;
pub const HEADER_LEN: usize = 28;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompactionSummary {
    pub initial_bytes: u64,
    pub compacted_bytes: u64,
    pub retained_records: usize,
    pub expired_dropped_records: usize,
    pub reclaimed_bytes: u64,
}

fn acquire_spool_lock(spool_path: &Path) -> io::Result<File> {
    let mut lock_path = spool_path.to_path_buf();
    let mut lock_name = lock_path
        .file_name()
        .map(|f| f.to_os_string())
        .unwrap_or_default();
    lock_name.push(".lock");
    lock_path.set_file_name(lock_name);

    let lock_file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&lock_path)?;

    let fd = lock_file.as_raw_fd();
    let res = unsafe { libc::flock(fd, libc::LOCK_EX | libc::LOCK_NB) };
    if res != 0 {
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::EWOULDBLOCK) || err.raw_os_error() == Some(libc::EAGAIN)
        {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                format!(
                    "exclusive spool store ownership already held for {}",
                    spool_path.display()
                ),
            ));
        }
        return Err(err);
    }
    Ok(lock_file)
}

// Read one regular-file snapshot without allocating or following growth beyond
// the configured quota. Reject observed growth/truncation without rewriting
// input. Callers must still hold exclusive ownership of the spool.
fn read_spool_snapshot(file: &mut File, max_bytes: usize) -> io::Result<Vec<u8>> {
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "spool is not a regular file",
        ));
    }
    let length = usize::try_from(metadata.len()).map_err(|_| {
        io::Error::new(
            io::ErrorKind::OutOfMemory,
            "spool length exceeds addressable quota",
        )
    })?;
    if length > max_bytes {
        return Err(io::Error::new(
            io::ErrorKind::OutOfMemory,
            "spool exceeds configured byte quota",
        ));
    }
    let mut buffer = Vec::new();
    buffer.try_reserve_exact(length).map_err(|_| {
        io::Error::new(
            io::ErrorKind::OutOfMemory,
            "cannot reserve bounded spool snapshot",
        )
    })?;
    buffer.resize(length, 0);
    file.read_exact(&mut buffer)?;
    let mut extra = [0; 1];
    if file.read(&mut extra)? != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "spool grew during snapshot read",
        ));
    }
    Ok(buffer)
}

// The writer seam exercises pre-publication failures against the actual compactor.
fn replace_spool_with<F, D>(
    path: &Path,
    remaining: &[u8],
    write_replacement: F,
    sync_directory: D,
) -> io::Result<()>
where
    F: FnOnce(&mut File, &[u8]) -> io::Result<()>,
    D: FnOnce(&File) -> io::Result<()>,
{
    // Caller must exclusively own the spool and its parent directory. Rename
    // cannot preserve concurrent appends or defend an attacker-writable parent.
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let directory = File::open(parent)?;
    let mut staged = tempfile::Builder::new()
        .prefix(".kargus-spool-")
        .tempfile_in(parent)?;
    write_replacement(staged.as_file_mut(), remaining)?;
    staged.persist(path).map_err(|failure| failure.error)?;
    // After publication, a directory-sync error is an unknown durability
    // outcome. Never overwrite the new suffix by attempting an unsafe rollback.
    sync_directory(&directory).map_err(|error| {
        io::Error::new(
            error.kind(),
            format!("spool replacement published; directory durability unknown: {error}"),
        )
    })
}

fn write_spool_replacement(file: &mut File, remaining: &[u8]) -> io::Result<()> {
    file.write_all(remaining)?;
    file.flush()?;
    file.sync_all()
}

async fn read_delivery_ack<R: tokio::io::AsyncRead + Unpin>(stream: &mut R) -> bool {
    use tokio::io::AsyncReadExt;
    let mut ack = [0u8; 4];
    let ack_res = tokio::time::timeout(
        tokio::time::Duration::from_millis(1000),
        stream.read_exact(&mut ack),
    )
    .await;
    matches!(ack_res, Ok(Ok(_))) && u32::from_be_bytes(ack) == 0
}

#[derive(Debug, Default)]
pub struct DurableSpoolMetrics {
    pub records_enqueued: AtomicU64,
    pub records_delivered: AtomicU64,
    pub records_expired_dropped: AtomicU64,
    pub records_corrupted_truncated: AtomicU64,
}

#[derive(Debug)]
pub struct DurableSpool {
    spool_path: PathBuf,
    max_bytes: usize,
    metrics: Arc<DurableSpoolMetrics>,
    _lock_file: File,
}

impl Drop for DurableSpool {
    fn drop(&mut self) {
        let fd = self._lock_file.as_raw_fd();
        let _ = unsafe { libc::flock(fd, libc::LOCK_UN) };
    }
}

pub type DurableEgressOutbox = DurableSpool;
pub type InboundAssessorOutbox = DurableSpool;
pub type OutboundPeerOutbox = DurableSpool;

impl DurableSpool {
    /// Opens or creates a durable spool file, automatically recovering and truncating
    /// any torn records from prior crash/kill events.
    /// Unsupported versions and complete records with invalid checksums instead
    /// fail without changing the existing file; they are not proven torn appends.
    pub fn open(spool_path: impl Into<PathBuf>, max_bytes: usize) -> io::Result<Self> {
        let spool_path = spool_path.into();
        if let Some(parent) = spool_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let lock_file = acquire_spool_lock(&spool_path)?;

        let max_bytes = if max_bytes > 0 {
            max_bytes
        } else {
            DEFAULT_MAX_OUTBOX_BYTES
        };

        let metrics = Arc::new(DurableSpoolMetrics::default());

        // Ensure spool file exists
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&spool_path)?;

        // Perform crash-recovery scan: find the last valid record boundary
        let buffer = read_spool_snapshot(&mut file, max_bytes)?;
        let file_len = buffer.len();
        if file_len > 0 {
            let mut offset = 0;
            let mut last_valid_offset = 0;

            while offset < buffer.len() {
                if buffer.len() - offset >= 4 && &buffer[offset..offset + 4] == SPOOL_MAGIC {
                    if buffer.len() - offset < 6 {
                        // Torn header: fewer than 6 bytes written
                        break;
                    }
                    let version = u16::from_be_bytes([buffer[offset + 4], buffer[offset + 5]]);
                    if version != SPOOL_RECORD_VERSION {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "unsupported spool record version; input retained",
                        ));
                    }
                    if buffer.len() - offset < HEADER_LEN {
                        // Torn header of known version: fewer than HEADER_LEN bytes written before crash
                        break;
                    }
                    let payload_len = u32::from_be_bytes([
                        buffer[offset + 16],
                        buffer[offset + 17],
                        buffer[offset + 18],
                        buffer[offset + 19],
                    ]) as usize;
                    let mut expected_cksum = [0u8; 8];
                    expected_cksum.copy_from_slice(&buffer[offset + 20..offset + 28]);
                    let Some(record_end) = offset
                        .checked_add(HEADER_LEN)
                        .and_then(|start| start.checked_add(payload_len))
                    else {
                        break;
                    };
                    if record_end > buffer.len() {
                        // Truncated / torn write
                        break;
                    }
                    let payload = &buffer[offset + HEADER_LEN..record_end];
                    let hash = blake3::hash(payload);
                    if hash.as_bytes()[..8] != expected_cksum {
                        // Corrupted payload
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "spool record checksum mismatch; input retained",
                        ));
                    }
                    last_valid_offset = record_end;
                    offset = record_end;
                } else if offset + 4 <= buffer.len() {
                    // Legacy length-prefix format support
                    let payload_len = u32::from_be_bytes([
                        buffer[offset],
                        buffer[offset + 1],
                        buffer[offset + 2],
                        buffer[offset + 3],
                    ]) as usize;
                    let Some(record_end) = offset
                        .checked_add(4)
                        .and_then(|start| start.checked_add(payload_len))
                    else {
                        break;
                    };
                    if record_end > buffer.len() {
                        break;
                    }
                    last_valid_offset = record_end;
                    offset = record_end;
                } else {
                    break;
                }
            }

            if last_valid_offset < file_len {
                // Torn write detected: truncate file to last valid record
                let truncated_bytes = file_len - last_valid_offset;
                eprintln!(
                    "[SPOOL-RECOVERY] Detected partial/torn write in spool {} ({} trailing bytes); truncating to last valid record at offset {}",
                    spool_path.display(),
                    truncated_bytes,
                    last_valid_offset
                );
                file.set_len(last_valid_offset as u64)?;
                file.sync_data()?;
                metrics
                    .records_corrupted_truncated
                    .fetch_add(1, Ordering::Relaxed);
            }
        }

        Ok(Self {
            spool_path,
            max_bytes,
            metrics,
            _lock_file: lock_file,
        })
    }

    pub fn spool_path(&self) -> &Path {
        &self.spool_path
    }

    pub fn metrics(&self) -> Arc<DurableSpoolMetrics> {
        Arc::clone(&self.metrics)
    }

    pub fn pending_bytes(&self) -> io::Result<u64> {
        if !self.spool_path.exists() {
            return Ok(0);
        }
        let meta = std::fs::metadata(&self.spool_path)?;
        Ok(meta.len())
    }

    /// Enqueues data, extracting the signed envelope validity expiration ($t_v$) if present.
    pub fn enqueue(&mut self, data: &[u8]) -> io::Result<()> {
        let expiry = crate::validator::extract_payload_validity_ns(data);
        self.enqueue_with_expiry(data, expiry)
    }

    /// Enqueues data with an explicit nanosecond expiration timestamp ($t_v$).
    /// Enforces persist-before-ACK: writes, flushes, and fsyncs (`sync_data`) to disk.
    pub fn enqueue_with_expiry(&mut self, data: &[u8], expiry_timestamp_ns: u64) -> io::Result<()> {
        let current_len = self.pending_bytes()?;
        let payload_len = u32::try_from(data.len()).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "spool payload exceeds wire length",
            )
        })?;
        let record_len = HEADER_LEN as u64 + u64::from(payload_len);
        let limit = self.max_bytes as u64;
        if current_len > limit || record_len > limit - current_len {
            return Err(io::Error::new(
                io::ErrorKind::OutOfMemory,
                format!(
                    "Durable egress spool at {} reached maximum capacity ({} bytes)",
                    self.spool_path.display(),
                    self.max_bytes
                ),
            ));
        }

        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.spool_path)?;

        let mut header = [0u8; HEADER_LEN];
        header[0..4].copy_from_slice(SPOOL_MAGIC);
        header[4..6].copy_from_slice(&SPOOL_RECORD_VERSION.to_be_bytes());
        header[6..8].copy_from_slice(&0u16.to_be_bytes()); // flags / reserved
        header[8..16].copy_from_slice(&expiry_timestamp_ns.to_be_bytes());
        header[16..20].copy_from_slice(&payload_len.to_be_bytes());
        let hash = blake3::hash(data);
        header[20..28].copy_from_slice(&hash.as_bytes()[..8]);

        file.write_all(&header)?;
        file.write_all(data)?;
        file.flush()?;
        file.sync_data()?;

        self.metrics
            .records_enqueued
            .fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    /// Drains enqueued records to a Unix Domain Socket using monotonic clock for expiration checks.
    pub async fn drain_to_socket(&mut self, socket_path: &str) -> io::Result<usize> {
        let now_ns = kargus_common::try_monotonic_now_ns().unwrap_or_else(|_| {
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos() as u64)
                .unwrap_or(0)
        });
        self.drain_to_socket_with_time(socket_path, now_ns).await
    }

    /// Drains enqueued records to a Unix Domain Socket, discarding records whose
    /// expiration timestamp is less than `current_time_ns` (drop expired authority).
    pub async fn drain_to_socket_with_time(
        &mut self,
        socket_path: &str,
        current_time_ns: u64,
    ) -> io::Result<usize> {
        let current_len = self.pending_bytes()?;
        if current_len == 0 {
            return Ok(0);
        }

        let mut file = File::open(&self.spool_path)?;
        let buffer = read_spool_snapshot(&mut file, self.max_bytes)?;

        let mut stream = match tokio::net::UnixStream::connect(socket_path).await {
            Ok(s) => s,
            Err(e) => return Err(e),
        };
        self.drain_snapshot_to_stream(buffer, current_time_ns, &mut stream)
            .await
    }

    async fn drain_snapshot_to_stream<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
        &mut self,
        buffer: Vec<u8>,
        current_time_ns: u64,
        stream: &mut S,
    ) -> io::Result<usize> {
        use tokio::io::AsyncWriteExt;
        let mut offset = 0;
        let mut delivered = 0;
        let mut undelivered_from = None;

        while offset < buffer.len() {
            let (msg_len, expiry_ns, record_end, is_versioned) = if offset + HEADER_LEN
                <= buffer.len()
                && &buffer[offset..offset + 4] == SPOOL_MAGIC
            {
                let version = u16::from_be_bytes([buffer[offset + 4], buffer[offset + 5]]);
                if version != SPOOL_RECORD_VERSION {
                    break;
                }
                let expiry = u64::from_be_bytes([
                    buffer[offset + 8],
                    buffer[offset + 9],
                    buffer[offset + 10],
                    buffer[offset + 11],
                    buffer[offset + 12],
                    buffer[offset + 13],
                    buffer[offset + 14],
                    buffer[offset + 15],
                ]);
                let len = u32::from_be_bytes([
                    buffer[offset + 16],
                    buffer[offset + 17],
                    buffer[offset + 18],
                    buffer[offset + 19],
                ]) as usize;
                let mut expected_cksum = [0u8; 8];
                expected_cksum.copy_from_slice(&buffer[offset + 20..offset + 28]);
                let Some(rec_end) = offset
                    .checked_add(HEADER_LEN)
                    .and_then(|start| start.checked_add(len))
                else {
                    break;
                };
                if rec_end > buffer.len() {
                    break;
                }
                let payload = &buffer[offset + HEADER_LEN..rec_end];
                let hash = blake3::hash(payload);
                if hash.as_bytes()[..8] != expected_cksum {
                    break;
                }
                (len, expiry, rec_end, true)
            } else if offset + 4 <= buffer.len() {
                let len = u32::from_be_bytes([
                    buffer[offset],
                    buffer[offset + 1],
                    buffer[offset + 2],
                    buffer[offset + 3],
                ]) as usize;
                let Some(rec_end) = offset
                    .checked_add(4)
                    .and_then(|start| start.checked_add(len))
                else {
                    break;
                };
                if rec_end > buffer.len() {
                    break;
                }
                (len, 0, rec_end, false)
            } else {
                break;
            };

            // Check if record expired while sitting in the queue (drop expired authority)
            if expiry_ns != 0 && current_time_ns > expiry_ns {
                eprintln!(
                    "[SPOOL-EXPIRED] Dropping expired evidence from spool (expiry {} ns < current {} ns)",
                    expiry_ns, current_time_ns
                );
                self.metrics
                    .records_expired_dropped
                    .fetch_add(1, Ordering::Relaxed);
                offset = record_end;
                continue;
            }

            let msg_data = if is_versioned {
                &buffer[offset + HEADER_LEN..record_end]
            } else {
                &buffer[offset + 4..record_end]
            };

            let len_prefix = (msg_len as u32).to_be_bytes();
            if stream.write_all(&len_prefix).await.is_ok()
                && stream.write_all(msg_data).await.is_ok()
            {
                // Await 4-byte receiver receipt ACK (0x00000000) for delivery confirmation
                if read_delivery_ack(stream).await {
                    delivered += 1;
                    self.metrics
                        .records_delivered
                        .fetch_add(1, Ordering::Relaxed);
                    offset = record_end;
                } else {
                    undelivered_from = Some(offset);
                    break;
                }
            } else {
                undelivered_from = Some(offset);
                break;
            }
        }

        // A parser stop is not evidence that the remaining bytes were delivered.
        let invalid_tail = offset < buffer.len() && undelivered_from.is_none();
        if offset > 0 {
            // All records drained or dropped; truncate spool
            // Partial drain: rewrite remaining bytes atomically
            replace_spool_with(
                &self.spool_path,
                &buffer[offset..],
                write_spool_replacement,
                File::sync_all,
            )?;
        }

        if invalid_tail {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "spool has an unprocessed invalid tail; remaining bytes retained",
            ));
        }
        Ok(delivered)
    }

    /// Performs standalone compaction of the spool on disk, purging any records whose
    /// expiration timestamp has elapsed (`current_time_ns > expiry_ns`).
    /// Uses atomic temporary file write and rename via `replace_spool_with` to guarantee crash-safety.
    pub fn compact(&mut self, current_time_ns: u64) -> io::Result<CompactionSummary> {
        let initial_bytes = self.pending_bytes()?;
        if initial_bytes == 0 {
            return Ok(CompactionSummary {
                initial_bytes: 0,
                compacted_bytes: 0,
                retained_records: 0,
                expired_dropped_records: 0,
                reclaimed_bytes: 0,
            });
        }

        let mut file = File::open(&self.spool_path)?;
        let buffer = read_spool_snapshot(&mut file, self.max_bytes)?;

        let mut offset = 0;
        let mut retained_records = 0;
        let mut expired_dropped_records = 0;
        let mut compacted = Vec::with_capacity(buffer.len());

        while offset < buffer.len() {
            let (is_expired, record_end) = if offset + HEADER_LEN <= buffer.len()
                && &buffer[offset..offset + 4] == SPOOL_MAGIC
            {
                let version = u16::from_be_bytes([buffer[offset + 4], buffer[offset + 5]]);
                if version != SPOOL_RECORD_VERSION {
                    break;
                }
                let expiry = u64::from_be_bytes([
                    buffer[offset + 8],
                    buffer[offset + 9],
                    buffer[offset + 10],
                    buffer[offset + 11],
                    buffer[offset + 12],
                    buffer[offset + 13],
                    buffer[offset + 14],
                    buffer[offset + 15],
                ]);
                let len = u32::from_be_bytes([
                    buffer[offset + 16],
                    buffer[offset + 17],
                    buffer[offset + 18],
                    buffer[offset + 19],
                ]) as usize;
                let mut expected_cksum = [0u8; 8];
                expected_cksum.copy_from_slice(&buffer[offset + 20..offset + 28]);
                let Some(rec_end) = offset
                    .checked_add(HEADER_LEN)
                    .and_then(|start| start.checked_add(len))
                else {
                    break;
                };
                if rec_end > buffer.len() {
                    break;
                }
                let payload = &buffer[offset + HEADER_LEN..rec_end];
                let hash = blake3::hash(payload);
                if hash.as_bytes()[..8] != expected_cksum {
                    break;
                }
                let expired = expiry != 0 && current_time_ns > expiry;
                (expired, rec_end)
            } else if offset + 4 <= buffer.len() {
                let len = u32::from_be_bytes([
                    buffer[offset],
                    buffer[offset + 1],
                    buffer[offset + 2],
                    buffer[offset + 3],
                ]) as usize;
                let Some(rec_end) = offset
                    .checked_add(4)
                    .and_then(|start| start.checked_add(len))
                else {
                    break;
                };
                if rec_end > buffer.len() {
                    break;
                }
                (false, rec_end)
            } else {
                break;
            };

            if is_expired {
                expired_dropped_records += 1;
                self.metrics
                    .records_expired_dropped
                    .fetch_add(1, Ordering::Relaxed);
            } else {
                compacted.extend_from_slice(&buffer[offset..record_end]);
                retained_records += 1;
            }
            offset = record_end;
        }

        if offset < buffer.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "spool has an unprocessed invalid tail; compaction aborted",
            ));
        }

        if expired_dropped_records > 0 {
            replace_spool_with(
                &self.spool_path,
                &compacted,
                write_spool_replacement,
                File::sync_all,
            )?;
        }

        let compacted_bytes = compacted.len() as u64;
        let reclaimed_bytes = initial_bytes.saturating_sub(compacted_bytes);

        Ok(CompactionSummary {
            initial_bytes,
            compacted_bytes,
            retained_records,
            expired_dropped_records,
            reclaimed_bytes,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn private_root() -> tempfile::TempDir {
        use std::os::unix::fs::PermissionsExt;
        tempfile::Builder::new()
            .prefix("ka-")
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir()
            .unwrap()
    }

    fn private_spool() -> (tempfile::TempDir, DurableSpool) {
        let owned = private_root();
        let spool = DurableSpool::open(owned.path().join("state.spool"), 4096).unwrap();
        (owned, spool)
    }

    #[test]
    fn fixture_ownership_is_exclusive_and_cleanup_cannot_cross_roots() {
        use std::os::unix::fs::PermissionsExt;
        let first = private_root();
        let second = private_root();
        assert_ne!(first.path(), second.path());
        assert_eq!(
            first.path().metadata().unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert_eq!(
            second.path().metadata().unwrap().permissions().mode() & 0o777,
            0o700
        );
        let first_path = first.path().to_owned();
        let sentinel = second.path().join("sentinel");
        std::fs::write(&sentinel, b"other fixture remains").unwrap();
        drop(first);
        assert!(!first_path.exists());
        assert_eq!(std::fs::read(&sentinel).unwrap(), b"other fixture remains");
        let second_path = second.path().to_owned();
        drop(second);
        assert!(!second_path.exists());
    }

    fn snapshot(spool: &DurableSpool) -> Vec<u8> {
        read_spool_snapshot(&mut File::open(spool.spool_path()).unwrap(), 4096).unwrap()
    }

    #[test]
    fn compaction_publication_write_failure_retains_original() {
        for failure_stage in 0..3 {
            let (owned, mut spool) = private_spool();
            spool.enqueue(b"first").unwrap();
            spool.enqueue(b"second").unwrap();
            let original = snapshot(&spool);
            let remaining = &original[HEADER_LEN + b"first".len()..];
            let result = replace_spool_with(
                spool.spool_path(),
                remaining,
                |file, bytes| {
                    match failure_stage {
                        0 => (),
                        1 => file.write_all(&bytes[..3])?,
                        _ => write_spool_replacement(file, bytes)?,
                    }
                    Err(io::Error::from_raw_os_error(libc::ENOSPC))
                },
                File::sync_all,
            );
            assert_eq!(result.unwrap_err().raw_os_error(), Some(libc::ENOSPC));
            assert_eq!(std::fs::read(spool.spool_path()).unwrap(), original);
            assert_eq!(std::fs::read_dir(owned.path()).unwrap().count(), 2);
        }
    }

    #[test]
    fn compaction_publication_keeps_old_inode_until_complete() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        for empty in [false, true] {
            let (owned, mut spool) = private_spool();
            spool.enqueue(b"first").unwrap();
            spool.enqueue(b"second").unwrap();
            let original = snapshot(&spool);
            let mut old_file = File::open(spool.spool_path()).unwrap();
            let old_inode = old_file.metadata().unwrap().ino();
            let remaining = if empty {
                &[][..]
            } else {
                &original[HEADER_LEN + b"first".len()..]
            };
            replace_spool_with(
                spool.spool_path(),
                remaining,
                |file, bytes| {
                    assert_eq!(std::fs::read(spool.spool_path()).unwrap(), original);
                    assert_eq!(file.metadata()?.permissions().mode() & 0o777, 0o600);
                    write_spool_replacement(file, bytes)?;
                    assert_eq!(std::fs::read(spool.spool_path()).unwrap(), original);
                    Ok(())
                },
                File::sync_all,
            )
            .unwrap();
            assert_eq!(std::fs::read(spool.spool_path()).unwrap(), remaining);
            assert_ne!(
                std::fs::metadata(spool.spool_path()).unwrap().ino(),
                old_inode
            );
            let mut retained_inode = Vec::new();
            old_file.read_to_end(&mut retained_inode).unwrap();
            assert_eq!(retained_inode, original);
            assert_eq!(std::fs::read_dir(owned.path()).unwrap().count(), 2);
        }
    }

    #[test]
    fn compaction_publication_directory_sync_failure_reports_published_unknown() {
        let (_owned, mut spool) = private_spool();
        spool.enqueue(b"first").unwrap();
        spool.enqueue(b"second").unwrap();
        let original = snapshot(&spool);
        let remaining = &original[HEADER_LEN + b"first".len()..];
        let error = replace_spool_with(
            spool.spool_path(),
            remaining,
            write_spool_replacement,
            |directory| {
                assert!(directory.metadata()?.is_dir());
                assert_eq!(std::fs::read(spool.spool_path()).unwrap(), remaining);
                Err(io::Error::from_raw_os_error(libc::EIO))
            },
        )
        .unwrap_err();
        assert!(error
            .to_string()
            .contains("published; directory durability unknown"));
        assert_eq!(std::fs::read(spool.spool_path()).unwrap(), remaining);
    }

    #[test]
    fn compaction_publication_rename_failure_preserves_destination() {
        let (owned, _spool) = private_spool();
        let destination = owned.path().join("occupied-directory");
        std::fs::create_dir(&destination).unwrap();
        let sentinel = destination.join("sentinel");
        std::fs::write(&sentinel, b"must remain").unwrap();
        assert!(replace_spool_with(
            &destination,
            b"retained",
            write_spool_replacement,
            File::sync_all
        )
        .is_err());
        assert_eq!(std::fs::read(sentinel).unwrap(), b"must remain");
        assert_eq!(std::fs::read_dir(owned.path()).unwrap().count(), 3);
    }

    async fn receive_test_frame(stream: &mut tokio::io::DuplexStream) -> Vec<u8> {
        use tokio::io::AsyncReadExt;
        let mut length = [0; 4];
        stream.read_exact(&mut length).await.unwrap();
        let length = u32::from_be_bytes(length) as usize;
        assert!(
            length <= 16,
            "test stimulus is bounded independently of received length"
        );
        let mut payload = vec![0; length];
        stream.read_exact(&mut payload).await.unwrap();
        payload
    }

    #[tokio::test]
    async fn drain_receiving_corrupt_tail_survives_acknowledged_prefix() {
        use tokio::io::AsyncWriteExt;
        for corruption in 0..3 {
            let (_owned, mut spool) = private_spool();
            spool.enqueue(b"first").unwrap();
            spool.enqueue(b"second").unwrap();
            spool.enqueue(b"third").unwrap();
            let consumed = HEADER_LEN + b"first".len();
            let mut original = snapshot(&spool);
            match corruption {
                0 => original[consumed + HEADER_LEN] ^= 1,
                1 => original[consumed + 4..consumed + 6].copy_from_slice(&99u16.to_be_bytes()),
                _ => original.truncate(consumed + 3),
            }
            std::fs::write(spool.spool_path(), &original).unwrap();
            let (mut client, mut server) = tokio::io::duplex(64);
            let peer = tokio::spawn(async move {
                assert_eq!(receive_test_frame(&mut server).await, b"first");
                server.write_all(&[0; 4]).await.unwrap();
            });
            let result = spool
                .drain_snapshot_to_stream(snapshot(&spool), 10, &mut client)
                .await;
            drop(client);
            peer.await.unwrap();
            assert_eq!(
                std::fs::read(spool.spool_path()).unwrap(),
                original[consumed..]
            );
            assert_eq!(result.unwrap_err().kind(), io::ErrorKind::InvalidData);
            assert_eq!(spool.metrics().records_delivered.load(Ordering::Relaxed), 1);
        }
    }

    #[tokio::test]
    async fn drain_receiving_eof_before_receipt_preserves_every_record() {
        let (_owned, mut spool) = private_spool();
        spool.enqueue(b"first").unwrap();
        spool.enqueue(b"second").unwrap();
        let original = snapshot(&spool);
        let (mut client, mut server) = tokio::io::duplex(64);
        let peer = tokio::spawn(async move {
            assert_eq!(receive_test_frame(&mut server).await, b"first");
        });
        assert_eq!(
            spool
                .drain_snapshot_to_stream(original.clone(), 10, &mut client)
                .await
                .unwrap(),
            0
        );
        drop(client);
        peer.await.unwrap();
        assert_eq!(std::fs::read(spool.spool_path()).unwrap(), original);
        assert_eq!(spool.metrics().records_delivered.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn drain_receiving_negative_receipt_retains_unacknowledged_suffix() {
        use tokio::io::AsyncWriteExt;
        let (_owned, mut spool) = private_spool();
        spool.enqueue(b"first").unwrap();
        spool.enqueue(b"second").unwrap();
        spool.enqueue(b"third").unwrap();
        let original = snapshot(&spool);
        let (mut client, mut server) = tokio::io::duplex(64);
        let peer = tokio::spawn(async move {
            assert_eq!(receive_test_frame(&mut server).await, b"first");
            server.write_all(&[0; 4]).await.unwrap();
            assert_eq!(receive_test_frame(&mut server).await, b"second");
            server.write_all(&1u32.to_be_bytes()).await.unwrap();
        });
        assert_eq!(
            spool
                .drain_snapshot_to_stream(original.clone(), 10, &mut client)
                .await
                .unwrap(),
            1
        );
        drop(client);
        peer.await.unwrap();
        assert_eq!(
            std::fs::read(spool.spool_path()).unwrap(),
            original[HEADER_LEN + b"first".len()..]
        );
    }

    #[tokio::test]
    async fn drain_receiving_expired_prefix_is_not_counted_again_after_retry() {
        let (_owned, mut spool) = private_spool();
        spool.enqueue_with_expiry(b"expired", 1).unwrap();
        spool.enqueue(b"first").unwrap();
        let original = snapshot(&spool);
        let retained = original[HEADER_LEN + b"expired".len()..].to_vec();
        for _ in 0..2 {
            let (mut client, mut server) = tokio::io::duplex(64);
            let peer = tokio::spawn(async move {
                assert_eq!(receive_test_frame(&mut server).await, b"first");
            });
            assert_eq!(
                spool
                    .drain_snapshot_to_stream(snapshot(&spool), 10, &mut client)
                    .await
                    .unwrap(),
                0
            );
            drop(client);
            peer.await.unwrap();
            assert_eq!(std::fs::read(spool.spool_path()).unwrap(), retained);
            assert_eq!(
                spool
                    .metrics()
                    .records_expired_dropped
                    .load(Ordering::Relaxed),
                1
            );
        }
    }

    #[tokio::test]
    async fn delivery_ack_closed_or_partial_is_not_delivery() {
        use tokio::io::AsyncWriteExt;
        for length in 0..4 {
            let (mut reader, mut writer) = tokio::io::duplex(8);
            writer.write_all(&[0; 4][..length]).await.unwrap();
            drop(writer);
            assert!(
                !read_delivery_ack(&mut reader).await,
                "only {length} bytes received"
            );
        }
    }

    #[tokio::test]
    async fn delivery_ack_complete_zero_is_positive_receipt() {
        use tokio::io::AsyncWriteExt;
        let (mut reader, mut writer) = tokio::io::duplex(8);
        writer.write_all(&[0; 4]).await.unwrap();
        assert!(read_delivery_ack(&mut reader).await);
    }

    #[tokio::test]
    async fn delivery_ack_nonzero_is_rejection() {
        use tokio::io::AsyncWriteExt;
        let (mut reader, mut writer) = tokio::io::duplex(8);
        writer.write_all(&1u32.to_be_bytes()).await.unwrap();
        assert!(!read_delivery_ack(&mut reader).await);
    }

    #[tokio::test]
    async fn delivery_ack_timeout_is_not_delivery() {
        let (mut reader, _writer) = tokio::io::duplex(8);
        assert!(!read_delivery_ack(&mut reader).await);
    }

    #[test]
    fn test_outbox_enqueue_and_capacity() {
        let owned = private_root();
        let temp_dir = owned.path();
        let spool_path = temp_dir.join("test_outbox.spool");

        let mut outbox = DurableSpool::open(&spool_path, 1024).unwrap();
        assert_eq!(outbox.pending_bytes().unwrap(), 0);

        outbox.enqueue(b"payload1").unwrap();
        assert_eq!(outbox.pending_bytes().unwrap(), HEADER_LEN as u64 + 8);

        outbox.enqueue(b"payload2").unwrap();
        assert_eq!(outbox.pending_bytes().unwrap(), (HEADER_LEN as u64 + 8) * 2);
    }

    #[test]
    fn test_outbox_crash_recovery_partial_append_truncation() {
        let owned = private_root();
        let temp_dir = owned.path();
        let spool_path = temp_dir.join("test_crash.spool");

        let intact_record_a = b"record_alpha_intact";
        let intact_record_b = b"record_beta_intact";
        let intact_expected_size =
            (HEADER_LEN + intact_record_a.len() + HEADER_LEN + intact_record_b.len()) as u64;

        {
            let mut outbox = DurableSpool::open(&spool_path, 4096).unwrap();
            outbox.enqueue(intact_record_a).unwrap();
            outbox.enqueue(intact_record_b).unwrap();
            assert_eq!(outbox.pending_bytes().unwrap(), intact_expected_size);
        }

        // Simulate a power failure / torn append: write 12 garbage bytes
        {
            let mut file = OpenOptions::new().append(true).open(&spool_path).unwrap();
            // Use the supported version: arbitrary version bytes are now
            // retained as corruption rather than silently truncated.
            let mut torn_header = [0; 12];
            torn_header[..4].copy_from_slice(SPOOL_MAGIC);
            torn_header[4..6].copy_from_slice(&SPOOL_RECORD_VERSION.to_be_bytes());
            file.write_all(&torn_header).unwrap();
            file.sync_data().unwrap();
        }

        let initial_size = std::fs::metadata(&spool_path).unwrap().len();
        assert_eq!(initial_size, intact_expected_size + 12);

        // Re-opening spool must auto-recover and truncate trailing torn bytes
        let outbox = DurableSpool::open(&spool_path, 4096).unwrap();
        let recovered_size = outbox.pending_bytes().unwrap();
        assert_eq!(recovered_size, intact_expected_size);
        assert_eq!(
            outbox
                .metrics()
                .records_corrupted_truncated
                .load(Ordering::Relaxed),
            1
        );
    }

    #[tokio::test]
    async fn test_outbox_queue_expiry_dropped_while_queued() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let owned = private_root();
        let temp_dir = owned.path();
        let spool_path = temp_dir.join("test_expiry.spool");
        let sock_path = temp_dir.join("rx.sock");

        let mut outbox = DurableSpool::open(&spool_path, 4096).unwrap();
        // Record 1: expires at t = 1000
        outbox
            .enqueue_with_expiry(b"expired_record", 1_000)
            .unwrap();
        // Record 2: expires at t = 5000 (valid)
        outbox.enqueue_with_expiry(b"valid_record", 5_000).unwrap();

        let listener = tokio::net::UnixListener::bind(&sock_path).unwrap();
        let sock_path_str = sock_path.to_str().unwrap().to_string();

        let receiver_task = tokio::spawn(async move {
            let (mut conn, _) = listener.accept().await.unwrap();
            let mut len_buf = [0u8; 4];
            conn.read_exact(&mut len_buf).await.unwrap();
            let msg_len = u32::from_be_bytes(len_buf) as usize;
            let mut payload = vec![0u8; msg_len];
            conn.read_exact(&mut payload).await.unwrap();
            conn.write_all(&[0u8; 4]).await.unwrap();
            payload
        });

        // Drain at current_time = 2000 ns -> Record 1 is expired and MUST be dropped!
        let drained = outbox
            .drain_to_socket_with_time(&sock_path_str, 2_000)
            .await
            .unwrap();
        assert_eq!(drained, 1, "Only 1 valid record should be delivered");
        assert_eq!(outbox.pending_bytes().unwrap(), 0);

        let received = receiver_task.await.unwrap();
        assert_eq!(received, b"valid_record");

        let metrics = outbox.metrics();
        assert_eq!(metrics.records_expired_dropped.load(Ordering::Relaxed), 1);
        assert_eq!(metrics.records_delivered.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn test_outbox_drain_with_receiver_ack() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let owned = private_root();
        let temp_dir = owned.path();
        let spool_path = temp_dir.join("test_outbox_ack.spool");
        let sock_path = temp_dir.join("rx.sock");

        let mut outbox = DurableSpool::open(&spool_path, 4096).unwrap();
        outbox.enqueue(b"message_with_ack").unwrap();
        assert!(outbox.pending_bytes().unwrap() > 0);

        // Bind mock receiver socket
        let listener = tokio::net::UnixListener::bind(&sock_path).unwrap();
        let sock_path_str = sock_path.to_str().unwrap().to_string();

        let receiver_task = tokio::spawn(async move {
            let (mut conn, _) = listener.accept().await.unwrap();
            let mut len_buf = [0u8; 4];
            conn.read_exact(&mut len_buf).await.unwrap();
            let msg_len = u32::from_be_bytes(len_buf) as usize;
            let mut payload = vec![0u8; msg_len];
            conn.read_exact(&mut payload).await.unwrap();

            // Send 4-byte ACK_OK (0x00000000)
            conn.write_all(&[0u8; 4]).await.unwrap();
            payload
        });

        let drained = outbox.drain_to_socket(&sock_path_str).await.unwrap();
        assert_eq!(drained, 1);
        assert_eq!(outbox.pending_bytes().unwrap(), 0);

        let received = receiver_task.await.unwrap();
        assert_eq!(received, b"message_with_ack");
    }
}
