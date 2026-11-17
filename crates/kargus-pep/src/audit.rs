//! # audit.rs
//! Sealed post-execution action audit logger with BLAKE3 hash chaining and durable append-only WAL.
//! Conforms to ADR-0004, ADR-0005, ADR-0008, and Problem 5 §8 (INV-AUTH-14, INV-AUTH-21).

use kargus_common::{ActionAuditRecord, ConfirmationLevel, ExecutionOutcome};
use prost::Message;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use thiserror::Error;

pub const AUDIT_WAL_MAGIC: &[u8; 8] = b"KGAUDT01";
pub const AUDIT_HEAD_MAGIC: &[u8; 8] = b"KGAUDH01";
pub const AUDIT_WAL_V2_MAGIC: &[u8; 8] = b"KGAUDT02";
pub const AUDIT_HEAD_V2_MAGIC: &[u8; 8] = b"KGAUDH02";
pub const AUDIT_HEADER_LEN: usize = 84;
pub const AUDIT_HEAD_LEN: usize = 48;
pub const MAX_AUDIT_STRING_LEN: usize = 4096;

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum AuditError {
    #[error("Field length exceeds MAX_AUDIT_STRING_LEN (4096 bytes)")]
    FieldTooLarge,
    #[error("Invalid WAL or head magic")]
    InvalidMagic,
    #[error("Corrupted tail in audit record")]
    CorruptedTail,
    #[error("Record count deficit against expected anchor head")]
    CountDeficit,
}

/// Deterministically computes the BLAKE3 hash of an ActionAuditRecord binding
/// all security outcome fields and chaining to the previous record hash.
#[expect(
    clippy::too_many_arguments,
    reason = "Preserve the public audit hash API and its existing field order/bytes"
)]
pub fn compute_audit_record_hash(
    audit_id: &str,
    capability_id: &str,
    proposal_id: &str,
    outcome: i32,
    admission_time_ns: u64,
    actuation_latency_ns: u64,
    pep_id: &str,
    prev_record_hash: &[u8; 32],
    confirmation_level: i32,
    fencing_token: u64,
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(audit_id.as_bytes());
    hasher.update(capability_id.as_bytes());
    hasher.update(proposal_id.as_bytes());
    hasher.update(&outcome.to_be_bytes());
    hasher.update(&admission_time_ns.to_be_bytes());
    hasher.update(&actuation_latency_ns.to_be_bytes());
    hasher.update(pep_id.as_bytes());
    hasher.update(prev_record_hash);
    hasher.update(&confirmation_level.to_be_bytes());
    hasher.update(&fencing_token.to_be_bytes());
    *hasher.finalize().as_bytes()
}

/// Computes the canonical V2 BLAKE3 hash of an ActionAuditRecord with domain separation,
/// compile-time field bounds (`MAX_AUDIT_STRING_LEN = 4096`), checked big-endian `u32` length prefixes,
/// and cryptographic chaining to the previous record hash (closing SEC-AUDIT-001).
#[expect(
    clippy::too_many_arguments,
    reason = "Preserve the public audit hash API and its field order/bytes"
)]
pub fn compute_audit_record_hash_v2(
    audit_id: &str,
    capability_id: &str,
    proposal_id: &str,
    outcome: i32,
    admission_time_ns: u64,
    actuation_latency_ns: u64,
    pep_id: &str,
    prev_record_hash: &[u8; 32],
    confirmation_level: i32,
    fencing_token: u64,
) -> Result<[u8; 32], AuditError> {
    if audit_id.len() > MAX_AUDIT_STRING_LEN
        || capability_id.len() > MAX_AUDIT_STRING_LEN
        || proposal_id.len() > MAX_AUDIT_STRING_LEN
        || pep_id.len() > MAX_AUDIT_STRING_LEN
    {
        return Err(AuditError::FieldTooLarge);
    }

    let a_len = u32::try_from(audit_id.len()).map_err(|_| AuditError::FieldTooLarge)?;
    let c_len = u32::try_from(capability_id.len()).map_err(|_| AuditError::FieldTooLarge)?;
    let p_len = u32::try_from(proposal_id.len()).map_err(|_| AuditError::FieldTooLarge)?;
    let e_len = u32::try_from(pep_id.len()).map_err(|_| AuditError::FieldTooLarge)?;

    let mut hasher = blake3::Hasher::new();
    hasher.update(b"KARGUS-AUDIT-V2\0"); // 16-byte domain separation tag

    hasher.update(&a_len.to_be_bytes());
    hasher.update(audit_id.as_bytes());

    hasher.update(&c_len.to_be_bytes());
    hasher.update(capability_id.as_bytes());

    hasher.update(&p_len.to_be_bytes());
    hasher.update(proposal_id.as_bytes());

    hasher.update(&outcome.to_be_bytes());
    hasher.update(&admission_time_ns.to_be_bytes());
    hasher.update(&actuation_latency_ns.to_be_bytes());

    hasher.update(&e_len.to_be_bytes());
    hasher.update(pep_id.as_bytes());

    hasher.update(prev_record_hash);
    hasher.update(&confirmation_level.to_be_bytes());
    hasher.update(&fencing_token.to_be_bytes());

    Ok(*hasher.finalize().as_bytes())
}

pub struct AuditLogger {
    pep_id: String,
    prev_record_hash: [u8; 32],
    record_count: usize,
    wal_file: Option<File>,
    head_path: Option<PathBuf>,
    emergency_dir: Option<PathBuf>,
    version: u32,
}

impl AuditLogger {
    /// Constructs an in-memory audit logger starting from genesis zero hash.
    pub fn new(pep_id: String) -> Self {
        Self {
            pep_id,
            prev_record_hash: [0u8; 32], // Genesis initial hash
            record_count: 0,
            wal_file: None,
            head_path: None,
            emergency_dir: None,
            version: 2,
        }
    }

    /// Constructs an in-memory audit logger starting from an explicit genesis hash.
    pub fn with_genesis_hash(pep_id: String, genesis_hash: [u8; 32]) -> Self {
        Self {
            pep_id,
            prev_record_hash: genesis_hash,
            record_count: 0,
            wal_file: None,
            head_path: None,
            emergency_dir: None,
            version: 2,
        }
    }

    pub fn pep_id(&self) -> &str {
        &self.pep_id
    }

    pub fn version(&self) -> u32 {
        self.version
    }

    fn sync_anchor_head(
        path: &Path,
        count: usize,
        hash: &[u8; 32],
        version: u32,
    ) -> io::Result<()> {
        let tmp_path = path.with_extension("head.tmp");
        let mut buf = [0u8; AUDIT_HEAD_LEN];
        let magic = if version == 1 {
            AUDIT_HEAD_MAGIC
        } else {
            AUDIT_HEAD_V2_MAGIC
        };
        buf[0..8].copy_from_slice(magic);
        buf[8..16].copy_from_slice(&(count as u64).to_be_bytes());
        buf[16..48].copy_from_slice(hash);

        let mut f = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
            .open(&tmp_path)?;
        f.write_all(&buf)?;
        f.sync_data()?;
        drop(f);
        std::fs::rename(tmp_path, path)?;
        Ok(())
    }

    /// Pure in-memory recovery scan that decodes records sequentially up to EOF.
    /// Strictly computes `count`, `prev_hash`, and `valid_offset` completely in memory
    /// without modifying the file length on disk.
    fn scan_wal_in_memory(path: &Path, pep_id: &str) -> io::Result<(usize, [u8; 32], u64)> {
        let mut file = File::open(path)?;
        let file_len = file.metadata()?.len();
        if file_len == 0 {
            return Ok((0, [0u8; 32], 0));
        }

        let mut prev_hash = [0u8; 32];
        let mut count = 0;
        let mut valid_offset = 0u64;
        let mut header_buf = [0u8; AUDIT_HEADER_LEN];

        while valid_offset + (AUDIT_HEADER_LEN as u64) <= file_len {
            file.seek(SeekFrom::Start(valid_offset))?;
            if file.read_exact(&mut header_buf).is_err() {
                break;
            }

            let is_v2 = &header_buf[0..8] == AUDIT_WAL_V2_MAGIC;
            let is_v1 = &header_buf[0..8] == AUDIT_WAL_MAGIC;
            if !is_v2 && !is_v1 {
                break;
            }

            let record_prev_hash: [u8; 32] = header_buf[8..40].try_into().unwrap();
            let record_curr_hash: [u8; 32] = header_buf[40..72].try_into().unwrap();
            let payload_len = u32::from_be_bytes(header_buf[80..84].try_into().unwrap()) as usize;

            if count == 0 {
                prev_hash = record_prev_hash;
            } else if record_prev_hash != prev_hash {
                break;
            }

            if valid_offset + (AUDIT_HEADER_LEN as u64) + (payload_len as u64) > file_len {
                break;
            }

            let mut payload = vec![0u8; payload_len];
            if file.read_exact(&mut payload).is_err() {
                break;
            }

            if let Ok(record) = ActionAuditRecord::decode(&payload[..]) {
                if record.current_audit_record_hash.as_slice() != record_curr_hash
                    || record.prev_audit_record_hash.as_slice() != prev_hash
                    || record.executing_pep_id != pep_id
                {
                    break;
                }

                let recomputed_hash = if is_v2 {
                    compute_audit_record_hash_v2(
                        &record.audit_id,
                        &record.capability_id,
                        &record.proposal_id,
                        record.outcome,
                        record.admission_time_ns,
                        record.actuation_latency_ns,
                        &record.executing_pep_id,
                        &prev_hash,
                        record.confirmation_level,
                        record.fencing_token,
                    )
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?
                } else {
                    compute_audit_record_hash(
                        &record.audit_id,
                        &record.capability_id,
                        &record.proposal_id,
                        record.outcome,
                        record.admission_time_ns,
                        record.actuation_latency_ns,
                        &record.executing_pep_id,
                        &prev_hash,
                        record.confirmation_level,
                        record.fencing_token,
                    )
                };

                if recomputed_hash != record_curr_hash {
                    break;
                }
            } else {
                break;
            }

            prev_hash = record_curr_hash;
            count += 1;
            valid_offset += (AUDIT_HEADER_LEN + payload_len) as u64;
        }

        Ok((count, prev_hash, valid_offset))
    }

    /// Opens or creates a durable append-only audit ledger file, recovering
    /// the cryptographic chain from disk using the readers-before-writers protocol.
    /// In memory, scans records and validates against external head anchor BEFORE mutating file length.
    /// Supports V2 magic `KGAUDT02` / `KGAUDH02` and atomic rotation from `.wal.v1.sealed` to `.wal.v2`.
    pub fn open(pep_id: String, path: impl AsRef<Path>) -> io::Result<Self> {
        let path = path.as_ref();
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }

        let v2_path = if path.to_string_lossy().ends_with(".wal.v2") {
            path.to_path_buf()
        } else {
            PathBuf::from(format!("{}.v2", path.display()))
        };
        let v1_sealed_path = PathBuf::from(format!("{}.v1.sealed", path.display()));

        let active_path = if v2_path.exists() && !path.exists() {
            v2_path.clone()
        } else {
            path.to_path_buf()
        };

        // If active_path exists and starts with AUDIT_WAL_MAGIC (V1), perform atomic rotation to V2:
        if active_path.exists() {
            let meta = std::fs::metadata(&active_path)?;
            if meta.len() >= 8 {
                let mut mf = File::open(&active_path)?;
                let mut magic = [0u8; 8];
                let _ = mf.read_exact(&mut magic);
                drop(mf);

                if &magic == AUDIT_WAL_MAGIC {
                    // 1. Recover V1 chain in memory and check expected_head BEFORE any disk alteration
                    let head_path = active_path.with_extension("head");
                    let expected_head = if head_path.exists() {
                        let mut hf = File::open(&head_path)?;
                        let mut hbuf = [0u8; AUDIT_HEAD_LEN];
                        hf.read_exact(&mut hbuf).map_err(|e| {
                            io::Error::new(
                                io::ErrorKind::InvalidData,
                                format!("V1 audit anchor head file is unreadable or truncated (< {} bytes): {}", AUDIT_HEAD_LEN, e),
                            )
                        })?;
                        if &hbuf[0..8] != AUDIT_HEAD_MAGIC {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "V1 audit anchor head has invalid magic header",
                            ));
                        }
                        let count = u64::from_be_bytes(hbuf[8..16].try_into().unwrap()) as usize;
                        let hash: [u8; 32] = hbuf[16..48].try_into().unwrap();
                        Some((count, hash))
                    } else {
                        None
                    };

                    let (v1_count, v1_last_hash, valid_offset) =
                        Self::scan_wal_in_memory(&active_path, &pep_id)?;

                    // Check expected_head BEFORE touching file length!
                    if let Some((expected_count, expected_hash)) = expected_head {
                        if v1_count < expected_count {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                format!(
                                    "Audit WAL rollback attack or record count deficit detected! Anchor head expected {} records, but only {} valid records found.",
                                    expected_count, v1_count
                                ),
                            ));
                        } else if v1_count == expected_count && v1_last_hash != expected_hash {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "Audit WAL hash mismatch against external anchor head!",
                            ));
                        }
                    }

                    // Truncate torn tail if any before sealing
                    if valid_offset < meta.len() {
                        let f = OpenOptions::new().write(true).open(&active_path)?;
                        f.set_len(valid_offset)?;
                        f.sync_all()?;
                    }

                    // 2. Atomically seal V1: mv audit.wal audit.wal.v1.sealed
                    std::fs::rename(&active_path, &v1_sealed_path)?;
                    let sealed_head_path =
                        PathBuf::from(format!("{}.head", v1_sealed_path.display()));
                    if head_path.exists() {
                        let _ = std::fs::rename(&head_path, &sealed_head_path);
                    }

                    // 3. Chain V2 genesis from sealed V1 terminal hash
                    let v2_genesis =
                        *blake3::hash(&[b"KARGUS-AUDIT-V2-GENESIS\0", &v1_last_hash[..]].concat())
                            .as_bytes();

                    let v2_file = OpenOptions::new()
                        .read(true)
                        .write(true)
                        .create(true)
                        .truncate(true)
                        .mode(0o600)
                        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
                        .open(&v2_path)?;

                    let v2_head_path = v2_path.with_extension("head");
                    Self::sync_anchor_head(&v2_head_path, 0, &v2_genesis, 2)?;

                    let emergency_dir = v2_path.parent().map(|p| p.to_path_buf());
                    return Ok(Self {
                        pep_id,
                        prev_record_hash: v2_genesis,
                        record_count: 0,
                        wal_file: Some(v2_file),
                        head_path: Some(v2_head_path),
                        emergency_dir,
                        version: 2,
                    });
                }
            }
        }

        let head_path = active_path.with_extension("head");
        let expected_head = if head_path.exists() {
            let mut head_file = File::open(&head_path)?;
            let mut buf = [0u8; AUDIT_HEAD_LEN];
            head_file.read_exact(&mut buf).map_err(|e| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "Audit anchor head file is unreadable or truncated (< {} bytes): {}",
                        AUDIT_HEAD_LEN, e
                    ),
                )
            })?;
            if &buf[0..8] != AUDIT_HEAD_V2_MAGIC && &buf[0..8] != AUDIT_HEAD_MAGIC {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Audit anchor head has invalid magic header (SEC-AUDIT-001)",
                ));
            }
            let count = u64::from_be_bytes(buf[8..16].try_into().unwrap()) as usize;
            let hash: [u8; 32] = buf[16..48].try_into().unwrap();
            Some((count, hash))
        } else {
            None
        };

        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .mode(0o600)
            .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
            .open(&active_path)?;

        let file_len = file.metadata()?.len();

        let (count, prev_hash, valid_offset) = if file_len > 0 {
            // First check magic: if not V2 (and not V1), reject without disk mutation!
            let mut magic_buf = [0u8; 8];
            file.seek(SeekFrom::Start(0))?;
            if file.read_exact(&mut magic_buf).is_err()
                || (&magic_buf != AUDIT_WAL_V2_MAGIC && &magic_buf != AUDIT_WAL_MAGIC)
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Unsupported or unrecognized WAL version/magic",
                ));
            }

            Self::scan_wal_in_memory(&active_path, &pep_id)?
        } else {
            // Check if there is a sealed V1 file from which this V2 file was chained
            let genesis = if v1_sealed_path.exists() {
                let (_, v1_last_hash, _) = Self::scan_wal_in_memory(&v1_sealed_path, &pep_id)?;
                *blake3::hash(&[b"KARGUS-AUDIT-V2-GENESIS\0", &v1_last_hash[..]].concat())
                    .as_bytes()
            } else {
                [0u8; 32]
            };
            (0, genesis, 0)
        };

        // PRE-TRUNCATION INTEGRITY GATE:
        // Validate in-memory scan results against expected_head BEFORE touching file length on disk!
        if let Some((expected_count, expected_hash)) = expected_head {
            if count < expected_count {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "Audit WAL rollback attack or record count deficit detected! Anchor head expected {} records, but only {} valid records found.",
                        expected_count, count
                    ),
                ));
            } else if count == expected_count && prev_hash != expected_hash {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Audit WAL hash mismatch against external anchor head!",
                ));
            }
        }

        // Only after validation passes, truncate any incomplete or corrupt tail
        if valid_offset < file_len {
            if expected_head.is_none() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Refusing to truncate unanchored audit WAL tail without verified external head anchor (SEC-AUDIT-001)",
                ));
            }
            file.set_len(valid_offset)?;
            file.sync_all()?;
        }
        file.seek(SeekFrom::End(0))?;

        // Synchronize anchor head with current valid state
        Self::sync_anchor_head(&head_path, count, &prev_hash, 2)?;

        let emergency_dir = active_path.parent().map(|p| p.to_path_buf());
        Ok(Self {
            pep_id,
            prev_record_hash: prev_hash,
            record_count: count,
            wal_file: Some(file),
            head_path: Some(head_path),
            emergency_dir,
            version: 2,
        })
    }

    /// Emits a sealed ActionAuditRecord (O6) binding outcome, latency, confirmation level, and BLAKE3 hash chaining.
    /// If durable WAL is enabled, atomically appends, syncs with fdatasync(), and updates external anchor head.
    /// Strictly fails closed on any write/sync error and does not advance the in-memory hash chain.
    #[expect(
        clippy::too_many_arguments,
        reason = "Preserve the public audit append API used by PEP callers"
    )]
    pub fn emit_audit_record(
        &mut self,
        audit_id: String,
        capability_id: String,
        proposal_id: String,
        outcome: ExecutionOutcome,
        admission_time_ns: u64,
        actuation_latency_ns: u64,
        confirmation_level: ConfirmationLevel,
        fencing_token: u64,
    ) -> io::Result<ActionAuditRecord> {
        let current_hash = if self.version == 1 {
            compute_audit_record_hash(
                &audit_id,
                &capability_id,
                &proposal_id,
                outcome as i32,
                admission_time_ns,
                actuation_latency_ns,
                &self.pep_id,
                &self.prev_record_hash,
                confirmation_level as i32,
                fencing_token,
            )
        } else {
            compute_audit_record_hash_v2(
                &audit_id,
                &capability_id,
                &proposal_id,
                outcome as i32,
                admission_time_ns,
                actuation_latency_ns,
                &self.pep_id,
                &self.prev_record_hash,
                confirmation_level as i32,
                fencing_token,
            )
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?
        };

        let record = ActionAuditRecord {
            audit_id,
            capability_id,
            proposal_id,
            outcome: outcome as i32,
            admission_time_ns,
            actuation_latency_ns,
            executing_pep_id: self.pep_id.clone(),
            prev_audit_record_hash: self.prev_record_hash.to_vec(),
            current_audit_record_hash: current_hash.to_vec(),
            confirmation_level: confirmation_level as i32,
            fencing_token,
        };

        if let Some(file) = &mut self.wal_file {
            let start_pos = file.stream_position()?;
            let mut payload = Vec::new();
            record.encode(&mut payload).map_err(|e| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("Failed to encode audit record: {}", e),
                )
            })?;

            let mut header = [0u8; AUDIT_HEADER_LEN];
            let magic = if self.version == 1 {
                AUDIT_WAL_MAGIC
            } else {
                AUDIT_WAL_V2_MAGIC
            };
            header[0..8].copy_from_slice(magic);
            header[8..40].copy_from_slice(&self.prev_record_hash);
            header[40..72].copy_from_slice(&current_hash);
            header[72..80].copy_from_slice(&admission_time_ns.to_be_bytes());
            header[80..84].copy_from_slice(&(payload.len() as u32).to_be_bytes());

            // Atomically write, sync WAL, and sync external anchor head;
            // fail closed, truncate, and sync_all on ANY write or head sync error
            if let Err(e) = (|| -> io::Result<()> {
                file.write_all(&header)?;
                file.write_all(&payload)?;
                file.sync_data()?;
                if let Some(ref head_path) = self.head_path {
                    Self::sync_anchor_head(
                        head_path,
                        self.record_count + 1,
                        &current_hash,
                        self.version,
                    )?;
                }
                Ok(())
            })() {
                let _ = file.seek(SeekFrom::Start(start_pos));
                let _ = file.set_len(start_pos);
                let _ = file.sync_all();
                return Err(e);
            }
        }

        // Advance hash chain ONLY after durable write and external head anchor succeed
        self.record_count += 1;
        self.prev_record_hash = current_hash;
        Ok(record)
    }

    pub fn last_hash(&self) -> [u8; 32] {
        self.prev_record_hash
    }

    pub fn record_count(&self) -> usize {
        self.record_count
    }

    pub fn is_durable(&self) -> bool {
        self.wal_file.is_some()
    }

    pub fn emergency_dir(&self) -> Option<&Path> {
        self.emergency_dir.as_deref()
    }

    pub fn with_emergency_dir(mut self, dir: PathBuf) -> Self {
        self.emergency_dir = Some(dir);
        self
    }
}

/// Appends a sealed emergency failure record to a dedicated emergency spill log
/// (`audit.emergency`).
/// Conforms to R-08 and ADR-0008, ensuring failed WAL writes are still sealed and logged to disk.
pub fn append_emergency_spill(
    emergency_dir: Option<&Path>,
    record: &ActionAuditRecord,
) -> io::Result<PathBuf> {
    let spill_path = if let Some(dir) = emergency_dir {
        dir.join("audit.emergency")
    } else {
        let default_dir = Path::new("/var/lib/kargus/kargus-pep");
        if std::fs::create_dir_all(default_dir).is_ok() {
            default_dir.join("audit.emergency")
        } else {
            std::env::temp_dir().join("kargus_audit_emergency.log")
        }
    };

    if let Some(parent) = spill_path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }

    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
        .open(&spill_path)?;

    let payload = record.encode_to_vec();
    let mut header = [0u8; AUDIT_HEADER_LEN];
    header[0..8].copy_from_slice(b"KGAUDEM1");
    header[8..16].copy_from_slice(&(payload.len() as u64).to_be_bytes());
    if record.prev_audit_record_hash.len() >= 32 {
        header[16..48].copy_from_slice(&record.prev_audit_record_hash[..32]);
    }
    if record.current_audit_record_hash.len() >= 32 {
        header[48..80].copy_from_slice(&record.current_audit_record_hash[..32]);
    }
    header[80..84].copy_from_slice(&0u32.to_be_bytes());

    file.write_all(&header)?;
    file.write_all(&payload)?;
    file.flush()?;
    file.sync_data()?;
    Ok(spill_path)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditLogVerificationReport {
    pub record_count: usize,
    pub head_hash: [u8; 32],
    pub valid: bool,
    pub head_anchor_verified: bool,
}

#[derive(Debug, Error)]
pub enum AuditVerificationError {
    #[error("I/O error during audit verification: {0}")]
    Io(#[from] io::Error),
    #[error("Corrupt header magic at offset {offset}")]
    InvalidHeaderMagic { offset: u64 },
    #[error("Chain hash mismatch at record {index}: expected {expected:?}, got {actual:?}")]
    ChainBroken {
        index: usize,
        expected: [u8; 32],
        actual: [u8; 32],
    },
    #[error("Record hash mismatch at record {index}")]
    RecordHashMismatch { index: usize },
    #[error("Audit head anchor mismatch: head file has count {head_count}, WAL has {wal_count}")]
    HeadAnchorMismatch { head_count: usize, wal_count: usize },
    #[error("Audit head anchor hash mismatch")]
    HeadAnchorHashMismatch,
    #[error("Audit head anchor missing: {0}")]
    MissingHeadAnchor(String),
    #[error("Audit head anchor file is corrupted")]
    CorruptHeadAnchor,
}

/// Standalone verifier that validates the complete cryptographic chain of an audit WAL file from genesis (Batch 5.3).
pub fn verify_audit_log_file(
    wal_path: &Path,
) -> Result<AuditLogVerificationReport, AuditVerificationError> {
    let mut file = File::open(wal_path)?;
    let head_path = wal_path.with_extension("head");
    let expected_head = if head_path.exists() {
        let mut head_file = File::open(&head_path)?;
        let mut buf = [0u8; AUDIT_HEAD_LEN];
        if head_file.read_exact(&mut buf).is_ok()
            && (&buf[0..8] == AUDIT_HEAD_MAGIC || &buf[0..8] == AUDIT_HEAD_V2_MAGIC)
        {
            let count = u64::from_be_bytes(buf[8..16].try_into().unwrap()) as usize;
            let hash: [u8; 32] = buf[16..48].try_into().unwrap();
            Some((count, hash))
        } else {
            return Err(AuditVerificationError::CorruptHeadAnchor);
        }
    } else {
        None
    };

    let mut prev_hash = [0u8; 32];
    let mut count = 0;
    let file_len = file.metadata()?.len();
    let mut valid_offset = 0u64;
    let mut header_buf = [0u8; AUDIT_HEADER_LEN];

    while valid_offset + (AUDIT_HEADER_LEN as u64) <= file_len {
        file.seek(SeekFrom::Start(valid_offset))?;
        if file.read_exact(&mut header_buf).is_err() {
            break;
        }
        let is_v2 = &header_buf[0..8] == AUDIT_WAL_V2_MAGIC;
        let is_v1 = &header_buf[0..8] == AUDIT_WAL_MAGIC;
        if !is_v2 && !is_v1 {
            return Err(AuditVerificationError::InvalidHeaderMagic {
                offset: valid_offset,
            });
        }
        let record_prev_hash: [u8; 32] = header_buf[8..40].try_into().unwrap();
        let record_curr_hash: [u8; 32] = header_buf[40..72].try_into().unwrap();
        let payload_len = u32::from_be_bytes(header_buf[80..84].try_into().unwrap()) as usize;

        if count == 0 {
            prev_hash = record_prev_hash;
        } else if record_prev_hash != prev_hash {
            return Err(AuditVerificationError::ChainBroken {
                index: count,
                expected: prev_hash,
                actual: record_prev_hash,
            });
        }

        let mut payload = vec![0u8; payload_len];
        file.read_exact(&mut payload)?;
        let record = ActionAuditRecord::decode(&payload[..])
            .map_err(|_| AuditVerificationError::RecordHashMismatch { index: count })?;

        let recomputed_hash = if is_v2 {
            compute_audit_record_hash_v2(
                &record.audit_id,
                &record.capability_id,
                &record.proposal_id,
                record.outcome,
                record.admission_time_ns,
                record.actuation_latency_ns,
                &record.executing_pep_id,
                &prev_hash,
                record.confirmation_level,
                record.fencing_token,
            )
            .map_err(|_| AuditVerificationError::RecordHashMismatch { index: count })?
        } else {
            compute_audit_record_hash(
                &record.audit_id,
                &record.capability_id,
                &record.proposal_id,
                record.outcome,
                record.admission_time_ns,
                record.actuation_latency_ns,
                &record.executing_pep_id,
                &prev_hash,
                record.confirmation_level,
                record.fencing_token,
            )
        };

        if recomputed_hash != record_curr_hash {
            return Err(AuditVerificationError::RecordHashMismatch { index: count });
        }

        prev_hash = record_curr_hash;
        count += 1;
        valid_offset += (AUDIT_HEADER_LEN + payload_len) as u64;
    }

    if let Some((expected_count, expected_hash)) = expected_head {
        if count != expected_count {
            return Err(AuditVerificationError::HeadAnchorMismatch {
                head_count: expected_count,
                wal_count: count,
            });
        }
        if prev_hash != expected_hash {
            return Err(AuditVerificationError::HeadAnchorHashMismatch);
        }
    }

    let head_anchor_verified = expected_head.is_some();

    Ok(AuditLogVerificationReport {
        record_count: count,
        head_hash: prev_hash,
        valid: true,
        head_anchor_verified,
    })
}

/// Standalone verifier that strictly requires and verifies a valid cryptographic head anchor.
pub fn verify_audit_log_file_strict(
    wal_path: &Path,
) -> Result<AuditLogVerificationReport, AuditVerificationError> {
    let report = verify_audit_log_file(wal_path)?;
    if !report.head_anchor_verified {
        return Err(AuditVerificationError::MissingHeadAnchor(
            wal_path.with_extension("head").display().to_string(),
        ));
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_audit_hash_chaining() {
        let mut logger = AuditLogger::new("pep-target-node-01".to_string());
        let r1 = logger
            .emit_audit_record(
                "audit-1".to_string(),
                "cap-1".to_string(),
                "prop-1".to_string(),
                ExecutionOutcome::AdmittedAndEnforced,
                1_000,
                150,
                ConfirmationLevel::Committed,
                1,
            )
            .expect("emit r1 failed");
        assert_eq!(r1.prev_audit_record_hash, vec![0u8; 32]);
        assert_ne!(r1.current_audit_record_hash, vec![0u8; 32]);

        let r2 = logger
            .emit_audit_record(
                "audit-2".to_string(),
                "cap-2".to_string(),
                "prop-2".to_string(),
                ExecutionOutcome::RejectedLeaseExpired,
                2_000,
                20,
                ConfirmationLevel::Accepted,
                1,
            )
            .expect("emit r2 failed");
        assert_eq!(r2.prev_audit_record_hash, r1.current_audit_record_hash);
        assert_ne!(r2.current_audit_record_hash, r1.current_audit_record_hash);
        assert_eq!(logger.record_count(), 2);
    }

    #[test]
    fn test_durable_audit_ledger_recovery() {
        let wal_path =
            std::env::temp_dir().join(format!("kargus_test_audit_{}.wal", std::process::id()));
        let _ = std::fs::remove_file(&wal_path);
        let _ = std::fs::remove_file(wal_path.with_extension("head"));

        let r2_hash;
        {
            let mut logger = AuditLogger::open("pep-test-node".to_string(), &wal_path)
                .expect("Failed to open audit WAL");
            assert!(logger.is_durable());
            assert_eq!(logger.record_count(), 0);

            let _r1 = logger
                .emit_audit_record(
                    "audit-101".to_string(),
                    "cap-101".to_string(),
                    "prop-101".to_string(),
                    ExecutionOutcome::AdmittedAndEnforced,
                    1_000_000,
                    250,
                    ConfirmationLevel::Committed,
                    1,
                )
                .expect("emit r1 failed");

            let r2 = logger
                .emit_audit_record(
                    "audit-102".to_string(),
                    "cap-102".to_string(),
                    "prop-102".to_string(),
                    ExecutionOutcome::AdmittedAndEnforced,
                    2_000_000,
                    300,
                    ConfirmationLevel::Committed,
                    1,
                )
                .expect("emit r2 failed");
            r2_hash = r2.current_audit_record_hash.clone();
            assert_eq!(logger.record_count(), 2);
        }

        // Reopen and verify recovered hash chain state
        {
            let mut recovered = AuditLogger::open("pep-test-node".to_string(), &wal_path)
                .expect("Failed to reopen audit WAL");
            assert!(recovered.is_durable());
            assert_eq!(recovered.record_count(), 2);
            assert_eq!(recovered.last_hash().to_vec(), r2_hash);

            let r3 = recovered
                .emit_audit_record(
                    "audit-103".to_string(),
                    "cap-103".to_string(),
                    "prop-103".to_string(),
                    ExecutionOutcome::AdmittedAndEnforced,
                    3_000_000,
                    180,
                    ConfirmationLevel::Committed,
                    1,
                )
                .expect("emit r3 failed");
            assert_eq!(r3.prev_audit_record_hash, r2_hash);
            assert_ne!(r3.current_audit_record_hash, r2_hash);
            assert_eq!(recovered.record_count(), 3);
        }
        let _ = std::fs::remove_file(&wal_path);
        let _ = std::fs::remove_file(wal_path.with_extension("head"));
    }

    #[test]
    fn test_append_emergency_spill() {
        let temp_dir =
            std::env::temp_dir().join(format!("kargus_test_emerg_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&temp_dir);
        let _ = std::fs::create_dir_all(&temp_dir);

        let emergency_record = ActionAuditRecord {
            audit_id: "emerg-001".to_string(),
            capability_id: "cap-999".to_string(),
            proposal_id: "prop-999".to_string(),
            outcome: ExecutionOutcome::SafeHold as i32,
            admission_time_ns: 12345,
            actuation_latency_ns: 678,
            executing_pep_id: "pep-node-emerg".to_string(),
            prev_audit_record_hash: vec![1u8; 32],
            current_audit_record_hash: vec![2u8; 32],
            confirmation_level: ConfirmationLevel::Unspecified as i32,
            fencing_token: 42,
        };

        let spill_path =
            append_emergency_spill(Some(&temp_dir), &emergency_record).expect("spill failed");
        assert!(spill_path.exists());
        assert_eq!(spill_path, temp_dir.join("audit.emergency"));

        let meta = std::fs::metadata(&spill_path).expect("meta failed");
        assert!(meta.len() > AUDIT_HEADER_LEN as u64);

        let _ = std::fs::remove_dir_all(&temp_dir);
    }
}
