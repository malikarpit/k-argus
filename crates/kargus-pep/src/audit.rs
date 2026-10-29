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
pub const AUDIT_HEADER_LEN: usize = 84;
pub const AUDIT_HEAD_LEN: usize = 48;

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

pub struct AuditLogger {
    pep_id: String,
    prev_record_hash: [u8; 32],
    record_count: usize,
    wal_file: Option<File>,
    head_path: Option<PathBuf>,
    emergency_dir: Option<PathBuf>,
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
        }
    }

    pub fn pep_id(&self) -> &str {
        &self.pep_id
    }

    fn sync_anchor_head(path: &Path, count: usize, hash: &[u8; 32]) -> io::Result<()> {
        let tmp_path = path.with_extension("head.tmp");
        let mut buf = [0u8; AUDIT_HEAD_LEN];
        buf[0..8].copy_from_slice(AUDIT_HEAD_MAGIC);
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

    /// Opens or creates a durable append-only audit ledger file, recovering
    /// the cryptographic chain from disk and truncating any incomplete tail write.
    /// Strictly recomputes every record hash on recovery and verifies against external head anchor.
    pub fn open(pep_id: String, path: impl AsRef<Path>) -> io::Result<Self> {
        let path = path.as_ref();
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let head_path = path.with_extension("head");

        // Read anchor head if present to detect truncation or rollback attacks
        let expected_head = if head_path.exists() {
            let mut head_file = File::open(&head_path)?;
            let mut buf = [0u8; AUDIT_HEAD_LEN];
            if head_file.read_exact(&mut buf).is_ok() && &buf[0..8] == AUDIT_HEAD_MAGIC {
                let count = u64::from_be_bytes(buf[8..16].try_into().unwrap()) as usize;
                let hash: [u8; 32] = buf[16..48].try_into().unwrap();
                Some((count, hash))
            } else {
                None
            }
        } else {
            None
        };

        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .mode(0o600)
            .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
            .open(path)?;

        let mut prev_hash = [0u8; 32];
        let mut count = 0;
        let mut valid_offset = 0u64;

        file.seek(SeekFrom::Start(0))?;
        let file_len = file.metadata()?.len();

        let mut header_buf = [0u8; AUDIT_HEADER_LEN];
        while valid_offset + (AUDIT_HEADER_LEN as u64) <= file_len {
            if file.read_exact(&mut header_buf).is_err() {
                break;
            }
            if &header_buf[0..8] != AUDIT_WAL_MAGIC {
                break;
            }
            let record_prev_hash: [u8; 32] = header_buf[8..40].try_into().unwrap();
            let record_curr_hash: [u8; 32] = header_buf[40..72].try_into().unwrap();
            let _timestamp = u64::from_be_bytes(header_buf[72..80].try_into().unwrap());
            let payload_len = u32::from_be_bytes(header_buf[80..84].try_into().unwrap()) as usize;

            if record_prev_hash != prev_hash {
                // Chain integrity violation
                break;
            }
            if valid_offset + (AUDIT_HEADER_LEN as u64) + (payload_len as u64) > file_len {
                // Incomplete tail write
                break;
            }

            let mut payload = vec![0u8; payload_len];
            if file.read_exact(&mut payload).is_err() {
                break;
            }

            // Decode and strictly recompute cryptographic record hash from decoded fields
            if let Ok(record) = ActionAuditRecord::decode(&payload[..]) {
                if record.current_audit_record_hash.as_slice() != record_curr_hash {
                    break;
                }
                if record.prev_audit_record_hash.as_slice() != prev_hash {
                    break;
                }
                // Verify executing PEP identity
                if record.executing_pep_id != pep_id {
                    break;
                }
                // Recompute the BLAKE3 digest from all record fields to verify payload integrity
                let recomputed_hash = compute_audit_record_hash(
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
                );
                if recomputed_hash != record_curr_hash {
                    // Record payload tampered or corrupt
                    break;
                }
            } else {
                break;
            }

            prev_hash = record_curr_hash;
            count += 1;
            valid_offset += (AUDIT_HEADER_LEN + payload_len) as u64;
        }

        if valid_offset < file_len {
            // Truncate incomplete or corrupt tail to preserve atomic crash consistency
            file.set_len(valid_offset)?;
            file.sync_all()?;
        }
        file.seek(SeekFrom::End(0))?;

        // Verify recovered chain against external anchor head (detecting rollback/truncation attacks)
        if let Some((expected_count, expected_hash)) = expected_head {
            if count < expected_count {
                if count + 1 < expected_count {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!(
                            "Audit WAL rollback attack detected! Anchor head expected {} records, but only {} valid records found.",
                            expected_count, count
                        ),
                    ));
                }
            } else if count == expected_count && prev_hash != expected_hash {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Audit WAL hash mismatch against external anchor head!",
                ));
            }
        }

        // Synchronize anchor head with current valid state
        Self::sync_anchor_head(&head_path, count, &prev_hash)?;

        let emergency_dir = path.parent().map(|p| p.to_path_buf());
        Ok(Self {
            pep_id,
            prev_record_hash: prev_hash,
            record_count: count,
            wal_file: Some(file),
            head_path: Some(head_path),
            emergency_dir,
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
        let current_hash = compute_audit_record_hash(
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
        );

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
            header[0..8].copy_from_slice(AUDIT_WAL_MAGIC);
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
                    Self::sync_anchor_head(head_path, self.record_count + 1, &current_hash)?;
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
}

#[derive(Debug, Error)]
pub enum AuditVerificationError {
    #[error("I/O error during audit verification: {0}")]
    Io(#[from] io::Error),
    #[error("Corrupt header magic at offset {offset}")]
    InvalidHeaderMagic { offset: u64 },
    #[error("Chain hash mismatch at record {index}: expected {expected:?}, got {actual:?}")]
    ChainBroken { index: usize, expected: [u8; 32], actual: [u8; 32] },
    #[error("Record hash mismatch at record {index}")]
    RecordHashMismatch { index: usize },
    #[error("Audit head anchor mismatch: head file has count {head_count}, WAL has {wal_count}")]
    HeadAnchorMismatch { head_count: usize, wal_count: usize },
    #[error("Audit head anchor hash mismatch")]
    HeadAnchorHashMismatch,
}

/// Standalone verifier that validates the complete cryptographic chain of an audit WAL file from genesis (Batch 5.3).
pub fn verify_audit_log_file(wal_path: &Path) -> Result<AuditLogVerificationReport, AuditVerificationError> {
    let mut file = File::open(wal_path)?;
    let head_path = wal_path.with_extension("head");
    let expected_head = if head_path.exists() {
        let mut head_file = File::open(&head_path)?;
        let mut buf = [0u8; AUDIT_HEAD_LEN];
        if head_file.read_exact(&mut buf).is_ok() && &buf[0..8] == AUDIT_HEAD_MAGIC {
            let count = u64::from_be_bytes(buf[8..16].try_into().unwrap()) as usize;
            let hash: [u8; 32] = buf[16..48].try_into().unwrap();
            Some((count, hash))
        } else {
            None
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
        if &header_buf[0..8] != AUDIT_WAL_MAGIC {
            return Err(AuditVerificationError::InvalidHeaderMagic { offset: valid_offset });
        }
        let record_prev_hash: [u8; 32] = header_buf[8..40].try_into().unwrap();
        let record_curr_hash: [u8; 32] = header_buf[40..72].try_into().unwrap();
        let payload_len = u32::from_be_bytes(header_buf[80..84].try_into().unwrap()) as usize;

        if record_prev_hash != prev_hash {
            return Err(AuditVerificationError::ChainBroken {
                index: count,
                expected: prev_hash,
                actual: record_prev_hash,
            });
        }

        let mut payload = vec![0u8; payload_len];
        file.read_exact(&mut payload)?;
        let record = ActionAuditRecord::decode(&payload[..]).map_err(|_| {
            AuditVerificationError::RecordHashMismatch { index: count }
        })?;

        let recomputed_hash = compute_audit_record_hash(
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
        );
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

    Ok(AuditLogVerificationReport {
        record_count: count,
        head_hash: prev_hash,
        valid: true,
    })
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
