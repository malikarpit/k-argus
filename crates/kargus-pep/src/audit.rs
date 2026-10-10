//! # audit.rs
//! Sealed post-execution action audit logger with BLAKE3 hash chaining and durable append-only WAL.
//! Conforms to ADR-0004, ADR-0005, ADR-0008, and Problem 5 §8 (INV-AUTH-14, INV-AUTH-21).

use kargus_common::{ActionAuditRecord, ConfirmationLevel, ExecutionOutcome};
use prost::Message;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

pub const AUDIT_WAL_MAGIC: &[u8; 8] = b"KGAUDT01";
pub const AUDIT_HEADER_LEN: usize = 84;

pub struct AuditLogger {
    pep_id: String,
    prev_record_hash: [u8; 32],
    record_count: usize,
    wal_file: Option<File>,
}

impl AuditLogger {
    /// Constructs an in-memory audit logger starting from genesis zero hash.
    pub fn new(pep_id: String) -> Self {
        Self {
            pep_id,
            prev_record_hash: [0u8; 32], // Genesis initial hash
            record_count: 0,
            wal_file: None,
        }
    }

    /// Constructs an in-memory audit logger starting from an explicit genesis hash.
    pub fn with_genesis_hash(pep_id: String, genesis_hash: [u8; 32]) -> Self {
        Self {
            pep_id,
            prev_record_hash: genesis_hash,
            record_count: 0,
            wal_file: None,
        }
    }

    /// Opens or creates a durable append-only audit ledger file, recovering
    /// the cryptographic chain from disk and truncating any incomplete tail write.
    pub fn open(pep_id: String, path: impl AsRef<Path>) -> io::Result<Self> {
        let path = path.as_ref();
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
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

            if let Ok(record) = ActionAuditRecord::decode(&payload[..]) {
                if record.current_audit_record_hash.as_slice() != record_curr_hash {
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

        Ok(Self {
            pep_id,
            prev_record_hash: prev_hash,
            record_count: count,
            wal_file: Some(file),
        })
    }

    /// Emits a sealed ActionAuditRecord (O6) binding outcome, latency, confirmation level, and BLAKE3 hash chaining.
    /// If durable WAL is enabled, atomically appends and syncs with fdatasync().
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
    ) -> ActionAuditRecord {
        let mut hasher = blake3::Hasher::new();
        hasher.update(audit_id.as_bytes());
        hasher.update(capability_id.as_bytes());
        hasher.update(proposal_id.as_bytes());
        hasher.update(&(outcome as i32).to_be_bytes());
        hasher.update(&admission_time_ns.to_be_bytes());
        hasher.update(&actuation_latency_ns.to_be_bytes());
        hasher.update(self.pep_id.as_bytes());
        hasher.update(&self.prev_record_hash);
        hasher.update(&(confirmation_level as i32).to_be_bytes());
        hasher.update(&fencing_token.to_be_bytes());

        let current_hash = *hasher.finalize().as_bytes();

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
            let mut payload = Vec::new();
            if record.encode(&mut payload).is_ok() {
                let mut header = [0u8; AUDIT_HEADER_LEN];
                header[0..8].copy_from_slice(AUDIT_WAL_MAGIC);
                header[8..40].copy_from_slice(&self.prev_record_hash);
                header[40..72].copy_from_slice(&current_hash);
                header[72..80].copy_from_slice(&admission_time_ns.to_be_bytes());
                header[80..84].copy_from_slice(&(payload.len() as u32).to_be_bytes());

                let _ = file.write_all(&header);
                let _ = file.write_all(&payload);
                let _ = file.sync_data();
            }
        }

        // Advance hash chain
        self.record_count += 1;
        self.prev_record_hash = current_hash;
        record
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
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_audit_hash_chaining() {
        let mut logger = AuditLogger::new("pep-target-node-01".to_string());
        let r1 = logger.emit_audit_record(
            "audit-1".to_string(),
            "cap-1".to_string(),
            "prop-1".to_string(),
            ExecutionOutcome::AdmittedAndEnforced,
            1_000,
            150,
            ConfirmationLevel::Committed,
            1,
        );
        assert_eq!(r1.prev_audit_record_hash, vec![0u8; 32]);
        assert_ne!(r1.current_audit_record_hash, vec![0u8; 32]);

        let r2 = logger.emit_audit_record(
            "audit-2".to_string(),
            "cap-2".to_string(),
            "prop-2".to_string(),
            ExecutionOutcome::RejectedLeaseExpired,
            2_000,
            20,
            ConfirmationLevel::Accepted,
            1,
        );
        assert_eq!(r2.prev_audit_record_hash, r1.current_audit_record_hash);
        assert_ne!(r2.current_audit_record_hash, r1.current_audit_record_hash);
        assert_eq!(logger.record_count(), 2);
    }

    #[test]
    fn test_durable_audit_ledger_recovery() {
        let wal_path = std::env::temp_dir().join(format!("kargus_test_audit_{}.wal", std::process::id()));
        let _ = std::fs::remove_file(&wal_path);

        let r1_hash;
        let r2_hash;
        {
            let mut logger = AuditLogger::open("pep-test-node".to_string(), &wal_path)
                .expect("Failed to open audit WAL");
            assert!(logger.is_durable());
            assert_eq!(logger.record_count(), 0);

            let r1 = logger.emit_audit_record(
                "audit-101".to_string(),
                "cap-101".to_string(),
                "prop-101".to_string(),
                ExecutionOutcome::AdmittedAndEnforced,
                1_000_000,
                250,
                ConfirmationLevel::Committed,
                1,
            );
            r1_hash = r1.current_audit_record_hash.clone();

            let r2 = logger.emit_audit_record(
                "audit-102".to_string(),
                "cap-102".to_string(),
                "prop-102".to_string(),
                ExecutionOutcome::AdmittedAndEnforced,
                2_000_000,
                300,
                ConfirmationLevel::Committed,
                1,
            );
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

            let r3 = recovered.emit_audit_record(
                "audit-103".to_string(),
                "cap-103".to_string(),
                "prop-103".to_string(),
                ExecutionOutcome::AdmittedAndEnforced,
                3_000_000,
                180,
                ConfirmationLevel::Committed,
                1,
            );
            assert_eq!(r3.prev_audit_record_hash, r2_hash);
            assert_ne!(r3.current_audit_record_hash, r2_hash);
            assert_eq!(recovered.record_count(), 3);
        }
        let _ = std::fs::remove_file(&wal_path);
    }
}
