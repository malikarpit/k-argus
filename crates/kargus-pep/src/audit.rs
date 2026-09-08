//! # audit.rs
//! Sealed post-execution action audit logger with BLAKE3 hash chaining.
//! Conforms to ADR-0004, ADR-0005, and Problem 5 §8 (INV-AUTH-14, INV-AUTH-21).

use kargus_common::{ActionAuditRecord, ConfirmationLevel, ExecutionOutcome};

pub struct AuditLogger {
    pep_id: String,
    prev_record_hash: [u8; 32],
}

impl AuditLogger {
    pub fn new(pep_id: String) -> Self {
        Self {
            pep_id,
            prev_record_hash: [0u8; 32], // Genesis initial hash
        }
    }

    pub fn with_genesis_hash(pep_id: String, genesis_hash: [u8; 32]) -> Self {
        Self {
            pep_id,
            prev_record_hash: genesis_hash,
        }
    }

    /// Emits a sealed ActionAuditRecord (O6) binding outcome, latency, confirmation level, and BLAKE3 hash chaining.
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

        // Advance hash chain
        self.prev_record_hash = current_hash;
        record
    }

    pub fn last_hash(&self) -> [u8; 32] {
        self.prev_record_hash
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
    }
}
