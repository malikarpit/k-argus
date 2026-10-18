//! # history.rs
//! Append-Only Cryptographic History Ledger for Metamorphic Relation Auditing.
//! Conforms to Problem 11 (INV-P11-12, MR_1..MR_7) and ADR-0008.

use serde::{Deserialize, Serialize};
use std::io::Write;

/// SHA-256 audit digest using the workspace's locked RustCrypto implementation.
/// Replaces the historical compact, zero-dependency implementation (ADR-0005).
pub fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    Sha256::digest(data).into()
}

/// Converts bytes to a lowercase hex string without external crates.
pub fn bytes_to_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        use std::fmt::Write;
        let _ = write!(s, "{:02x}", b);
    }
    s
}

/// Represents a single immutable history record in the verification ledger.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HistoryRecord {
    pub line_number: u64,
    pub timestamp_ns: u64,
    pub node_id: String,
    pub epoch: u64,
    pub sequence: u64,
    pub event_type: String,
    pub epistemic_status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub evidence_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub n_eff: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub n_eff_increased: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tier: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub partition_active: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub token_epoch: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub issued_ns: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub current_ns: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_lease_ns: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub outcome: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub new_epoch: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub prev_record_hash: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub current_record_hash: Option<String>,
}

/// In-memory or streaming ledger recorder that enforces cryptographic hash-chain continuity.
#[derive(Debug)]
pub struct HistoryLedgerRecorder {
    node_id: String,
    current_epoch: u64,
    sequence: u64,
    line_counter: u64,
    last_record_hash: String,
}

impl HistoryLedgerRecorder {
    pub const GENESIS_HASH: &'static str =
        "0000000000000000000000000000000000000000000000000000000000000000";

    pub fn new(node_id: impl Into<String>, initial_epoch: u64) -> Self {
        Self {
            node_id: node_id.into(),
            current_epoch: initial_epoch,
            sequence: 0,
            line_counter: 0,
            last_record_hash: Self::GENESIS_HASH.to_string(),
        }
    }

    /// Computes the cryptographic payload digest (using SHA-256) over canonical JSON.
    pub fn compute_payload_hash(record: &HistoryRecord) -> String {
        // Exclude current_record_hash from canonical hash computation
        let mut value = serde_json::to_value(record).unwrap();
        if let Some(obj) = value.as_object_mut() {
            obj.remove("current_record_hash");
        }
        let canonical_bytes = serde_json::to_vec(&value).unwrap();
        let digest = sha256_bytes(&canonical_bytes);
        bytes_to_hex(&digest)
    }

    /// Emits a record with hash chaining into the provided writer.
    pub fn record_event<W: Write>(
        &mut self,
        writer: &mut W,
        mut record: HistoryRecord,
    ) -> Result<String, std::io::Error> {
        self.line_counter += 1;
        self.sequence += 1;

        record.line_number = self.line_counter;
        record.node_id = self.node_id.clone();
        record.epoch = self.current_epoch;
        record.sequence = self.sequence;
        record.prev_record_hash = Some(self.last_record_hash.clone());

        let hash = Self::compute_payload_hash(&record);
        record.current_record_hash = Some(hash.clone());

        self.last_record_hash = hash.clone();

        let json_line = serde_json::to_string(&record)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()))?;
        writeln!(writer, "{}", json_line)?;
        writer.flush()?;

        Ok(hash)
    }

    pub fn current_epoch(&self) -> u64 {
        self.current_epoch
    }

    pub fn set_epoch(&mut self, new_epoch: u64) {
        self.current_epoch = new_epoch;
    }

    pub fn last_record_hash(&self) -> &str {
        &self.last_record_hash
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sha256_known_vector() {
        let digest_empty = bytes_to_hex(&sha256_bytes(b""));
        assert_eq!(
            digest_empty,
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );

        let digest_abc = bytes_to_hex(&sha256_bytes(b"abc"));
        assert_eq!(
            digest_abc,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn test_history_ledger_hash_chaining() {
        let mut recorder = HistoryLedgerRecorder::new("node-1", 1);
        let mut buffer = Vec::new();

        let rec1 = HistoryRecord {
            line_number: 0,
            timestamp_ns: 1000,
            node_id: String::new(),
            epoch: 0,
            sequence: 0,
            event_type: "EPOCH_ADVANCE".to_string(),
            epistemic_status: "VERIFIED".to_string(),
            evidence_id: None,
            n_eff: None,
            n_eff_increased: None,
            tier: None,
            partition_active: None,
            token_epoch: None,
            issued_ns: None,
            current_ns: None,
            max_lease_ns: None,
            outcome: None,
            new_epoch: Some(1),
            prev_record_hash: None,
            current_record_hash: None,
        };

        let hash1 = recorder.record_event(&mut buffer, rec1).unwrap();
        assert_eq!(recorder.last_record_hash(), hash1);

        let rec2 = HistoryRecord {
            line_number: 0,
            timestamp_ns: 2000,
            node_id: String::new(),
            epoch: 0,
            sequence: 0,
            event_type: "EXECUTION_ATTEMPT".to_string(),
            epistemic_status: "VERIFIED".to_string(),
            evidence_id: None,
            n_eff: None,
            n_eff_increased: None,
            tier: Some("E1".to_string()),
            partition_active: Some(false),
            token_epoch: Some(1),
            issued_ns: Some(1900),
            current_ns: Some(2000),
            max_lease_ns: Some(500_000_000),
            outcome: Some("COMMITTED".to_string()),
            new_epoch: None,
            prev_record_hash: None,
            current_record_hash: None,
        };

        let hash2 = recorder.record_event(&mut buffer, rec2).unwrap();
        assert_ne!(hash1, hash2);
        assert_eq!(recorder.last_record_hash(), hash2);

        // Verify JSON lines output
        let content = String::from_utf8(buffer).unwrap();
        let lines: Vec<&str> = content.lines().collect();
        assert_eq!(lines.len(), 2);

        let parsed1: HistoryRecord = serde_json::from_str(lines[0]).unwrap();
        let parsed2: HistoryRecord = serde_json::from_str(lines[1]).unwrap();

        assert_eq!(
            parsed1.prev_record_hash.as_deref(),
            Some(HistoryLedgerRecorder::GENESIS_HASH)
        );
        assert_eq!(parsed1.current_record_hash.as_deref(), Some(hash1.as_str()));

        assert_eq!(parsed2.prev_record_hash.as_deref(), Some(hash1.as_str()));
        assert_eq!(parsed2.current_record_hash.as_deref(), Some(hash2.as_str()));
    }
}
