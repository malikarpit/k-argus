//! # history.rs
//! Append-Only Cryptographic History Ledger for Metamorphic Relation Auditing.
//! Conforms to Problem 11 (INV-P11-12, MR_1..MR_7) and ADR-0008.

use serde::{Deserialize, Serialize};
use std::io::Write;

/// Compact, zero-dependency pure-Rust SHA-256 implementation.
pub fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    ];

    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = data.to_vec();
    msg.push(0x80);
    while (msg.len() + 8) % 64 != 0 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 64];
        for (i, part) in chunk.chunks_exact(4).enumerate() {
            w[i] = u32::from_be_bytes(part.try_into().unwrap());
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }

        let mut a = h[0];
        let mut b = h[1];
        let mut c = h[2];
        let mut d = h[3];
        let mut e = h[4];
        let mut f = h[5];
        let mut g = h[6];
        let mut h_val = h[7];

        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h_val
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            h_val = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(h_val);
    }

    let mut out = [0u8; 32];
    for (i, val) in h.iter().enumerate() {
        out[i * 4..(i + 1) * 4].copy_from_slice(&val.to_be_bytes());
    }
    out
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
    pub const GENESIS_HASH: &'static str = "0000000000000000000000000000000000000000000000000000000000000000";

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

        let json_line = serde_json::to_string(&record).map_err(|e| {
            std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string())
        })?;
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

        assert_eq!(parsed1.prev_record_hash.as_deref(), Some(HistoryLedgerRecorder::GENESIS_HASH));
        assert_eq!(parsed1.current_record_hash.as_deref(), Some(hash1.as_str()));

        assert_eq!(parsed2.prev_record_hash.as_deref(), Some(hash1.as_str()));
        assert_eq!(parsed2.current_record_hash.as_deref(), Some(hash2.as_str()));
    }
}
