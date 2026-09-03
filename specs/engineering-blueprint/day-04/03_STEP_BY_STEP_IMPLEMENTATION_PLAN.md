# Day 4: Contract Validation, DSSE In-Toto Cryptographic Evidence, and Anti-Replay Pipeline
## Document 3: Step-by-Step Implementation Plan

**Document Version:** `2.2.0-ULTIMATE-PLAN`  
**Classification:** 🔒 **PROPRIETARY & CONFIDENTIAL**  
**Phase Mapping:** Phase ENG-03 (Batches `ENG-03-B03`, `ENG-03-B04`) & Phase ENG-04 (Batches `ENG-04-B01` through `ENG-04-B05`)  
**Author & Principal Architect:** **Arpit**  
**Prerequisites Completed:** Day 1 (LSM Probe C Code), Day 2 (640B Cache-Aligned Memory Layout & Static Alignment Asserts), Day 3 (Zero-Copy Ring Buffer Pipeline, Hybrid Poller & Protobuf Normalizer $O_0 \to O_1$).

---

## 1. Executive Implementation Summary

The objective of Day 4 is to transition the raw observation pipeline ($O_1$) into a cryptographically authenticated, validated, and replay-resistant evidence pipeline ($O_2$) conforming to the in-toto DSSE specification and strict mathematical invariants:

```text
┌────────────────────────────────────────────────────────────────────────────┐
│                    DAY 4 / SPRINT 2 EXECUTION TIMELINE                     │
├────────────────────────────────────────────────────────────────────────────┤
│  BATCH 1: Ingress Semantic Validator (validator/mod.rs)                    │
│  BATCH 2: Canonical Rejection Fixtures (contracts/fixtures/invalid_*.json) │
│  BATCH 3: In-Toto DSSE & Pre-Authentication Encoding (evidence/pae.rs)     │
│  BATCH 4: Cryptographic Signer & Zeroize Key Lifecycle (evidence/signer.rs)│
│  BATCH 5: Freshness & Anti-Replay Ring Cache (evidence/replay.rs)          │
│  BATCH 6: Adversarial Test Suite & Daemon Integration                      │
│  BATCH 7: Human Verification & Gated Commit Protocol (NO AUTO-COMMIT)      │
└────────────────────────────────────────────────────────────────────────────┘
```

---

## 2. Detailed Batch Plan & Code Specifications

### Batch 1: Ingress Semantic Validator (`crates/kargus-obs/src/validator/mod.rs`)

#### 1.1 Goal
Prevent corrupted, malicious, or non-causal telemetry from propagating into cryptographic signing or downstream IPC distribution.

#### 1.2 Target Files
- Create: `crates/kargus-obs/src/validator/mod.rs`
- Update: `crates/kargus-obs/src/lib.rs`

#### 1.3 Concrete Code Implementation
```rust
//! crates/kargus-obs/src/validator/mod.rs
//! Semantic validation of ObservationEvent records (ENG-03-B03).
//! Enforces INV-E01, INV-E02, INV-E03, and INV-E07.

use crate::normalizer::proto::*;
use thiserror::Error;

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ValidationError {
    #[error("ERR_MISSING_TEMPORAL: Observation event missing 5-point temporal coordinate")]
    MissingTemporal,

    #[error("ERR_TEMPORAL_CAUSALITY_INVERSION: Temporal causality violated: {0}")]
    TemporalCausalityInversion(String),

    #[error("ERR_VALIDITY_EXPIRED: Event validity expired: tp ({0}) >= tv ({1})")]
    ValidityExpired(u64, u64),

    #[error("ERR_EXCESSIVE_TTL: Validity window exceeds 10s ceiling: {0} ns")]
    ExcessiveTtl(u64),

    #[error("ERR_MISSING_PAYLOAD: Observation event contains no execution or connect payload")]
    MissingPayload,

    #[error("ERR_INVALID_BOOT_UUID: host_boot_uuid does not conform to RFC 4122: {0}")]
    InvalidBootUuid(String),

    #[error("ERR_INVALID_CGROUP_UUID: cgroup_uuid does not conform to RFC 4122: {0}")]
    InvalidCgroupUuid(String),

    #[error("ERR_ZERO_HOST_PID: host_pid must be positive (got 0)")]
    ZeroHostPid,

    #[error("ERR_ZERO_PIDFD_BIRTH: pidfd_birth_nsec must be positive (got 0)")]
    ZeroPidfdBirth,

    #[error("ERR_INVALID_MNT_NS: mnt_ns_id out of dynamic inode range: {0}")]
    InvalidMntNs(u64),

    #[error("ERR_EMPTY_PATH: Executable binary_path is empty")]
    EmptyBinaryPath,

    #[error("ERR_PATH_OVERFLOW: Executable binary_path exceeds 512-byte limit: {0} bytes")]
    PathOverflow(usize),

    #[error("ERR_PATH_TRAVERSAL: Executable binary_path contains illegal dot-dot traversal: {0}")]
    PathTraversal(String),

    #[error("ERR_FRAME_EXCEEDS_CEILING: Frame size exceeds INV-E07 64KB ceiling: {0} bytes")]
    FrameExceedsCeiling(usize),
}

pub struct ObservationValidator;

impl ObservationValidator {
    pub const MAX_PATH_LEN: usize = 512;
    pub const MAX_FRAME_SIZE: usize = 65536; // 64 KB (INV-E07)
    pub const MAX_TTL_NS: u64 = 10_000_000_000; // 10 seconds

    pub fn validate(event: &ObservationEvent, now_ns: u64) -> Result<(), ValidationError> {
        let temporal = event.temporal.as_ref().ok_or(ValidationError::MissingTemporal)?;

        // Enforce temporal causality: te <= to <= tr <= tp < tv
        if temporal.event_time_ns > temporal.observe_time_ns {
            return Err(ValidationError::TemporalCausalityInversion(
                format!("te ({}) > to ({})", temporal.event_time_ns, temporal.observe_time_ns),
            ));
        }
        if temporal.observe_time_ns > temporal.receive_time_ns {
            return Err(ValidationError::TemporalCausalityInversion(
                format!("to ({}) > tr ({})", temporal.observe_time_ns, temporal.receive_time_ns),
            ));
        }
        if temporal.receive_time_ns > temporal.process_time_ns {
            return Err(ValidationError::TemporalCausalityInversion(
                format!("tr ({}) > tp ({})", temporal.receive_time_ns, temporal.process_time_ns),
            ));
        }
        if now_ns >= temporal.validity_time_ns {
            return Err(ValidationError::ValidityExpired(now_ns, temporal.validity_time_ns));
        }
        let ttl_ns = temporal.validity_time_ns.saturating_sub(temporal.receive_time_ns);
        if ttl_ns > Self::MAX_TTL_NS {
            return Err(ValidationError::ExcessiveTtl(ttl_ns));
        }

        let payload = event.payload.as_ref().ok_or(ValidationError::MissingPayload)?;
        match payload {
            ObservationPayload::Exec(exec) => {
                let anchor = exec.anchor.as_ref().ok_or(ValidationError::MissingPayload)?;
                Self::validate_anchor(anchor)?;
                Self::validate_path(&exec.binary_path)?;
            }
            ObservationPayload::Connect(conn) => {
                let anchor = conn.anchor.as_ref().ok_or(ValidationError::MissingPayload)?;
                Self::validate_anchor(anchor)?;
            }
        }

        Ok(())
    }

    fn validate_anchor(anchor: &ProcessAnchor) -> Result<(), ValidationError> {
        if !Self::is_valid_rfc4122_uuid(&anchor.host_boot_uuid) {
            return Err(ValidationError::InvalidBootUuid(anchor.host_boot_uuid.clone()));
        }
        if !Self::is_valid_rfc4122_uuid(&anchor.cgroup_uuid) {
            return Err(ValidationError::InvalidCgroupUuid(anchor.cgroup_uuid.clone()));
        }
        if anchor.host_pid == 0 {
            return Err(ValidationError::ZeroHostPid);
        }
        if anchor.pidfd_birth_nsec == 0 {
            return Err(ValidationError::ZeroPidfdBirth);
        }
        if anchor.mnt_ns_id < 4_026_531_840 {
            return Err(ValidationError::InvalidMntNs(anchor.mnt_ns_id));
        }
        Ok(())
    }

    fn validate_path(path: &str) -> Result<(), ValidationError> {
        if path.is_empty() {
            return Err(ValidationError::EmptyBinaryPath);
        }
        if path.len() > Self::MAX_PATH_LEN {
            return Err(ValidationError::PathOverflow(path.len()));
        }
        if path.contains("..") {
            return Err(ValidationError::PathTraversal(path.to_string()));
        }
        Ok(())
    }

    pub fn is_valid_rfc4122_uuid(s: &str) -> bool {
        if s.len() != 36 {
            return false;
        }
        let bytes = s.as_bytes();
        if bytes[8] != b'-' || bytes[13] != b'-' || bytes[18] != b'-' || bytes[23] != b'-' {
            return false;
        }
        s.chars().all(|c| c == '-' || c.is_ascii_hexdigit())
    }
}
```

---

### Batch 2: Generate Canonical Rejection Fixtures (`contracts/fixtures/`)

#### 2.1 Goal
Populate 10+ deterministic JSON test fixtures in `contracts/fixtures/` and implement automated compatibility tests in `crates/kargus-obs`.

#### 2.2 Target Files
- Create: `contracts/fixtures/invalid_01_missing_temporal.json` through `invalid_10_oversized_payload.json`.
- Add integration tests in `crates/kargus-obs/tests/test_validation_fixtures.rs`.

---

### Batch 3: Pre-Authentication Encoding & DSSE Cryptographic Engine (`crates/kargus-obs/src/evidence/`)

#### 3.1 Goal
Implement the in-toto DSSE envelope specification with Pre-Authentication Encoding (PAE) and Ed25519/BLAKE3 signing with zero heap allocations on the hot path.

#### 3.2 Target Files
- Create: `crates/kargus-obs/src/evidence/mod.rs`
- Create: `crates/kargus-obs/src/evidence/pae.rs`
- Create: `crates/kargus-obs/src/evidence/signer.rs`

#### 3.3 Concrete Code Implementation
```rust
//! crates/kargus-obs/src/evidence/pae.rs
//! In-toto DSSE Pre-Authentication Encoding (PAE) implementation.

pub const DSSE_PAYLOAD_TYPE_PROTO: &str = "application/vnd.kargus.observation.v1+proto";
pub const DSSE_PAYLOAD_TYPE_JSON: &str = "application/vnd.kargus.observation.v1+json";

pub struct PaeEncoder;

impl PaeEncoder {
    /// Constructs the unambiguous Pre-Authentication Encoding (PAE) byte stream.
    /// PAE = "DSSEv1 " || len(type) || " " || type || " " || len(payload) || " " || payload
    pub fn encode(payload_type: &str, payload: &[u8], out: &mut Vec<u8>) {
        out.clear();
        out.reserve(7 + 10 + payload_type.len() + 10 + payload.len() + 4);

        out.extend_from_slice(b"DSSEv1 ");
        out.extend_from_slice(payload_type.len().to_string().as_bytes());
        out.push(b' ');
        out.extend_from_slice(payload_type.as_bytes());
        out.push(b' ');
        out.extend_from_slice(payload.len().to_string().as_bytes());
        out.push(b' ');
        out.extend_from_slice(payload);
    }
}
```

```rust
//! crates/kargus-obs/src/evidence/signer.rs
//! Ed25519 DSSE signing with zeroize secret protection (ADR-0005, ADR-0016).

use crate::evidence::pae::PaeEncoder;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use zeroize::ZeroizeOnDrop;

#[derive(Debug, thiserror::Error)]
pub enum DsseError {
    #[error("ERR_DSSE_INVALID_SIGNATURE: Signature verification failed over PAE")]
    InvalidSignature,
    #[error("ERR_DSSE_KEY_MISMATCH: Key ID does not match expected public key")]
    KeyMismatch,
    #[error("ERR_DSSE_MALFORMED_PAE: Malformed Pre-Authentication Encoding")]
    MalformedPae,
}

#[derive(ZeroizeOnDrop)]
pub struct EvidenceSigner {
    signing_key: SigningKey,
    #[zeroize(skip)]
    verifying_key: VerifyingKey,
    #[zeroize(skip)]
    key_id: String,
}

impl EvidenceSigner {
    pub fn new(signing_key: SigningKey) -> Self {
        let verifying_key = signing_key.verifying_key();
        let pk_bytes = verifying_key.to_bytes();
        let digest = blake3::hash(&pk_bytes);
        let key_id = hex::encode(&digest.as_bytes()[0..16]);

        Self {
            signing_key,
            verifying_key,
            key_id,
        }
    }

    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    pub fn verifying_key(&self) -> &VerifyingKey {
        &self.verifying_key
    }

    pub fn sign_pae(&self, pae_bytes: &[u8]) -> Vec<u8> {
        let signature: Signature = self.signing_key.sign(pae_bytes);
        signature.to_bytes().to_vec()
    }
}

pub struct EvidenceVerifier;

impl EvidenceVerifier {
    pub fn verify_dsse(
        verifying_key: &VerifyingKey,
        payload_type: &str,
        payload: &[u8],
        sig_bytes: &[u8],
    ) -> Result<(), DsseError> {
        let mut pae = Vec::new();
        PaeEncoder::encode(payload_type, payload, &mut pae);

        let sig = Signature::from_slice(sig_bytes).map_err(|_| DsseError::InvalidSignature)?;
        verifying_key
            .verify(&pae, &sig)
            .map_err(|_| DsseError::InvalidSignature)
    }
}
```

---

### Batch 4: Freshness & Anti-Replay Ring Cache (`crates/kargus-obs/src/evidence/replay.rs`)

#### 4.1 Goal
Implement an $O(1)$ lock-free sliding-window deduplication ring cache and monotonic sequence validator.

#### 4.2 Target Files
- Create: `crates/kargus-obs/src/evidence/replay.rs`

#### 4.3 Concrete Implementation
```rust
//! crates/kargus-obs/src/evidence/replay.rs
//! High-throughput sliding-window deduplication cache (INV-E06, P6.1).

use std::collections::{HashMap, HashSet};

pub struct ReplayCache {
    capacity: usize,
    ring: Vec<[u8; 32]>,
    set: HashSet<[u8; 32]>,
    cursor: usize,
    last_sequences: HashMap<String, u64>,
}

impl ReplayCache {
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity,
            ring: vec![[0u8; 32]; capacity],
            set: HashSet::with_capacity(capacity),
            cursor: 0,
            last_sequences: HashMap::new(),
        }
    }

    pub fn check_sequence(&mut self, sensor_id: &str, seq: u64) -> Result<(), String> {
        if let Some(&last_seq) = self.last_sequences.get(sensor_id) {
            if seq <= last_seq {
                return Err(format!(
                    "Monotonic sequence regression: seq ({}) <= last_seq ({})",
                    seq, last_seq
                ));
            }
        }
        self.last_sequences.insert(sensor_id.to_string(), seq);
        Ok(())
    }

    pub fn check_and_insert(&mut self, digest: &[u8; 32]) -> bool {
        if self.set.contains(digest) {
            return false; // Replay detected!
        }

        let old = self.ring[self.cursor];
        self.set.remove(&old);

        self.ring[self.cursor] = *digest;
        self.set.insert(*digest);
        self.cursor = (self.cursor + 1) % self.capacity;
        true
    }
}
```

---

### Batch 5: Adversarial Evidence Test Suite (`ENG-04-B05`)

#### 5.1 Goal
Verify that all 11+ adversarial cases (tampered signature, modified payload, replayed sequence, expired validity, mismatched payload type) are caught deterministically without panics.

#### 5.2 Target Files
- Create: `crates/kargus-obs/tests/test_adversarial_evidence.rs`

---

### Batch 6: Daemon Integration & Verification Oracle Update

#### 6.1 Goal
Integrate the validator and evidence pipeline into `kargus-obs` daemon main loop so that events streamed over UDS are full DSSE signed envelopes ($O_2$), and update `tools/oracle/bpf_oracle.py` to validate signed evidence fields.

---

### Batch 7: Human Verification & Gated Commit Protocol

#### 7.1 Protocol Check
Under **Prime Directive 0.1** and the **Human Gating Protocol**:
1. Run local BPF memory layout tests: `make test-bpf-layout`.
2. Run full crate tests inside Lima VM: `make test-obs`.
3. Run automated verification oracle: `python3 tools/oracle/bpf_oracle.py --mock` and `make vm-oracle`.
4. Run canonical project verification: `python3 tools/verify_project.py`.
5. Present diffs and test results to **Arpit** for explicit review and confirmation before committing.
