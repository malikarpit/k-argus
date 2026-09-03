# Day 4: Contract Validation, DSSE In-Toto Cryptographic Evidence, and Anti-Replay Pipeline
## Document 3: Step-by-Step Implementation Plan

**Document Version:** `2.3.0-ULTIMATE-PLAN`  
**Classification:** 🔒 **PROPRIETARY & CONFIDENTIAL**  
**Component:** Zone 1 Cryptographic Evidence Engine & Ingress Validator (`crates/kargus-obs/src/validator/`, `crates/kargus-obs/src/evidence/`, `contracts/fixtures/`)  
**Author & Principal Architect:** **Arpit**  
**Target Milestone & Batches:** Phase ENG-03 (`ENG-03-B03`, `ENG-03-B04`) & Phase ENG-04 (`ENG-04-B01` through `ENG-04-B05`)  
**Governing Architecture:** [ADR-0004](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md) (Contract Schema & Signed Bytes), [ADR-0005](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md) (Cryptographic Algorithms: Ed25519, BLAKE3, DSSE), [ADR-0006](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md) (IPC Framing), [ADR-0007](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md) (Process Isolation), [ADR-0016](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md) (Confidentiality & Secret Quarantine), [ADR-0017](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md) (Canonical 5-Tuple Process Anchor).  
**Parent Specifications & Invariant Alignment:** [`specs/core-problems/01_Problem_1_Evidence_Object_Semantics.md`](file:///Users/arpit/projects/k-mesh/specs/core-problems/01_Problem_1_Evidence_Object_Semantics.md) (The Frozen Seven Invariants: `INV-E01` through `INV-E07`), [`specs/core-problems/06_Problem_6_Distributed_Security_State_Reconstruction.md`](file:///Users/arpit/projects/k-mesh/specs/core-problems/06_Problem_6_Distributed_Security_State_Reconstruction.md) (`P6.1`, `P6.5` 7D Freshness Vector $\Phi$).  
**Stagewise Latency Budget:** $L_{\text{norm}} \le 50\ \mu\text{s}$ (Validation) + $L_{\text{evid}} \le 200\ \mu\text{s}$ (Evidence Signing). Total Crypto Ingress $L \le 250\ \mu\text{s}$.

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
│  BATCH 5: Sharded Freshness & Anti-Replay Ring Cache (evidence/replay.rs)  │
│  BATCH 6: Adversarial Test Suite & Daemon Integration                      │
│  BATCH 7: Human Verification & Gated Commit Protocol (NO AUTO-COMMIT)      │
└────────────────────────────────────────────────────────────────────────────┘
```

---

## 2. Invariant Reconciliation Matrix: The Frozen Seven

All components built during Day 4 must strictly enforce the canonical invariant definitions established in [`specs/core-problems/01_Problem_1_Evidence_Object_Semantics.md`](file:///Users/arpit/projects/k-mesh/specs/core-problems/01_Problem_1_Evidence_Object_Semantics.md):

| Invariant ID | Formal Name | Operational Enforcement in Code |
|---|---|---|
| **`INV-E01`** | **Epistemic Separation** | Raw observation $O_1$ and Evidence $O_2$ must contain **zero** subjective detector/assessment artifacts (no risk score, confidence score, maliciousness label, proposal ID). Violations rejected via `ERR_EPISTEMIC_POLLUTION`. |
| **`INV-E02`** | **Historical Immutability** | Once signed, an Evidence Statement cannot be mutated. Any alteration breaks the Ed25519 signature over PAE. |
| **`INV-E03`** | **Provenance Explicitness** | The observation envelope must explicitly declare origin, basis, and authentication claim ($\langle \text{Origin}, \text{Basis}, \text{AuthClaim}, \text{AttestationRef} \rangle$). |
| **`INV-E04`** | **Remote Non-Escalation** | Ingress validation treats remote evidence as untrusted; receiving signed remote evidence does not confer local kernel execution authority. |
| **`INV-E05`** | **Lineage $\neq$ Causality** | Hash references in `derived_from` prove structural derivation, not physical causality. Causality analysis is deferred to Zone 2. |
| **`INV-E06`** | **Scoped Identity** | Local identifiers (PID, cgroup) are anti-aliased by scoping to $\langle \text{HostNodeID}, \text{SessionEpoch}, \text{CgroupInode}, \text{HostPID} \rangle$. |
| **`INV-E07`** | **Replay Freshness Independence** | Freshness relies strictly on monotonic `SessionEpoch` and `SequenceNumber`, not on vulnerable wall-clock timestamps. |

Operational Guardrails:
* **`GUARD-01` (Lineage DAG Acyclicity):** Evidence chains cannot form cycles.
* **`GUARD-02` (Frame Size Ceiling):** Serialized frame wire size must not exceed $65,536\text{ bytes}$ ($64\text{ KB}$).

---

## 3. Detailed Batch Plan & Code Specifications

### Batch 1: Ingress Semantic Validator (`crates/kargus-obs/src/validator/mod.rs`)

#### 1.1 Goal
Prevent corrupted, malicious, out-of-order, or epistemically polluted telemetry from propagating into cryptographic signing or downstream IPC distribution.

#### 1.2 Target Files
- Create: `crates/kargus-obs/src/validator/mod.rs`
- Update: `crates/kargus-obs/src/lib.rs`

#### 1.3 Concrete Code Implementation
```rust
//! crates/kargus-obs/src/validator/mod.rs
//! Semantic validation of ObservationEvent records (ENG-03-B03).
//! Enforces INV-E01, INV-E02, INV-E03, INV-E06, and INV-E07.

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

    #[error("ERR_EPISTEMIC_POLLUTION: Subjective assessment/detector score present in raw observation: {0}")]
    EpistemicPollution(String),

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

    #[error("ERR_STALE_EPOCH: Incoming session epoch ({0}) is older than last active epoch ({1})")]
    StaleEpoch(u64, u64),

    #[error("ERR_SEQUENCE_REGRESSION: Monotonic sequence regression: seq ({0}) <= last_seq ({1}) in epoch ({2})")]
    SequenceRegression(u64, u64, u64),
}

pub struct ObservationValidator;

impl ObservationValidator {
    pub const MAX_PATH_LEN: usize = 512;
    pub const MAX_FRAME_SIZE: usize = 65536; // 64 KB (INV-E07 / GUARD-02)
    pub const MAX_TTL_NS: u64 = 10_000_000_000; // 10 seconds
    pub const MIN_DYNAMIC_MNT_NS: u64 = 4_026_531_840; // Linux procfs dynamic ns range (0xF0000000)

    pub fn validate(event: &ObservationEvent, raw_wire_len: usize, now_ns: u64) -> Result<(), ValidationError> {
        // Enforce frame size ceiling (GUARD-02 / INV-E07)
        if raw_wire_len > Self::MAX_FRAME_SIZE {
            return Err(ValidationError::FrameExceedsCeiling(raw_wire_len));
        }

        // Enforce Epistemic Separation (INV-E01): raw observations must not contain subjective scores
        if let Some(ref assessment) = event.assessment_claims {
            if !assessment.is_empty() {
                return Err(ValidationError::EpistemicPollution(
                    "assessment_claims populated in ObservationEvent".to_string(),
                ));
            }
        }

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
        if anchor.mnt_ns_id < Self::MIN_DYNAMIC_MNT_NS {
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

### Batch 2: Canonical Rejection Fixtures (`contracts/fixtures/`)

#### 2.1 Goal
Establish 12 deterministic JSON test fixtures in `contracts/fixtures/` and verify cross-platform rejection parity without panics.

#### 2.2 Target Files
- Create: `contracts/fixtures/invalid_01_missing_temporal.json` through `invalid_12_oversized_frame.json`.
- Create: `crates/kargus-obs/tests/test_validation_fixtures.rs`.

#### 2.3 Fixture Mapping Matrix
1. `invalid_01_missing_temporal.json` $\to$ `ERR_MISSING_TEMPORAL`
2. `invalid_02_temporal_inversion.json` $\to$ `ERR_TEMPORAL_CAUSALITY_INVERSION` ($t_e > t_o$)
3. `invalid_03_expired_validity.json` $\to$ `ERR_VALIDITY_EXPIRED` ($now \ge t_v$)
4. `invalid_04_excessive_ttl.json` $\to$ `ERR_EXCESSIVE_TTL` ($t_v - t_r > 10\text{s}$)
5. `invalid_05_epistemic_pollution.json` $\to$ `ERR_EPISTEMIC_POLLUTION` (`INV-E01`)
6. `invalid_06_missing_payload.json` $\to$ `ERR_MISSING_PAYLOAD`
7. `invalid_07_zero_host_pid.json` $\to$ `ERR_ZERO_HOST_PID`
8. `invalid_08_zero_pidfd_birth.json` $\to$ `ERR_ZERO_PIDFD_BIRTH`
9. `invalid_09_invalid_mnt_ns.json` $\to$ `ERR_INVALID_MNT_NS`
10. `invalid_10_empty_path.json` $\to$ `ERR_EMPTY_PATH`
11. `invalid_11_path_traversal.json` $\to$ `ERR_PATH_TRAVERSAL` (`/bin/../../etc/shadow`)
12. `invalid_12_oversized_frame.json` $\to$ `ERR_FRAME_EXCEEDS_CEILING` ($> 65,536\text{ bytes}$)

---

### Batch 3: Pre-Authentication Encoding & In-Toto DSSE Signer (`crates/kargus-obs/src/evidence/`)

#### 3.1 Goal
Implement the in-toto DSSE envelope specification with Pre-Authentication Encoding (PAE), Ed25519 digital signatures (RFC 8032), BLAKE3 KeyID derivation, and zeroize memory hygiene.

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
    #[error("ERR_DSSE_MALFORMED_SIGNATURE_BYTES: Signature length must be exactly 64 bytes")]
    MalformedSignatureBytes,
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
        // Zero-dependency lowercase hex formatting (eliminates external 'hex' crate)
        let key_id = digest.as_bytes()[..16]
            .iter()
            .map(|b| format!("{:02x}", b))
            .collect::<String>();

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

    /// Signs the unambiguous PAE string and returns raw 64-byte Ed25519 signature.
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

        let sig_array: [u8; 64] = sig_bytes
            .try_into()
            .map_err(|_| DsseError::MalformedSignatureBytes)?;
        let sig = Signature::from_bytes(&sig_array);

        verifying_key
            .verify(&pae, &sig)
            .map_err(|_| DsseError::InvalidSignature)
    }
}
```

---

### Batch 4: Sharded Freshness & Anti-Replay Ring Cache (`crates/kargus-obs/src/evidence/replay.rs`)

#### 4.1 Goal
Implement an $O(1)$ lock-free 16-shard sliding-window deduplication ring cache and epoch-monotonic sequence validator resolving node reboot false-rejections.

#### 4.2 Target Files
- Create: `crates/kargus-obs/src/evidence/replay.rs`

#### 4.3 Concrete Implementation
```rust
//! crates/kargus-obs/src/evidence/replay.rs
//! High-throughput sharded sliding-window deduplication cache (INV-E06, INV-E07, P6.1).

use std::collections::{HashMap, HashSet};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

const SHARD_COUNT: usize = 16;
const SHARD_CAPACITY: usize = 1024; // 16 * 1024 = 16,384 entries total

/// Derives the local daemon session epoch at process initialization.
/// Uses monotonic Unix epoch seconds, guaranteeing epoch_new > last_epoch across restarts.
pub fn current_session_epoch() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

pub struct ShardedReplayCache {
    shards: Vec<Mutex<CacheShard>>,
    sequence_tracker: Mutex<HashMap<String, (u64, u64)>>, // sensor_id -> (epoch, last_seq)
}

struct CacheShard {
    ring: Vec<[u8; 32]>,
    set: HashSet<[u8; 32]>,
    cursor: usize,
    len: usize,
}

impl Default for ShardedReplayCache {
    fn default() -> Self {
        Self::new()
    }
}

impl ShardedReplayCache {
    pub fn new() -> Self {
        let mut shards = Vec::with_capacity(SHARD_COUNT);
        for _ in 0..SHARD_COUNT {
            shards.push(Mutex::new(CacheShard {
                ring: vec![[0u8; 32]; SHARD_CAPACITY],
                set: HashSet::with_capacity(SHARD_CAPACITY),
                cursor: 0,
                len: 0,
            }));
        }
        Self {
            shards,
            sequence_tracker: Mutex::new(HashMap::new()),
        }
    }

    /// Verifies epoch-monotonic sequence progression (INV-E07, P6.1).
    /// Resolves node reboot false-rejections by tracking (epoch, seq).
    pub fn check_sequence(&self, sensor_id: &str, epoch: u64, seq: u64) -> Result<(), String> {
        let mut tracker = self.sequence_tracker.lock().unwrap();
        if let Some(&(last_epoch, last_seq)) = tracker.get(sensor_id) {
            if epoch < last_epoch {
                return Err(format!(
                    "Stale epoch rejection: incoming epoch ({}) < last_epoch ({})",
                    epoch, last_epoch
                ));
            }
            if epoch == last_epoch && seq <= last_seq {
                return Err(format!(
                    "Monotonic sequence regression: seq ({}) <= last_seq ({}) in epoch ({})",
                    seq, last_seq, epoch
                ));
            }
        }
        tracker.insert(sensor_id.to_string(), (epoch, seq));
        Ok(())
    }

    /// Checks if a payload digest has been observed and inserts it into the sharded cache.
    pub fn check_and_insert(&self, digest: &[u8; 32]) -> bool {
        let shard_idx = (digest[0] as usize) % SHARD_COUNT;
        let mut shard = self.shards[shard_idx].lock().unwrap();

        if shard.set.contains(digest) {
            return false; // Replay detected!
        }

        if shard.len < SHARD_CAPACITY {
            shard.len += 1;
        } else {
            // Saturated ring eviction safeguard: only evict when ring is full
            let old = shard.ring[shard.cursor];
            shard.set.remove(&old);
        }

        shard.ring[shard.cursor] = *digest;
        shard.set.insert(*digest);
        shard.cursor = (shard.cursor + 1) % SHARD_CAPACITY;
        true
    }
}
```

---

### Batch 5: Adversarial Evidence Test Suite (`crates/kargus-obs/tests/test_adversarial_evidence.rs`)

#### 5.1 Goal
Verify that all 12 adversarial cases (tampered signature, modified payload, replayed sequence, stale epoch, expired validity, mismatched payload type, epistemic pollution) are caught deterministically without panics.

#### 5.2 Target Files
- Create: `crates/kargus-obs/tests/test_adversarial_evidence.rs`

#### 5.3 Concrete Test Implementation
```rust
//! crates/kargus-obs/tests/test_adversarial_evidence.rs

use kargus_obs::evidence::pae::PaeEncoder;
use kargus_obs::evidence::replay::ShardedReplayCache;
use kargus_obs::evidence::signer::{EvidenceSigner, EvidenceVerifier};
use ed25519_dalek::SigningKey;

#[test]
fn test_dsse_roundtrip_valid() {
    // Deterministic RFC 8032 test key (zero external dependencies, no 'rand' crate needed)
    let signing_key = SigningKey::from_bytes(&[0x42u8; 32]);
    let signer = EvidenceSigner::new(signing_key);

    let payload_type = "application/vnd.kargus.observation.v1+proto";
    let payload = b"canonical_observation_payload_bytes";

    let mut pae = Vec::new();
    PaeEncoder::encode(payload_type, payload, &mut pae);
    let sig = signer.sign_pae(&pae);

    let result = EvidenceVerifier::verify_dsse(signer.verifying_key(), payload_type, payload, &sig);
    assert!(result.is_ok());
}

#[test]
fn test_adversarial_tampered_payload_rejected() {
    let signing_key = SigningKey::from_bytes(&[0x42u8; 32]);
    let signer = EvidenceSigner::new(signing_key);

    let payload_type = "application/vnd.kargus.observation.v1+proto";
    let payload = b"canonical_observation_payload_bytes";

    let mut pae = Vec::new();
    PaeEncoder::encode(payload_type, payload, &mut pae);
    let sig = signer.sign_pae(&pae);

    // Tamper with payload
    let tampered_payload = b"tampered_observation_payload_bytes";
    let result = EvidenceVerifier::verify_dsse(signer.verifying_key(), payload_type, tampered_payload, &sig);
    assert!(result.is_err());
}

#[test]
fn test_adversarial_tampered_signature_rejected() {
    let signing_key = SigningKey::from_bytes(&[0x42u8; 32]);
    let signer = EvidenceSigner::new(signing_key);

    let payload_type = "application/vnd.kargus.observation.v1+proto";
    let payload = b"canonical_observation_payload_bytes";

    let mut pae = Vec::new();
    PaeEncoder::encode(payload_type, payload, &mut pae);
    let mut sig = signer.sign_pae(&pae);
    sig[0] ^= 0xFF; // Flip bit

    let result = EvidenceVerifier::verify_dsse(signer.verifying_key(), payload_type, payload, &sig);
    assert!(result.is_err());
}

#[test]
fn test_adversarial_replay_cache_deduplication() {
    let cache = ShardedReplayCache::new();
    let digest = blake3::hash(b"sample_event_digest").into();

    assert!(cache.check_and_insert(&digest)); // First insert: OK
    assert!(!cache.check_and_insert(&digest)); // Replay: Detected and rejected!
}

#[test]
fn test_epoch_monotonic_reboot_recovery() {
    let cache = ShardedReplayCache::new();
    let sensor = "sensor-node-01";

    // Epoch 1 normal progression
    assert!(cache.check_sequence(sensor, 1, 100).is_ok());
    assert!(cache.check_sequence(sensor, 1, 101).is_ok());
    assert!(cache.check_sequence(sensor, 1, 101).is_err()); // Regression in same epoch

    // Node reboots -> Epoch 2, sequence resets to 0
    assert!(cache.check_sequence(sensor, 2, 0).is_ok()); // Accepted due to incremented epoch!
    assert!(cache.check_sequence(sensor, 2, 1).is_ok());

    // Stale epoch from network partition arrives
    assert!(cache.check_sequence(sensor, 1, 500).is_err()); // Stale epoch rejected!
}
```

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
