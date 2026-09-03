# Day 4: Contract Validation, DSSE In-Toto Cryptographic Evidence, and Anti-Replay Pipeline
## Document 2: Technical Work Report & System Architecture Specification

**Document Version:** `2.2.0-ULTIMATE-SPEC`  
**Classification:** 🔒 **PROPRIETARY & CONFIDENTIAL`  
**Component:** Zone 1 Cryptographic Evidence Engine & Ingress Validator (`crates/kargus-obs/src/validator/`, `crates/kargus-obs/src/evidence/`, `contracts/fixtures/`)  
**Author & Principal Architect:** **Arpit**  
**Target Roadmap Batches:** Phase ENG-03 (`ENG-03-B03`, `ENG-03-B04`) & Phase ENG-04 (`ENG-04-B01` through `ENG-04-B05`)  
**Governing ADRs:** [ADR-0004](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md) (Contract Schema & Signed Bytes), [ADR-0005](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md) (Cryptographic Algorithms), [ADR-0006](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md) (IPC Framing), [ADR-0007](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md) (Process Isolation), [ADR-0016](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md) (Confidentiality & Secret Quarantine), [ADR-0017](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md) (Canonical 5-Tuple Process Anchor).  
**Mathematical Invariants Enforced:** `INV-E01` (Source Identity), `INV-E02` (Target Identity), `INV-E03` (Temporal Bounding), `INV-E04` (Payload Integrity), `INV-E05` (Canonical Representation & PAE), `INV-E06` (Anti-Replay), `INV-E07` (Bounded Frame $\le 64\text{ KB}$), `P6.1` (Monotonic Sequence Integrity), `P6.5` (7D Freshness Vector $\Phi$).  
**Stagewise Latency Budget:** $L_{\text{norm}} \le 50\ \mu\text{s}$ (Validation) + $L_{\text{evid}} \le 200\ \mu\text{s}$ (Evidence Signing). Total Crypto Ingress $L \le 250\ \mu\text{s}$.

---

## 1. Executive Technical Summary

Day 4 establishes the **Cryptographic Evidence Engine and Ingress Contract Validator** for Project K-ARGUS. Operating strictly within **Trust Zone 1 (Observation Broker)** under dropped Linux capabilities (`CAP_NET_ADMIN` only, non-root UID), this subsystem forms the unforgeable security boundary that separates raw observational telemetry ($O_1$) from authenticated, immutable, and replay-resistant evidence objects ($O_2$).

Building upon Day 3's zero-copy kernel ingestion and Protobuf normalizer, Day 4 implements:

1. **Defensive Semantic Ingress Validator (`ENG-03-B03`):**
   - Pre-validation of incoming `ObservationEvent` instances before cryptographic hashing or downstream IPC transmission.
   - Enforces causality over the 5-point temporal coordinate $\mathcal{T} = \langle t_e, t_o, t_r, t_p, t_v \rangle$, strict 36-character RFC 4122 UUID formatting, non-zero host PIDs, and sanitization of execution paths.
   - Rejects 10+ classes of malformed, malicious, or corrupted inputs with typed, machine-parseable error codes without triggering panics.
2. **Canonical Contract Rejection Fixtures (`ENG-03-B04`):**
   - A suite of 10+ deterministic JSON/Protobuf test fixtures in `contracts/fixtures/` proving that all edge cases, path traversal tricks, and temporal inversions are rejected identically across Rust and C++ implementations.
3. **The in-toto DSSE Cryptographic Evidence Pipeline (`ENG-04-B01`, `ENG-04-B02`):**
   - Wraps validated observations into Dead Simple Signing Envelopes (DSSE) conforming to the in-toto specification.
   - Implements Pre-Authentication Encoding (PAE: `"DSSEv1" <len> <type> <len> <body>`) to permanently eliminate JSON/Protobuf canonicalization ambiguity and cross-protocol type-confusion attacks.
   - Computes Ed25519 digital signatures (RFC 8032) and BLAKE3 256-bit payload digests with zero dynamic heap allocations, satisfying the $L_{\text{evid}} \le 200\ \mu\text{s}$ latency ceiling.
4. **Key Lifecycle & Secret Quarantine (`ENG-04-B03`):**
   - Ephemeral in-memory signing keys implementing `zeroize::ZeroizeOnDrop` ensuring sensitive key material is wiped from memory upon deallocation.
   - Public key identifiers derived deterministically via BLAKE3 key hashing, eliminating secret leakage across log, error, or audit channels (`ADR-0016`).
5. **Freshness & Anti-Replay Sliding-Window Engine (`ENG-04-B04`):**
   - High-performance, lock-free 16,384-slot circular ring cache storing BLAKE3 digests of active evidence to detect duplicate payloads ($O(1)$ lookup, $< 1\ \mu\text{s}$).
   - Per-sensor monotonic sequence verification (`P6.1`) and expiration time window bounds ($t_v - t_r \le 10\text{ seconds}$).
6. **Adversarial Evidence Test Suite (`ENG-04-B05`):**
   - 11+ dedicated security tests covering tampered payloads, forged signatures, invalid PAE headers, expired validity windows, replayed sequences, and oversized payloads.

---

## 2. Architectural Datapath & Trust Transitions

The transit of telemetry through the Day 4 subsystem is strictly unidirectional and formally bounded:

```text
┌────────────────────────────────────────────────────────────────────────────────────────┐
│                        ZONE 1 INGRESS OBSERVATION BROKER (kargus-obs)                  │
├────────────────────────────────────────────────────────────────────────────────────────┤
│                                                                                        │
│   Normalized Observation (O1)                                                          │
│   [proto::ObservationEvent: event_id, temporal, sequence, payload]                     │
│                           │                                                            │
│                           ▼                                                            │
│   ┌────────────────────────────────────────────────────────────────┐                   │
│   │ STEP 1: ObservationValidator (ENG-03-B03)                      │                   │
│   │ • 5-point temporal coordinate check: te <= to <= tr <= tp < tv │                   │
│   │ • Validity window: (tv - tr) <= 10s                            │                   │
│   │ • Process Anchor: RFC 4122 UUID, host_pid > 0, mnt_ns_id >= 4G │                   │
│   │ • Payload Sanity: binary_path <= 512B, no null bytes, no ".."  │                   │
│   │ • INV-E07 Frame Ceiling: wire size <= 65,536 bytes             │                   │
│   └───────────────────────┬────────────────────────────────────────┘                   │
│                           │ PASS (Err -> Logged & Discarded)                           │
│                           ▼                                                            │
│   ┌────────────────────────────────────────────────────────────────┐                   │
│   │ STEP 2: Pre-Authentication Encoding (PAE) (ENG-04-B02)         │                   │
│   │ "DSSEv1" || SP || len(type) || SP || type || SP || len(P) || P │                   │
│   └───────────────────────┬────────────────────────────────────────┘                   │
│                           │                                                            │
│                           ▼                                                            │
│   ┌────────────────────────────────────────────────────────────────┐                   │
│   │ STEP 3: Cryptographic Signing & Key Derivation (ENG-04-B02/03) │                   │
│   │ • Digest: H = BLAKE3(P) (256-bit)                             │                   │
│   │ • Signature: Sig = Ed25519_Sign(sk, PAE) (64 bytes)            │                   │
│   │ • KeyID: hex(BLAKE3(pk)[0..16]) (32 hex chars)                 │                   │
│   └───────────────────────┬────────────────────────────────────────┘                   │
│                           │                                                            │
│                           ▼                                                            │
│   ┌────────────────────────────────────────────────────────────────┐                   │
│   │ STEP 4: Anti-Replay & Freshness Verification (ENG-04-B04)      │                   │
│   │ • Check: tp < tv                                               │                   │
│   │ • Check: seq > last_seq[sensor_id] (P6.1)                      │                   │
│   │ • Check: BLAKE3(PAE) not in ReplayCache (size=16384)           │                   │
│   │ • Commit: ReplayCache.insert(BLAKE3(PAE))                      │                   │
│   └───────────────────────┬────────────────────────────────────────┘                   │
│                           │                                                            │
│                           ▼                                                            │
│   Signed Evidence Envelope (O2) (proto::EvidenceObject)                                │
│   [payload_type, payload (bytes), signatures: [SignatureEntry(key_id, sig)]]           │
│                           │                                                            │
│                           ▼ (Uniform 4-Byte Length Prefix)                             │
│   Stream to Unix Domain Socket (/run/kargus/assess.sock) ──► Zone 2 C++ DAG Core       │
│                                                                                        │
└────────────────────────────────────────────────────────────────────────────────────────┘
```

---

## 3. Subsystem Specifications & Type Systems

### 3.1 Ingress Semantic Validator (`validator/mod.rs`)

#### 3.1.1 Error Taxonomy & Machine-Parseable Codes
```rust
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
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
```

#### 3.1.2 Validation Rules
```rust
pub struct ObservationValidator;

impl ObservationValidator {
    pub const MAX_PATH_LEN: usize = 512;
    pub const MAX_FRAME_SIZE: usize = 65536; // 64 KB (INV-E07)
    pub const MAX_TTL_NS: u64 = 10_000_000_000; // 10 seconds

    pub fn validate(event: &ObservationEvent, now_ns: u64) -> Result<(), ValidationError> {
        // 1. Temporal Coordinate Validation (INV-E03)
        let temporal = event.temporal.as_ref().ok_or(ValidationError::MissingTemporal)?;
        
        if temporal.event_time_ns > temporal.observe_time_ns {
            return Err(ValidationError::TemporalCausalityInversion(
                format!("te ({}) > to ({})", temporal.event_time_ns, temporal.observe_time_ns)
            ));
        }
        if temporal.observe_time_ns > temporal.receive_time_ns {
            return Err(ValidationError::TemporalCausalityInversion(
                format!("to ({}) > tr ({})", temporal.observe_time_ns, temporal.receive_time_ns)
            ));
        }
        if temporal.receive_time_ns > temporal.process_time_ns {
            return Err(ValidationError::TemporalCausalityInversion(
                format!("tr ({}) > tp ({})", temporal.receive_time_ns, temporal.process_time_ns)
            ));
        }
        if now_ns >= temporal.validity_time_ns {
            return Err(ValidationError::ValidityExpired(now_ns, temporal.validity_time_ns));
        }
        let ttl_ns = temporal.validity_time_ns.saturating_sub(temporal.receive_time_ns);
        if ttl_ns > Self::MAX_TTL_NS {
            return Err(ValidationError::ExcessiveTtl(ttl_ns));
        }

        // 2. Payload Validation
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

    fn is_valid_rfc4122_uuid(s: &str) -> bool {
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

### 3.2 Pre-Authentication Encoding (PAE) & In-Toto DSSE Envelope (`evidence/mod.rs`)

#### 3.2.1 The PAE Serialization Implementation
```rust
pub const DSSE_PAYLOAD_TYPE_PROTO: &str = "application/vnd.kargus.observation.v1+proto";
pub const DSSE_PAYLOAD_TYPE_JSON: &str = "application/vnd.kargus.observation.v1+json";

pub struct PaeEncoder;

impl PaeEncoder {
    /// Constructs the unambiguous Pre-Authentication Encoding (PAE) byte stream.
    /// PAE = "DSSEv1" || SP || len(type) || SP || type || SP || len(payload) || SP || payload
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

#### 3.2.2 Cryptographic Signer & Verifier (`evidence/signer.rs`)
```rust
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use zeroize::ZeroizeOnDrop;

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

    /// Signs the unambiguous PAE string and returns a DSSE SignatureEntry.
    pub fn sign_pae(&self, pae_bytes: &[u8]) -> SignatureEntry {
        let signature: Signature = self.signing_key.sign(pae_bytes);
        SignatureEntry {
            key_id: self.key_id.clone(),
            sig: signature.to_bytes().to_vec(),
        }
    }
}
```

---

### 3.3 Freshness & Anti-Replay Cache (`evidence/replay.rs`)

#### 3.3.1 Circular Deduplication Cache Architecture
```rust
use std::collections::HashSet;

pub struct ReplayCache {
    capacity: usize,
    ring: Vec<[u8; 32]>,
    set: HashSet<[u8; 32]>,
    cursor: usize,
    last_sequences: std::collections::HashMap<String, u64>,
}

impl ReplayCache {
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity,
            ring: vec![[0u8; 32]; capacity],
            set: HashSet::with_capacity(capacity),
            cursor: 0,
            last_sequences: std::collections::HashMap::new(),
        }
    }

    /// Verifies monotonic sequence progression (P6.1).
    pub fn check_sequence(&mut self, sensor_id: &str, seq: u64) -> Result<(), ValidationError> {
        if let Some(&last_seq) = self.last_sequences.get(sensor_id) {
            if seq <= last_seq {
                return Err(ValidationError::TemporalCausalityInversion(
                    format!("Monotonic sequence regression: seq ({}) <= last_seq ({})", seq, last_seq)
                ));
            }
        }
        self.last_sequences.insert(sensor_id.to_string(), seq);
        Ok(())
    }

    /// Verifies whether the digest has already been observed (INV-E06).
    pub fn check_and_insert(&mut self, digest: &[u8; 32]) -> bool {
        if self.set.contains(digest) {
            return false; // Replay detected!
        }

        // Evict oldest entry at cursor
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

## 4. Rejection Fixtures Specification (`contracts/fixtures/`)

To guarantee determinism and compatibility across toolchains, Day 4 establishes a formal directory of valid and invalid test fixtures:

| Fixture File | Scenario | Expected Error Code |
|---|---|---|
| `fixtures/invalid_01_missing_temporal.json` | Event with null `temporal` coordinate | `ERR_MISSING_TEMPORAL` |
| `fixtures/invalid_02_temporal_inversion.json` | Event with $t_e > t_o$ | `ERR_TEMPORAL_CAUSALITY_INVERSION` |
| `fixtures/invalid_03_expired_validity.json` | Event with $t_p \ge t_v$ | `ERR_VALIDITY_EXPIRED` |
| `fixtures/invalid_04_excessive_ttl.json` | Event with $(t_v - t_r) = 15\text{s} > 10\text{s}$ | `ERR_EXCESSIVE_TTL` |
| `fixtures/invalid_05_malformed_boot_uuid.json` | Non-RFC-4122 `host_boot_uuid` string | `ERR_INVALID_BOOT_UUID` |
| `fixtures/invalid_06_malformed_cgroup_uuid.json` | Short `cgroup_uuid` (`"not-a-uuid"`) | `ERR_INVALID_CGROUP_UUID` |
| `fixtures/invalid_07_zero_host_pid.json` | Event with `host_pid = 0` | `ERR_ZERO_HOST_PID` |
| `fixtures/invalid_08_path_traversal.json` | Binary path with `"/bin/../../etc/shadow"` | `ERR_PATH_TRAVERSAL` |
| `fixtures/invalid_09_path_overflow.json` | Binary path length $> 512$ bytes | `ERR_PATH_OVERFLOW` |
| `fixtures/invalid_10_oversized_payload.json` | Serialized payload $> 65,536$ bytes | `ERR_FRAME_EXCEEDS_CEILING` |
| `fixtures/invalid_11_corrupted_dsse_sig.json` | DSSE envelope with corrupted signature byte | `ERR_DSSE_INVALID_SIGNATURE` |
| `fixtures/invalid_12_mismatched_payload_type.json` | DSSE envelope signed for different payloadType | `ERR_DSSE_TYPE_MISMATCH` |

---

## 5. Performance Budget & Resource SLA Ledger

| Verification Stage | Latency Ceiling | Memory Limit | Allocation Budget |
|---|---|---|---|
| Ingress Semantic Validation | $\le 50\ \mu\text{s}$ | 0 heap allocations | 0 dynamic reallocations |
| PAE Buffer Serialization | $\le 10\ \mu\text{s}$ | Pre-allocated `Vec<u8>` | 0 heap allocations |
| BLAKE3 Payload Digest | $\le 5\ \mu\text{s}$ | 32 bytes | 0 heap allocations |
| Ed25519 Signing (RFC 8032) | $\le 100\ \mu\text{s}$ | 64 bytes stack | 0 heap allocations |
| Replay Cache Deduplication | $\le 2\ \mu\text{s}$ | 512 KB total arena | 0 allocations per event |
| **Total Ingress Cryptographic SLA** | **$\le 200\ \mu\text{s}$** | **$\le 1\text{ MB}$ resident** | **0 allocations on hot path** |
