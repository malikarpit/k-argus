# Day 4: Contract Validation, DSSE In-Toto Cryptographic Evidence, and Anti-Replay Pipeline
## Document 1: Deep Web & Systems Cryptography Research Report

**Document Version:** `2.2.0-ULTIMATE-RESEARCH`  
**Classification:** 🔒 **PROPRIETARY & CONFIDENTIAL**  
**Component:** Zone 1 Cryptographic Evidence Engine & Ingress Validator (`crates/kargus-obs/src/validator/`, `crates/kargus-obs/src/evidence/`, `contracts/fixtures/`)  
**Author & Principal Architect:** **Arpit**  
**Target Milestone & Batches:** Phase ENG-03 (`ENG-03-B03`, `ENG-03-B04`) & Phase ENG-04 (`ENG-04-B01` through `ENG-04-B05`)  
**Governing Architecture:** [ADR-0004](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md) (Contract Schema & Signed Bytes), [ADR-0005](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md) (Cryptographic Algorithms: Ed25519, BLAKE3, DSSE), [ADR-0006](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md) (IPC & Length-Delimited Streaming), [ADR-0007](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md) (Process Topology Isolation), [ADR-0016](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md) (Zero Telemetry & Secret Quarantine), [ADR-0017](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md) (Canonical 5-Tuple Process Anchor).  
**Mathematical Invariants Enforced:** `INV-E01` (Source Identity), `INV-E02` (Target Identity), `INV-E03` (Temporal Bounding & 5-Point Coordinate $\mathcal{T}$), `INV-E04` (Payload Integrity & Provenance), `INV-E05` (Canonical Representation & PAE Unambiguity), `INV-E06` (Anti-Replay & Freshness), `INV-E07` (Bounded Frame $\le 64\text{ KB}$), `P6.1` (Monotonic Sequence Integrity), `P6.5` (7D Freshness Vector $\Phi$).  
**Stagewise Latency Budget:** $L_{\text{norm}} \le 50\ \mu\text{s}$ (Validation) + $L_{\text{evid}} \le 200\ \mu\text{s}$ (PAE + BLAKE3 + Ed25519 Signing). Total Crypto Ingress $L \le 250\ \mu\text{s}$.

---

## 1. Executive Research Summary

In zero-trust distributed architectures, **telemetry cannot be trusted simply because it was received on an internal IPC channel or Unix domain socket.** An observation ($O_1$) is merely an unverified assertion of fact until it is validated against strict semantic invariants and wrapped in a cryptographically verifiable, tamper-evident, and replay-resistant evidence envelope ($O_2$).

Project K-ARGUS enforces the foundational doctrine:
$$\boxed{ \text{Authentication} \ne \text{Trust} \quad\land\quad \text{Evidence} \ne \text{Authority} \quad\land\quad \text{Assessment} \ne \text{Execution} }$$

Following Day 3's realization of the in-kernel eBPF LSM ring buffer bridge and Protobuf normalizer, **Day 4 addresses the cryptographic transition from unverified observation ($O_1$) to authenticated, immutable evidence ($O_2$).**

This research report investigates three critical systems and cryptographic domains:
1. **Semantic Ingress Validation & Defensive Deserialization (`ENG-03-B03`, `ENG-03-B04`):**
   - Eliminating denial-of-service, buffer overruns, and logic errors by validating incoming $O_1$ objects before cryptographic wrapping.
   - Enforcing strict 5-point temporal coordinate invariants ($\mathcal{T} = \langle t_e, t_o, t_r, t_p, t_v \rangle$), eliminating time-travel vulnerabilities, clock drift manipulation, and path traversal attacks.
   - Deterministic rejection of 10+ malformed input classes with machine-parseable error codes without triggering panics.
2. **The in-toto Dead Simple Signing Envelope (DSSE) Standard (`ENG-04-B01`, `ENG-04-B02`):**
   - The architectural rationale for rejecting raw JSON/Protobuf signing in favor of **Pre-Authentication Encoding (PAE)**.
   - Mathematical proof of unambiguous serialization preventing cross-protocol signature substitution and confused-deputy attacks.
   - Ultra-fast zero-allocation Ed25519 digital signatures (RFC 8032) and BLAKE3 cryptanalytic hashing meeting the $\le 200\ \mu\text{s}$ latency ceiling ($L_{\text{evid}}$).
3. **Monotonic Anti-Replay Mechanics & Freshness Bounds (`ENG-04-B04`, `ENG-04-B05`):**
   - The design of a high-throughput, low-memory sliding-window deduplication filter combining epoch-monotonic counters (`P6.1`) with a bounded time-to-live ($t_v - t_r \le \Delta t_{\max} = 10\text{s}$).
   - Zero-secret memory hygiene via compiler-enforced `Zeroize` barriers (`ADR-0016`).

---

## 2. Ingress Validation & Semantic Bounds Enforcement (`ENG-03-B03`)

### 2.1 The Threat Model of Unvalidated Normalization
If an observation broker accepts arbitrary telemetry without semantic bounds checks, an adversary capable of compromising an unprivileged user process or container can exploit downstream analytical cores by:
1. **Clock Desynchronization / Time-Travel Injections:** Submitting events with $t_e \gg t_r$ (future timestamps) to poison sliding-window statistical anomaly baselines, or $t_e \ll t_r$ (stale timestamps) to mask active attacks.
2. **UUID Truncation / Confusion:** Injecting non-RFC-4122 strings into `cgroup_uuid` or `host_boot_uuid` to cause split-brain state partitioning in graph analysis.
3. **Path Traversal & Payload Inflation:** Inserting dot-dot sequences (`/bin/../../etc/shadow`) or padding strings exceeding 64 KB to trigger dynamic heap reallocations, violating `INV-E07` and causing memory denial-of-service.
4. **PID Recycling & Host Confusion:** Passing $0$, $-1$, or out-of-range host PIDs to spoof init/kernel tasks.

### 2.2 Formal Temporal Coordinate Invariant Formulation (`INV-E03`)
Every normalized observation event binds a 5-point temporal coordinate $\mathcal{T} = \langle t_e, t_o, t_r, t_p, t_v \rangle$:
- $t_e$: Syscall execution time (captured in kernel via `bpf_ktime_get_ns()`).
- $t_o$: Observation stamp (kernel ring buffer reservation time).
- $t_r$: Userspace broker reception time (`CLOCK_REALTIME` in nanoseconds).
- $t_p$: Broker processing and validation completion time.
- $t_v$: Cryptographic validity expiration time ($t_v = t_r + \Delta t_{\text{validity}}$).

A candidate event is admissible if and only if it satisfies the temporal invariant predicate $\Psi_{\text{temporal}}(\mathcal{T})$:
$$\Psi_{\text{temporal}}(\mathcal{T}) \iff \begin{cases}
t_e \le t_o & \text{(Causality: Interception precedes kernel commit)} \\
t_o \le t_r + \epsilon_{\text{disp}} & \text{(Causality: Kernel commit precedes userspace receipt)} \\
t_r \le t_p & \text{(Processing duration is strictly non-negative)} \\
t_p < t_v & \text{(Event must be admitted before validity expiration)} \\
(t_v - t_r) \le \Delta t_{\max} & \text{(Validity window bounded: } \Delta t_{\max} = 10\text{ seconds)} \\
(t_p - t_r) \le L_{\text{norm\_max}} & \text{(Internal processing bounded: } 50\ \mu\text{s)}
\end{cases}$$

Any event violating $\Psi_{\text{temporal}}(\mathcal{T})$ must be rejected immediately with an explicit typed error code (`ERR_TEMPORAL_CAUSALITY_VIOLATION` or `ERR_VALIDITY_EXPIRED`).

### 2.3 Strict Canonical 5-Tuple Process Anchor Validation (`ADR-0017`)
The process anchor must be rigorously validated:
$$\text{Anchor} = \langle \text{HostBootUUID}, \text{cgroup\_uuid}, \text{pidfd\_birth\_nsec}, \text{host\_pid}, \text{mnt\_ns\_id} \rangle$$
1. **`host_boot_uuid` & `cgroup_uuid`:** Must match exact 36-character canonical RFC 4122 lowercase hexadecimal format (`8-4-4-4-12`). All-zero UUIDs (`00000000-0000-0000-0000-000000000000`) are rejected in production mode.
2. **`host_pid`:** Must satisfy $1 \le \text{host\_pid} \le 4,194,304$ (Linux `/proc/sys/kernel/pid_max`). PID 0 is strictly forbidden.
3. **`pidfd_birth_nsec`:** Must be $> 0$. Monotonic kernel boottime prevents PID-reuse aliasing.
4. **`mnt_ns_id`:** Must be $\ge 4,026,531,840$ (standard Linux `PROC_DYNAMIC_FIRST` mount namespace inode allocation ceiling).

---

## 3. Cryptographic Evidence Architecture: In-Toto DSSE (`ENG-04-B01`, `ENG-04-B02`)

### 3.1 The Vulnerability of Direct JSON/Protobuf Signing
A common mistake in distributed security systems is signing serialized JSON or Protobuf blobs directly:
$$\text{Sig} = \text{Sign}_{sk}(\text{Serialize}(M))$$

This pattern is vulnerable to severe cryptographic attacks:
1. **Canonicalization Brittleness:** JSON serialization is inherently ambiguous (key ordering, whitespace, number formatting, unicode escapes). Two implementations can deserialize the same semantic JSON but serialize to different byte streams, breaking signature validation.
2. **Confused Deputy / Type-Confusion Attacks:** If Key $K_A$ is used to sign both an `ObservationEvent` and a `CapabilityToken`, an adversary can take the valid signature from an observation and replay it in an authorization context.
3. **Malleability Attacks:** In Protobuf, field ordering is arbitrary, default values may be omitted, and unknown fields are preserved, allowing an adversary to alter raw wire bytes without breaking Protobuf deserialization.

### 3.2 The Dead Simple Signing Envelope (DSSE) Standard
To permanently eliminate these vulnerabilities, K-ARGUS adopts the **in-toto DSSE specification** (governed by [ADR-0004](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md) and [ADR-0005](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md)).

DSSE separates the envelope from the payload and mandates **Pre-Authentication Encoding (PAE)** before signing:

```text
┌────────────────────────────────────────────────────────────────────────┐
│                        DSSE EVIDENCE ENVELOPE (O2)                     │
├────────────────────────────────────────────────────────────────────────┤
│  payloadType: "application/vnd.kargus.observation.v1+proto"           │
│  payload:     <base64-encoded serialized ObservationEvent>             │
│  signatures:                                                           │
│    - keyid:   "spiffe://kargus.mesh/node/alpha/sensor/exec"            │
│      sig:     <base64-encoded Ed25519 signature over PAE>              │
└────────────────────────────────────────────────────────────────────────┘
```

### 3.3 Mathematical Formulation of Pre-Authentication Encoding (PAE)
The PAE function takes a `payloadType` string $T$ and arbitrary payload bytes $P$, and deterministically constructs an unambiguous byte stream $S_{\text{PAE}}$:

$$\text{PAE}(T, P) = \text{"DSSEv1 "} \mathbin{\Vert} \text{len}_{\text{ASCII}}(T) \mathbin{\Vert} \text{" "} \mathbin{\Vert} T \mathbin{\Vert} \text{" "} \mathbin{\Vert} \text{len}_{\text{ASCII}}(P) \mathbin{\Vert} \text{" "} \mathbin{\Vert} P$$

Where:
- $\text{"DSSEv1 "}$: A static 7-byte ASCII prefix (`0x44 0x53 0x53 0x45 0x76 0x31 0x20`).
- $\text{len}_{\text{ASCII}}(X)$: The exact byte length of $X$, encoded as an ASCII decimal string with no leading zeros (e.g. `43`).
- $\text{" "}$: A single ASCII space separator (`0x20`).
- $\Vert$: Byte concatenation.

#### Theorem 1 (PAE Non-Ambiguity):
*Let $(T_1, P_1)$ and $(T_2, P_2)$ be two distinct pairs of payload types and payloads. Then:*
$$\text{PAE}(T_1, P_1) \ne \text{PAE}(T_2, P_2)$$

*Proof:*
Assume $\text{PAE}(T_1, P_1) = \text{PAE}(T_2, P_2)$. Both strings begin with `"DSSEv1 "`. The parser reads the decimal length $L_1 = \text{len}(T_1)$ up to the next space character. Since decimal representation without leading zeros is unique, $L_1 = L_2$. The parser then reads exactly $L_1$ bytes for $T_1$, so $T_1 = T_2$. The next character must be a space. The parser then reads decimal length $M_1 = \text{len}(P_1)$ up to the subsequent space, requiring $M_1 = M_2$. Finally, the parser reads exactly $M_1$ bytes for $P_1$, yielding $P_1 = P_2$. Thus $(T_1, P_1) = (T_2, P_2)$, contradicting the assumption. $\blacksquare$

### 3.4 Cryptographic Primitive Selection (ADR-0005)
K-ARGUS mandates:
1. **Signature Algorithm: Ed25519 (RFC 8032):**
   - High speed ($< 50\ \mu\text{s}$ per signature on modern ARM64/x86_64).
   - Fixed 64-byte signature and 32-byte public key.
   - Deterministic signing (no reliance on entropy during signing, eliminating nonce-reuse private key leakage).
   - Strict signature validation in `ed25519-dalek` enforcing scalar reduction mod $\ell$ to prevent signature malleability.
2. **Digest Algorithm: BLAKE3:**
   - Cryptographic tree-hash yielding 256-bit digests.
   - Extreme performance: $> 5\text{ GB/s}$ per core via AVX-512 / NEON SIMD, consuming $< 1\ \mu\text{s}$ for 64 KB frames.
   - Tree structure supports verified incremental streaming.
3. **Key Identifier Derivation:**
   $$\text{KeyID} = \text{hex}(\text{BLAKE3}(\text{VerifyingKeyBytes})[0\dots 16])$$
   Yields a unique 32-character hexadecimal identifier binding the key identity directly to the public key bytes.

---

## 4. Freshness Bounds, Monotonicity & Anti-Replay Architecture (`ENG-04-B04`)

### 4.1 The Replay Attack Surface
In distributed containment, an adversary who observes a signed containment or clean observation could attempt a replay attack:
- Replaying a historical "clean" observation to mask current malicious execution.
- Replaying historical events across node reboots to force state drift in the Zone 2 causal graph.

### 4.2 The 7D Freshness Vector $\Phi$ & Sliding-Window Filter
To guarantee `INV-E06` and implement the 7D freshness vector $\Phi$ (governed by Problem 6 specification [`06_Problem_6...`](file:///Users/arpit/projects/k-mesh/specs/core-problems/06_Problem_6_Distributed_Security_State_Reconstruction.md)), `crates/kargus-obs` implements a lock-free, zero-allocation sliding-window deduplication filter:

```text
Incoming Signed Evidence (O2)
       │
       ▼
┌────────────────────────────────────────────────────────┐
│  Step 1: Expiration Check                              │
│  Assert: now_ns < validity_time_ns (t_p < t_v)         │
│  Fail -> ERR_EVID_EXPIRED                              │
└──────────────────────────┬─────────────────────────────┘
                           │ PASS
                           ▼
┌────────────────────────────────────────────────────────┐
│  Step 2: Monotonic Sequence Check                      │
│  Assert: sequence > last_seen_sequence[sensor_id]      │
│  Fail -> ERR_EVID_SEQUENCE_REGRESSION                  │
└──────────────────────────┬─────────────────────────────┘
                           │ PASS
                           ▼
┌────────────────────────────────────────────────────────┐
│  Step 3: Bloom Filter / Bounded Lru Cache Deduplication│
│  Query BLAKE3(PAE) in circular ring cache (size=16384) │
│  Found -> ERR_EVID_REPLAY_DETECTED                     │
└──────────────────────────┬─────────────────────────────┘
                           │ PASS
                           ▼
Admit to Zone 2 DAG & Commit Sequence Counter
```

1. **Sliding Window Ring Cache:**
   - A ring buffer storing the last $N = 16,384$ 32-byte BLAKE3 digests.
   - Memory footprint: $16384 \times 32\text{ bytes} = 512\text{ KB}$ (well within the 32 MB node resident ceiling).
   - O(1) hash table lookup with bounded eviction: items older than $\Delta t_{\max} = 10\text{ seconds}$ are automatically purged.
2. **Monotonic Sequence Enforcement:**
   - Every sensor maintains an atomic 64-bit sequence counter.
   - Any event received with $\text{seq} \le \text{last\_seen\_seq}$ is immediately flagged as a sequence regression.

---

## 5. Security & Memory Hygiene Guarantees (`ADR-0016`)

1. **Zero Secret Leakage:**
   - Signing keys (`SigningKey`) implement the `zeroize::ZeroizeOnDrop` trait. When a key structure goes out of scope, its memory is securely wiped with `0x00` via volatile memory barriers.
   - Private keys are **never** serialized, logged, embedded in error types, or exposed across FFI boundaries.
2. **Constant-Time Verification:**
   - Signature comparisons in `ed25519-dalek` use constant-time Montgomery ladder point multiplication, eliminating timing side channels.
3. **Air-Gapped Reproducibility:**
   - All cryptographic dependencies (`ed25519-dalek`, `blake3`, `zeroize`) are vendorable and function in 100% air-gapped environments without external network or certificate authority access.

---

## 6. Research Synthesis & Milestone Gate Criteria

| Phase & Batch | Component | Invariant | SLA Target |
|---|---|---|---|
| **`ENG-03-B03`** | Ingress Semantic Validator | `INV-E01`, `INV-E02`, `INV-E03`, `INV-E07` | $L_{\text{norm}} \le 50\ \mu\text{s}$, 0 panics on 10+ malformed fixtures |
| **`ENG-03-B04`** | Compatibility & Rejection Fixtures | `INV-E05`, `INV-E07` | Deterministic machine-parseable error codes |
| **`ENG-04-B01`** | DSSE Evidence Envelope | `INV-E04`, `INV-E05` | in-toto DSSE specification compliance |
| **`ENG-04-B02`** | PAE Serializer & Ed25519 Signer | `INV-E03`, `INV-E05` | $L_{\text{evid}} \le 200\ \mu\text{s}$ (PAE + BLAKE3 + Ed25519) |
| **`ENG-04-B03`** | Key Lifecycle & Provenance API | `P5.8-01..16`, `INV-AUTH-22` | Key derivation via BLAKE3, Zeroize on drop |
| **`ENG-04-B04`** | Freshness & Anti-Replay Cache | `INV-E06`, `P6.1`, `P6.5` | 16K-entry deduplication ring, $t_v \le 10\text{s}$ TTL |
| **`ENG-04-B05`** | Adversarial Evidence Test Suite | All Invariants | 11+ security test cases passing deterministically |
