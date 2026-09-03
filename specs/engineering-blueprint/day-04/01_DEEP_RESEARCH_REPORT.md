# Day 4: Contract Validation, DSSE In-Toto Cryptographic Evidence, and Anti-Replay Pipeline
## Document 1: Deep Web & Systems Cryptography Research Report

**Document Version:** `2.3.0-ULTIMATE-RESEARCH`  
**Classification:** 🔒 **PROPRIETARY & CONFIDENTIAL**  
**Component:** Zone 1 Cryptographic Evidence Engine & Ingress Validator (`crates/kargus-obs/src/validator/`, `crates/kargus-obs/src/evidence/`, `contracts/fixtures/`)  
**Author & Principal Architect:** **Arpit**  
**Target Milestone & Batches:** Phase ENG-03 (`ENG-03-B03`, `ENG-03-B04`) & Phase ENG-04 (`ENG-04-B01` through `ENG-04-B05`)  
**Governing Architecture:** [ADR-0004](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md) (Contract Schema & Signed Bytes), [ADR-0005](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md) (Cryptographic Algorithms: Ed25519, BLAKE3, DSSE), [ADR-0006](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md) (IPC & Length-Delimited Streaming), [ADR-0007](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md) (Process Topology Isolation), [ADR-0016](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md) (Zero Telemetry & Secret Quarantine), [ADR-0017](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md) (Canonical 5-Tuple Process Anchor).  
**Parent Specifications & Invariant Alignment:** [`specs/core-problems/01_Problem_1_Evidence_Object_Semantics.md`](file:///Users/arpit/projects/k-mesh/specs/core-problems/01_Problem_1_Evidence_Object_Semantics.md) (The Frozen Seven Invariants: `INV-E01` through `INV-E07`), [`specs/core-problems/06_Problem_6_Distributed_Security_State_Reconstruction.md`](file:///Users/arpit/projects/k-mesh/specs/core-problems/06_Problem_6_Distributed_Security_State_Reconstruction.md) (`P6.1`, `P6.5` 7D Freshness Vector $\Phi$).  
**Stagewise Latency Budget:** $L_{\text{norm}} \le 50\ \mu\text{s}$ (Validation) + $L_{\text{evid}} \le 200\ \mu\text{s}$ (PAE + BLAKE3 + Ed25519 Signing). Total Crypto Ingress $L \le 250\ \mu\text{s}$.

---

## 1. Executive Research Summary

In zero-trust distributed architectures, **telemetry cannot be trusted simply because it was received on an internal IPC channel or Unix domain socket.** An observation ($O_1$) is merely an unverified assertion of fact until it is validated against strict semantic invariants and wrapped in a cryptographically verifiable, tamper-evident, and replay-resistant evidence envelope ($O_2$).

Project K-ARGUS enforces the foundational doctrine:
$$\boxed{ \text{Authentication} \ne \text{Trust} \quad\land\quad \text{Evidence} \ne \text{Authority} \quad\land\quad \text{Assessment} \ne \text{Execution} }$$

Following Day 3's realization of the in-kernel eBPF LSM ring buffer bridge and Protobuf normalizer, **Day 4 addresses the cryptographic transition from unverified observation ($O_1$) to authenticated, immutable evidence ($O_2$).**

This research report investigates four critical systems and cryptographic domains:
1. **Semantic Ingress Validation & Defensive Deserialization (`ENG-03-B03`, `ENG-03-B04`):**
   - Eliminating denial-of-service, buffer overruns, and logic errors by validating incoming $O_1$ objects before cryptographic wrapping.
   - Enforcing strict 5-point temporal coordinate invariants ($\mathcal{T} = \langle t_e, t_o, t_r, t_p, t_v \rangle$), eliminating time-travel vulnerabilities, clock drift manipulation, and path traversal attacks.
   - Rejection of 12+ malformed input classes with machine-parseable error codes without triggering panics.
2. **The in-toto Dead Simple Signing Envelope (DSSE) Standard (`ENG-04-B01`, `ENG-04-B02`):**
   - The architectural rationale for rejecting raw JSON/Protobuf signing in favor of **Pre-Authentication Encoding (PAE)**.
   - Mathematical proof of unambiguous serialization preventing cross-protocol signature substitution and confused-deputy attacks.
   - Zero-allocation Ed25519 digital signatures (RFC 8032) and BLAKE3 cryptanalytic hashing meeting the $\le 200\ \mu\text{s}$ latency ceiling ($L_{\text{evid}}$).
3. **Epoch-Aware Monotonic Anti-Replay Mechanics & Freshness Bounds (`ENG-04-B04`, `ENG-04-B05`):**
   - Resolving node reboot false-rejection bugs via tuple-based monotonic tracking: $\langle \text{HostNodeID}, \text{SessionEpoch}, \text{Sequence} \rangle$.
   - Eliminating global lock contention across multi-threaded ingestion workers via a **16-shard lock-free circular ring cache** ($16,384$ slots total).
4. **Epistemic Invariant Enforcement & Secret Quarantine (`ADR-0016`, `INV-E01`):**
   - Enforcing absolute separation between objective ground truth ($O_2$) and subjective assessment ($O_3$).
   - Zero-secret memory hygiene via compiler-enforced `ZeroizeOnDrop` barriers.

---

## 2. Invariant Reconciliation: Grounding in Problem 1 (The Frozen Seven)

To guarantee architectural consistency across all repository layers, Day 4 directly enforces the canonical, frozen invariants established in [`specs/core-problems/01_Problem_1_Evidence_Object_Semantics.md`](file:///Users/arpit/projects/k-mesh/specs/core-problems/01_Problem_1_Evidence_Object_Semantics.md):

```text
┌──────────────────────────────────────────────────────────────────────────────────────────────────┐
│                             THE FROZEN SEVEN INVARIANTS (PROBLEM 1)                              │
├──────────┬─────────────────────────────┬─────────────────────────────────────────────────────────┤
│ ID       │ Formal Invariant Name       │ Operational Meaning in Day 4 Pipeline                   │
├──────────┼─────────────────────────────┼─────────────────────────────────────────────────────────┤
│ INV-E01  │ Epistemic Separation        │ O2 contains strictly objective observations.            │
│          │ (Evidence != Assessment)    │ Subjective threat scores / verdicts are BANNED from O2. │
├──────────┼─────────────────────────────┼─────────────────────────────────────────────────────────┤
│ INV-E02  │ Historical Immutability     │ Once signed, an Evidence Statement cannot be modified.  │
│          │ (Immutable Record)          │ Alterations produce distinct objects referencing hash.  │
├──────────┼─────────────────────────────┼─────────────────────────────────────────────────────────┤
│ INV-E03  │ Provenance Explicitness     │ Origin, basis, and authentication claims must be        │
│          │ (Explicit Lineage)          │ explicitly declared (no unweighted scalar shortcuts).   │
├──────────┼─────────────────────────────┼─────────────────────────────────────────────────────────┤
│ INV-E04  │ Remote Non-Escalation       │ Receiving remote signed evidence does not escalate its  │
│          │ (Origin Boundedness)        │ trust scope to local kernel execution authority.        │
├──────────┼─────────────────────────────┼─────────────────────────────────────────────────────────┤
│ INV-E05  │ Lineage != Causality        │ Hash references in derived_from prove reference and     │
│          │ (Structural Derivation)     │ provenance, not physical causation (evaluated in Z2).   │
├──────────┼─────────────────────────────┼─────────────────────────────────────────────────────────┤
│ INV-E06  │ Scoped Identity             │ Local ephemeral IDs (PID, cgroup) must be qualified by  │
│          │ (Anti-Aliasing)             │ HostNodeID, SessionEpoch, and HostBootUUID.             │
├──────────┼─────────────────────────────┼─────────────────────────────────────────────────────────┤
│ INV-E07  │ Replay Freshness Indep.     │ Freshness relies on monotonic SessionEpoch and SeqNum,  │
│          │ (Non-Clock Freshness)       │ not on vulnerable wall-clock timestamps.                │
└──────────┴─────────────────────────────┴─────────────────────────────────────────────────────────┘
```

In addition, Day 4 enforces two foundational operational guardrails:
* **`GUARD-01` (Lineage DAG Acyclicity):** Any incoming evidence whose reference chain forms a cycle ($E_1 \to E_2 \to E_1$) is rejected immediately.
* **`GUARD-02` (Frame Size Ceiling):** Serialized message size must not exceed $65,536\text{ bytes}$ ($64\text{ KB}$), preventing dynamic heap exhaustion.

---

## 3. Ingress Validation & Semantic Bounds Enforcement (`ENG-03-B03`)

### 3.1 The Threat Model of Unvalidated Ingress
If an observation broker accepts arbitrary telemetry without semantic bounds checks, an adversary capable of executing low-privilege code inside a container can compromise downstream analytical cores by:
1. **Clock Desynchronization / Time-Travel Injections:** Submitting events with $t_e \gg t_r$ (future timestamps) to poison sliding-window statistical anomaly baselines, or $t_e \ll t_r$ (stale timestamps) to mask active attacks.
2. **UUID Truncation / Confusion:** Injecting non-RFC-4122 strings into `cgroup_uuid` or `host_boot_uuid` to cause split-brain state partitioning in graph analysis.
3. **Path Traversal & Payload Inflation:** Inserting dot-dot sequences (`/bin/../../etc/shadow`) or padding strings exceeding 64 KB to trigger dynamic heap reallocations, causing memory denial-of-service.
4. **PID Recycling & Host Confusion:** Passing $0$, $-1$, or out-of-range host PIDs to spoof init/kernel tasks.

### 3.2 Formal Temporal Coordinate Invariant Formulation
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

### 3.3 Strict Canonical 5-Tuple Process Anchor Validation (`ADR-0017`, `INV-E06`)
The process anchor must be rigorously validated:
$$\text{Anchor} = \langle \text{HostBootUUID}, \text{cgroup\_uuid}, \text{pidfd\_birth\_nsec}, \text{host\_pid}, \text{mnt\_ns\_id} \rangle$$
1. **`host_boot_uuid` & `cgroup_uuid`:** Must match exact 36-character canonical RFC 4122 lowercase hexadecimal format (`8-4-4-4-12`). All-zero UUIDs (`00000000-0000-0000-0000-000000000000`) are rejected in production mode.
2. **`host_pid`:** Must satisfy $1 \le \text{host\_pid} \le 4,194,304$ (Linux `/proc/sys/kernel/pid_max`). PID 0 is strictly forbidden.
3. **`pidfd_birth_nsec`:** Must be $> 0$. Monotonic kernel boottime prevents PID-reuse aliasing.
4. **`mnt_ns_id`:** Must be $\ge 4,026,531,840$ (standard Linux `PROC_DYNAMIC_FIRST` mount namespace inode allocation ceiling).

---

## 4. Cryptographic Evidence Architecture: In-Toto DSSE (`ENG-04-B01`, `ENG-04-B02`)

### 4.1 The Vulnerability of Direct JSON/Protobuf Signing
A common mistake in distributed security systems is signing serialized JSON or Protobuf blobs directly:
$$\text{Sig} = \text{Sign}_{sk}(\text{Serialize}(M))$$

This pattern is vulnerable to severe cryptographic attacks:
1. **Canonicalization Brittleness:** JSON serialization is inherently ambiguous (key ordering, whitespace, number formatting, unicode escapes). Two implementations can deserialize the same semantic JSON but serialize to different byte streams, breaking signature validation.
2. **Confused Deputy / Type-Confusion Attacks:** If Key $K_A$ is used to sign both an `ObservationEvent` and a `CapabilityToken`, an adversary can take the valid signature from an observation and replay it in an authorization context.
3. **Malleability Attacks:** In Protobuf, field ordering is arbitrary, default values may be omitted, and unknown fields are preserved, allowing an adversary to alter raw wire bytes without breaking Protobuf deserialization.

### 4.2 The Dead Simple Signing Envelope (DSSE) Standard
To permanently eliminate these vulnerabilities, K-ARGUS adopts the **in-toto DSSE specification** (governed by [ADR-0004](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md) and [ADR-0005](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md)).

DSSE separates the envelope from the payload and mandates **Pre-Authentication Encoding (PAE)** before signing:

```text
┌────────────────────────────────────────────────────────────────────────┐
│                        DSSE EVIDENCE ENVELOPE (O2)                     │
├────────────────────────────────────────────────────────────────────────┤
│  payload_type: "application/vnd.kargus.observation.v1+proto"          │
│  payload:      <serialized canonical bytes of ObservationEvent>        │
│  signatures:                                                           │
│    - key_id:   "spiffe://kargus.mesh/node/alpha/sensor/exec"           │
│      sig:      <64-byte Ed25519 signature over PAE>                    │
└────────────────────────────────────────────────────────────────────────┘
```

### 4.3 Mathematical Formulation of Pre-Authentication Encoding (PAE)
The PAE function takes a `payload_type` string $T$ and arbitrary payload bytes $P$, and deterministically constructs an unambiguous byte stream $S_{\text{PAE}}$:

$$\text{PAE}(T, P) = \text{"DSSEv1"} \mathbin{\Vert} \text{SP} \mathbin{\Vert} \text{LEN}(T) \mathbin{\Vert} \text{SP} \mathbin{\Vert} T \mathbin{\Vert} \text{SP} \mathbin{\Vert} \text{LEN}(P) \mathbin{\Vert} \text{SP} \mathbin{\Vert} P$$

Where:
- $\text{"DSSEv1"}$: A static 6-byte ASCII prefix (`0x44 0x53 0x53 0x45 0x76 0x31`).
- $\text{SP}$: A single ASCII space character (`0x20`).
- $\text{LEN}(X)$: The exact byte length of $X$, encoded as an ASCII decimal string with no leading zeros (e.g. `43`).
- $\Vert$: Byte concatenation.

#### Theorem 1 (PAE Non-Ambiguity):
*Let $(T_1, P_1)$ and $(T_2, P_2)$ be two distinct pairs of payload types and payloads. Then:*
$$\text{PAE}(T_1, P_1) \ne \text{PAE}(T_2, P_2)$$

*Proof:*
Assume $\text{PAE}(T_1, P_1) = \text{PAE}(T_2, P_2)$. Both byte streams begin with `"DSSEv1 "`. The parser reads the decimal length $L_1 = \text{len}(T_1)$ up to the next space character. Since decimal representation without leading zeros is unique, $L_1 = L_2$. The parser then reads exactly $L_1$ bytes for $T_1$, so $T_1 = T_2$. The next character must be a space. The parser then reads decimal length $M_1 = \text{len}(P_1)$ up to the subsequent space, requiring $M_1 = M_2$. Finally, the parser reads exactly $M_1$ bytes for $P_1$, yielding $P_1 = P_2$. Thus $(T_1, P_1) = (T_2, P_2)$, contradicting the assumption. $\blacksquare$

### 4.4 Cryptographic Primitive Selection (ADR-0005)
1. **Signature Algorithm: Ed25519 (RFC 8032):**
   - High speed ($< 50\ \mu\text{s}$ per signature on modern ARM64/x86_64).
   - Fixed 64-byte signature and 32-byte public key.
   - Deterministic signing (no reliance on entropy during signing, eliminating nonce-reuse private key leakage).
   - Strict signature validation in `ed25519-dalek` enforcing scalar reduction mod $\ell$ to prevent signature malleability.
2. **Digest Algorithm: BLAKE3:**
   - Cryptographic tree-hash yielding 256-bit digests.
   - Extreme performance: $> 5\text{ GB/s}$ per core via AVX-512 / NEON SIMD, consuming $< 1\ \mu\text{s}$ for 64 KB frames.
3. **Key Identifier Derivation:**
   $$\text{KeyID} = \text{hex}(\text{BLAKE3}(\text{VerifyingKeyBytes})[0\dots 16])$$
   Yields a unique 32-character hexadecimal identifier binding the key identity directly to the public key bytes. In Rust, this is formatted using zero-dependency standard formatting (`format!("{:02x}", b)`), avoiding third-party crate dependencies in cryptographic code paths.

---

## 5. Freshness Bounds, Monotonicity & Anti-Replay Architecture (`ENG-04-B04`, `INV-E07`)

### 5.1 The Node Reboot Replay Dilemma
In distributed systems, enforcing strictly increasing sequence numbers without epoch qualification creates a critical failure mode:
- If Node A reboots, its internal monotonic sequence counter resets to 0.
- If the receiver merely asserts $\text{seq} > \text{last\_seq}$, all post-reboot events from Node A are rejected as sequence regressions.
- Conversely, relying on wall-clock time invites NTP spoofing and network time drift vulnerabilities.

### 5.2 Epoch-Monotonic Tracking (`INV-E07`, `P6.1`)
In accordance with `INV-E07`, sequence validation is evaluated against an unambiguous identity triad:
$$\text{ReplayState} = \langle \text{HostNodeID}, \ \text{SessionEpoch}, \ \text{SequenceNumber} \rangle$$

The sequence acceptance predicate $\Psi_{\text{seq}}$ is defined as:
$$\Psi_{\text{seq}}(E) \iff \begin{cases}
\text{epoch} > \text{last\_epoch} & \implies \text{ACCEPT and reset last\_seq} \leftarrow \text{seq} \\
\text{epoch} == \text{last\_epoch} \land \text{seq} > \text{last\_seq} & \implies \text{ACCEPT and update last\_seq} \leftarrow \text{seq} \\
\text{otherwise} & \implies \text{REJECT (ERR\_SEQUENCE\_REGRESSION)}
\end{cases}$$

#### 5.2.1 Daemon Session Epoch Determination on Startup
To ensure `SessionEpoch` is strictly increasing across node reboots or daemon restarts (`systemctl restart kargus-obs`) without introducing local disk persistence overhead or failure modes, `kargus-obs` derives its initial epoch using monotonic wall-clock seconds since the Unix epoch:
```rust
let daemon_epoch: u64 = std::time::SystemTime::now()
    .duration_since(std::time::UNIX_EPOCH)
    .unwrap_or_default()
    .as_secs();
```
Since time in seconds is strictly monotonic across daemon lifecycles, any newly spawned daemon instance naturally registers $\text{epoch}_{\text{new}} > \text{last\_epoch}_{\text{seen}}$ at downstream ingestion nodes, prompting automatic sequence reset and immediate stream admission without risk of sequence regression rejections.

### 5.3 Sharded Lock-Free Deduplication Ring Cache
To prevent global mutex contention across multi-worker ingestion threads in `kargus-obs`:
- The deduplication cache is partitioned into **16 independent shards**.
- An incoming 32-byte BLAKE3 payload digest $H$ is routed to shard:
  $$\text{ShardID} = H[0] \pmod{16}$$
- Each shard maintains its own ring buffer of 1,024 entries ($16 \times 1,024 = 16,384$ entries total).
- Workers only acquire the lock for the target shard, cutting contention by $16\times$ and sustaining $> 100,000$ operations/sec with sub-microsecond latency.

#### 5.3.1 Saturated Ring Eviction Safeguard
In naive circular ring buffer implementations initialized with `[0u8; 32]`, inserting the first $N$ items would trigger premature eviction of unpopulated slots (`set.remove(&[0u8; 32])`). `kargus-obs` tracks `len: usize` per shard. Eviction is strictly gated by `shard.len == SHARD_CAPACITY`, ensuring zero uninitialized slot eviction and preserving genuine zero-byte digests.

---

## 6. Security & Memory Hygiene Guarantees (`ADR-0016`)

1. **Zero Secret Leakage:**
   - Private signing keys implement `zeroize::ZeroizeOnDrop`. Memory is scrubbed with zeroes upon deallocation.
   - Private keys are never serialized, logged, or exposed in error structures.
2. **Constant-Time Verification:**
   - All signature and digest comparisons use constant-time operations (`constant_time_eq`), eliminating side-channel timing leaks.
3. **Air-Gapped Reproducibility:**
   - All cryptographic operations operate with zero external network connectivity or CA lookups.
