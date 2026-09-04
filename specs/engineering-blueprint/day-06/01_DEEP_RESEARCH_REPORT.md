# Day 06: Deep Research Report — Distributed Peer Transport, Mutual Workload Identity & Receiver-Side Byzantine Validation

**Document Version:** `2.0.0-ULTIMATE-RESEARCH`  
**Classification:** 🔒 PROPRIETARY & CONFIDENTIAL — K-ARGUS CORE BLUEPRINT  
**Parent Specifications & Invariant Alignment:**  
- [`specs/foundation/02_System_Architecture_Trust_Model_and_Technical_Design_v2.md`](file:///Users/arpit/projects/k-mesh/specs/foundation/02_System_Architecture_Trust_Model_and_Technical_Design_v2.md) (Cross-Zone Peer Gateway & mTLS Mesh)  
- [`specs/foundation/05_Evidence_Independence_Formal_Model.md`](file:///Users/arpit/projects/k-mesh/specs/foundation/05_Evidence_Independence_Formal_Model.md) (`INV-IND-01`: Scoped Independence & Authentication $\ne$ Trust)  
- [`specs/foundation/06_Evidence_Event_and_Protocol_Specification.md`](file:///Users/arpit/projects/k-mesh/specs/foundation/06_Evidence_Event_and_Protocol_Specification.md) (Wire Protocols, Freshness & Replay)  
- [`specs/core-problems/06_Problem_6_Distributed_Security_State_Reconstruction.md`](file:///Users/arpit/projects/k-mesh/specs/core-problems/06_Problem_6_Distributed_Security_State_Reconstruction.md) (`P6.6-01..18` Replication, `P6.7-01..18` Byzantine Anti-Equivocation)  
- [`specs/core-problems/11_Problem_11_Failure_and_Partition_Testing.md`](file:///Users/arpit/projects/k-mesh/specs/core-problems/11_Problem_11_Failure_and_Partition_Testing.md) (`INV-P11-01..12` Partition Resilience & Backpressure)  
- [`specs/engineering-blueprint/01_ENGINEERING_ROADMAP.md`](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/01_ENGINEERING_ROADMAP.md) (Phase `ENG-06`: Two-Node Evidence Exchange)  
- [`specs/engineering-blueprint/03_DECISION_REGISTER.md`](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md) (ADR-0004, ADR-0005, ADR-0006, ADR-0007, ADR-0011)

---

## 0. Prime Directives & Foundational Doctrine

> **The Sovereign Triad of Distributed Distrust:**  
> $$\boxed{ \text{Authentication} \ne \text{Trust} \quad\land\quad \text{Evidence} \ne \text{Authority} \quad\land\quad \text{Assessment} \ne \text{Execution} }$$
> $$\boxed{ \text{ResearchClaim} \subseteq \text{ObservedEvidence} }$$
> *Single-component compromise must never expand privileged action authority. Every target independently validates capability tokens immediately before actuation ($\Phi_{\text{admit}}$). Failure and network partitions must never relax security invariants.*

Phase `ENG-06` initiates **Increment `MVP-2: Distributed Mesh`**. In this phase, K-ARGUS transitions from single-host isolation to a multi-node distributed security fabric. To maintain the **Ultimate Contender** standard alongside Cilium, SPIFFE/SPIRE, and Sigstore, the peer exchange pipeline is built on four non-negotiable principles:

1. **Authentication Non-Equivalence to Truth (`P6.7-01`, `REQ-ID-001`):** A cryptographically valid mTLS handshake and Ed25519 DSSE signature prove *who* transmitted a message and that the bytes were unaltered in transit. They do **not** prove that the physical observation asserted by the peer reflects physical reality. A compromised peer signing fabricated claims must be detected and neutralized; it must never be blindly accepted into the state graph.
2. **Orderly Receiver-Side Validation Pipeline (`ENG-06-B03`):** Receivers evaluate untrusted remote frames via an ordered 8-stage gate where the cheapest computational checks execute first ($O(1)$ length ceilings before $O(N)$ cryptographic verifications), protecting memory and CPU from DoS.
3. **Anti-Equivocation & Byzantine dot Binding (`P6.6-14`, `P6.7-03`):** Every node mutator is bound to an immutable replica identifier and monotonic dot sequence. A peer emitting conflicting claims for the same stream slot generates an explicit cryptographic equivocation proof $\text{EP}(P, k)$, permanently revoking its trust effect.
4. **Sub-2ms Distribution Latency Budget ($L_{\text{dist}} \le 2\text{ ms}$):** Single-hop peer transmission, framing, TLS encryption/decryption, and 8-stage receiver validation must complete in $\le 2\text{ ms}$ over the local Linux testbed, ensuring the hard containment budget $L_{E2E} \le 10\text{ ms}$ is preserved across distributed deployments.

---

## 1. Invariant Reconciliation Matrix: Distributed Transport & Byzantine Resilience

| Invariant ID | Formal Name | Operational Enforcement in Phase `ENG-06` |
|---|---|---|
| **`INV-IND-01`** | **Authentication $\ne$ Trust** | Peer identity verified via mTLS/SVID; evidence inside envelope is subjected to independent receiver validation (`REQ-ID-001`). |
| **`INV-E03`** | **Temporal Non-Inversion** | Receiver enforces event entry $\le$ observation $\le$ broker receive: $t_e \le t_o \le t_r$. Telemetry with future timestamps is rejected. |
| **`INV-E05`** | **Anti-Replay Window** | Receiver maintains a sharded BLAKE3 hash ring cache. Replayed envelopes within window $\Delta t_{\text{replay}}$ are rejected. |
| **`INV-E07`** | **Frame Size Ceiling** | Wire frame size strictly capped at $65{,}536\text{ bytes}$ (64 KB). Oversized frames cause immediate socket termination. |
| **`P6.6-01`** | **Tiered Consistency Model** | Peer exchange maps to Plane 1 (immutable Merkle-DAG evidence) and Plane 4 (bounded-staleness gossip stream). |
| **`P6.6-12`** | **Sybil-Proof Overlay** | Gossip connections require mutual TLS 1.3 with verified SPIFFE SVIDs (`spiffe://kargus.mesh/node/{node_id}`). |
| **`P6.6-14`** | **Anti-Equivocation Dot Binding** | Every mesh message binds replica ID and monotonic sequence dot $\langle r, s \rangle$. Duplicate dots with divergent digests trigger equivocation proofs. |
| **`P6.7-01`** | **Authorship vs. Truth** | Cryptographic verification authenticates source authorship; does not establish physical ground truth. |
| **`P6.7-03`** | **Equivocation Proof $\text{EP}$** | A producer cannot be flagged as equivocating without two conflicting signed records for the same dot: $\langle M_1, M_2 \rangle$. |
| **`P6.7-05`** | **Incarnation Check** | Historical validity does not confer active validity; telemetry referencing terminated node incarnations is rejected. |
| **`P6.7-06`** | **Missingness $\ne$ Malice** | Partitions, drops, and reconnect delays evaluate to observation gaps, not malicious omission, without proof. |
| **`P6.7-15`** | **Bounded Byzantine Quotas** | Well-formed signed frames do not grant unbounded processing. Bounded queues ($Q_{\max} = 1{,}000$) drop with typed backpressure (`REQ-FAIL-001`). |

---

## 2. Comparative Industry Benchmark: Cilium vs. SPIFFE/SPIRE vs. Tetragon/Falco vs. K-ARGUS

| Architectural Dimension | Cilium ClusterMesh | SPIFFE / SPIRE | Tetragon / Falco gRPC | K-ARGUS (Ultimate Contender) |
|---|---|---|---|---|
| **Underlying Peer Transport** | Kernel WireGuard / IPsec eBPF tunneling | Local UDS Workload API + gRPC mTLS | User-space TCP / gRPC over mTLS | **High-Throughput TCP mTLS 1.3** with 4-byte framing (ADR-0006) |
| **Peer Identity Model** | Node IP + Security Identity Label (numeric ID) | X.509 SVID (`spiffe://...`) with automated rotation | Standard X.509 server TLS or shared API key | **SPIFFE-Compatible SVIDs** with strict node lease validation (ADR-0005) |
| **Cryptographic Provenance** | WireGuard packet encryption (tunnel only) | TLS channel security (hop-by-hop) | Channel TLS only; payload is raw unsigned JSON/gRPC | **In-Toto DSSE Envelopes** (Ed25519 + BLAKE3) over mTLS (end-to-end payload immutability) |
| **Receiver Trust Model** | **Implicit Full Trust:** Any packet in the cluster mesh is accepted as benign | **Identity Only:** Verifies sender name, ignores payload truth | **Naive Ingestion:** Receives events and alerts without independent validation | **Epistemic Distrust (`REQ-ID-001`):** Authentication $\ne$ Truth; 8-stage gate rejects signed lies |
| **Byzantine Resilience** | None (compromised node can spoof network traffic) | None (compromised workload can sign arbitrary lies) | None (compromised agent floods server without check) | **Formal Anti-Equivocation (`P6.7-03`):** Generates cryptographic proofs $\text{EP}(P, k)$ on split-brain |
| **Backpressure & Queue Defense** | Linux socket buffer drops | Standard gRPC channel flow control | Unbounded buffer / memory OOM under event spikes | **Bounded Ring Queues ($Q_{\max} = 1{,}000$):** Non-blocking backpressure with typed drop metrics |
| **Single-Hop Latency Budget** | $\le 50\ \mu\text{s}$ (kernel WireGuard datapath) | $\approx 1\text{ ms}$ (mTLS handshake) / $50\ \mu\text{s}$ (data) | $2\text{ ms} - 10\text{ ms}$ (gRPC user-space overhead) | **$L_{\text{dist}} \le 2\text{ ms}$** (Framing + TLS 1.3 + DSSE verify + 8-stage gate) |

### 2.1 Cilium ClusterMesh Insights & Architectural Lessons
- **What Cilium Got Right:** Cilium avoids user-space proxy hops by attaching eBPF programs directly to native network interfaces and encrypting inter-node traffic via kernel-native WireGuard tunnels. This delivers high throughput ($>10\text{ Gbps}$) with sub-$50\ \mu\text{s}$ overhead.
- **Where Cilium Falls Short:** ClusterMesh operates under a traditional perimeter model: once traffic is inside the encrypted tunnel, it is assumed trusted. If a Kubernetes worker node is compromised, the attacker can emit forged BPF state or spoof network telemetry across the entire cluster without detection.
- **K-ARGUS Contender Paradigm:** K-ARGUS leverages fast node-to-node transport but treats every received message as potentially hostile, decoupling channel security from evidentiary truth.

### 2.2 SPIFFE / SPIRE Workload Identity Insights
- **What SPIFFE/SPIRE Got Right:** SPIFFE standardizes workload naming (`spiffe://domain/workload`) and eliminates static credentials by issuing ephemeral X.509 certificates (SVIDs) with automated rotation.
- **Where SPIFFE/SPIRE Falls Short:** SPIRE solves authentication, not provenance. A valid SVID tells you that a message came from Node B; it does not tell you if Node B's kernel has been tampered with or if Node B is replaying stale events.
- **K-ARGUS Contender Paradigm:** K-ARGUS uses SPIFFE-compatible SVIDs for channel authentication (mTLS), but wraps the payload in an in-toto DSSE cryptographic envelope signed by the node's isolated hardware/enclave key, enforcing two independent layers of verification.

### 2.3 Tetragon & Falco Remote Streaming Insights
- **What Tetragon/Falco Got Right:** Both projects support exporting events over gRPC to centralized security hubs.
- **Where Tetragon/Falco Falls Short:** Both architectures are client-to-server aggregators, not true decentralized meshes. They lack receiver-side anti-replay caches, do not detect equivocation, and buffer events naively in userspace memory, leading to OOM crashes during telemetry floods.
- **K-ARGUS Contender Paradigm:** K-ARGUS implements a peer-to-peer gateway (`kargus-mesh`) with bounded receive arenas, monotonic dot tracking, and zero-allocation frame extraction.

---

## 3. Mathematical Formulations & Validation Algorithms

### 3.1 The 8-Stage Receiver-Side Admission Predicate ($\Phi_{\text{rx}}$)

Let a received message over the peer transport be $M = \langle \text{raw\_bytes}, \text{peer\_svid} \rangle$. The receiver evaluates the deterministic admission function $\Phi_{\text{rx}}(M) \to \{ \text{Accept}, \text{Reject}(E) \}$ structured in order of increasing computational complexity:

$$\Phi_{\text{rx}}(M) = \bigwedge_{i=1}^{8} \text{Stage}_i(M)$$

```text
┌─────────────────────────────────────────────────────────────────────────────────────────────────┐
│                          STAGE-WISE RECEIVER VALIDATION PIPELINE                                │
├─────────────────────────────────────────────────────────────────────────────────────────────────┤
│                                                                                                 │
│   Stage 1: Wire Frame Ceiling Check (O(1))                                                      │
│            len(raw_bytes) ≤ 65,536 bytes                                                        │
│            FAIL ──> Reject(ERR_FRAME_EXCEEDS_CEILING) [INV-E07]                                 │
│                                                                                                 │
│   Stage 2: Protobuf Wire Deserialization (O(N))                                                 │
│            MeshEvidenceMessage::decode(raw_bytes)                                               │
│            FAIL ──> Reject(ERR_PROTOBUF_MALFORMED) [ADR-0004]                                   │
│                                                                                                 │
│   Stage 3: Non-Null Field & RFC 4122 Conformance (O(1))                                         │
│            UUID strict 36-char hyphen check, non-empty IDs                                      │
│            FAIL ──> Reject(ERR_SCHEMA_NON_CONFORMANT) [REQ-EVID-003]                            │
│                                                                                                 │
│   Stage 4: Peer Identity & Active Enrollment Gate (O(1))                                        │
│            peer_svid.matches(header.sender_spiffe_id) ∧ is_enrolled(peer)                       │
│            FAIL ──> Reject(ERR_PEER_UNAUTHENTICATED) [REQ-ID-001]                               │
│                                                                                                 │
│   Stage 5: 5-Point Temporal Freshness & Non-Inversion (O(1))                                    │
│            t_e ≤ t_o ≤ t_r  ∧  |t_r - t_o| ≤ Δt_max  ∧  t_r < t_v                               │
│            FAIL ──> Reject(ERR_TEMPORAL_DRIFT_EXCEEDED) [INV-E03, P6.5]                         │
│                                                                                                 │
│   Stage 6: Sharded Anti-Replay Ring Cache Check (O(1))                                          │
│            H(M) ∉ ReplayCache ∧ sequence_dot > last_seen_dot(peer)                              │
│            FAIL ──> Reject(ERR_REPLAY_DETECTED) [INV-E05, P6.7-05]                              │
│                                                                                                 │
│   Stage 7: In-Toto DSSE Signature Verification (O(Crypto))                                      │
│            Ed25519_Verify(key_id, PAE(type, payload), signature)                                │
│            FAIL ──> Reject(ERR_DSSE_INVALID_SIGNATURE) [ADR-0005]                               │
│                                                                                                 │
│   Stage 8: Epistemic Distrust Gate (O(1))                                                       │
│            Mark state as REMOTE_OBSERVATION(peer); DO NOT grant action authority                │
│            PASS ──> Queue to Local Assessment DAG [INV-IND-01, P6.7-01]                         │
│                                                                                                 │
└─────────────────────────────────────────────────────────────────────────────────────────────────┘
```

### 3.2 Anti-Equivocation Formulation (`P6.6-14`, `P6.7-03`)

In a distributed mesh, a Byzantine peer $P$ might send observation $A$ to Node 1 and contradictory observation $B$ to Node 2 for the same sequence slot $s$.

#### Definition (State Dot Binding):
Every transmitted message binds an immutable tuple:
$$\text{Dot}(M) = \langle \text{replica\_id}, \text{slot\_index}, \text{digest} \rangle$$
Where $\text{digest} = \text{BLAKE3}(\text{payload})$.

#### Theorem (Equivocation Proof Construction):
If a node receives two distinct messages $M_1, M_2$ originating from the same producer $P$ such that:
$$P(M_1) = P(M_2) \quad\land\quad s(M_1) = s(M_2) \quad\land\quad \text{digest}(M_1) \ne \text{digest}(M_2)$$
Then the tuple:
$$\text{EP}(P, s) = \langle M_1, M_2, \text{Sig}_P(M_1), \text{Sig}_P(M_2) \rangle$$
constitutes an irrefutable **Cryptographic Equivocation Proof**.  
Upon verification of $\text{EP}(P, s)$, the receiver:
1. Records $\text{EP}(P, s)$ permanently in Plane 1 ($H_t$).
2. Sets $\text{TrustEffect}(P) = 0.0$.
3. Emits an equivocation security alert across the local DAG.
4. Closes all active transport sessions with peer $P$.

---

## 4. Systems Architecture: Cross-Zone 1↔1 Peer Gateway (ADR-0006, ADR-0007)

```text
┌─────────────────────────────────────────────────────────────────────────────────────────────────┐
│                                 K-ARGUS TWO-NODE MESH TOPOLOGY                                  │
├─────────────────────────────────────────────────────────────────────────────────────────────────┤
│                                                                                                 │
│   NODE A (`kargus-node-a`, 10.200.1.1)                 NODE B (`kargus-node-b`, 10.200.1.2)     │
│   ┌───────────────────────────────────┐                ┌────────────────────────────────────┐   │
│   │ Zone 1: `kargus-obs` (Rust)       │                │ Zone 1: `kargus-mesh` (Peer GW)    │   │
│   │ • DSSE Signed Evidence (O2)       │                │ • Bound TCP 51820                  │   │
│   └─────────────────┬─────────────────┘                │ • TLS 1.3 Server (Client Auth)     │   │
│                     │ Local UDS                         └─────────────────▲──────────────────┘   │
│                     ▼                                                     │                      │
│   ┌───────────────────────────────────┐                                   │                      │
│   │ Zone 1: `kargus-mesh` (Peer GW)   │                                   │                      │
│   │ • SPIFFE SVID Node A              │                                   │                      │
│   │ • TLS 1.3 Client (Mutual Auth)    │                                   │                      │
│   └─────────────────┬─────────────────┘                                   │                      │
│                     │                                                     │                      │
│                     └─────── mTLS 1.3 / TCP 51820 (veth-a <-> veth-b) ─────┘                      │
│                              • Ed25519 SVID Certificate Exchange                                │
│                              • 4-Byte Length Prefixed Wire Frames                               │
│                              • Bounded Channel Backpressure                                     │
│                                                                                                 │
│                                                        NODE B RECEIVER PIPELINE                 │
│                                                        ┌────────────────────────────────────┐   │
│                                                        │ 1. 64 KB Frame Cap Check (O(1))    │   │
│                                                        │ 2. Protobuf Deserialization        │   │
│                                                        │ 3. Schema & Non-Null Validation    │   │
│                                                        │ 4. SVID SPIFFE ID Verification     │   │
│                                                        │ 5. 5-Point Temporal Drift Gate     │   │
│                                                        │ 6. Anti-Replay Ring Deduplication  │   │
│                                                        │ 7. In-Toto DSSE Signature Verify   │   │
│                                                        │ 8. Epistemic Distrust Gate         │   │
│                                                        └─────────────────┬──────────────────┘   │
│                                                                          │                      │
│                                                                          ▼ Unprivileged Stream  │
│                                                        ┌────────────────────────────────────┐   │
│                                                        │ Zone 2: `kargus-assess` (C++20)    │   │
│                                                        │ • Local Causal DAG Ingestion       │   │
│                                                        │ • ZERO Action Execution Authority  │   │
│                                                        └────────────────────────────────────┘   │
│                                                                                                 │
└─────────────────────────────────────────────────────────────────────────────────────────────────┘
```

---

## 5. Definition of Done (DoD) for Day 6 Research & Design

- [x] Comparative benchmark analyzed across Cilium ClusterMesh, SPIFFE/SPIRE, and Tetragon/Falco gRPC.
- [x] Epistemic Distrust (`REQ-ID-001`, `P6.7-01`) formulated: authenticated peer identity does not equate to evidentiary truth.
- [x] Ordered 8-stage receiver-side validation pipeline ($\Phi_{\text{rx}}$) mathematically specified with cheapest checks first.
- [x] Anti-equivocation dot binding and cryptographic proof formulation ($\text{EP}$) formalized (`P6.6-14`, `P6.7-03`).
- [x] Bounded queue backpressure ($Q_{\max} = 1{,}000$) and 64 KB frame ceiling specified (`INV-E07`, `P6.7-15`).
- [x] Sub-2ms distribution latency budget ($L_{\text{dist}} \le 2\text{ ms}$) established across isolated network namespaces.
- [x] Technical blueprint and implementation plan structured for Day 6 execution.
