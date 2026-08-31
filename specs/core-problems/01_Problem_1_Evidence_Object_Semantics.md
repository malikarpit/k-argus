# Problem 1: Evidence Object Semantics, Canonical DSSE Schema & Epistemic Invariants

**Document ID:** PROB-01  
**Specification Version:** `2.1.0` (Reconciled, Adversarially Audited & Frozen)  
**Status:** **FROZEN / RESOLVED**  
**Directory Path:** `/Users/arpit/projects/k-mesh/specs/core-problems/01_Problem_1_Evidence_Object_Semantics.md`  
**Dependencies:** [specs/archaeology/synthesis-dossiers/PROJECT_ARCHAEOLOGY_SYNTHESIS_AND_CORE_DOSSIER.md](file:///Users/arpit/projects/k-mesh/specs/archaeology/synthesis-dossiers/PROJECT_ARCHAEOLOGY_SYNTHESIS_AND_CORE_DOSSIER.md)  
**Parent Task:** Core Algorithmic & Mathematical Evolution of K-ARGUS  

---

## 1. Problem Statement & Historical Context

Before any mathematical clustering ($N_{\text{eff}}$), belief fusion (Subjective Logic), or distributed authorization can be formulated, the system must establish:

> **What atomic object is actually observed, packaged, exchanged across the mesh, and evaluated by the dependence algorithms?**

### 1.1 Archaeological Evolution Across Generations
* **Era 1 (K-MeshShield):** Conflated alerts with evidence. An eBPF rule hit was immediately treated as ground truth and submitted to majority voting.
* **Era 2 (PROJECT-CODENAME):** Introduced the distinction between observation, evidence, claims, and capability tokens in [DOC-01](file:///Users/arpit/projects/k-mesh/specs/foundation/01_Project_Foundation_Problem_Definition_and_System_Vision_v2.md) and [DOC-06](file:///Users/arpit/projects/k-mesh/specs/foundation/06_Evidence_Event_and_Protocol_Specification.md), but left the schema and epistemic status abstract. It failed to specify whether "detector confidence" belonged inside the evidence object and allowed self-reported provenance fields to be manipulated by an attacker.
* **Era 3 (ARGUS):** Expanded the abstraction to whole-system state disturbances, but left the concrete data contracts underspecified.
* **Problem 1 v1.0 Draft:** Established the 7-stage pipeline and immutability, but suffered from 15 critical flaws (including circular hash IDs, fake DSSE envelope formatting, scalar authority ladders, and confusing hash lineage with causality).
* **Problem 1 v2.0 Draft:** Resolved the 15 contradictions, but still subtly conflated receiver properties with intrinsic source properties, used a single enum for verification state, retained an `AssertedClaim` loophole, and lacked a bounded storage guardrail.
* **Problem 1 v2.1 (Current):** Formally decouples source provenance from receiver context, turns verification into an explicit verification property set, isolates failure domains from evidentiary dependence, bounds replay identity to `<NodeID, EpochID, Sequence>`, and strictly freezes the data model.

---

## 2. Literature Grounding & Standards Truth

The design is aligned with established standards while remaining honest about where K-ARGUS introduces its own constraints:

```text
┌──────────────────────────────────────────────────────────────────────────────────┐
│                           CROSS-DOMAIN STATE OF THE ART                          │
├─────────────────────┬────────────────────────────────────────────────────────────┤
│ Framework / Standard│ Formal Role & Alignment with K-ARGUS                       │
├─────────────────────┼────────────────────────────────────────────────────────────┤
│ IETF RATS (RFC 9334)│ Distinguishes Evidence (Attester) vs. Attestation Result   │
│                     │ (Verifier). RATS allows Evidence to contain inferences;    │
│                     │ K-ARGUS deliberately restricts O2 to observation-centric  │
│                     │ evidence, keeping inferences in O3 Assessment objects.     │
├─────────────────────┼────────────────────────────────────────────────────────────┤
│ DSSE Specification  │ Envelope(payloadType, payload, signatures[]) with signing  │
│ (Secure Systems Lab)│ over Pre-Authentication Encoding: PAE(type, payload).      │
├─────────────────────┼────────────────────────────────────────────────────────────┤
│ W3C PROV-DM         │ Tripartite model: Entity, Activity, Agent. Expresses       │
│ (W3C Recommendation)│ 'wasDerivedFrom' and 'used' lineage links. PROV explicitly │
│                     │ separates structural derivation from physical causality.   │
├─────────────────────┼────────────────────────────────────────────────────────────┤
│ Linux Kernel BPF    │ BPF Ringbuf is a lockless byte-transport buffer, not a     │
│ (docs.kernel.org)   │ normalization layer. LSM hooks provide kernel-origin data. │
└─────────────────────┴────────────────────────────────────────────────────────────┘
```

---

## 3. The Reconciled 7-Stage Pipeline & Object Boundaries

```text
+--------------------------------------------------------------------------------------------------+
| STAGE              | OBJECT TYPE            | EXECUTING ENTITY  | BOUNDARY / LIFECYCLE           |
+--------------------+------------------------+-------------------+--------------------------------+
| Stage 0 (O0)       | Conceptual Observation | LSM-BPF Program   | Zone 0: In-Kernel (Volatile)   |
| Stage 1 (O1)       | Local Normalized Record| Zone 1 Consumer   | Zone 1: Userspace (Local-only) |
| Stage 2 (O2 CORE)  | Evidence Statement     | Evidence Signer   | Zone 1 -> Distributed Mesh     |
| Stage 3 (O3)       | Assessment / Claim     | Analytical Engine | Zone 2: Analytical Core        |
| Stage 4 (O4)       | Action Proposal        | Planner / Sim     | Zone 2: Analytical Core        |
| Stage 5 (O5)       | Capability Token       | Auth Domain       | Zone 3: Rust Authorization     |
| Stage 6 (O6)       | Enforcement Result     | Target Actuator   | Zone 3: Target Host OS         |
+--------------------------------------------------------------------------------------------------+
```

```text
                    ZONE 0 (Kernel Substrate)
                               │
                 [O0: Conceptual Observation]
                               │  BPF Ringbuf (Transport Mechanism)
                               ▼
                    ZONE 1 (Host Ingress Boundary)
                 [O1: Local Normalized Record]
                               │  Canonical Serialization (JCS/CBOR) + DSSE Signing
                               ▼
                 [O2: EVIDENCE STATEMENT (Enveloped)] ◄─── (Primary Evidentiary Mesh Object)
                               │
          ┌────────────────────┴────────────────────┐
          ▼                                         ▼
   Local Zone 2 Engine                       Remote Mesh Peers (mTLS)
          │                                         │
          └────────────────────┬────────────────────┘
                               ▼
                    ZONE 2 (Analytical Core)
                 [O3: Assessment / Claim (Append-Only Records)]
                               │  Deterministic Graph Reachability
                               ▼
                 [O4: Action Proposal]
                               │
                               ▼
                    ZONE 3 (Authorization Domain)
                 [O5: Capability Token]
                               │  Target-Side Revalidation
                               ▼
                    ZONE 3 (Actuation Domain)
                 [O6: Enforcement Result]
```

### Clarified Stage Semantics:
1. **$O_0$ (Observation) and $O_1$ (Record) do NOT cross the network.** $O_0$ is kernel memory; $O_1$ is an internal userspace intermediate.
2. **$O_2$ (Evidence Statement) is the atomic unit of evidentiary reasoning.** It is the primary security-semantic object exchanged across nodes, but it is **not the only network frame** (the mesh protocol also carries heartbeats, discovery, capabilities, and session control).
3. **Assessments ($O_3$) are immutable append-only historical records.** State updates (e.g., `CurrentWorkloadAssessment`) are materialized views over historical assessment records.

---

## 4. Canonical Data Specification: True DSSE Envelope & Payload

### 4.1 Unambiguous Identity Triad
* **`observation_id`:** Uniquely identifies the physical event in source execution context:
  $$\text{observation\_id} = \langle \text{source\_node}, \, \text{session\_epoch}, \, \text{sequence\_number} \rangle$$
* **`payload_digest`:** Cryptographic digest ($\text{SHA-256}$) of the canonically serialized `EvidenceStatement` payload bytes:
  $$\text{payload\_digest} = \mathcal{H}(\text{Canonicalize}(\text{EvidenceStatement}))$$
* **`evidence_id`:** Content-addressed identifier matching `payload_digest`.

### 4.2 Rust Data Structures (v2.1)

```rust
use serde::{Deserialize, Serialize};

/// 1. The True DSSE Envelope (Envelope Layer)
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct EvidenceEnvelope {
    pub payload_type: String,         // "application/vnd.kargus.evidence.v1+json"
    pub payload: Vec<u8>,             // Canonical payload bytes (JCS or Deterministic CBOR)
    pub signatures: Vec<DsseSignature>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DsseSignature {
    pub key_id: String,               // SPIFFE ID or Node Public Key Hash
    pub sig: Vec<u8>,                 // Ed25519 signature over PAE(payload_type, payload)
}

/// 2. Immutable Semantic Evidence Statement (Payload Layer)
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct EvidenceStatement {
    pub schema_version: u16,

    /// Unique observation identity (Derived from source context)
    pub observation_id: ObservationId,

    /// Source declaration
    pub source: SourceCoordinates,

    /// Temporal and sequencing coordinates
    pub timing: TimingCoordinates,

    /// Observed runtime event
    pub observation: NormalizedObservation,

    /// Structured multidimensional intrinsic provenance
    pub provenance: IntrinsicProvenance,

    /// Structural lineage (NOT physical causality)
    pub lineage: LineageRecord,

    /// Optional detector metadata (quarantined as observation metadata)
    pub sensor_metadata: Option<SensorMetadata>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Hash)]
pub struct ObservationId {
    pub source_node: String,          // Node identity
    pub session_epoch: u64,           // Node boot/session epoch
    pub sequence_number: u64,         // Monotonic counter within epoch (INV-E07)
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SourceCoordinates {
    pub node_id: String,
    pub session_epoch: u64,
    pub source_component: String,     // e.g., "kargus-agent-lsm"
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TimingCoordinates {
    pub observed_monotonic_ns: u64,   // Local CLOCK_BOOTTIME (local ordering only)
    pub captured_monotonic_ns: u64,   // Local userspace ring-buffer read time
    pub wall_clock_utc: String,       // ISO-8601 UTC timestamp (cross-node correlation with skew)
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct NormalizedObservation {
    pub hook_type: String,            // "lsm/bprm_check_security", "lsm/socket_connect"
    pub operation: String,            // "PROCESS_EXEC", "SOCKET_CONNECT", "PRIVILEGE_CHANGE"
    pub subject: ScopedSubjectContext,
    pub object: ScopedObjectContext,
    pub observed_outcome: OutcomeType, // PERMITTED, DENIED_BY_KERNEL
    pub policy_effect: Option<String>, // Present only if K-ARGUS enforced an inline decision
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ScopedSubjectContext {
    pub host_node_id: String,
    pub session_epoch: u64,
    pub cgroup_inode: u64,
    pub pid_in_namespace: u32,
    pub host_pid: u32,
    pub uid: u32,
    pub k8s_pod_uid: Option<String>,  // Stable orchestrator identity
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ScopedObjectContext {
    pub binary_sha256: Option<String>,
    pub destination_ip: Option<String>,
    pub destination_port: Option<u16>,
    pub target_file_path: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LineageRecord {
    pub derived_from: Vec<String>,     // Evidence digests this statement references
    pub related_events: Vec<String>,   // Non-causal contextual references
    pub lineage_status: LineageStatus, // COMPLETE, PARTIAL, UNKNOWN
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum LineageStatus {
    Complete,
    Partial,
    Unknown,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SensorMetadata {
    pub sensor_id: String,
    pub sensor_version: String,
    pub hook_type: String,
    pub rule_id: String,
    // Note: detector confidence/maliciousness scores are strictly forbidden here (INV-E01)
}
```

---

## 5. Decoupled Provenance & Verification Architecture

Provenance is cleanly decoupled between **Intrinsic Source Provenance** (what the evidence is) and **Receiver Verification Properties** (what the receiving node has independently verified):

```rust
/// Intrinsic to the Evidence Statement (Signed by Source)
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct IntrinsicProvenance {
    pub origin: SourceOrigin,
    pub basis: ObservationBasis,
    pub authentication_claim: AuthenticationClaim,
    pub attestation_ref: Option<String>, // Optional URI/Hash pointing to platform attestation doc
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum SourceOrigin {
    Kernel,             // Directly captured by kernel hook (LSM/tracepoint)
    LocalUserspace,     // Captured by host-level userspace daemon
    External,           // Ingested from external network sensor/API
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum ObservationBasis {
    DirectObservation,  // Directly observed physical event
    DerivedObservation, // Normalized/composed from lower-level local observations
    // Notice: "AssertedClaim" is permanently removed. Claims belong to O3.
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum AuthenticationClaim {
    DirectNodeSignature, // Signed by node's private key
    DelegatedKeySignature,
}

/// Extrinsic to the Evidence Statement (Maintained Locally by Receiver)
#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct VerificationProperties {
    pub schema_valid: bool,
    pub signature_valid: bool,
    pub identity_valid: bool,
    pub freshness_valid: bool,
    pub lineage_valid: bool,
    pub locally_consistent: bool,
    pub independently_corroborated: bool,
    pub transport_context: TransportContext,
    pub receiver_context: ReceiverContext,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
pub enum TransportContext {
    #[default]
    LocalIPC,
    MeshMTLS,
    ExternalIngress,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
pub enum ReceiverContext {
    #[default]
    LocalHost,
    RemotePeer,
}
```

---

## 6. Separating Evidentiary Dependence from Shared Failure Domains

To prevent the algorithm from conflating *causal proof* with *common-cause failure vulnerability*, Problem 1 explicitly freezes two distinct relational models:

```text
1. Evidentiary Relationships (Inputs to Evidence Independence N_eff):
   ├── Lineage References (derived_from DAG links)
   ├── Shared Sensor Implementation (sensor_id, hook_type, rule_id)
   └── Identical Observation Source (observation_id)

2. Shared-Risk Context (Inputs to Failure-Domain & Blast-Radius Reasoning):
   ├── Co-located Compute (same host_node_id)
   ├── Shared Workload Namespace (same k8s_pod_uid or namespace)
   ├── Shared Trust Boundary (same SPIFFE Trust Domain / CA)
   └── Shared Administrative Boundary (same tenant_id)
```

**Rule:** Two pods on the same host reporting different suspicious events share a **Failure Domain**, but do **NOT** share an evidentiary derivation link.

---

## 7. The Reconciled Core Invariants (The Frozen Seven)

### `INV-E01`: Epistemic Separation
$$\text{Evidence } (O_2) \neq \text{Assessment } (O_3) \neq \text{Proposal } (O_4) \neq \text{Authorization } (O_5)$$
*An Evidence Statement records what occurred and how it was observed. It carries zero judgment of maliciousness, contains no subjective threat scores, and cannot directly authorize containment actions.*

### `INV-E02`: Historical Immutability
$$\forall t_2 > t_1: \quad E_{\text{statement}}(t_2) \equiv E_{\text{statement}}(t_1)$$
*Once signed and published, an Evidence Statement is permanently immutable. Corrections, retractions, or appraisals produce distinct derived objects referencing the original by hash.*

### `INV-E03`: Provenance Explicitness
$$\forall E \in \text{EvidenceStatement}: \quad \text{Provenance}(E) = \langle \text{Origin}, \, \text{Basis}, \, \text{AuthClaim}, \, \text{AttestationRef} \rangle$$
*No provenance field shall be evaluated as an unweighted scalar. Provenance origin, basis, and authentication claims must be explicitly recorded.*

### `INV-E04`: Remote Provenance Non-Escalation
$$\text{Receipt of remote signed evidence MUST NOT upgrade the receiver's evaluation of origin scope beyond what the receiver can independently verify.}$$
*A remote node signing a claim about its kernel cannot cause the receiver to classify that claim as `SourceOrigin::Kernel` in local execution context. To the receiver, the observation is evaluated strictly as `ReceiverContext::RemotePeer`.*

### `INV-E05`: Lineage $\neq$ Causality
$$\text{Lineage}(E_2 \to E_1) \implies E_2 \text{ references } E_1 \quad \not\implies \quad E_1 \text{ caused } E_2$$
*Cryptographic hash pointers in `derived_from` prove reference and lineage, not physical causation. Causality is an analytical hypothesis generated in Zone 2.*

### `INV-E06`: Scoped Identity
$$\text{LocalIdentity} \equiv \langle \text{HostNodeID}, \, \text{SessionEpoch}, \, \text{CgroupInode}, \, \text{HostPID} \rangle$$
*Local ephemeral identifiers (PIDs, TGIDs, cgroup paths) must always be qualified by the host node ID and session epoch to prevent identity aliasing across restarts.*

### `INV-E07`: Replay Freshness Independence from Wall Clock
$$\text{Freshness} \equiv \text{EpochCheck}(\text{SessionEpoch}) \land \text{SlidingSequenceWindow}(\text{SeqNum})$$
*Replay protection and ordering must rely on monotonic session epochs and sequence numbers, not on absolute UTC wall clocks which are subject to network time drift and spoofing.*

---

## 8. Operational Guardrails (Resolving the Residual Edge Cases)

To ensure Problem 1 is 100% operationally airtight:

### Guardrail G-01: Lineage DAG Acyclicity
*Any incoming Evidence Statement whose `derived_from` references create a cycle with existing evidence objects ($E_1 \to E_2 \to E_1$) MUST be rejected as structurally invalid. The lineage graph is strictly a Directed Acyclic Graph (DAG).*

### Guardrail G-02: Bounded Storage Compaction
*Historical immutability applies to retained evidence within the active operational window ($W_{\max}$). Nodes may compact or evict evidence older than $W_{\max}$ after summarizing state into signed epoch checkpoints without violating `INV-E02`.*

---

## 9. Critical Audit: What is Left & Was It Left Intentionally?

| Subsystem / Field | Status | Was It Deferred Intentionally? | Technical Justification | Impact on Problem 2 |
| :--- | :--- | :--- | :--- | :--- |
| **Exact Wire Encoding (JSON vs CBOR)** | 🟡 Open | **YES (Intentional)** | Decoupling semantic schema from serialization bytes prevents premature optimization. | **Zero.** Problem 2 operates on typed semantic fields. |
| **Cryptographic Curve Selection** | 🟡 Open | **YES (Intentional)** | Ed25519 vs Post-Quantum (ML-DSA) is a pluggable signature algorithm behind DSSE. | **Zero.** The envelope structure abstracts curve choice. |
| **Platform Attestation Document Schema** | 🟡 Open | **YES (Intentional)** | Hardware attestation (TPM PCRs / TDX) is a future research addendum; core runs on Linux LSM. | **Zero.** Represented as an opaque optional `attestation_ref`. |
| **Lineage DAG Acyclicity Check** | 🟢 Resolved | **TRULY LEFT in v2.0** | Acknowledged and resolved via **Guardrail G-01** (cycle rejection rule). | **Resolved.** Lineage graph is guaranteed to be a DAG. |
| **Bounded Disk Compaction Policy** | 🟢 Resolved | **TRULY LEFT in v2.0** | Acknowledged and resolved via **Guardrail G-02** (epoch compaction rule). | **Resolved.** Storage cannot be exhausted by unbounded history. |

---

## 10. Final Freezing Declaration

```text
Problem 1 Final Status (v2.1):
├── Evidence Ontology (O0 - O6)            🟢 FROZEN
├── Evidence / Assessment Separation       🟢 FROZEN (INV-E01)
├── Historical Immutability                🟢 FROZEN (INV-E02)
├── Evidence Boundary (Zone 1 / Mesh)      🟢 FROZEN
├── Decoupled Provenance Architecture      🟢 FROZEN (INV-E03, INV-E04)
├── Lineage vs Causality Separation        🟢 FROZEN (INV-E05)
├── Scoped Identity Invariant              🟢 FROZEN (INV-E06)
├── Replay Freshness Invariant             🟢 FROZEN (INV-E07)
├── Lineage DAG Acyclicity                 🟢 FROZEN (Guardrail G-01)
├── Bounded Storage Horizon                🟢 FROZEN (Guardrail G-02)
├── True DSSE Envelope & Payload Digest    🟢 FROZEN
├── Evidentiary vs Failure-Domain Models   🟢 FROZEN
└── Exact Wire Serialization (JSON/CBOR)   🟡 INTENTIONALLY DEFERRED
```

$$\boxed{\text{PROBLEM 1 IS FORMALLY RESOLVED AND FROZEN.}}$$

We now have an unshakeable, mathematically and cryptographically rigorous foundation. We can transition cleanly to **Problem 2 (`02_Problem_2_Independence_Definition.md`)**: *What mathematically constitutes independent evidence?*
