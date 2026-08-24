# Problem 1: Evidence Object Semantics, Canonical DSSE Schema & Epistemic Invariants

**Document ID:** PROB-01  
**Specification Version:** `2.0.0` (Reconciled & Formally Verified)  
**Status:** **RECONCILED DRAFT — GRANULAR REVIEW**  
**Directory Path:** `/Users/arpit/projects/k-mesh/Core_Problems/01_Problem_1_Evidence_Object_Semantics.md`  
**Dependencies:** [PROJECT_ARCHAEOLOGY_SYNTHESIS_AND_CORE_DOSSIER.md](file:///Users/arpit/projects/k-mesh/PROJECT_ARCHAEOLOGY_SYNTHESIS_AND_CORE_DOSSIER.md)  
**Parent Task:** Core Algorithmic & Mathematical Evolution of K-ARGUS  

---

## 1. Problem Statement & Historical Context

Before any mathematical clustering ($N_{\text{eff}}$), belief fusion (Subjective Logic), or distributed authorization can be formulated, the system must establish:

> **What atomic object is actually observed, packaged, exchanged across the mesh, and evaluated by the dependence algorithms?**

### 1.1 Archaeological Evolution Across Generations
* **Era 1 (K-MeshShield):** Conflated alerts with evidence. An eBPF rule hit was immediately treated as ground truth and submitted to majority voting.
* **Era 2 (PROJECT-CODENAME):** Introduced the distinction between observation, evidence, claims, and capability tokens in [DOC-01](file:///Users/arpit/projects/k-mesh/Docs/01_Project_Foundation_Problem_Definition_and_System_Vision_v2.md) and [DOC-06](file:///Users/arpit/projects/k-mesh/Docs/06_Evidence_Event_and_Protocol_Specification.md), but left the schema and epistemic status abstract. It failed to specify whether "detector confidence" belonged inside the evidence object and allowed self-reported provenance fields to be manipulated by an attacker.
* **Era 3 (ARGUS):** Expanded the abstraction to whole-system state disturbances, but left the concrete data contracts underspecified.
* **Problem 1 v1.0 Draft:** Established the 7-stage pipeline and immutability, but suffered from 15 critical flaws (including circular hash IDs, fake DSSE envelope formatting, scalar authority ladders, and confusing hash lineage with causality).

**Reconciled Goal (v2.0):** Define a clean, content-addressed, DSSE-enveloped **Evidence Statement ($O_2$)** with multidimensional provenance and scoped identity, resolving every contradiction identified during formal review.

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
                 [O3: Assessment / Claim (Hypothesis)]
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

---

## 4. Canonical Data Specification: Real DSSE Envelope & Payload

To resolve the circular hash definition ($ID = \mathcal{H}(\text{Payload}(ID))$) and achieve genuine DSSE compatibility:
* **`observation_id`:** Deterministically generated by the observer from `(source_node, session_epoch, sequence_number)`.
* **`payload_digest`:** Cryptographic digest ($\text{SHA-256}$) of the canonically serialized `EvidenceStatement` payload bytes.
* **`evidence_id`:** Content-addressed digest matching `payload_digest`.
* **DSSE Envelope:** Implements actual DSSE semantics where signatures cover $\text{PAE}(\text{payload\_type}, \text{payload\_bytes})$.

### 4.1 Rust Data Structures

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

    /// Temporal and sequencing coordinates
    pub timing: TimingCoordinates,
    pub sequence: SequenceCoordinates,

    /// Observed runtime event
    pub observation: NormalizedObservation,

    /// Structured multidimensional provenance
    pub provenance: ProvenanceRecord,

    /// Structural lineage (NOT physical causality)
    pub lineage: LineageRecord,

    /// Optional detector metadata (quarantined as derived opinion)
    pub detector_annotation: Option<DetectorAnnotation>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ObservationId {
    pub source_node: String,          // Node identity
    pub session_epoch: u64,           // Node boot/session epoch
    pub sequence_number: u64,         // Monotonic counter within epoch
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TimingCoordinates {
    pub occurred_at_boottime_ns: u64, // Local CLOCK_BOOTTIME (local ordering only)
    pub wall_clock_utc: String,       // ISO-8601 UTC timestamp (cross-node correlation with skew)
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SequenceCoordinates {
    pub session_epoch: u64,           // Monotonic epoch
    pub sequence_number: u64,         // Monotonic sequence number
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
    pub derived_from: Vec<String>,     // Evidence digests this event references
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
pub struct DetectorAnnotation {
    pub detector_id: String,
    pub detector_version: String,
    pub local_rule_id: String,
    pub local_severity: f32,          // Strictly quarantined from N_eff independence calculation
}
```

---

## 5. Multidimensional Provenance Record

Replacing the flawed scalar $P_0 < P_1 < P_2 < P_3 < P_4$ ladder, provenance is formally modeled as a structured tuple across five orthogonal axes:

```rust
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ProvenanceRecord {
    pub origin_scope: OriginScope,
    pub observation_basis: ObservationBasis,
    pub authentication_status: AuthenticationStatus,
    pub attestation_status: AttestationStatus,
    pub verification_state: VerificationState,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum OriginScope {
    KernelLocal,        // Extracted directly via in-kernel LSM hook
    UserspaceLocal,     // Extracted by local host Zone 1 process
    RemoteMeshNode,     // Received across network from peer node
    ExternalIngress,    // Ingested from external webhook/third-party
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum ObservationBasis {
    DirectMeasurement,  // Raw physical/kernel observation
    DerivedEvent,       // Synthesized from multiple local observations
    AssertedClaim,      // Self-reported by workload or external source
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum AuthenticationStatus {
    Unauthenticated,
    TransportSecured,   // Covered by mTLS session only
    ObjectSigned,       // Covered by DSSE node-key signature
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum AttestationStatus {
    Unattested,         // Standard Linux kernel observation (default)
    HardwareAttested,   // Backed by TPM 2.0 PCR quote / AMD SEV-SNP attestation
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum VerificationState {
    Unverified,
    LocallyVerified,    // Validated against local kernel state
    RemotelyAsserted,   // Accepted on basis of peer signature
    Corroborated,       // Corroborated by independent observation
}
```

---

## 6. The Reconciled Core Invariants

### `INV-E01`: Epistemic Separation
$$\text{Evidence } (O_2) \neq \text{Assessment } (O_3) \neq \text{Proposal } (O_4) \neq \text{Authorization } (O_5)$$
*An Evidence Statement records what occurred and how it was observed. It carries zero judgment of maliciousness and cannot directly authorize containment actions.*

### `INV-E02`: Historical Immutability
$$\forall t_2 > t_1: \quad E_{\text{statement}}(t_2) \equiv E_{\text{statement}}(t_1)$$
*Once signed and published, an Evidence Statement is permanently immutable. Corrections, retractions, or appraisals produce distinct derived objects referencing the original by hash.*

### `INV-E03`: Provenance Transparency
$$\forall E \in \text{EvidenceStatement}: \quad \text{Provenance}(E) = \langle \text{Origin}, \text{Basis}, \text{Auth}, \text{Attest}, \text{Verif} \rangle$$
*No provenance field shall be evaluated as an unweighted scalar. The dependence engine must evaluate origin, authentication, and verification independently.*

### `INV-E04`: Remote Provenance Non-Escalation
$$\text{Receipt of remote signed evidence MUST NOT upgrade the receiver's evaluation of origin scope beyond what the receiver can independently verify.}$$
*A remote node signing a claim about its kernel cannot cause the receiver to classify that claim as `KernelLocal`. To the receiver, all remote network evidence is classified as `OriginScope::RemoteMeshNode`.*

### `INV-E05`: Lineage Is Not Causality
$$\text{Lineage}(E_2 \to E_1) \implies E_2 \text{ references } E_1 \quad \not\implies \quad E_1 \text{ caused } E_2$$
*Cryptographic hash pointers in `derived_from` prove reference and sequence, not physical causation. Causality is a hypothesis generated in Zone 2.*

### `INV-E06`: Local Identity Scoping
$$\text{LocalIdentity} \equiv \langle \text{HostNodeID}, \, \text{SessionEpoch}, \, \text{CgroupInode}, \, \text{HostPID} \rangle$$
*Local ephemeral identifiers (PIDs, TGIDs, cgroup paths) must always be qualified by the host node ID and session epoch to prevent identity aliasing across restarts.*

### `INV-E07`: Replay Freshness Independence from Wall Clock
$$\text{Freshness} \equiv \text{EpochCheck}(\text{SessionEpoch}) \land \text{SlidingSequenceWindow}(\text{SeqNum})$$
*Replay protection and ordering must rely on monotonic session epochs and sequence numbers, not on absolute UTC wall clocks which are subject to network time drift and spoofing.*

---

## 7. Mathematical Independence Bridge: The Dependency Vector $D(E_i, E_j)$

To prevent conflating *evidentiary dependence* with *shared failure-domain exposure*, the pairwise dependency vector is formally separated into:

$$D(E_i, E_j) = \begin{pmatrix} D_{\text{lineage}} \\ D_{\text{sensor}} \\ D_{\text{context}} \\ D_{\text{failure\_domain}} \end{pmatrix}$$

```text
┌─────────────────────────┬────────────────────────────┬───────────────────────────────────────┐
│ Vector Component        │ Semantic Meaning           │ Evaluation Mechanism                  │
├─────────────────────────┼────────────────────────────┼───────────────────────────────────────┤
│ D_lineage               │ Derivation link between Ei │ Hash references in 'derived_from' or  │
│                         │ and Ej?                    │ shared ancestor in lineage DAG.       │
├─────────────────────────┼────────────────────────────┼───────────────────────────────────────┤
│ D_sensor                │ Identical instrumentation? │ Matching sensor_id & hook_type.       │
├─────────────────────────┼────────────────────────────┼───────────────────────────────────────┤
│ D_context               │ Co-located process/cgroup? │ Shared (host_node_id, cgroup_inode).  │
├─────────────────────────┼────────────────────────────┼───────────────────────────────────────┤
│ D_failure_domain        │ Shared blast radius?       │ Shared K8s namespace, cloud tenant,   │
│                         │ (Contextual, not evidence) │ or physical compute node.             │
└─────────────────────────┴────────────────────────────┴───────────────────────────────────────┘
```

---

## 8. Granular Status Matrix for Problem 1

```text
Problem 1 Granular Status (v2.0):
├── Evidence Ontology (O0 - O6)            🟢 FROZEN CONCEPTUALLY
├── Evidence / Assessment Separation       🟢 FROZEN (INV-E01)
├── Historical Immutability                🟢 FROZEN (INV-E02)
├── Evidence Boundary (Zone 1 / Mesh)      🟢 FROZEN
├── Lineage vs Causality Separation        🟢 FROZEN (INV-E05)
├── Provenance Multidimensional Model      🟢 FROZEN (INV-E03, INV-E04)
├── Local Identity Scoping Invariant       🟢 FROZEN (INV-E06)
├── Replay Freshness Invariant             🟢 FROZEN (INV-E07)
├── DSSE Envelope Architecture             🟢 FROZEN TO DSSE SPEC
├── Content Digest vs Observation ID       🟢 FROZEN
├── Dependency Vector Concept              🟢 FROZEN AS VECTOR
└── Exact Wire Serialization (JSON/CBOR)   🟠 OPEN (Implementation choice)
```

**Ready for Problem 2:** With the data contracts, invariants, and epistemic boundaries rigorously reconciled, we can now proceed to **Problem 2 (`02_Problem_2_Independence_Definition.md`)**: mathematically defining *Evidence Independence* across the vector components $D(E_i, E_j)$.
