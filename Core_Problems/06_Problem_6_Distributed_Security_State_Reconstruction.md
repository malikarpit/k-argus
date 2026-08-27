# Problem 6: Secure Distributed Security-State Reconstruction and Convergence

**Document ID:** PROB-06  
**Specification Version:** `0.1.0` (Active Research Frontier — State 1: State Ontology Complete)  
**Status:** **ACTIVE RESEARCH FRONTIER**  
**Directory Path:** `/Users/arpit/projects/k-mesh/Core_Problems/06_Problem_6_Distributed_Security_State_Reconstruction.md`  
**Dependencies:** 
- [01_Problem_1_Evidence_Object_Semantics.md](file:///Users/arpit/projects/k-mesh/Core_Problems/01_Problem_1_Evidence_Object_Semantics.md) (DSSE envelopes, $O_2$ evidence objects)
- [02_Problem_2_Independence_Definition.md](file:///Users/arpit/projects/k-mesh/Core_Problems/02_Problem_2_Independence_Definition.md) (Independence assurance $\mathcal{I}$, continuous support $N_{\text{eff}}$)
- [03_Problem_3_Dependency_Metric_Projection.md](file:///Users/arpit/projects/k-mesh/Core_Problems/03_Problem_3_Dependency_Metric_Projection.md) (Tripartite projection $\Phi(D)$, failure diversity $N_{\text{div}}^{\text{fail}}$)
- [04_Problem_4_Counterfactual_Action_Evaluation.md](file:///Users/arpit/projects/k-mesh/Core_Problems/04_Problem_4_Counterfactual_Action_Evaluation.md) (Dynamic state $S_t$, counterfactual evaluation, runtime safety shielding, $O_4$ action proposals)
- [05_Problem_5_Capability_Bounded_Authorization.md](file:///Users/arpit/projects/k-mesh/Core_Problems/05_Problem_5_Capability_Bounded_Authorization.md) (Capability tokens $O_5$, execution admission $\Phi_{\text{admit}}$, kernel race immunity, recovery $O_6$)

---

## 1. Problem Formulation & Research Scope

### 1.1 The Missing Foundational Layer: Reconstructing $S_t$

Across Problems 1 through 5, K-ARGUS established a rigorous, end-to-end security architecture:
1.  **Problem 1:** Defined how raw telemetry ($O_0$) transforms into tamper-evident, DSSE-wrapped Evidence Objects ($O_2$).
2.  **Problem 2:** Defined continuous independent support ($N_{\text{eff}}$) to prevent Sybil corroboration and correlated sensor bias.
3.  **Problem 3:** Projected high-dimensional dependency graphs into certified metric space tuples $\Phi(D) = \langle R^{\text{info}}, C^{\text{fail}}, U \rangle$.
4.  **Problem 4:** Formulated counterfactual evaluation of containment interventions based on a dynamic state representation $S_t = \langle G_t, X_t, C_t, \Theta_t, \Pi_t \rangle$.
5.  **Problem 5:** Defined capability-bounded authorization ($O_5$), target-side execution admission ($\Phi_{\text{admit}}$), kernel race-free actuation, and immutable enforcement ledgers ($O_6$).

However, an essential, load-bearing layer of the architecture remains unformalized:
$$\boxed{ Evidence_{1..n} \xrightarrow[\mathcal{R}]{} \text{Current Security State } S_t }$$

In Problem 4, the counterfactual engine assumes that a coherent, valid system state $S_t$ is available at decision time. In reality, in a distributed cloud-native infrastructure, **"current state" is not an observable primitive**.

At any given wall-clock second, a distributed security node receives:
*   Observations generated at disparate physical times across unsynchronized clocks.
*   Telemetry packets delivered out-of-order over lossy or congested network fabrics.
*   Duplicate observations spawned by transport re-transmissions and gossip protocols.
*   Delayed observations arriving after downstream decisions have already committed.
*   Missing observations caused by selective network drops, packet filtering, or host silence.
*   Contradictory observations emitted by peers with divergent local perspectives or asymmetric visibility.
*   Revoked or invalidated observations whose signing credentials or evidence sources were subsequently compromised.
*   Stale state fragments generated during network partitions.
*   Updates referencing ephemeral workloads that have already been destroyed and reincarnated.
*   Adversarially crafted observations injected by authenticated but Byzantine peers.

If the state reconstruction operator $\mathcal{R}$ relies on naive distributed heuristics—such as **Last-Write-Wins (LWW)**, **simple timestamp ordering**, or **majority voting**—it introduces the exact failure modes that Problems 1 through 5 were mathematically engineered to eliminate.

Therefore, Problem 6 is formally titled:
$$\boxed{ \textbf{Secure Reconstruction and Consistency of Distributed Runtime Security State} }$$
$$\textbf{under Partial, Delayed, Conflicting, and Adversarial Observations}$$

---

### 1.2 The Failure Modes of Naive Distributed State Models

A security-critical state engine cannot simply adopt standard database replication protocols:

```
┌────────────────────────────────────────────────────────────────────────────────────────┐
│                      WHY STANDARD DISTRIBUTED PARADIGMS FAIL IN K-ARGUS                │
├──────────────────────────┬────────────────────────────┬────────────────────────────────┤
│ Distributed Paradigm     │ Inherent Mechanism         │ Fatal Flaw in Security State   │
├──────────────────────────┼────────────────────────────┼────────────────────────────────┤
│ Total Event Ordering     │ Lamport clocks / Sequencer │ Manufactures false causal ties │
│ (Lamport 1978)           │ imposes global total order │ between independent incidents. │
├──────────────────────────┼────────────────────────────┼────────────────────────────────┤
│ Last-Write-Wins (LWW)    │ Wall-clock timestamp       │ Attacker with forward clock    │
│                          │ overwrites prior state     │ permanently silences alarms.   │
├──────────────────────────┼────────────────────────────┼────────────────────────────────┤
│ Classical CRDTs          │ Commutative join           │ Merges state without truth:    │
│ (Shapiro et al. 2011)    │ semilattices (a ⊔ b)       │ Byzantine node pollutes state. │
├──────────────────────────┼────────────────────────────┼────────────────────────────────┤
│ State-Machine Replication│ PBFT / Raft consensus on   │ Massive latency/bandwidth cost;│
│ (Castro & Liskov 1999)   │ every telemetry update     │ turns security into "voting".  │
├──────────────────────────┼────────────────────────────┼────────────────────────────────┤
│ Pure Event Sourcing      │ Append-only event stream   │ Unbounded memory growth;       │
│                          │ with full historical replay│ amnesia vs state explosion.    │
└──────────────────────────┴────────────────────────────┴────────────────────────────────┘
```

#### 1.2.1 Total Ordering is Stronger Than the Evidence Warrants
Lamport (1978) established that distributed systems naturally induce a **partial causal order**, not a total order. Forcing all security observations into an arbitrary total sequence ($e_1 < e_2 < e_3$) by breaking ties with node IDs invents causal dependencies that never existed physically (e.g., falsely asserting that a credential read on Host A caused an outbound socket connection on Host B). K-ARGUS must preserve genuine causal concurrency.

#### 1.2.2 Event Time $\neq$ Receive Time $\neq$ Processing Time
In modern stream processing (Akidau et al. 2015, Apache Flink, arXiv:2608.12348):
*   **Event Time ($t_e$):** When the telemetry occurred on the source host.
*   **Receive Time ($t_r$):** When the evidence packet reached the ingestion broker.
*   **Processing Time ($t_p$):** When the state reconstruction operator evaluated the state graph.

Watermarks assert that no events with $t_e \le W(t)$ will arrive in the future. In adversarial systems, however, late-arriving evidence cannot simply be discarded (which risks ignoring a slow APT attack), nor can it trigger retroactive state rewrites that invalidate executed physical containment. K-ARGUS requires an explicit **Bi-Temporal State Representation**.

#### 1.2.3 CRDTs Solve Convergence, Not Truth
Conflict-free Replicated Data Types (CRDTs) guarantee that replicas eventually reach identical states through commutative merges ($a \sqcup b$). However:
$$\boxed{ \text{Convergence} \neq \text{Correctness} \quad \text{and} \quad \text{CRDT Mergeability} \neq \text{Security Truth} }$$
If a compromised node signs an assertion $Asset_X = \mathbf{HEALTHY}$ while an authentic node asserts $Asset_X = \mathbf{COMPROMISED}$, a classical CRDT merge converges on a deterministic state, but provides zero guarantee that the merged state corresponds to physical reality. Byzantine CRDT research (Blocklace, 2024) limits equivocation, but cannot establish epistemic truth.

#### 1.2.4 Consensus Cannot "Vote on Truth"
Consensus algorithms (PBFT, Raft) enforce strong consistency by ordering operations through majority quorums. Applying consensus to thousands of high-frequency telemetry events per second creates catastrophic performance degradation. Furthermore, K-ARGUS architectural principles explicitly reject "voting on truth": three compromised nodes in a quorum agreeing that an exploit is benign does not make it benign.

---

### 1.3 Core Hypothesis ($H_6$)

$$\boxed{ \textbf{Hypothesis H6:} }$$
> *A typed, provenance-preserving, causally structured state reconstruction engine that decouples state consistency classes across an 8-tuple security state, enforces bi-temporal indexing ($\langle t_e, t_p \rangle$), binds ephemeral workload lifecycles to immutable generation watermarks, and maintains explicit conflict mass will eliminate false causal corroboration ($T_{28}$), late-event state amnesia ($T_{29}$), and Byzantine state pollution ($T_{30}$), while bounding state reconstruction convergence latency to $\le 100\text{ ms}$ under 30% network partitions and Byzantine sensor faults.*

---

### 1.4 Granular Threat Model ($T_{28}$ to $T_{42}$)

Problem 6 explicitly models and defends against fifteen concrete distributed state reconstruction threats:

| Threat ID | Threat Name | Adversarial Mechanism & Failure Mode |
| :--- | :--- | :--- |
| **$T_{28}$** | **Gossip Corroboration Inflation** | Attacker floods identical evidence via $M$ gossip peers; naive engine counts $M$ as independent corroboration. |
| **$T_{29}$** | **Forward Clock Timestamp Hijack** | Compromised sensor emits evidence with future timestamp $t + \Delta t$, permanently winning Last-Write-Wins merges. |
| **$T_{30}$** | **Byzantine State Pollution** | Authenticated but malicious node asserts false health/compromise telemetry into commutative CRDT sets. |
| **$T_{31}$** | **Equivocation Forking** | Byzantine peer sends update $S_1$ to Node A and contradictory update $S_2$ to Node B with identical sequence numbers. |
| **$T_{32}$** | **Reincarnation Target Collision** | Telemetry from a destroyed pod instance is applied to an innocent pod re-created with the same pod name. |
| **$T_{33}$** | **Late-Arriving Exploit Amnesia** | Evidence of an initial exploit arrives after a watermark window; naive engine drops it, hiding multi-stage attacks. |
| **$T_{34}$** | **Retroactive Decision Corruption** | Late-arriving evidence silently rewrites historical state $S_{t}$, invalidating audited containment actions. |
| **$T_{35}$** | **Partition State Drift** | Isolated partition operates on decaying topology; reconnecting causes state clobbering or deadlock. |
| **$T_{36}$** | **Selective Omission Censorship** | Adversary strategically drops telemetry packets from target host to simulate an idle, healthy system. |
| **$T_{37}$** | **False Conflict Synthesis** | Attacker injects synthetic low-confidence noise to drive conflict mass to 1.0, paralyzing automated response. |
| **$T_{38}$** | **Transitive Provenance Poisoning** | Malicious assertion is consumed by an honest analytical component, tainting downstream derived state variables. |
| **$T_{39}$** | **Causal Cycle Injection** | Adversary manipulates causal dependency headers to introduce cycles into the state DAG, causing traversal loops. |
| **$T_{40}$** | **State Graph Explosion (OOM)** | Telemetry flood rapidly bloats state graph memory; absence of compaction triggers target host OOM panic. |
| **$T_{41}$** | **Tombstone Resurfacing** | Old state updates lacking generation counters re-introduce previously deleted/quarantined resources. |
| **$T_{42}$** | **Asymmetric Horizon Visibility** | Peers observe different topological horizons, resulting in contradictory counterfactual risk simulations. |

---

### 1.5 The Canonical Evaluation Scenario

```
           Node 1 (Sensor A)                  Node 2 (Sensor B)
                   │                                  │
         t0: Suspicious Process             t1: Network Connection
                   │                                  │
                   ▼                                  ▼
┌────────────────────────────────────────────────────────────────────────┐
│                   DISTRIBUTED RUNTIME STATE ENGINE                     │
│                                                                        │
│   t2: Node 3 partitions (loses connectivity)                          │
│   t3: Node 1 emits Evidence E1 (Target: Pod B, UID: u1, Gen: 1)        │
│   t4: Node 2 emits Contradictory Evidence E2 (Asserts Pod B Healthy)   │
│   t5: Pod B crashes; Scheduler re-creates Pod B (UID: u2, Gen: 2)      │
│   t6: Delayed Evidence E3 arrives from partitioned Node 3 (references u1)│
│   t7: Node 3 reconnects with buffered historical telemetry            │
└──────────────────────────────────┬─────────────────────────────────────┘
                                   │
                                   ▼
               Consolidated, Provenance-Preserving State S_t
```

Under this scenario, Problem 6 must provably answer:
1.  **Identity:** Does evidence $E_3$ attach to Pod B instance 1 ($u_1$) or Pod B instance 2 ($u_2$)?
2.  **Causality:** Is $E_1$ causally related to $E_2$, or are they concurrent?
3.  **Conflict:** Does $E_2$ supersede $E_1$, conflict with $E_1$, or invalidate $E_1$?
4.  **Epistemics:** Does the arrival of $E_3$ increase confidence, or does it increment conflict mass?
5.  **Downstream Shield:** What precise state slice is exposed to Problem 4's counterfactual evaluator without causing self-inflicted outages?

---

### 1.6 What Problem 6 Is and Is Not

To prevent architectural scope creep:
*   **Problem 6 IS NOT:** Designing a new general-purpose database or distributed filesystem.
*   **Problem 6 IS NOT:** Re-implementing Raft or PBFT for universal telemetry consensus.
*   **Problem 6 IS NOT:** Replacing Problem 2's mathematical independence assurance ($N_{\text{eff}}$).
*   **Problem 6 IS NOT:** Evaluating counterfactual interventions (that is strictly Problem 4).
*   **Problem 6 IS NOT:** Issuing or verifying execution capability tokens (that is strictly Problem 5).
*   **Problem 6 IS:** Reconstructing and maintaining a safe, bounded, provenance-preserving, time-aware, and adversary-resilient distributed state representation for downstream causal reasoning and autonomous containment.

---

## 2. State 1: P6.1 — State Ontology & The Typed Security State Model

### 2.1 The Decomposition of Security State: The 8-Tuple Architecture

A distributed security system cannot treat state as a monolithic key-value store or generic graph. Different security dimensions possess radically different update rates, consistency requirements, and failure modes. 

K-ARGUS formally defines the distributed security state at time $t$ as an **8-Tuple State Architecture**:

$$\boxed{ S_t = \langle S_{\text{asset}}, S_{\text{trust}}, S_{\text{dep}}, S_{\text{evid}}, S_{\text{threat}}, S_{\text{action}}, S_{\text{policy}}, S_{\text{fresh}} \rangle }$$

```
┌────────────────────────────────────────────────────────────────────────────────────────┐
│                        K-ARGUS 8-TUPLE SECURITY STATE ARCHITECTURE                     │
├───────────────────┬────────────────────────────────────────┬───────────────────────────┤
│ State Dimension   │ Semantic Contents & Data Model         │ Required Consistency Model│
├───────────────────┼────────────────────────────────────────┼───────────────────────────┤
│ S_asset           │ Workload UIDs, cgroups, PIDs, IP sets, │ Strong Invariant /        │
│                   │ active incarnations & generations      │ Generation Watermark      │
├───────────────────┼────────────────────────────────────────┼───────────────────────────┤
│ S_trust           │ SPIFFE trust bundles, public key sets, │ Bounded Stale /           │
│                   │ root manifests, TPM hardware attestation│ Monotonic Epoch Watermark │
├───────────────────┼────────────────────────────────────────┼───────────────────────────┤
│ S_dep             │ Tripartite dependency graph Φ(D),      │ Causal Consistency with   │
│                   │ failure domains, topology connections  │ Horizon Bounding          │
├───────────────────┼────────────────────────────────────────┼───────────────────────────┤
│ S_evid            │ Normalized DSSE Evidence Objects (O2), │ Append-Only Causal DAG /  │
│                   │ observation provenance, sensor paths   │ Cryptographic Blocklace   │
├───────────────────┼────────────────────────────────────────┼───────────────────────────┤
│ S_threat          │ Active threat assessments (O3), belief │ Evidential Subjective     │
│                   │ mass distributions, anomaly vectors    │ Logic Fusion (Problems 2&3)│
├───────────────────┼────────────────────────────────────────┼───────────────────────────┤
│ S_action          │ In-flight execution requests, locks,   │ Strict Local Linearizable │
│                   │ reservations, executed receipts (O6)   │ Mutex (Problem 5 State 6) │
├───────────────────┼────────────────────────────────────────┼───────────────────────────┤
│ S_policy          │ Active Cedar/OPA rulesets, risk bounds │ Monotonic Policy Epoch    │
│                   │ ε_k, consequence thresholds            │ Master Manifest           │
├───────────────────┼────────────────────────────────────────┼───────────────────────────┤
│ S_fresh           │ Vector clocks, local NTP dispersion,   │ Continuous Monotonic      │
│                   │ watermark timestamps, peer heartbeat   │ Dispersion Vector         │
└───────────────────┴────────────────────────────────────────┴───────────────────────────┘
```

---

### 2.2 Epistemic Taxonomy: Facts, Assertions, Derived State, and Invalidation

In security operations, data items must never be flattened into bare values. K-ARGUS establishes an explicit epistemic taxonomy:

```
Telemetry Stream (O0) ──► Raw Observation ──► Evidence Fact (O2)
                                                    │
                                                    ├──► Direct Assertion
                                                    ├──► Derived Security State
                                                    ├──► Epistemic Absence
                                                    └──► Revocation / Invalidation
```

1.  **Observation Fact:** An uninterpreted, cryptographically signed measurement of physical reality emitted by a sensor at time $t_e$ (e.g., *"Process 4217 invoked `execve` on binary `/bin/sh`"*). Facts are immutable.
2.  **Direct Assertion:** A claim made by an analytical component assigning a security attribute to an entity (e.g., *"Workload $W$ is compromised"*). Assertions carry explicit provenance and credibility ratings.
3.  **Derived State:** A higher-order state variable computed from multiple assertions via formal fusion rules (e.g., Problem 3's dependency metrics or Problem 4's expected availability loss). Derived state inherits the union of all predecessor provenance.
4.  **Epistemic Absence:** The explicit representation that an observation has **not** been received within a bounded window. Absence is a first-class state, never to be confused with a confirmation of health.
5.  **Invalidation / Revocation:** An explicit tombstone declaring that an assertion, credential, or evidence source is compromised or factually false.

---

### 2.3 The Four Foundational Epistemic Axioms

To prevent unjustified confidence and authority escalation, Problem 6 formalizes four foundational epistemic axioms:

#### Axiom 1: State Convergence Does Not Imply Epistemic Corroboration
$$\boxed{ \text{Support}(v) = N_{\text{eff}}(\text{OriginalSources}) \perp M_{\text{replicas}} }$$
A fact or assertion does **not** become more credible merely because gossip protocols have replicated it across $M$ peer nodes. Replicas store identical evidence; they do not corroborate it. The mathematical evidence weight remains strictly bounded by Problem 2's continuous independent support $N_{\text{eff}}$.

#### Axiom 2: Epistemic Absence Non-Equivalence to Benign State
$$\boxed{ \text{Unknown} \neq \text{False} \quad \iff \quad \text{NoObservation}(X) \neq \text{Benign}(X) }$$
The lack of an alert from a host sensor may indicate that the host is healthy, or it may indicate that the host has suffered network isolation, kernel freeze, or sensor termination by rootkit. The state engine represents missing data as **Uncertainty Mass** $u > 0$, never as verified health.

#### Axiom 3: Temporal Staleness Non-Equivalence to Retraction
$$\boxed{ \text{Stale} \neq \text{Current} \quad \text{and} \quad \text{Stale} \neq \text{False} }$$
When an observation exceeds its validity horizon, it decays into $\mathbf{STALE}$. A stale observation cannot be consumed as current truth by Problem 4, but it must not be silently deleted from the ledger, as its historical presence is vital for detecting slow-burning APT campaigns.

#### Axiom 4: Unresolved Conflict Non-Equivalence to Resolution
$$\boxed{ \text{Conflicting} \neq \text{Resolved} }$$
If Sensor A reports $W = \mathbf{HEALTHY}$ and Sensor B reports $W = \mathbf{COMPROMISED}$, the state engine must not execute an arithmetic average or silent majority vote. The state variable must transition to $\mathbf{CONFLICT}$, retaining both mutually exclusive claims along with an explicit **Conflict Mass Metric** ($m_{\text{conflict}} \in [0, 1]$).

---

### 2.4 The Formal Typed State Variable Schema

Every security state variable maintained in $S_t$ must conform to the formal `StateVariable` schema:

$$\text{StateVariable} = \langle \text{VarID}, \text{EntityRef}, \text{Value}, \text{BiTemporalIndex}, \text{ProvenanceSet}, \text{FreshnessBound}, \text{ConflictDescriptor}, \text{EpistemicStatus} \rangle$$

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "title": "KArgusStateVariable",
  "description": "Formally typed state variable maintained within the distributed security state St",
  "type": "object",
  "required": [
    "variable_id",
    "dimension",
    "entity_uid",
    "entity_generation",
    "value",
    "bi_temporal_index",
    "provenance_set",
    "freshness_status",
    "conflict_descriptor",
    "epistemic_status"
  ],
  "properties": {
    "variable_id": {
      "type": "string",
      "format": "uuid",
      "description": "Unique identifier for this specific state variable instance"
    },
    "dimension": {
      "type": "string",
      "enum": ["ASSET", "TRUST", "DEPENDENCY", "EVIDENCE", "THREAT", "ACTION", "POLICY", "FRESHNESS"]
    },
    "entity_uid": {
      "type": "string",
      "description": "Immutable UUID of target entity (e.g. Pod UID, cgroup UUID)"
    },
    "entity_generation": {
      "type": "integer",
      "minimum": 0,
      "description": "Optimistic concurrency incarnation watermark of the entity"
    },
    "value": {
      "description": "Arbitrary typed payload corresponding to the state dimension"
    },
    "bi_temporal_index": {
      "type": "object",
      "required": ["event_time_ns", "receive_time_ns", "processing_time_ns"],
      "properties": {
        "event_time_ns": { "type": "integer", "description": "Timestamp te at source" },
        "receive_time_ns": { "type": "integer", "description": "Timestamp tr at ingestion" },
        "processing_time_ns": { "type": "integer", "description": "Timestamp tp at state evaluation" }
      }
    },
    "provenance_set": {
      "type": "array",
      "items": { "type": "string", "pattern": "^sha256:[a-f0-9]{64}$" },
      "description": "Array of SHA256 digests of predecessor Evidence Objects (O2)"
    },
    "freshness_status": {
      "type": "string",
      "enum": ["REALTIME", "DECAYING", "STALE", "EXPIRED"]
    },
    "conflict_descriptor": {
      "type": "object",
      "required": ["has_conflict", "conflict_mass", "competing_values"],
      "properties": {
        "has_conflict": { "type": "boolean" },
        "conflict_mass": { "type": "number", "minimum": 0.0, "maximum": 1.0 },
        "competing_values": { "type": "array", "items": { "type": "object" } }
      }
    },
    "epistemic_status": {
      "type": "string",
      "enum": ["FACT", "ASSERTION", "DERIVED", "ABSENCE", "TOMBSTONE"]
    }
  },
  "additionalProperties": false
}
```

---

### 2.5 State 1 Invariants (`P6.1-01` to `P6.1-14`)

*   **`P6.1-01` (8-Tuple State Completeness):** The distributed security state must be explicitly partitioned into the eight formal dimensions: $S_{\text{asset}}, S_{\text{trust}}, S_{\text{dep}}, S_{\text{evid}}, S_{\text{threat}}, S_{\text{action}}, S_{\text{policy}}, S_{\text{fresh}}$.
*   **`P6.1-02` (Bi-Temporal State Indexing):** Every state variable must record both event time ($t_e$) and processing time ($t_p$). Discarding event time or substituting receive time is strictly forbidden.
*   **`P6.1-03` (Epistemic Non-Inflation under Gossip):** The support metric of a state variable must depend strictly on the continuous independent evidence support $N_{\text{eff}}$ of the original sources, invariant to peer gossip count ($M$).
*   **`P6.1-04` (Absence Non-Equivalence to Benign):** Unobserved entities must evaluate to non-zero uncertainty mass ($u > 0$); lack of observations must never be recorded as verified operational health.
*   **`P6.1-05` (Staleness Preservation):** Expiration of telemetry freshness transitions the state variable to $\mathbf{STALE}$, preventing consumption by Problem 4 without erasing the audit record.
*   **`P6.1-06` (Explicit Conflict Preservation):** Unreconciled contradictory assertions must be preserved as $\mathbf{CONFLICT}$ with explicit conflict mass; silent overwrite or arithmetic averaging is banned.
*   **`P6.1-07` (Immutable Target Incarnation Binding):** Every state variable must bind to an immutable `entity_uid` and monotonic `entity_generation`. Telemetry from generation $g$ cannot attach to generation $g' > g$.
*   **`P6.1-08` (Transitive Provenance Traceability):** Derived state variables must maintain cryptographic references to all predecessor Evidence Objects ($O_2$) from which they were calculated.
*   **`P6.1-09` (Decoupled Consistency Planes):** Different state dimensions must enforce distinct consistency models suited to their operational safety requirements; monolithic global consensus is prohibited.
*   **`P6.1-10` (Tombstone Immortality against Resurfacing):** An entity marked with a deletion tombstone cannot be resurrected by late-arriving telemetry bearing an older or equal generation counter.
*   **`P6.1-11` (Non-Destructive Historical Corrections):** Late-arriving evidence modifies the processing-time state snapshot ($t_p$) without retroactively altering audited historical snapshots ($t_p'$).
*   **`P6.1-12` (Strict Type Validation on State Ingestion):** Ingested telemetry must pass formal JSON schema validation and cryptographic signature verification before mutating any dimension of $S_t$.
*   **`P6.1-13` (Conflict Mass Bounding):** If a target entity's conflict mass exceeds threshold $\tau_{\text{conflict}} = 0.5$, automated high-impact containment ($E4$–$E5$) must be blocked by the runtime shield.
*   **`P6.1-14` (Monotonic Epoch Progression):** Policy ($S_{\text{policy}}$) and authority ($S_{\text{trust}}$) states must strictly enforce monotonic epoch progression; updates bearing older epochs must be rejected.

---

## 3. Next Research States in Problem 6

With State 1 (State Ontology & Typed Security State) formalized, Problem 6 advances through its sequential research roadmap:

*   **State 2 (P6.2): Temporal Semantics, Watermarks, and Late-Arriving Telemetry** (Formalizing event time vs processing time, out-of-order latency bounds, and late-data handling).
*   **State 3 (P6.3): Ephemeral Workload Identity, Generation Continuity, and Incarnation Bumping** (Binding state to Pod UIDs, cgroup UUIDs, and handling rapid restart churn).
*   **State 4 (P6.4): Deduplication, Idempotence, and Multi-Source Provenance Graphs** (Eliminating gossip duplicate inflation and tracking transitive derivation trees).
*   **State 5 (P6.5): Conflict Semantics, Contradiction Resolution, and Invalidation Algebra** (Formal algebra for Supersedes, Conflicts, Coexists, and Invalidates).
*   **State 6 (P6.6): Missingness, Censorship Detection, and Bounded Staleness** (Modeling silent nodes, network partitions, and bounded staleness metrics).
*   **State 7 (P6.7): Tiered Consistency Models and Convergence Guarantees** (Mapping each state dimension to local, causal, bounded-stale, or linearizable consistency).
*   **State 8 (P6.8): Byzantine-Resilient State Reconstruction and Anti-Equivocation** (Constraining compromised authenticated nodes using Blocklace causal structures and outlier filters).
*   **State 9 (P6.9): Deterministic Merge Operators and Memory Bounding / Compaction** (Join-semilattices, causal DAG pruning, and state compaction algorithms).
*   **State 10 (P6.10): State Exposition Interface to Counterfactual Engine ($S_t \to \text{Problem 4}$) & Master Protocol Freeze** (Formal interface contract to Problem 4 and master invariants).
