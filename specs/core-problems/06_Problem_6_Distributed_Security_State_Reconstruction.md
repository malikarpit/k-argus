# Problem 6: Secure Distributed Security-State Reconstruction and Convergence

**Document ID:** PROB-06  
**Specification Version:** `1.0.0` (Master Specification Frozen — All States 1 to 9 Complete: Ontology, Temporal, Identity, Conflict, Freshness, Tiered Replication, Byzantine Reconstruction, Counterfactual Projection, and Master Protocol Freeze across 158 Invariants)  
**Status:** **FROZEN / PRODUCTION SPECIFICATION**  
**Directory Path:** `/Users/arpit/projects/k-mesh/specs/core-problems/06_Problem_6_Distributed_Security_State_Reconstruction.md`  
**Dependencies:** 
- [01_Problem_1_Evidence_Object_Semantics.md](file:///Users/arpit/projects/k-mesh/specs/core-problems/01_Problem_1_Evidence_Object_Semantics.md) (DSSE envelopes, $O_2$ evidence objects)
- [02_Problem_2_Independence_Definition.md](file:///Users/arpit/projects/k-mesh/specs/core-problems/02_Problem_2_Independence_Definition.md) (Independence assurance $\mathcal{I}$, continuous support $N_{\text{eff}}$)
- [03_Problem_3_Dependency_Metric_Projection.md](file:///Users/arpit/projects/k-mesh/specs/core-problems/03_Problem_3_Dependency_Metric_Projection.md) (Tripartite projection $\Phi(D)$, failure diversity $N_{\text{div}}^{\text{fail}}$)
- [04_Problem_4_Counterfactual_Action_Evaluation.md](file:///Users/arpit/projects/k-mesh/specs/core-problems/04_Problem_4_Counterfactual_Action_Evaluation.md) (Dynamic state $S_t$, counterfactual evaluation, runtime safety shielding, $O_4$ action proposals)
- [05_Problem_5_Capability_Bounded_Authorization.md](file:///Users/arpit/projects/k-mesh/specs/core-problems/05_Problem_5_Capability_Bounded_Authorization.md) (Capability tokens $O_5$, execution admission $\Phi_{\text{admit}}$, kernel race immunity, recovery $O_6$)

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

## 2. State 1: P6.1 — State Ontology and Semantics

### 2.1 The Cross-Domain Technical Baseline: State in DevOps, DevSecOps, Observability, and Identity

Before formalizing equations or state-transition operators, K-ARGUS must establish an exhaustive technical baseline grounded in modern cloud-native systems, DevOps controllers, DevSecOps supply-chain models, observability frameworks, runtime security substrates, and identity protocols. Across these domains, the word *"state"* is routinely overloaded to describe fundamentally different physical and logical properties.

```
┌────────────────────────────────────────────────────────────────────────────────────────┐
│                        CROSS-DOMAIN TECHNICAL BASELINE MAPPING                         │
├───────────────────────┬──────────────────────────────┬─────────────────────────────────┤
│ Domain & Standard     │ Established Industry Concept │ K-ARGUS Architectural Role      │
├───────────────────────┼──────────────────────────────┼─────────────────────────────────┤
│ Kubernetes Objects    │ spec vs status; UID vs name; │ Distinguishes desired vs actual;│
│ (CNCF Core)           │ resourceVersion; Kubelet sync│ optimistic concurrency tracking │
├───────────────────────┼──────────────────────────────┼─────────────────────────────────┤
│ GitOps (ArgoCD / Flux)│ Declared desired state in Git│ Tracks declarative intent;      │
│                       │ vs live cluster state drift  │ detects drift vs unauthorized   │
├───────────────────────┼──────────────────────────────┼─────────────────────────────────┤
│ OpenTelemetry (OTel)  │ Event Timestamp vs Observed  │ Distinguishes te from to;       │
│ (CNCF Graduated 2026) │ Timestamp; Resource Model    │ binds telemetry to entity UID   │
├───────────────────────┼──────────────────────────────┼─────────────────────────────────┤
│ eBPF Runtime Security │ Kernel tracepoint / probe    │ Trusted observation substrate;  │
│ (Cilium Tetragon)     │ observation (process, socket)│ raw source for Evidence Objects │
├───────────────────────┼──────────────────────────────┼─────────────────────────────────┤
│ DevSecOps Provenance  │ in-toto link attestations;   │ Cryptographic software supply   │
│ (SLSA v1.2 / in-toto) │ hermetic build provenance    │ chain provenance binding        │
├───────────────────────┼──────────────────────────────┼─────────────────────────────────┤
│ Workload Identity     │ SPIFFE ID, Trust Domain,     │ Binds actor identity; separates │
│ (SPIFFE / SPIRE)      │ SVID cryptographic bundle    │ identity health from node health│
├───────────────────────┼──────────────────────────────┼─────────────────────────────────┤
│ Authorization Policy  │ Principal, Action, Resource, │ Decouples policy versioning     │
│ (Cedar / OPA)         │ Context; Policy Versioning   │ from runtime entity state       │
└───────────────────────┴──────────────────────────────┴─────────────────────────────────┘
```

#### 2.1.1 Kubernetes Control Loops: Desired vs Observed vs Actual State
Kubernetes operates as a constellation of asynchronous control loops reconciling **Desired State** (`spec`) toward **Observed State** (`status`).
*   **The Latency Gap:** The Kubelet sync-loop continuously observes the host runtime (Docker/containerd) and updates API-visible status. Because observation and reconciliation are asynchronous:
    $$\boxed{ \text{DesiredState} \neq \text{ObservedState} \neq \text{ActualPhysicalState} }$$
*   **Identity vs Names:** Kubernetes explicitly separates mutable human-readable names from immutable system identity. A Pod named `payment-worker` can terminate and be re-created by a ReplicaSet with identical name and IP, but receives an immutable 128-bit **UID**. Furthermore, Kubernetes maintains `metadata.resourceVersion` to support optimistic concurrency and watch-stream resume tokens.
*   **Lesson for K-ARGUS:** State representation must never collapse desired intent, delayed observation, and physical OS reality into a single scalar value.

#### 2.1.2 GitOps Reconciliation: Declared Intent vs Live Cluster State
GitOps controllers (Argo CD, Flux) formalize a hierarchy of intent:
$$\text{Desired}_{\text{declared}} (\text{Git}) \xrightarrow{\text{Helm / Kustomize}} \text{Desired}_{\text{effective}} (\text{Cluster Spec}) \xrightarrow{\text{Controller}} \text{Live State} (\text{Cluster Status})$$
Reconciliation ensures that live state converges to declared state. When drift occurs, it may represent legitimate operational scaling or an active adversarial intrusion. K-ARGUS must maintain declarative intent as an explicit baseline against which anomalous deviations are evaluated.

#### 2.1.3 OpenTelemetry: Signals, Resources, and Event vs Observed Time
The OpenTelemetry (CNCF graduated, May 2026) event and semantic convention specification establishes two vital principles:
1.  **Temporal Separation:** An event's `Timestamp` ($t_{\text{event}}$) represents when the physical occurrence took place at the source. Its `ObservedTimestamp` ($t_{\text{observed}}$) represents when the collector or agent recorded it. Thus:
    $$\boxed{ t_{\text{event}} \neq t_{\text{observed}} }$$
2.  **Resource Separation:** OpenTelemetry decouples the *Signal* (what happened) from the *Resource/Entity* (what it happened to: `k8s.pod.uid`, `service.instance.id`, `container.id`). K-ARGUS adopts this clean separation between event occurrence and entity identity.

#### 2.1.4 eBPF Runtime Security: The Trusted Observation Substrate
Modern cloud-native security platforms (e.g., Cilium Tetragon) leverage in-kernel eBPF to observe process executions, namespace transitions, socket connects, and memory violations directly from the Linux kernel. K-ARGUS does not invent kernel event collection; it treats authenticated eBPF feeds as the underlying physical observation substrate:
$$\text{Kernel Observation} \longrightarrow \text{Security Event} \longrightarrow \text{Distributed State } S_t$$
Problem 6 formalizes the transition from raw security events to coherent distributed state.

#### 2.1.5 DevSecOps Software Supply Chain: SLSA v1.2 and in-toto
Supply chain security models (SLSA v1.2, in-toto) treat build and deployment provenance as tamper-evident attestations:
$$\text{Source Commit} \longrightarrow \text{Build Attestation} \longrightarrow \text{Image Digest} \longrightarrow \text{K8s Deployment} \longrightarrow \text{Running Container}$$
This establishes a verifiable cross-domain link between static software provenance and runtime behavior:
$$\text{RuntimeEntity} \longleftrightarrow \text{DeploymentRevision} \longleftrightarrow \text{ImageDigest} \longleftrightarrow \text{BuildProvenance}$$
However, software supply chain provenance proves only what was intended to be run; it does not prove that a running process has not been hijacked via runtime memory exploitation.

#### 2.1.6 Identity & Trust Domains: SPIFFE / SPIRE
SPIFFE establishes cryptographic workload identity through SVIDs (X.509 certificates / JWTs) anchored in explicit **Trust Domains**. A SPIFFE trust bundle changes over time as root keys rotate.
*   **The Decoupling:**
    $$\boxed{ \text{IdentityState} \neq \text{ResourceState} \quad \text{and} \quad \text{IdentityTrustState} \neq \text{OperationalState} }$$
    A workload can be executing normally while its SVID is expired; conversely, an authentic, cryptographically valid SVID can be held by a compromised process executing a reverse shell.

#### 2.1.7 Policy State: Cedar and Open Policy Agent (OPA)
Modern policy engines (Cedar, OPA) evaluate access decisions based on versioned rulesets evaluated against entity attributes. In K-ARGUS, policy versioning is an explicit dimension of state. An action authorized under Policy Version $P_1$ cannot be assumed valid under $P_2$.

---

### 2.2 What K-ARGUS Reuses vs What It Novelty-Invents

To avoid architectural sprawl and redundant engineering, K-ARGUS defines clear reuse boundaries:

```
┌────────────────────────────────────────────────────────────────────────────────────────┐
│                        REUSE VS NOVELTY BOUNDARY IN K-ARGUS                            │
├─────────────────────────────────────┬──────────────────────────────────────────────────┤
│ Established Standard (REUSED)       │ Novel K-ARGUS Research Contribution (INVENTED)   │
├─────────────────────────────────────┼──────────────────────────────────────────────────┤
│ OpenTelemetry Semantic Conventions  │ Bi-temporal, provenance-carrying state variables │
│ (Entity attributes, resource model) │ preserving conflict mass under Byzantine inputs  │
├─────────────────────────────────────┼──────────────────────────────────────────────────┤
│ SPIFFE / SPIRE Identity Model       │ Decoupling identity validity from empirical      │
│ (Workload SVIDs & Trust Domains)    │ behavioral trust and attack assessment state     │
├─────────────────────────────────────┼──────────────────────────────────────────────────┤
│ SLSA v1.2 / in-toto Attestations    │ Cross-domain binding between static build hashes │
│ (Software supply chain metadata)    │ and live kernel cgroup execution lifecycles      │
├─────────────────────────────────────┼──────────────────────────────────────────────────┤
│ eBPF / Tetragon Kernel Probes       │ Transforming raw sensor streams into tamper-proof│
│ (Raw event instrumentation)         │ DSSE Evidence Objects (O2) with Neff independence│
├─────────────────────────────────────┼──────────────────────────────────────────────────┤
│ Cedar / OPA Policy Grammars         │ Continuous risk-aware authorization (CR²A) bound │
│ (Declarative authorization syntax)  │ to counterfactual blast-radius certificates (O4) │
└─────────────────────────────────────┴──────────────────────────────────────────────────┘
```

The core research surface of Problem 6 is:
$$\boxed{ \text{Evidence} + \text{Provenance} + \text{Temporal Semantics} + \text{Distributed State} + \text{Adversarial Uncertainty} \implies \text{Action-Usable Security State} }$$

---

### 2.3 The Seven Core State Categories + Cross-Cutting Temporal Validity

Synthesizing modern DevOps, DevSecOps, observability, and distributed systems, K-ARGUS establishes that runtime security state comprises **seven distinct semantic layers**, intersected by a **cross-cutting temporal validity dimension**:

```
                              K-ARGUS SECURITY STATE
                                        │
    ┌───────────────────┬───────────────┴───────────────┬───────────────────┐
    ▼                   ▼                               ▼                   ▼
1. IDENTITY        2. DECLARED                     3. OBSERVED         4. PROVENANCE
   (Who/What?)        (What Should Be?)               (What Happened?)    (Where From?)
    │                   │                               │                   │
    └───────────────────┴───────────────┬───────────────┴───────────────────┘
                                        │
        ────────────────────────────────┼────────────────────────────────
                                        ▼
                         [ CROSS-CUTTING VALIDITY ]
                         t_effective, t_observed, t_expires,
                         generation, version, dispersion
        ────────────────────────────────┬────────────────────────────────
                                        │
    ┌───────────────────────────────────┴───────────────────────────────────┐
    ▼                                   ▼                                   ▼
5. ASSESSMENT                      6. OPERATIONAL                      7. ENFORCEMENT
   (What Do We Believe?)              (How Do They Relate?)               (What Was Done?)
```

1.  **Identity State ($S_{\text{id}}$):** Identifies the target entities across abstraction layers: Cluster, Node, Pod UID, Container ID, Cgroup UUID, Linux PID/`pidfd`, SPIFFE Workload ID, and Image Digest.
2.  **Declared / Desired State ($S_{\text{decl}}$):** The baseline intended configuration specified in GitOps manifests, Kubernetes specs, service mesh routing rules, and security policies.
3.  **Observed Runtime State ($S_{\text{obs}}$):** The empirical measurements captured by eBPF sensors, network packet counters, syscall tracers, and health probes.
4.  **Provenance State ($S_{\text{prov}}$):** The cryptographic lineage of observations: collector identity, DSSE envelopes, signing keys, collection paths, and derivation chains.
5.  **Assessment State ($S_{\text{assess}}$):** Epistemic beliefs derived from evidence: anomaly vectors, threat classifications, subjective logic belief masses ($b, d, u$), and certified risk envelopes.
6.  **Operational / Dependency State ($S_{\text{op}}$):** Topology graphs, call-graph edges, shared blast-radius boundaries, and failure diversity metrics ($\Phi(D)$ from Problem 3).
7.  **Enforcement / Action State ($S_{\text{act}}$):** Operational status of active containment: granted capabilities ($O_5$), in-flight reservation locks, kernel execution receipts ($O_6$), and compensating sagas.

#### Cross-Cutting Dimension: Temporal Validity & Freshness ($\mathcal{T}$)
Every state variable across all seven layers carries an explicit temporal validity descriptor:
$$\mathcal{T}(v) = \langle t_e, t_o, t_r, t_p, t_v, \text{Generation}, \text{Version}, \epsilon_{\text{dispersion}} \rangle$$

---

### 2.4 P6.1-A: The Formal State Ontology — Primitives, Semantics & Safety Metadata Contracts

In naive distributed systems, the term *"state"* is applied indiscriminately to sensor readings, agent opinions, database rows, and execution locks. In an adversarial, distributed, cloud-native runtime, this ambiguity leads directly to security failure: a raw sensor tracepoint is mistaken for ground truth, an unverified peer assertion is treated as an immutable fact, a replicated gossip packet is counted as independent corroboration, or an expired container's history is attributed to a freshly scheduled workload.

To establish semantic precision, K-ARGUS formalizes **seven core ontological primitives**. Each primitive possesses a strictly defined epistemic role, mutability model, lifecycle, and **semantic safety metadata contract** required for distributed operation under network delays, partitions, and Byzantine faults.

```
┌──────────────────────────────────────────────────────────────────────────────────────────────────┐
│                                 THE SEVEN ONTOLOGICAL PRIMITIVES                                 │
├───────────────┬──────────────────────────────┬────────────┬──────────────────────────────────────┤
│ Primitive     │ Formal Epistemic Role        │ Mutability │ Semantic Safety Anchor               │
├───────────────┼──────────────────────────────┼────────────┼──────────────────────────────────────┤
│ 1. Event      │ Transient physical stimulus  │ Volatile / │ Hardware timer counter, probe ID,    │
│    (e)        │ at source timestamp t_e      │ Immutable  │ strictly monotonic local seq num     │
├───────────────┼──────────────────────────────┼────────────┼──────────────────────────────────────┤
│ 2. Fact       │ Authenticated observation    │ Append-Only│ DSSE envelope, signer SPIFFE ID,     │
│    (f)        │ bound to immutable entity UID│ Immutable  │ observation timestamp t_o ± ε        │
├───────────────┼──────────────────────────────┼────────────┼──────────────────────────────────────┤
│ 3. Assertion  │ Subjective claim / label     │ Defeasible │ Causal Dot ⟨node_id, c⟩ (DVV),       │
│    (a)        │ attributed by an agent       │ / Versioned│ supporting fact IDs, validity t_v    │
├───────────────┼──────────────────────────────┼────────────┼──────────────────────────────────────┤
│ 4. Assessment │ Synthesized belief mass over │ Dynamic /  │ Frame of discernment Θ, Neff support,│
│    (α)        │ hypothesis frame Θ           │ Decaying   │ derivation DAG digest, policy version│
├───────────────┼──────────────────────────────┼────────────┼──────────────────────────────────────┤
│ 5. Relation   │ Directed dependency edge     │ Versioned /│ Dual-generation endpoints ⟨T1,g1⟩    │
│    (r)        │ between entity incarnations  │ Dynamic    │ to ⟨T2,g2⟩, certified bounds Φ(D)    │
├───────────────┼──────────────────────────────┼────────────┼──────────────────────────────────────┤
│ 6. State Var  │ Discrete, typed attribute    │ Dynamic    │ 10-Tuple: layer, UID, gen, 5-pt time,│
│    (v)        │ within the 7-layer ontology  │            │ provenance set, conflict descriptor  │
├───────────────┼──────────────────────────────┼────────────┼────────────────────────────┤
│ 7. Snapshot   │ Bounded evaluation slice     │ Immutable  │ Evaluation window (t, Δ), process t_p│
│    (S(t, Δ))  │ exposed to downstream engine │ per (t, Δ) │ Merkle root digest, active locks     │
└───────────────┴──────────────────────────────┴────────────┴──────────────────────────────────────┘
```

---

#### 2.4.1 Primitive 1: Event ($e$) — Physical Transient Occurrence

**Formal Definition:**  
An *Event* is a transient, instantaneous physical occurrence captured at the hardware, kernel, or network boundary of a host at effective event time $t_e$:
$$e = \langle \text{event\_id}, \text{type}, \text{payload}, t_e, \text{collector\_ctx} \rangle$$
where:
*   $\text{event\_id} \in \text{UUIDv4}$: Locally unique identifier generated at capture.
*   $\text{type} \in \Sigma_{\text{event}}$: Event type identifier (e.g., `PROCESS_EXEC`, `SOCKET_CONNECT`, `FILE_UNLINK`, `BPF_PROG_LOAD`, `PACKET_DROP`).
*   $\text{payload}$: Raw event arguments captured from kernel memory registers or packet buffers.
*   $t_e \in \mathbb{R}^+$: Effective event timestamp sampled from local monotonic clock counters.
*   $\text{collector\_ctx} = \langle \text{host\_id}, \text{probe\_type}, \text{kernel\_ver}, \text{seq\_num} \rangle$: Execution context of the capturing sensor.

**Epistemic Nature & Lifespan:**  
An event is volatile and fleeting. It exists in kernel ring buffers (e.g., eBPF `BPF_MAP_TYPE_RINGBUF`) or collector memory before ingestion. It is unverified raw stimulus.

**Why an Event is NOT a Fact:**  
An event has **no cryptographic integrity**, carries **no entity attribution guarantee**, and has not passed ingestion admission checks. A compromised kernel module or rogue process can manufacture synthetic events in memory. An event becomes a *Fact* only after admission validation, canonical serialization, and cryptographic DSSE envelope wrapping.

**Semantic Safety Metadata Required for Distributed Operation:**
1.  **Hardware Monotonic Counter ($\tau_{\text{mono}}$):** Nanosecond counter immune to NTP step adjustments, paired with wall-clock reference $t_{\text{wall}}$.
2.  **Sensor Monotonic Sequence Number ($\text{seq}_{\text{sensor}}$):** Strictly increasing 64-bit integer per probe to detect dropped events or ring buffer overflow.
3.  **Sensor Binary / eBPF Digest ($\text{digest}_{\text{probe}}$):** Cryptographic hash of the loaded eBPF bytecode to verify instrumentation integrity.

---

#### 2.4.2 Primitive 2: Fact ($f$) — Immutable, Attributed Evidence Object

**Formal Definition:**  
A *Fact* is an authenticated, tamper-evident Evidence Object ($O_2$ from Problem 1) asserting that event $e$ physically occurred on entity incarnation $\langle T_{\text{uid}}, g \rangle$ as observed by an authentic sensor:
$$f = \langle \text{fact\_id}, T_{\text{uid}}, g, e, \text{signer\_spiffe\_id}, \sigma_{\text{DSSE}}, t_o, \text{bundle\_digest} \rangle$$
where:
*   $\text{fact\_id} = \text{SHA256}(\text{CanonicalDSSEEnvelope})$: Globally unique cryptographic content identifier.
*   $T_{\text{uid}} \in \text{UUIDv4}$: Immutable entity identifier to which the observation is bound.
*   $g \in \mathbb{N}_{\ge 0}$: Entity incarnation generation counter at observation time.
*   $e$: The underlying physical event payload.
*   $\text{signer\_spiffe\_id} \in \text{URI}$: Cryptographic identity of the observing sensor (e.g., `spiffe://cluster.local/ns/kargus/sa/sensor-node-12`).
*   $\sigma_{\text{DSSE}}$: Cryptographic digital signature (Ed25519 / ECDSA P-256) over the Dead Simple Signing Envelope (DSSE).
*   $t_o \in \mathbb{R}^+$: Sensor observation timestamp when the DSSE envelope was signed.
*   $\text{bundle\_digest}$: Cryptographic digest of the active SPIFFE trust bundle used to validate $\sigma_{\text{DSSE}}$.

**Epistemic Nature & Lifespan:**  
A fact is **strictly append-only and permanently immutable**. Historical occurrences cannot be rewritten.

**Distributed Semantics under Adversity:**  
A fact can be *contradicted* by subsequent facts, but it cannot be erased. If a sensor node is subsequently discovered to be compromised or Byzantine:
$$\boxed{ \text{Sensor Compromise} \implies \text{Demote Fact Epistemic Weight} \quad (\text{NEVER Delete Fact from History}) }$$
The historical reality that *"Sensor S emitted signed assertion f at time t_o"* remains an immutable historical truth. The state reconstruction engine updates the downstream *epistemic status* and *assessment*, but leaves the fact ledger untouched for forensics and auditability.

**Semantic Safety Metadata Required for Distributed Operation:**
1.  **DSSE Envelope with Cryptographic Digest:** Fully conforms to Problem 1 $O_2$ specification; prevents in-transit tampering.
2.  **Entity-Incarnation Binding ($\langle T_{\text{uid}}, g \rangle$):** Binds the fact strictly to generation $g$; prevents cross-generation pollution ($T_{32}$).
3.  **Observation Timestamp with Dispersion Envelope ($t_o \pm \epsilon_{\text{disp}}$):** Captures local clock dispersion from NTP/PTP synchronizers.
4.  **Trust Domain Anchor:** SPIFFE trust domain identifier preventing cross-cluster key confusion.

---

#### 2.4.3 Primitive 3: Assertion ($a$) — Subjective, Defeasible Agent Claim

**Formal Definition:**  
An *Assertion* is a subjective claim, status label, or derived property attributed to an entity incarnation $\langle T_{\text{uid}}, g \rangle$ by an analytical agent, controller, or peer node:
$$a = \langle \text{assert\_id}, T_{\text{uid}}, g, \text{attr\_key}, \text{val}, \text{agent\_id}, \sigma_a, \text{dot}, \mathcal{P}_{\text{refs}}, \mathcal{T} \rangle$$
where:
*   $\text{assert\_id} \in \text{UUIDv4}$: Unique identifier of the assertion claim.
*   $\text{attr\_key} \in \text{String}$: The attribute being asserted (e.g., `network.quarantine_status`, `runtime.anomaly_label`).
*   $\text{val} \in \mathcal{V}$: The asserted attribute value.
*   $\text{agent\_id} \in \text{URI}$: SPIFFE identity of the asserting analytical component.
*   $\sigma_a$: Cryptographic signature of the asserting agent.
*   $\text{dot} = \langle \text{node\_id}, c \rangle$: Causal dot from a Dotted Version Vector (DVV), where $c$ is a monotonic counter.
*   $\mathcal{P}_{\text{refs}} \subset \mathcal{F}$: Set of supporting fact IDs from which this assertion was derived.
*   $\mathcal{T} = \langle t_e, t_o, t_r, t_p, t_v \rangle$: Full 5-point temporal coordinate.

**Epistemic Nature & Lifespan:**  
An assertion is **defeasible, versioned, and supersedable**. It represents an agent's claim based on its localized knowledge horizon.

**Why an Assertion is NOT a Fact:**  
A fact records an authenticated physical observation; an assertion records an agent's interpretation or operational state claim. Two honest, non-Byzantine agents with asymmetric visibility can produce conflicting assertions simultaneously:
$$\text{Agent}_1 \implies \text{Assert}(T, \mathbf{ACTIVE}) \quad \parallel \quad \text{Agent}_2 \implies \text{Assert}(T, \mathbf{UNREACHABLE})$$
Neither assertion is fraudulent; both reflect genuine local perspectives.

**Distributed Semantics under Adversity:**
*   **Causal Supersession:** If assertion $a_2$ causally dominates $a_1$ ($a_1 \prec a_2$ via DVV), $a_2$ supersedes $a_1$.
*   **Concurrent Conflict:** If $a_1 \parallel a_2$ and $a_1.\text{val} \neq a_2.\text{val}$, neither overwrites the other. The conflict is explicitly preserved in the state variable's conflict descriptor $\mathcal{C}$.

**Semantic Safety Metadata Required for Distributed Operation:**
1.  **Causal Dot $\langle \text{node\_id}, c \rangle$ & Causal Context ($\mathcal{V}_{\text{causal}}$):** Enables causal comparison without requiring total ordering or vulnerable wall clocks.
2.  **Antecedent Fact Provenance ($\mathcal{P}_{\text{refs}}$):** Hashes of all facts justifying the claim, enabling upstream verification.
3.  **Validity Expiration Horizon ($t_v$):** Wall-clock threshold after which the assertion automatically transitions to $\mathbf{STALE}$.

---

#### 2.4.4 Primitive 4: Assessment ($\alpha$) — Epistemic Belief Distribution

**Formal Definition:**  
An *Assessment* is a synthesized epistemic belief distribution over a mutually exclusive and exhaustive frame of discernment $\Theta$, derived from a collection of facts and assertions via formal evidential fusion (Subjective Logic):
$$\alpha = \langle \text{assess\_id}, T_{\text{uid}}, g, \Theta, \omega_{\Theta}, N_{\text{eff}}, \mathcal{P}_{\text{deriv}}, t_p, t_v, \text{policy\_ver} \rangle$$
where:
*   $\Theta = \{ \mathbf{BENIGN}, \mathbf{SUSPICIOUS}, \mathbf{COMPROMISED} \}$: The frame of discernment.
*   $\omega_{\Theta} = \langle \mathbf{b}, u, \mathbf{a} \rangle$: Subjective Logic opinion where:
    $$\sum_{\theta \in \Theta} b(\theta) + u = 1, \quad b(\theta) \ge 0, \quad u \ge 0, \quad \sum_{\theta \in \Theta} a(\theta) = 1$$
    *   $\mathbf{b}$: Belief vector across the hypotheses in $\Theta$.
    *   $u$: Epistemic uncertainty mass representing ignorance or lack of evidence.
    *   $\mathbf{a}$: Base rate prior distribution.
*   $N_{\text{eff}} \in [1, \infty)$: Continuous effective independent sensor support calculated via Problem 2 ($\mathcal{I}$-weighted).
*   $\mathcal{P}_{\text{deriv}}$: Cryptographic digest of the derivation DAG detailing the fusion operation.
*   $t_p \in \mathbb{R}^+$: Processing timestamp when the assessment was synthesized.
*   $t_v \in \mathbb{R}^+$: Assessment validity expiration threshold.
*   $\text{policy\_ver} \in \text{String}$: Active authorization and classification policy version.

**Epistemic Nature & Lifespan:**  
An assessment is **dynamic and ephemeral**. It is subject to continuous **epistemic uncertainty decay**. In the absence of fresh evidence, belief mass decays toward total uncertainty ($u \to 1.0$) according to an exponential half-life parameter $\tau_{1/2}$:
$$b(t) = b_0 \cdot e^{-\frac{t - t_p}{\tau_{1/2}}}, \quad u(t) = 1 - \sum_{\theta} b_{\theta}(t)$$

**Why an Assessment is NOT an Assertion:**  
An assertion is a single agent's discrete claim; an assessment is a mathematically principled multi-source synthesis that explicitly bounds uncertainty ($u$) and independent corroboration ($N_{\text{eff}}$), strictly preventing Sybil amplification.

**Semantic Safety Metadata Required for Distributed Operation:**
1.  **Independent Support Metric ($N_{\text{eff}}$):** Guarantees that confidence cannot increase through duplicate gossip packets ($T_{28}$).
2.  **Epistemic Uncertainty Mass ($u$):** Ensures that unobserved entities evaluate to high uncertainty rather than benign health.
3.  **Derivation DAG Digest ($\text{hash}(\mathcal{P}_{\text{deriv}})$):** Cryptographically binds the exact evidence graph consumed.
4.  **Policy Generation Anchor ($\text{policy\_ver}$):** Invalidates the assessment if the underlying classification rules change.

---

#### 2.4.5 Primitive 5: Relationship ($r$) — Incarnation-Bound Directed Topology Edge

**Formal Definition:**  
A *Relationship* is a directed, typed edge in the dependency, communication, or causal topology connecting two specific entity incarnations:
$$r = \langle \text{rel\_id}, \langle T_{\text{src}}, g_{\text{src}} \rangle, \langle T_{\text{dst}}, g_{\text{dst}} \rangle, \text{rel\_type}, \mathbf{w}, \Phi(D), \mathcal{T}, \mathcal{P}_{\text{edge}} \rangle$$
where:
*   $\langle T_{\text{src}}, g_{\text{src}} \rangle$: Fully qualified source entity UID and incarnation generation.
*   $\langle T_{\text{dst}}, g_{\text{dst}} \rangle$: Fully qualified destination entity UID and incarnation generation.
*   $\text{rel\_type} \in \{ \text{SYNCHRONOUS\_RPC}, \text{ASYNC\_QUEUE}, \text{SHARED\_STORAGE}, \text{CO\_LOCATED\_NODE}, \text{IDENTITY\_SHARED} \}$.
*   $\mathbf{w} \in \mathbb{R}^+$: Operational weight (e.g., call frequency, bandwidth).
*   $\Phi(D) = \langle R^{\text{info}}, C^{\text{fail}}, U \rangle$: Certified tripartite metric bounds from Problem 3.
*   $\mathcal{T} = \langle t_e, t_o, t_r, t_p, t_v \rangle$: Temporal coordinate of edge existence.
*   $\mathcal{P}_{\text{edge}}$: Cryptographic provenance set of network telemetry verifying the relationship.

**Epistemic Nature & Lifespan:**  
A relationship is **dynamic, versioned, and strictly incarnation-bound**.

**The Incarnation Continuity Invariant:**  
```
           Generation g_dst                         Generation g_dst + 1
┌────────────────────────────────────┐       ┌────────────────────────────────────┐
│      Pod Target (Instance 1)       │       │      Pod Target (Instance 2)       │
│         UID: u_dst, Gen: 1         │       │         UID: u_dst, Gen: 2         │
└─────────────────▲──────────────────┘       └─────────────────▲──────────────────┘
                  │                                            │
                  │ Edge r_1                                   │ Edge r_1 DOES NOT ATTACH!
                  │ (Active)                                   │ (Transitions to EXPIRED)
                  │                                            │
┌─────────────────┴──────────────────┐                         │ Fresh Edge r_2 required!
│        Pod Source (Client)         │                         │
│         UID: u_src, Gen: 1         │─────────────────────────┘
└────────────────────────────────────┘
```
If $T_{\text{dst}}$ terminates and restarts into generation $g_{\text{dst}} + 1$, the edge $r$ **does NOT automatically attach to the new incarnation**. It transitions to $\mathbf{DANGLING}$ or $\mathbf{EXPIRED}$. A new relationship edge $r'$ must be established by fresh evidence referencing generation $g_{\text{dst}} + 1$. This eliminates Threat $T_{32}$ (Reincarnation Target Collision).

**Semantic Safety Metadata Required for Distributed Operation:**
1.  **Dual-Incarnation Endpoints ($\langle T_{\text{src}}, g_{\text{src}} \rangle \to \langle T_{\text{dst}}, g_{\text{dst}} \rangle$):** Prevents stale blast-radius calculations across pod restarts.
2.  **Tripartite Metric Bounds ($\Phi(D)$):** Guarantees certified information rate, failure probability, and structural uncertainty bounds.
3.  **Active Lifetime Bounds ($[t_e, t_v]$):** Bounds the temporal validity of the topological link.

---

#### 2.4.6 Primitive 6: State Variable ($\mathbf{v}$) — Typed 10-Tuple Architecture

**Formal Definition:**  
A *State Variable* is the foundational unit of addressable state within the 7-layer ontology. It represents a typed, versioned property of an entity incarnation maintaining its current value(s), temporal coordinates, conflict descriptor, and cryptographic provenance:
$$\boxed{ \mathbf{v} = \langle \text{var\_id}, \text{layer}, T_{\text{uid}}, g, \text{attr\_key}, \text{Val}, \mathcal{T}, \mathcal{P}, \mathcal{C}, \mathcal{E} \rangle }$$

```
┌────────────────────────────────────────────────────────────────────────────────────────┐
│                        STATE VARIABLE (v) 10-TUPLE ARCHITECTURE                        │
├──────────────────┬─────────────────────────────┬───────────────────────────────────────┤
│ Field            │ Formal Type                 │ Operational & Semantic Purpose        │
├──────────────────┼─────────────────────────────┼───────────────────────────────────────┤
│ 1. var_id        │ UUIDv4                      │ Globally unique state variable ID.    │
│ 2. layer         │ Enum[7 Layers]              │ Semantic layer in 7-layer ontology.   │
│ 3. entity_uid    │ UUIDv4                      │ Target entity identifier.             │
│ 4. generation    │ uint64                      │ Monotonic incarnation counter.        │
│ 5. attr_key      │ String                      │ Canonical attribute identifier.       │
│ 6. Val           │ Domain(layer)               │ Strongly typed layer payload.         │
│ 7. T             │ 5-Point Temporal Coordinate │ ⟨t_e, t_o, t_r, t_p, t_v, ε_disp⟩     │
│ 8. P             │ Set[SHA256 Digest]          │ Direct antecedent evidence hashes.    │
│ 9. C             │ Conflict Descriptor         │ ⟨is_conflicted, m_conflict, V_compete⟩│
│ 10. E            │ Epistemic Status Tag        │ Enum[FACT, ASSERTION, DERIVED, ...]   │
└──────────────────┴─────────────────────────────┴───────────────────────────────────────┘
```

**Layer-Specific Value Domains ($\mathcal{V}_{\text{layer}}$):**
*   $\mathcal{V}_{\text{IDENTITY}}$: Structured identity descriptors linking cgroup UUID, SPIFFE URI, Pod UID, and image digests.
*   $\mathcal{V}_{\text{DECLARED}}$: Specification trees representing intended configurations (e.g., replica count, allowed ingress CIDRs, RBAC rules).
*   $\mathcal{V}_{\text{OBSERVED}}$: Empirical measurements captured by eBPF probes (e.g., active socket 5-tuples, syscall frequency, CPU burst).
*   $\mathcal{V}_{\text{PROVENANCE}}$: Cryptographic verification paths, DSSE digest chains, and in-toto link attestations.
*   $\mathcal{V}_{\text{ASSESSMENT}}$: Subjective Logic opinion tuples $\omega_{\Theta} = \langle \mathbf{b}, u, \mathbf{a} \rangle$ and certified risk bounds.
*   $\mathcal{V}_{\text{OPERATIONAL}}$: Dependency graph adjacency records and metric tuples $\Phi(D) = \langle R^{\text{info}}, C^{\text{fail}}, U \rangle$.
*   $\mathcal{V}_{\text{ENFORCEMENT}}$: Active containment tokens ($O_5$), reservation locks, and kernel execution receipts ($O_6$).

**Conflict Preservation Mechanism:**  
Unlike a standard database key or CRDT that overwrites or arbitrarily picks a winner, a state variable preserves conflicting concurrent updates:
$$\mathcal{C} = \langle \text{is\_conflicted} \in \mathbb{B}, \, m_{\text{conflict}} \in [0, 1], \, \mathcal{V}_{\text{competing}} \subset \mathcal{V}_{\text{layer}} \rangle$$
When concurrent assertions arrive ($a_1 \parallel a_2$) with different values, $\text{is\_conflicted} \leftarrow \mathbf{true}$, competing values are preserved in $\mathcal{V}_{\text{competing}}$, and conflict mass $m_{\text{conflict}}$ is updated. Downstream consumers are immediately alerted to epistemic discord.

---

#### 2.4.7 Primitive 7: State Snapshot ($S(t, \Delta)$) — Bounded Parameterized Evaluation Slice

**Formal Definition:**  
A *State Snapshot* is an immutable, point-in-time evaluated projection of the composite state graph for semantic query time $t$ over an observation lookback window $\Delta$ at processing time $t_p$:
$$\boxed{ S(t, \Delta) = \langle t, \Delta, t_p, \mathcal{G}(V, E), \mathcal{M}_{\text{root}}, \Sigma_{\text{active}}, \mathcal{K}_{\text{conflicts}} \rangle }$$
where:
*   $t \in \mathbb{R}^+$: Target semantic evaluation moment.
*   $\Delta \in \mathbb{R}^+$: Bounded lookback horizon window ($[t - \Delta, t]$).
*   $t_p \in \mathbb{R}^+$: Processing timestamp when the snapshot was computed.
*   $V$: The set of active, valid state variables satisfying the bi-temporal query:
    $$V = \{ \mathbf{v} \mid \mathbf{v}.\mathcal{T}.t_e \in [t - \Delta, t] \;\land\; \mathbf{v}.\mathcal{T}.t_r \le t_p \;\land\; \mathbf{v}.\mathcal{T}.t_v \ge t \}$$
*   $E$: The set of valid generation-consistent relationship edges:
    $$E = \{ r \mid r.\mathcal{T}.t_e \in [t - \Delta, t] \;\land\; r.\text{endpoints} \subset V \}$$
*   $\mathcal{M}_{\text{root}} \in \text{SHA256}$: Cryptographic Merkle root digest over the canonical serialization of all elements in $V$ and $E$.
*   $\Sigma_{\text{active}}$: The set of active containment reservations and capabilities in flight.
*   $\mathcal{K}_{\text{conflicts}} = \{ \mathbf{v} \in V \mid \mathbf{v}.\mathcal{C}.\text{is\_conflicted} = \mathbf{true} \}$: Active conflict set.

**Operational Semantics & Consumption Boundary:**  
Downstream systems—specifically the **Problem 4 Counterfactual Engine** and the **Problem 5 Authorization Gate**—**ONLY consume State Snapshots $S(t, \Delta)$**. They NEVER read mutable state variables directly.

**Non-Destructive Historical Snapshot Replay:**  
```
Time tp_1: Initial Evaluation Slice computed
┌────────────────────────────────────────────────────────┐
│ Snapshot S(t0, Δ) @ tp_1                               │
│ Merkle Root: 0x8a3f...                                 │  ──► Consumed by Problem 4 to issue
│ State: Pod B = BENIGN, Uncertainty u = 0.4             │      Containment Proposal O4
└────────────────────────────────────────────────────────┘
                           │
                           ▼ (Wall-clock advances; Delayed Evidence E_late arrives at tp_2)
┌────────────────────────────────────────────────────────┐
│ Snapshot S(t0, Δ) @ tp_1 REMAINS IMMUTABLE IN AUDIT!   │  ──► Permanent historical audit proof
├────────────────────────────────────────────────────────┤
│ NEW Snapshot S'(t0, Δ) @ tp_2 COMPUTED                 │
│ Merkle Root: 0xc49b...                                 │  ──► Triggers re-evaluation without
│ State: Pod B = COMPROMISED, Conflict mass = 0.8        │      corrupting historical ledger
└────────────────────────────────────────────────────────┘
```
If delayed evidence arrives at $t_p' > t_p$ referencing $t_e \in [t - \Delta, t]$, the state engine generates a *new* snapshot $S'(t, \Delta) \text{ at } t_p'$. Historical snapshot $S(t, \Delta) \text{ at } t_p$ remains permanently immutable in the audit ledger. This guarantees that past containment decisions ($O_6$) can be replayed and verified exactly as the system observed them at that historical instant.

---

#### 2.4.8 Universal Semantic Safety Metadata Matrix

The following matrix defines the exact metadata requirements and operational behaviors across all seven primitives:

```
┌───────────────────────────────────────────────────────────────────────────────────────────────────────────────────────┐
│                                       UNIVERSAL SEMANTIC SAFETY METADATA MATRIX                                       │
├──────────────┬──────────────┬──────────────┬──────────────┬──────────────┬──────────────┬──────────────┬──────────────┤
│ Safety Field │ 1. Event (e) │ 2. Fact (f)  │ 3. Assert (a)│ 4. Assess (α)│ 5. Rel (r)   │ 6. Var (v)   │ 7. Snap (S)  │
├──────────────┼──────────────┼──────────────┼──────────────┼──────────────┼──────────────┼──────────────┼──────────────┤
│ Target UID   │ Optional     │ MANDATORY    │ MANDATORY    │ MANDATORY    │ MANDATORY    │ MANDATORY    │ Graph Root   │
│ & Generation │ (Host local) │ ⟨T_uid, g⟩   │ ⟨T_uid, g⟩   │ ⟨T_uid, g⟩   │ Dual ⟨T, g⟩  │ ⟨T_uid, g⟩   │ Merkle Root  │
├──────────────┼──────────────┼──────────────┼──────────────┼──────────────┼──────────────┼──────────────┼──────────────┤
│ Causal Dot / │ Probe local  │ Immutable    │ MANDATORY    │ Derived from │ DVV dot on   │ DVV dot set  │ Snapshot Seq │
│ Vector (DVV) │ sequence num │ Fact Digest  │ ⟨node_id, c⟩ │ Provenance   │ edge version │ per layer    │ + Epoch      │
├──────────────┼──────────────┼──────────────┼──────────────┼──────────────┼──────────────┼──────────────┼──────────────┤
│ Crypto Sig / │ None         │ MANDATORY    │ MANDATORY    │ Synthesizer  │ Topology     │ Merkle leaf  │ Root Merkle  │
│ DSSE Envelope│ (Raw buffer) │ DSSE (O2)    │ Agent Sig    │ Signature    │ Agent Sig    │ digest       │ Digest       │
├──────────────┼──────────────┼──────────────┼──────────────┼──────────────┼──────────────┼──────────────┼──────────────┤
│ 5-Point Time │ t_e only     │ t_e, t_o     │ Full 5-point │ t_p, t_v     │ t_e, t_o, t_v│ Full 5-point │ Evaluation t,│
│ Coordinate   │              │ ± ε_disp     │ coordinate   │ (Epistemic)  │              │ ± ε_disp     │ Δ, proc t_p  │
├──────────────┼──────────────┼──────────────┼──────────────┼──────────────┼──────────────┼──────────────┼──────────────┤
│ Conflict     │ Overwritten  │ Appended     │ Preserved in │ Fused via    │ Competing    │ Explicit     │ Active       │
│ Strategy     │ in ringbuf   │ immutable DAG│ Conflict Des.│ Subj. Logic  │ edge weights │ Conflict Des.│ Conflict Set │
├──────────────┼──────────────┼──────────────┼──────────────┼──────────────┼──────────────┼──────────────┼──────────────┤
│ Epistemic    │ None         │ Permanent    │ Monotonic    │ Exponential  │ Edge TTL     │ Stale tag    │ Fixed per    │
│ Decay Mode   │ (Discarded)  │ Historical   │ until t_v    │ uncertainty u│ decay        │ beyond t_v   │ (t, Δ, t_p)  │
├──────────────┼──────────────┼──────────────┼──────────────┼──────────────┼──────────────┼──────────────┼──────────────┤
│ Mutability   │ Volatile /   │ Strictly     │ Defeasible / │ Dynamic /    │ Dynamic /    │ Dynamic /    │ Strictly     │
│ Lifecycle    │ Ephemeral    │ Append-Only  │ Versioned    │ Continuous   │ Versioned    │ Versioned    │ Immutable    │
└──────────────┴──────────────┴──────────────┴──────────────┴──────────────┴──────────────┴──────────────┴──────────────┘
```

---

### 2.5 The 5-Point Temporal Coordinate System & Clock Dispersion Bounds

Distributed systems operating under adversary conditions cannot rely on a single wall-clock timestamp. K-ARGUS defines an explicit **5-Point Temporal Coordinate System**:

$$\boxed{ \text{TemporalCoordinate} = \langle t_e, t_o, t_r, t_p, t_v, \epsilon_{\text{disp}} \rangle }$$

```
   te: Event Occurs            to: Sensor Observes         tr: Ingestion Broker Receives
─────────┼───────────────────────────┼───────────────────────────┼────────────────────────► Time
         │                           │                           │
   Physical syscall            Kernel eBPF probe           Network transit
   executed at source          records telemetry           reaches message queue
                                                                 │
                                                                 ▼
                                                           tp: Engine Processes S(t, Δ)
                                                                 │
                                                                 ▼
                                                           tv: Validity Expires (TTL)
```

1.  **$t_e$ (Effective Event Time):** When the physical event took place on the source entity (measured by source hardware counter / raw monotonic clock).
2.  **$t_o$ (Observation Time):** When the monitoring agent (e.g., eBPF probe or audit daemon) captured and enveloped the event.
3.  **$t_r$ (Receive / Ingestion Time):** When the event entered the distributed ingestion buffer or broker.
4.  **$t_p$ (Processing Time):** When the state reconstruction engine $\mathcal{R}$ processed the event and updated $S_t$.
5.  **$t_v$ (Validity Expiration Time):** The wall-clock threshold beyond which the assertion becomes $\mathbf{STALE}$.
6.  **$\epsilon_{\text{disp}}$ (Clock Dispersion Bound):** Bounded clock synchronization uncertainty derived from local NTP/PTP root dispersion:
    $$\Delta t_{\text{true}} \in [t_o - \epsilon_{\text{disp}}, \, t_o + \epsilon_{\text{disp}}]$$

#### 2.5.1 Bi-Temporal State Indexing
To support historical queries, forensics, and non-destructive late updates, K-ARGUS state variables are indexed across two independent temporal axes:
*   **Event-Time Axis ($t_e$):** When the occurrence physically took place in the monitored environment.
*   **Processing-Time Axis ($t_p$):** When the state reconstruction engine learned about the occurrence.

An assertion is valid in event time over interval $[t_e^{\text{start}}, t_e^{\text{end}}]$ and was believed by the system in processing time over interval $[t_p^{\text{recorded}}, t_p^{\text{superseded}}]$.

---

### 2.6 The Six Cardinal Anti-Inflation Invariants

To guarantee that distributed state reconstruction never produces unjustified authority, false confidence, or phantom corroboration, K-ARGUS enforces six cardinal invariants:

```
┌────────────────────────────────────────────────────────────────────────────────────────┐
│                        THE SIX CARDINAL ANTI-INFLATION INVARIANTS                      │
├───────────────────────────────────┬────────────────────────────────────────────────────┤
│ Invariant Principle               │ Formal Mathematical & Operational Constraint       │
├───────────────────────────────────┼────────────────────────────────────────────────────┤
│ 1. No Epistemic Inflation         │ State convergence across replicas does NOT imply   │
│                                   │ epistemic correctness: Convergence ≠ Truth.        │
├───────────────────────────────────┼────────────────────────────────────────────────────┤
│ 2. No Silent Staleness Masking    │ Stale state cannot masquerade as current reality:  │
│                                   │ Stale ≠ Current and Stale ≠ False.                 │
├───────────────────────────────────┼────────────────────────────────────────────────────┤
│ 3. No Identity Reuse Across Gens  │ Recreated workloads with recycled names get new    │
│                                   │ UIDs and generations: TargetUID_1 ≠ TargetUID_2.   │
├───────────────────────────────────┼────────────────────────────────────────────────────┤
│ 4. No Conflict Erasure            │ Contradictory observations must preserve conflict  │
│                                   │ mass: Conflicting ≠ Resolved (No silent LWW).      │
├───────────────────────────────────┼────────────────────────────────────────────────────┤
│ 5. No Replication Corroboration   │ Gossip replication count M carries ZERO evidence   │
│                                   │ weight: Support(v) = Neff(Sources) ⊥ M_replicas.   │
├───────────────────────────────────┼────────────────────────────────────────────────────┤
│ 6. No Inferred Authorization      │ Observed or declared state cannot grant execution  │
│                                   │ authority: State ≠ Capability (Problem 5 gate).    │
└───────────────────────────────────┴────────────────────────────────────────────────────┘
```

---

### 2.7 Formal JSON Schemas for Ontological Primitives

#### 2.7.1 Entity Identity Descriptor Schema (`EntityIdentity`)

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "title": "KArgusEntityIdentity",
  "description": "Cryptographically stable identity descriptor linking cloud-native layers",
  "type": "object",
  "required": [
    "entity_uid",
    "generation",
    "trust_domain",
    "spiffe_id",
    "k8s_context",
    "kernel_context",
    "supply_chain_context"
  ],
  "properties": {
    "entity_uid": { "type": "string", "format": "uuid" },
    "generation": { "type": "integer", "minimum": 0 },
    "trust_domain": { "type": "string" },
    "spiffe_id": { "type": "string", "format": "uri" },
    "k8s_context": {
      "type": "object",
      "required": ["cluster_id", "namespace", "pod_name", "pod_uid", "resource_version"],
      "properties": {
        "cluster_id": { "type": "string" },
        "namespace": { "type": "string" },
        "pod_name": { "type": "string" },
        "pod_uid": { "type": "string", "format": "uuid" },
        "resource_version": { "type": "string" }
      }
    },
    "kernel_context": {
      "type": "object",
      "required": ["cgroup_uuid", "pidfd_birth_time_ns", "host_id"],
      "properties": {
        "cgroup_uuid": { "type": "string" },
        "pidfd_birth_time_ns": { "type": "integer" },
        "host_id": { "type": "string" }
      }
    },
    "supply_chain_context": {
      "type": "object",
      "required": ["image_digest", "slsa_build_provenance_digest"],
      "properties": {
        "image_digest": { "type": "string", "pattern": "^sha256:[a-f0-9]{64}$" },
        "slsa_build_provenance_digest": { "type": "string", "pattern": "^sha256:[a-f0-9]{64}$" }
      }
    }
  },
  "additionalProperties": false
}
```

#### 2.7.2 Event Schema (`SecurityEvent`)

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "title": "KArgusSecurityEvent",
  "description": "Transient point-in-time physical occurrence captured at sensor probe",
  "type": "object",
  "required": ["event_id", "type", "t_effective_ns", "collector_context", "payload"],
  "properties": {
    "event_id": { "type": "string", "format": "uuid" },
    "type": { "type": "string" },
    "t_effective_ns": { "type": "integer" },
    "collector_context": {
      "type": "object",
      "required": ["host_id", "probe_type", "kernel_version", "seq_num"],
      "properties": {
        "host_id": { "type": "string" },
        "probe_type": { "type": "string", "enum": ["EBPF_TRACEPOINT", "EBPF_KPROBE", "LSM_HOOK", "NETFILTER", "AUDITD"] },
        "kernel_version": { "type": "string" },
        "seq_num": { "type": "integer", "minimum": 0 }
      }
    },
    "payload": { "type": "object" }
  },
  "additionalProperties": false
}
```

#### 2.7.3 Fact Schema (`SecurityFact` / $O_2$ Evidence Object)

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "title": "KArgusSecurityFact",
  "description": "Immutable, DSSE-wrapped verified evidence object bound to entity incarnation",
  "type": "object",
  "required": [
    "fact_id",
    "entity_uid",
    "generation",
    "event",
    "signer_spiffe_id",
    "dsse_envelope",
    "t_observed_ns",
    "clock_dispersion_ns",
    "bundle_digest"
  ],
  "properties": {
    "fact_id": { "type": "string", "pattern": "^sha256:[a-f0-9]{64}$" },
    "entity_uid": { "type": "string", "format": "uuid" },
    "generation": { "type": "integer", "minimum": 0 },
    "event": { "$ref": "#/definitions/KArgusSecurityEvent" },
    "signer_spiffe_id": { "type": "string", "format": "uri" },
    "dsse_envelope": {
      "type": "object",
      "required": ["payloadType", "payload", "signatures"],
      "properties": {
        "payloadType": { "type": "string", "const": "application/vnd.kargus.evidence.v1+json" },
        "payload": { "type": "string", "contentEncoding": "base64" },
        "signatures": {
          "type": "array",
          "minItems": 1,
          "items": {
            "type": "object",
            "required": ["keyid", "sig"],
            "properties": {
              "keyid": { "type": "string" },
              "sig": { "type": "string", "contentEncoding": "base64" }
            }
          }
        }
      }
    },
    "t_observed_ns": { "type": "integer" },
    "clock_dispersion_ns": { "type": "integer", "minimum": 0 },
    "bundle_digest": { "type": "string", "pattern": "^sha256:[a-f0-9]{64}$" }
  },
  "additionalProperties": false
}
```

#### 2.7.4 Assertion Schema (`SecurityAssertion`)

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "title": "KArgusSecurityAssertion",
  "description": "Subjective, versioned claim attributed to an entity incarnation with causal dot",
  "type": "object",
  "required": [
    "assert_id",
    "entity_uid",
    "generation",
    "attr_key",
    "value",
    "agent_spiffe_id",
    "signature",
    "causal_dot",
    "provenance_facts",
    "temporal_coordinate"
  ],
  "properties": {
    "assert_id": { "type": "string", "format": "uuid" },
    "entity_uid": { "type": "string", "format": "uuid" },
    "generation": { "type": "integer", "minimum": 0 },
    "attr_key": { "type": "string" },
    "value": {},
    "agent_spiffe_id": { "type": "string", "format": "uri" },
    "signature": { "type": "string", "contentEncoding": "base64" },
    "causal_dot": {
      "type": "object",
      "required": ["node_id", "counter"],
      "properties": {
        "node_id": { "type": "string" },
        "counter": { "type": "integer", "minimum": 1 }
      }
    },
    "provenance_facts": {
      "type": "array",
      "items": { "type": "string", "pattern": "^sha256:[a-f0-9]{64}$" }
    },
    "temporal_coordinate": {
      "type": "object",
      "required": ["t_effective_ns", "t_observed_ns", "t_receive_ns", "t_process_ns", "t_valid_ns"],
      "properties": {
        "t_effective_ns": { "type": "integer" },
        "t_observed_ns": { "type": "integer" },
        "t_receive_ns": { "type": "integer" },
        "t_process_ns": { "type": "integer" },
        "t_valid_ns": { "type": "integer" }
      }
    }
  },
  "additionalProperties": false
}
```

#### 2.7.5 Assessment Schema (`SecurityAssessment`)

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "title": "KArgusSecurityAssessment",
  "description": "Synthesized Subjective Logic belief distribution over hypotheses frame",
  "type": "object",
  "required": [
    "assess_id",
    "entity_uid",
    "generation",
    "frame_of_discernment",
    "opinion",
    "n_eff_support",
    "derivation_dag_digest",
    "t_process_ns",
    "t_valid_ns",
    "policy_version"
  ],
  "properties": {
    "assess_id": { "type": "string", "format": "uuid" },
    "entity_uid": { "type": "string", "format": "uuid" },
    "generation": { "type": "integer", "minimum": 0 },
    "frame_of_discernment": {
      "type": "array",
      "items": { "type": "string" },
      "minItems": 2
    },
    "opinion": {
      "type": "object",
      "required": ["belief_vector", "uncertainty", "base_rates"],
      "properties": {
        "belief_vector": {
          "type": "object",
          "additionalProperties": { "type": "number", "minimum": 0.0, "maximum": 1.0 }
        },
        "uncertainty": { "type": "number", "minimum": 0.0, "maximum": 1.0 },
        "base_rates": {
          "type": "object",
          "additionalProperties": { "type": "number", "minimum": 0.0, "maximum": 1.0 }
        }
      }
    },
    "n_eff_support": { "type": "number", "minimum": 1.0 },
    "derivation_dag_digest": { "type": "string", "pattern": "^sha256:[a-f0-9]{64}$" },
    "t_process_ns": { "type": "integer" },
    "t_valid_ns": { "type": "integer" },
    "policy_version": { "type": "string" }
  },
  "additionalProperties": false
}
```

#### 2.7.6 Relationship Schema (`SecurityRelationship`)

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "title": "KArgusSecurityRelationship",
  "description": "Incarnation-bound directed topology edge connecting two entity generations",
  "type": "object",
  "required": [
    "rel_id",
    "src_entity",
    "dst_entity",
    "rel_type",
    "operational_weight",
    "tripartite_metrics",
    "temporal_coordinate",
    "provenance_digest"
  ],
  "properties": {
    "rel_id": { "type": "string", "format": "uuid" },
    "src_entity": {
      "type": "object",
      "required": ["entity_uid", "generation"],
      "properties": {
        "entity_uid": { "type": "string", "format": "uuid" },
        "generation": { "type": "integer", "minimum": 0 }
      }
    },
    "dst_entity": {
      "type": "object",
      "required": ["entity_uid", "generation"],
      "properties": {
        "entity_uid": { "type": "string", "format": "uuid" },
        "generation": { "type": "integer", "minimum": 0 }
      }
    },
    "rel_type": {
      "type": "string",
      "enum": ["SYNCHRONOUS_RPC", "ASYNC_QUEUE", "SHARED_STORAGE", "CO_LOCATED_NODE", "IDENTITY_SHARED"]
    },
    "operational_weight": { "type": "number", "minimum": 0.0 },
    "tripartite_metrics": {
      "type": "object",
      "required": ["r_info", "c_fail", "u_structure"],
      "properties": {
        "r_info": { "type": "number", "minimum": 0.0 },
        "c_fail": { "type": "number", "minimum": 0.0, "maximum": 1.0 },
        "u_structure": { "type": "number", "minimum": 0.0, "maximum": 1.0 }
      }
    },
    "temporal_coordinate": {
      "type": "object",
      "required": ["t_effective_ns", "t_valid_ns"],
      "properties": {
        "t_effective_ns": { "type": "integer" },
        "t_valid_ns": { "type": "integer" }
      }
    },
    "provenance_digest": { "type": "string", "pattern": "^sha256:[a-f0-9]{64}$" }
  },
  "additionalProperties": false
}
```

#### 2.7.7 Security State Variable Schema (`SecurityStateVariable`)

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "title": "KArgusSecurityStateVariable",
  "description": "Formally typed 10-tuple state variable maintained within 7-layer ontology",
  "type": "object",
  "required": [
    "variable_id",
    "layer",
    "entity_uid",
    "generation",
    "attr_key",
    "value",
    "temporal_coordinate",
    "provenance_set",
    "conflict_descriptor",
    "epistemic_status"
  ],
  "properties": {
    "variable_id": { "type": "string", "format": "uuid" },
    "layer": {
      "type": "string",
      "enum": ["IDENTITY", "DECLARED", "OBSERVED", "PROVENANCE", "ASSESSMENT", "OPERATIONAL", "ENFORCEMENT"]
    },
    "entity_uid": { "type": "string", "format": "uuid" },
    "generation": { "type": "integer", "minimum": 0 },
    "attr_key": { "type": "string" },
    "value": {},
    "temporal_coordinate": {
      "type": "object",
      "required": ["t_effective_ns", "t_observed_ns", "t_receive_ns", "t_process_ns", "t_valid_ns", "clock_dispersion_ns"],
      "properties": {
        "t_effective_ns": { "type": "integer" },
        "t_observed_ns": { "type": "integer" },
        "t_receive_ns": { "type": "integer" },
        "t_process_ns": { "type": "integer" },
        "t_valid_ns": { "type": "integer" },
        "clock_dispersion_ns": { "type": "integer", "minimum": 0 }
      }
    },
    "provenance_set": {
      "type": "array",
      "items": { "type": "string", "pattern": "^sha256:[a-f0-9]{64}$" }
    },
    "conflict_descriptor": {
      "type": "object",
      "required": ["is_conflicted", "conflict_mass", "competing_values"],
      "properties": {
        "is_conflicted": { "type": "boolean" },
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

#### 2.7.8 State Snapshot Schema (`SecurityStateSnapshot` / $S(t, \Delta)$)

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "title": "KArgusSecurityStateSnapshot",
  "description": "Immutable evaluation slice exposed to Problem 4 counterfactual engine",
  "type": "object",
  "required": [
    "snapshot_id",
    "evaluation_time_ns",
    "lookback_window_ns",
    "processing_time_ns",
    "merkle_root_digest",
    "state_variable_count",
    "relationship_count",
    "active_conflict_count",
    "signer_spiffe_id",
    "signature"
  ],
  "properties": {
    "snapshot_id": { "type": "string", "format": "uuid" },
    "evaluation_time_ns": { "type": "integer" },
    "lookback_window_ns": { "type": "integer", "minimum": 1 },
    "processing_time_ns": { "type": "integer" },
    "merkle_root_digest": { "type": "string", "pattern": "^sha256:[a-f0-9]{64}$" },
    "state_variable_count": { "type": "integer", "minimum": 0 },
    "relationship_count": { "type": "integer", "minimum": 0 },
    "active_conflict_count": { "type": "integer", "minimum": 0 },
    "signer_spiffe_id": { "type": "string", "format": "uri" },
    "signature": { "type": "string", "contentEncoding": "base64" }
  },
  "additionalProperties": false
}
```

---

### 2.8 State 1 Formal Invariants (`P6.1-01` to `P6.1-24`)

*   **`P6.1-01` (Seven-Layer State Completeness):** The distributed security state must strictly maintain seven distinct semantic layers: Identity, Declared, Observed, Provenance, Assessment, Operational, and Enforcement.
*   **`P6.1-02` (Five-Point Temporal Coordinate):** Every state variable must record its complete 5-point temporal coordinate $\langle t_e, t_o, t_r, t_p, t_v \rangle$ alongside clock dispersion bound $\epsilon_{\text{disp}}$. Discarding event time or substituting receive time is strictly forbidden.
*   **`P6.1-03` (Epistemic Non-Inflation under Gossip):** Evidence support for any state variable depends strictly on the continuous independent support $N_{\text{eff}}$ of the original sources; gossip replication count $M$ carries zero corroboration weight.
*   **`P6.1-04` (Absence Non-Equivalence to Benign):** Unobserved entities must evaluate to non-zero uncertainty mass ($u > 0$); lack of telemetry must never be recorded as verified operational health.
*   **`P6.1-05` (Staleness Preservation):** When wall-clock time passes $t_v$, the state variable transitions to $\mathbf{STALE}$. Stale state is preserved in the audit log but blocked from counterfactual consumption.
*   **`P6.1-06` (Conflict Preservation):** Contradictory assertions must be preserved as $\mathbf{CONFLICT}$ with explicit conflict mass; silent overwrite via Last-Write-Wins (LWW) is strictly prohibited.
*   **`P6.1-07` (Immutable Target Incarnation Binding):** Every state variable must bind to an immutable `entity_uid` and monotonic generation counter $g$. Telemetry from generation $g$ cannot attach to $g' > g$.
*   **`P6.1-08` (Transitive Provenance Traceability):** Derived state variables must maintain cryptographic references to all predecessor Evidence Objects ($O_2$) from which they were calculated.
*   **`P6.1-09` (Decoupled Consistency Planes):** Different state dimensions must enforce distinct consistency models suited to their operational safety requirements; monolithic global consensus is banned.
*   **`P6.1-10` (Tombstone Immortality):** An entity marked with a deletion tombstone cannot be resurrected by late-arriving telemetry bearing an older or equal generation counter.
*   **`P6.1-11` (Non-Destructive Historical Snapshots):** Late-arriving evidence modifies processing-time state snapshot ($t_p'$) without retroactively altering audited historical snapshots ($t_p$).
*   **`P6.1-12` (Conflict Mass Bounding):** If a target entity's conflict mass exceeds threshold $\tau_{\text{conflict}} = 0.5$, automated high-impact containment ($E4$–$E5$) must be blocked by the runtime shield.
*   **`P6.1-13` (Cross-Domain Identity Coherence):** The entity identity must preserve explicit mappings across Kubernetes Pod UIDs, cgroup UUIDs, Linux `pidfd` descriptors, and SPIFFE SVIDs.
*   **`P6.1-14` (Declared vs Observed Drift Separation):** Discrepancies between Declared State and Observed State must be recorded as operational drift, distinct from adversarial compromise.
*   **`P6.1-15` (Policy Version Provenance Binding):** All authorization and assessment state variables must bind the active policy version under which they were generated.
*   **`P6.1-16` (No Inferred Execution Authority):** The presence of a high-confidence compromise assessment in $S_{\text{assess}}$ does not confer execution authority; authority requires a Problem 5 capability.
*   **`P6.1-17` (Dynamic Bounded State Representation):** State exposed to downstream engines must be parameterized as $S(t, \Delta)$, representing the best-supported state within lookback window $\Delta$.
*   **`P6.1-18` (Supply-Chain Non-Equivalence to Runtime):** Software build provenance (SLSA/in-toto) certifies static build integrity; it must never be treated as runtime behavioral proof.
*   **`P6.1-19` (Event Ephemerality and Admission Gate):** Raw events ($e$) cannot be ingested directly into the state graph; they must be admitted, verified, and enveloped into Facts ($f$).
*   **`P6.1-20` (Historical Fact Permanence):** Verified facts ($f$) are permanently immutable. Discovery of sensor compromise updates downstream assessment weights but never deletes historical facts.
*   **`P6.1-21` (Assertion Causal Doting):** Every assertion must carry a valid causal dot $\langle \text{node\_id}, c \rangle$ within a Dotted Version Vector to distinguish causal supersession from concurrent conflict without total ordering.
*   **`P6.1-22` (Assessment Evidential Fusion):** Assessments must be computed via formal evidential fusion (Subjective Logic) bound to $N_{\text{eff}}$, preserving explicit uncertainty mass $u$.
*   **`P6.1-23` (Incarnation-Bound Topology Edges):** Relationship edges ($r$) must bind strictly to source and destination generation counters; reincarnation of an endpoint terminates the edge.
*   **`P6.1-24` (Snapshot Merkle Integrity):** State snapshots $S(t, \Delta)$ must be sealed with a Merkle root digest over all active state variables and relationship edges, signed by the evaluating engine.

---

## 3. State 2: P6.2 — Temporal and Causal State Semantics

### 3.1 The First Principle: There is No Single "Time" in K-ARGUS

In a distributed cloud-native security mesh spanning multiple nodes, kernels, network fabrics, and asynchronous control planes, **there is no single physical or logical "now"**. Telemetry arrives delayed, out-of-order, across unsynchronized local hardware timers, and subject to potential clock manipulation by compromised hosts.

K-ARGUS establishes that every temporal statement must be evaluated across **five distinct temporal dimensions**:

```
┌──────────────────────────────────────────────────────────────────────────────────────────────────┐
│                                 THE FIVE TEMPORAL DIMENSIONS                                     │
├─────────────────────┬───────────────────────────┬────────────────────────────────────────────────┤
│ Temporal Coordinate │ Semantic Name             │ Physical / Operational Meaning                 │
├─────────────────────┼───────────────────────────┼────────────────────────────────────────────────┤
│ 1. t_e              │ Event / Effective Time    │ When the physical occurrence occurred at source│
├─────────────────────┼───────────────────────────┼────────────────────────────────────────────────┤
│ 2. t_o              │ Observation Time          │ When the sensor probe captured & enveloped it  │
├─────────────────────┼───────────────────────────┼────────────────────────────────────────────────┤
│ 3. t_r              │ Receive / Ingestion Time  │ When the evidence broker received the packet   │
├─────────────────────┼───────────────────────────┼────────────────────────────────────────────────┤
│ 4. t_p              │ Processing Time           │ When the state reconstruction engine evaluated │
├─────────────────────┼───────────────────────────┼────────────────────────────────────────────────┤
│ 5. t_c              │ Commit / Decision Time    │ When an actuation or state transition committed│
├─────────────────────┼───────────────────────────┼────────────────────────────────────────────────┤
│ V = [t_s, t_f)      │ Validity Interval         │ Time span during which a claim is meant to hold│
└─────────────────────┴───────────────────────────┴────────────────────────────────────────────────┘
```

$$\boxed{ t_e \neq t_o \neq t_r \neq t_p \neq t_c }$$

Under no circumstances may the state engine silently substitute one temporal coordinate for another. Silently substituting receive time ($t_r$) for event time ($t_e$) would invert physical causality, allowing an attacker who delays an alert to appear to have acted after the containment occurred.

---

### 3.2 The Fallacy of Naive Timestamp Comparison

Suppose two observations arrive from different nodes:
$$\text{Node A}: \text{Timestamp } 10{:}00{:}01 \implies \text{process.exec}(/bin/sh)$$
$$\text{Node B}: \text{Timestamp } 10{:}00{:}00 \implies \text{network.connect}(192.168.1.50)$$

Can the state engine conclude that $\text{connect} \prec \text{exec}$?  
**Mathematically and operationally: NO.**

As established by Lamport (1978), physical distributed clocks suffer from uncalibrated drift, asymmetric latency, and NTP jitter. A simple wall-clock comparison ($t_A < t_B$) does **not** establish causal precedence:
$$\boxed{ \text{Timestamp}(A) < \text{Timestamp}(B) \;\not\Longrightarrow\; A \prec B }$$

Adopting Last-Write-Wins (LWW) based on wall clocks creates Threat $T_{29}$ (*Forward Clock Timestamp Hijack*), where an attacker on a compromised node injects telemetry with timestamp $t + 1\text{ hour}$, permanently clobbering alarms from honest sensors.

---

### 3.3 The Three-Tier Ordering Hierarchy

To establish safe, defensible temporal ordering, K-ARGUS defines a three-tier ordering hierarchy:

```
                          TEMPORAL ORDERING HIERARCHY
                                       │
     ┌─────────────────────────────────┼─────────────────────────────────┐
     ▼                                 ▼                                 ▼
1. LOCAL STREAM ORDER            2. EXPLICIT CAUSAL ORDER          3. PHYSICAL INTERVAL ORDER
  (stream_epoch, sequence)         (Lamport Partial Order /           ([t_min, t_max] with
   Deterministic & Infallible       PROV Generation Constraints)       Dispersion Envelopes)
```

#### 3.3.1 Tier 1: Local Stream Sequence Order ($\prec_{\text{local}}$)
Within an authenticated observation stream emitted by a single sensor daemon:
$$\langle \text{epoch}, s_i \rangle \prec_{\text{local}} \langle \text{epoch}, s_j \rangle \iff s_i < s_j$$
*   Sequence numbers are strictly monotonic 64-bit integers.
*   When a sensor crashes or reboots, it increments its $\text{stream\_epoch}$ ($Epoch_{\text{new}} > Epoch_{\text{old}}$), resetting sequence counters to 0 without ambiguity. Sequence numbers across different epochs are strictly incomparable.

#### 3.3.2 Tier 2: Explicit Causal Order ($\prec_{\text{causal}}$)
If Event A causally influenced Event B through explicit message passing, shared state mutation, or derivation:
$$e_A \prec_{\text{causal}} e_B$$
*   **W3C Trace Context Grounding:** Application headers (`traceparent`) convey reported application lineage. However, application-level lineage is not physical proof of causality:
    $$\boxed{ \text{ReportedLineage} \;\not\Longrightarrow\; \text{GroundTruthCausality} }$$
    An attacker can forge or strip trace headers. Trace context establishes reported lineage ($C_2$), but not in-kernel ground-truth causality ($C_4$).
*   **W3C PROV Constraint Ordering:** Provenance relations enforce immutable structural ordering: an entity's creation strictly precedes its usage, and an entity's destruction strictly succeeds its usage.

#### 3.3.3 Tier 3: Physical Time Intervals with Bounded Uncertainty ($\prec_{\text{physical}}$)
Every reported observation timestamp carries a certified clock dispersion bound $\epsilon_{\text{disp}}$ derived from local root NTP/PTP dispersion:
$$T(e) = [t_o - \epsilon_{\text{disp}}, \, t_o + \epsilon_{\text{disp}}]$$
Precedence in physical time is valid **if and only if** the confidence intervals do not intersect:
$$e_1 \prec_{\text{physical}} e_2 \iff (t_o(e_1) + \epsilon_{\text{disp}}(e_1)) < (t_o(e_2) - \epsilon_{\text{disp}}(e_2))$$
If $T(e_1) \cap T(e_2) \neq \emptyset$, physical time alone **cannot** establish order. The ordering must evaluate to $\mathbf{UNKNOWN}$.

---

### 3.4 The 4-Valued Ordering Relation

K-ARGUS strictly rejects forcing distributed events into a total order. The comparison operator between any two events $e_i, e_j$ is formally four-valued:

$$\boxed{ \text{Order}(e_i, e_j) \in \{ \mathbf{BEFORE}, \, \mathbf{AFTER}, \, \mathbf{INCOMPARABLE}, \, \mathbf{UNKNOWN} \} }$$

```
┌────────────────────────────────────────────────────────────────────────────────────────┐
│                               THE 4-VALUED ORDERING RELATION                           │
├────────────────┬───────────────────────────────────────────────────────────────────────┤
│ Ordering State │ Formal Meaning & Operational Consequence                              │
├────────────────┼───────────────────────────────────────────────────────────────────────┤
│ BEFORE         │ e_i provably precedes e_j via local sequence, causal DAG, or disjoint │
│                │ physical intervals: e_i ≺ e_j.                                        │
├────────────────┼───────────────────────────────────────────────────────────────────────┤
│ AFTER          │ e_j provably precedes e_i: e_j ≺ e_i.                                 │
├────────────────┼───────────────────────────────────────────────────────────────────────┤
│ INCOMPARABLE   │ Provably concurrent: both causal contexts are known, but neither      │
│                │ causally dominates the other (e_i ∥ e_j in partial order).            │
├────────────────┼───────────────────────────────────────────────────────────────────────┤
│ UNKNOWN        │ Insufficient metadata: overlapping physical intervals with no causal  │
│                │ linkage. Prevents manufacturing false causal dependencies.            │
└────────────────┴───────────────────────────────────────────────────────────────────────┘
```

#### Cardinal Distinction: Concurrent $\neq$ Unknown
$$\boxed{ \mathbf{CONCURRENT} \neq \mathbf{UNKNOWN} }$$
*   $\mathbf{INCOMPARABLE}$ ($\mathbf{CONCURRENT}$) means the system possesses complete causal vectors for both events, proving that neither influenced the other.
*   $\mathbf{UNKNOWN}$ means the system lacks sufficient metadata to determine whether an influence occurred. Downstream counterfactual simulations in Problem 4 must preserve this ambiguity rather than assuming independence.

---

### 3.5 Causal Assurance Hierarchy ($C_0$ to $C_4$)

To enforce the provenance non-escalation rule, causal assertions carry an explicit assurance tier:

```
┌────────────────────────────────────────────────────────────────────────────────────────┐
│                              CAUSAL ASSURANCE HIERARCHY                                │
├───────────────┬──────────────────────────────┬─────────────────────────────────────────┤
│ Tier Level    │ Formal Label                 │ Evidential Basis & Integrity Level      │
├───────────────┼──────────────────────────────┼─────────────────────────────────────────┤
│ C0            │ No Causal Information        │ Uncorrelated observations from peers.   │
├───────────────┼──────────────────────────────┼─────────────────────────────────────────┤
│ C1            │ Time-Compatible Only         │ Disjoint physical clock intervals only; │
│               │                              │ no transmission mechanism established.  │
├───────────────┼──────────────────────────────┼─────────────────────────────────────────┤
│ C2            │ Reported Lineage             │ Application-supplied metadata (W3C      │
│               │                              │ Trace Context, HTTP traceparent header).│
├───────────────┼──────────────────────────────┼─────────────────────────────────────────┤
│ C3            │ Protocol-Derived Link        │ Network transport telemetry (e.g., TCP  │
│               │                              │ SYN/ACK sequence handshake pairing).    │
├───────────────┼──────────────────────────────┼─────────────────────────────────────────┤
│ C4            │ Strongly Verified In-Kernel  │ eBPF tracepoint capturing direct parent │
│               │                              │ clone/fork/exec or Unix domain socket.  │
└───────────────┴──────────────────────────────┴─────────────────────────────────────────┘
```

---

### 3.6 Malicious and Byzantine Clock Defense

A compromised sensor node can craft arbitrary timestamps:
$$\text{Compromised Sensor} \implies t_{\text{reported}} = \text{yesterday} \quad \lor \quad t_{\text{reported}} = \text{tomorrow}$$

Therefore, K-ARGUS establishes:
$$\boxed{ \text{SignedTimestamp} \;\not\Longrightarrow\; \text{TrustedTimestamp} }$$
A cryptographic signature proves the *origin and payload integrity* of a message; it does **not** prove that the sensor's physical clock was synchronized or honest.

**The Multi-Timestamp Invariant:**  
Every observation records both its reported observation time $t_o$ and the ingestion broker's local arrival timestamp $t_r$. If $|t_o - t_r| > \Delta t_{\text{drift\_max}}$:
1.  The observation is tagged with an anomalous clock-skew descriptor.
2.  Its temporal ordering grade is demoted to $\mathbf{UNKNOWN}$ for cross-node physical comparisons.
3.  Its local sequence order within its own stream epoch remains valid.

---

### 3.7 The State Temporal Frontier ($F_S$)

In stream processing (e.g., Apache Flink), watermarks advance progress through event time based on the slowest input stream: $W = \min_i \{ W_i \}$. In an adversarial security system, however:
*   A compromised or partitioned node could permanently halt, pinning $W = 0$ and paralyzing the entire cluster.
*   Conversely, advancing watermarks arbitrarily risks dropping late evidence of slow, multi-stage APT attacks.

K-ARGUS formalizes the **State Temporal Frontier ($F_S$)**:
$$\boxed{ F_S = \langle t_{\text{frontier}}, \text{Scope}, \mathcal{S}_{\text{active}}, \mathcal{S}_{\text{silent}}, \text{Coverage}, \text{Uncertainty} \rangle }$$
*   $t_{\text{frontier}}$: Semantic event-time horizon through which the active sources $\mathcal{S}_{\text{active}}$ have provided complete telemetry.
*   $\mathcal{S}_{\text{silent}}$: Set of partitioned or silent sensor streams that have lagged behind.
*   $\text{Coverage} \in [0, 1]$: Ratio of reporting topology nodes.
*   $\text{Uncertainty} \in [0, 1]$: Bounded epistemic risk reflecting missing nodes.

A temporal frontier expresses **coverage and progress**, NOT an absolute guarantee that no future events with $t_e \le t_{\text{frontier}}$ will ever arrive.

---

### 3.8 Late Evidence and Historical Action Immutability

When delayed evidence $e_{\text{late}}$ arrives with $t_e \le t_{\text{frontier}}$:
1.  **State Projection Update:** The current state projection $S(t, \Delta)$ is recomputed, updating assessments and conflict descriptors.
2.  **Historical Action Immutability:** An executed physical containment action ($O_6$) **CANNOT BE RETROACTIVELY ERASED OR REWRITTEN**:
    $$\boxed{ \text{ActionOccurred}(a, t_c) \text{ is Permanently Immutable} }$$

```
    t0: Exploit Occurs          t1: Partial Evidence          t2: Isolation Executed
─────────┼───────────────────────────┼───────────────────────────┼────────────────────────► Time
                                     │                           │
                               Assessment High              Capability O5 Minted;
                               Compromise                   IPTables Quarantine Dropped
                                                                 │
                                                                 ▼ (t3: Delayed Evidence arrives)
                                                            t3: Proves Target was Innocent!
                                                                 │
                                                                 ▼
                               ┌────────────────────────────────────────────────────────┐
                               │ 1. Historical receipt O6 REMAINS PERMANENTLY INTACT    │
                               │ 2. Audit ledger records "Intervention Under Assessment"│
                               │ 3. State engine generates Compensating Saga (Problem 5)│
                               │ 4. Target quarantine lifted with audited explanation   │
                               └────────────────────────────────────────────────────────┘
```

Late evidence triggers **Compensating Sagas** ($O_6$), but never alters historical reality.

---

### 3.9 State 2 Temporal Invariants (`P6.2-01` to `P6.2-12`)

*   **`P6.2-01` (Local Stream Sequence Determinism):** Events within the same stream epoch and authenticated producer have a strictly deterministic local order: $(e, s_1) \prec_{\text{local}} (e, s_2) \iff s_1 < s_2$.
*   **`P6.2-02` (Explicit Causal Monotonicity):** An event $e_A$ causally precedes $e_B$ ($e_A \prec_{\text{causal}} e_B$) only if an explicit causal dependency, parent message reference, or derivation edge exists.
*   **`P6.2-03` (Physical Clock Interval Precedence):** Physical timestamp precedence $e_1 \prec_{\text{physical}} e_2$ requires non-overlapping confidence intervals: $(t_o(e_1) + \epsilon_{\text{disp}}(e_1)) < (t_o(e_2) - \epsilon_{\text{disp}}(e_2))$.
*   **`P6.2-04` (No Manufactured Total Order):** Concurrent ($e_1 \parallel e_2$) or indeterminate events must never be assigned causal precedence by storage-layer sorting keys or database row order.
*   **`P6.2-05` (Entity Generation Scoping):** An event timestamped during entity generation $g$ applies strictly to generation $g$ and carries zero validity for $g' \neq g$.
*   **`P6.2-06` (Stream Epoch Isolation):** Sequence numbers are valid only within their stream epoch. When a sensor restarts, it must bump its stream epoch.
*   **`P6.2-07` (Five-Dimension Temporal Separation):** Event time ($t_e$), observation time ($t_o$), receive time ($t_r$), processing time ($t_p$), and commit time ($t_c$) must never be substituted for one another.
*   **`P6.2-08` (Historical Action Immutability):** Late-arriving telemetry may update current state projections, but can never alter or erase historical containment receipts ($O_6$).
*   **`P6.2-09` (Frontier Non-Absoluteness):** A State Temporal Frontier ($F_S$) represents processing progress and coverage; it does not guarantee the absence of late-arriving evidence.
*   **`P6.2-10` (Temporal Order Non-Equivalence to Causation):** Demonstrating that $t_e(e_1) < t_e(e_2)$ does not prove that $e_1$ caused $e_2$ ($e_1 \prec_t e_2 \not\implies e_1 \to e_2$).
*   **`P6.2-11` (Causal Non-Equivalence to Evidence Redundancy):** A causal link between events does not imply that their evidence sources are dependent under Problem 2 ($N_{\text{eff}}$).
*   **`P6.2-12` (Signed Timestamp Non-Truth):** A digital signature certifies message authorship and integrity, not physical clock veracity.

---

## 4. State 3: P6.3 — Identity, Incarnation, Generation, and Version Semantics

### 4.1 The Fundamental Problem: Identity Overload in Cloud-Native Systems

In modern Kubernetes and containerized infrastructure, traditional systems overload "identity" into a single name or database ID. This creates catastrophic vulnerabilities in security state reconstruction:
*   **Recycled Names:** Pod `payment-api-7b8c` crashes and is re-created with the same name, IP, and namespace. If telemetry from the old instance attaches to the new instance, an innocent workload is quarantined ($T_{32}$).
*   **Recycled PIDs:** Linux process IDs wrap around rapidly under high-fork workloads. An eBPF probe referencing PID `4128` may inadvertently target a completely different binary started milliseconds later.
*   **Rebooted Nodes:** A physical host reboots, generating identical hardware IDs but a new kernel session.
*   **Sensor Restarts:** A monitoring agent reboots and resets its sequence counter to 0.

To solve this, K-ARGUS decomposes identity across **five strictly decoupled dimensions**:

$$\boxed{ \text{LogicalIdentity } (LID) \neq \text{ObjectIncarnation } (IID) \neq \text{DesiredRevision } (RID) \neq \text{StreamEpoch } (SE) \neq \text{CryptoPrincipal } (CryptoID) }$$

```
┌──────────────────────────────────────────────────────────────────────────────────────────────────┐
│                                 THE FIVE IDENTITY DIMENSIONS                                     │
├─────────────────────┬───────────────────────────┬────────────────────────────────────────────────┤
│ Identity Layer      │ Formal Identifier         │ Operational & Semantic Meaning                 │
├─────────────────────┼───────────────────────────┼────────────────────────────────────────────────┤
│ 1. Logical Identity │ LID (e.g., SPIFFE URI)    │ Enduring workload / service concept across time│
├─────────────────────┼───────────────────────────┼────────────────────────────────────────────────┤
│ 2. Incarnation      │ IID (e.g., Pod UID,       │ Concrete, physical runtime occurrence          │
│                     │ cgroup + pidfd birth time)│ bounded by creation and termination            │
├─────────────────────┼───────────────────────────┼────────────────────────────────────────────────┤
│ 3. Revision         │ RID (e.g., K8s gen,       │ Specification / configuration generation of the│
│                     │ Git commit digest)        │ workload's desired state                       │
├─────────────────────┼───────────────────────────┼────────────────────────────────────────────────┤
│ 4. Stream Epoch     │ SE (uint64 monotonic)     │ Lifecycle instance of the observing sensor     │
├─────────────────────┼───────────────────────────┼────────────────────────────────────────────────┤
│ 5. Crypto Principal │ CryptoID (Trust Domain,   │ Cryptographic identity and credential bundle   │
│                     │ SVID, Certificate Digest) │ used for authentication                        │
└─────────────────────┴───────────────────────────┴────────────────────────────────────────────────┘
```

---

### 4.2 Names as Non-Authoritative Aliases

Human-readable names (`payment-api`, `payments.default.svc.cluster.local`, `pod/worker-0`) are **aliases**, not historical identities:
$$\boxed{ \text{Name} \;\not\Longrightarrow\; \text{HistoricalIdentity} }$$

*   A name may be reused after an object is deleted.
*   During rolling deployments, multiple distinct runtime incarnations simultaneously share the exact same service name.
*   A name can never serve as a primary key in state reconstruction or capability authorization.

---

### 4.3 Ambiguity Preservation & Identity Assurance States

When an observation arrives, the state engine executes an entity resolution mapping $\mathcal{B}(e \to E)$. If the observation lacks sufficient cryptographic or kernel descriptors to identify a unique entity incarnation:
$$\boxed{ \text{UnableToUniquelyBind} \;\Longrightarrow\; \text{DoNotInventIdentity} }$$

The binding status must be classified into one of five explicit assurance states:

```
┌────────────────────────────────────────────────────────────────────────────────────────┐
│                              IDENTITY ASSURANCE STATES                                 │
├───────────────┬────────────────────────────────────────────────────────────────────────┤
│ State         │ Formal Meaning & Operational Rule                                      │
├───────────────┼────────────────────────────────────────────────────────────────────────┤
│ EXACT         │ Authoritative, immutable 1-to-1 binding (e.g., Linux pidfd birth time, │
│               │ Kubernetes Pod UID, container cgroup UUID). Required for E4–E5 actions.│
├───────────────┼────────────────────────────────────────────────────────────────────────┤
│ DERIVED       │ Binding proven through an unbroken, authenticated chain of mappings.   │
├───────────────┼────────────────────────────────────────────────────────────────────────┤
│ PROBABLE      │ Strong statistical evidence, but lacks unique cryptographic anchor.    │
├───────────────┼────────────────────────────────────────────────────────────────────────┤
│ AMBIGUOUS     │ Multiple live runtime entities match the telemetry attributes.        │
│               │ Preserved as uncertainty; automated containment is blocked.            │
├───────────────┼────────────────────────────────────────────────────────────────────────┤
│ UNKNOWN       │ Insufficient telemetry to bind to any entity.                          │
└───────────────┴────────────────────────────────────────────────────────────────────────┘
```

---

### 4.4 Linux Runtime Identity Grounding

At the Linux kernel boundary, traditional identifiers are ephemeral and vulnerable to reuse:
$$\boxed{ \text{PID} \neq \text{ProcessIdentity} \quad \text{and} \quad \text{cgroup\_path} \neq \text{ContainerIdentity} }$$

To achieve $\mathbf{EXACT}$ assurance at the runtime layer, K-ARGUS binds process identity to a 4-tuple immutable kernel anchor:
$$\text{ProcessIdentityAnchor} = \langle \text{HostID}, \, \text{BootUUID}, \, \text{cgroup\_uuid}, \, \text{pidfd\_birth\_time\_ns} \rangle$$
*   **`BootUUID`:** Sourced from `/proc/sys/kernel/random/boot_id`; guarantees that host reboots invalidate all prior local process identities.
*   **`pidfd_birth_time_ns`:** Sourced from `pidfd_open(2)` / kernel task structure; ensures that even if a PID wraps around in microseconds, the birth timestamp distinguishes the new process from the old process.

---

### 4.5 Three Revision States: Desired vs Observed vs Actual

To eliminate the conflation between declared intent and running code, K-ARGUS tracks three distinct revision states for every logical workload:

```
                      REVISION DRIFT HIERARCHY
                                 │
            ┌────────────────────┼────────────────────┐
            ▼                    ▼                    ▼
     R_D: DESIRED         R_O: OBSERVED        R_A: ACTUAL
     (GitOps Spec /       (Kubelet API         (In-Memory Kernel
      K8s Generation)      observedGeneration)  Binary Hash)
```

1.  **$R_D$ (Desired Revision):** The declared configuration in Git / Kubernetes manifests.
2.  **$R_O$ (Observed Revision):** The revision that the control plane believes it has deployed (`status.observedGeneration`).
3.  **$R_A$ (Applied / Actual Revision):** The actual in-memory executable hash and environment variables verified by kernel eBPF probes.

**DevSecOps Drift Invariant:**  
$$\text{Drift} \iff (R_D \neq R_O) \;\lor\; (R_O \neq R_A)$$
Operational drift represents a discrepancy in the software lifecycle; it is explicitly logged as configuration drift, distinct from adversarial compromise.

---

### 4.6 The Cross-System Identity Mapping Graph

Because cloud-native systems operate across multiple distinct identity namespaces, K-ARGUS maintains an explicit, versioned **Identity Mapping Graph**:

$$\boxed{ \text{MapsTo}(A, B, [t_{\text{start}}, t_{\text{end}})) \quad \text{with status } \in \{ \mathbf{VERIFIED}, \mathbf{SUPPORTED}, \mathbf{AMBIGUOUS}, \mathbf{UNKNOWN}, \mathbf{INVALIDATED} \} }$$

```
   Logical Workload (LID: spiffe://prod/payment)
          │
          │ has-incarnation
          ▼
   Runtime Instance (IID: k8s-pod-uid-4a8f)
          │
          ├── hosts ──────────────► Linux Process (pidfd_birth: 1728394012948)
          ├── runs ───────────────► Container (cgroup_uuid: c9f1-88ab)
          ├── executes ───────────► Container Image (sha256:4a0e...)
          │                                │
          │                                │ produced-by
          │                                ▼
          │                         SLSA Build Provenance (sha256:91bc...)
          │
          └── presents ───────────► SPIFFE SVID (Cert Digest: sha256:d81e...)
```

Every mapping edge carries its own cryptographic provenance, sensor attribution, and temporal validity interval $[t_{\text{start}}, t_{\text{end}})$. When a container terminates, its mapping transitions to $\mathbf{INVALIDATED}$, preventing historical telemetry from attaching to recycled PIDs.

---

### 4.7 Generation Risk Isolation vs Logical Risk Propagation

A foundational question in distributed security state reconstruction is:  
*If Pod Incarnation 1 is compromised and replaced by Pod Incarnation 2, does Incarnation 2 inherit the compromise status?*

K-ARGUS establishes two complementary rules:

#### Rule 1: Incarnation Risk Isolation (Anti-Contamination)
$$\boxed{ \text{SecurityState}(IID_1) \;\not\Longrightarrow\; \text{SecurityState}(IID_2) }$$
A newly scheduled pod incarnation starts with a clean behavioral assessment. It does **not** inherit malware flags, socket bans, or execution restrictions placed on the terminated incarnation. This prevents permanent rolling-update contamination.

#### Rule 2: Logical Risk Propagation (Supply-Chain / Deployment Tracking)
If incarnations $IID_1, IID_2, IID_3$ from the same deployment repeatedly exhibit compromise:
$$\text{Risk}_{\text{logical}}(LID) \propto \sum_{k} \text{CompromiseCount}(IID_k)$$
The higher-level *Logical Workload* ($LID$) and *Deployment* accumulate risk. This signals that the vulnerability lies in the container image, configuration, or supply-chain artifact ($R_D$), justifying a cluster-level deployment rollback rather than endless pod-level restarts.

---

### 4.8 Capability Target Binding ($O_5$)

In Problem 5, execution capabilities ($O_5$) authorize containment interventions. In light of P6.3, capability target binding is strictly formalized:

$$\boxed{ \text{Target} = \langle \text{Scope}, \, \text{Kind}, \, LID, \, IID, \, RID, \, \text{AuthorityEpoch} \rangle }$$

*   A capability issued for incarnation $IID_1$ **cannot** be executed against incarnation $IID_2$.
*   If an actuation request reaches a target PEP after a pod restart, the target PEP admission gate ($\Phi_{\text{admit}}$ from Problem 5) detects $IID_{\text{current}} \neq IID_{\text{capability}}$ and immediately rejects execution with a `TARGET_INCARNATION_MISMATCH` receipt ($O_6$).

---

### 4.9 State 3 Identity Invariants (`P6.3-01` to `P6.3-17`)

*   **`P6.3-01` (Name Non-Authority):** Human-readable names are non-authoritative locators; they can never establish historical entity identity.
*   **`P6.3-02` (Explicit Namespace Scoping):** Every identifier must be interpreted within an explicit, authenticated namespace and trust domain.
*   **`P6.3-03` (Logical vs Incarnation Separation):** A logical workload ($LID$) and a concrete runtime instance ($IID$) are distinct entities and must never share the same identifier.
*   **`P6.3-04` (Revision vs Incarnation Separation):** A desired-state configuration change ($RID$) does not automatically imply a new runtime incarnation ($IID$).
*   **`P6.3-05` (Stream Epoch vs Workload Separation):** A sensor's stream epoch ($SE$) identifies the monitoring daemon's lifecycle, not the observed workload's lifecycle.
*   **`P6.3-06` (Cryptographic Principal vs Runtime Separation):** A SPIFFE credential proves identity within a trust domain; it does not prove which physical runtime incarnation holds it without an explicit binding.
*   **`P6.3-07` (Attribute Non-Equivalence to Identity):** Two entities sharing identical attributes (image, namespace, port, labels) remain distinct runtime incarnations.
*   **`P6.3-08` (Explicit Cross-System Mapping):** Mappings between Kubernetes UIDs, Linux cgroups, process PIDs, and SPIFFE IDs must be maintained as explicit graph edges.
*   **`P6.3-09` (Mapping Provenance and Validity):** Every identity mapping edge must carry cryptographic provenance and an explicit temporal validity interval $[t_{\text{start}}, t_{\text{end}})$.
*   **`P6.3-10` (Incarnation Evidence Isolation):** Telemetry referencing incarnation $I_1$ cannot attach to incarnation $I_2$.
*   **`P6.3-11` (Historical Binding Immutability):** An identity mapping verified for a historical interval cannot be rewritten by subsequent telemetry.
*   **`P6.3-12` (Ambiguity Preservation):** Telemetry that cannot be uniquely resolved must be marked $\mathbf{AMBIGUOUS}$ or $\mathbf{UNKNOWN}$; guessing or synthesizing IDs is strictly prohibited.
*   **`P6.3-13` (Exact Binding Required for Containment):** Automated high-impact containment ($E4$–$E5$) requires verified $\mathbf{EXACT}$ target incarnation binding.
*   **`P6.3-14` (Incarnation Risk Non-Inheritance):** Behavioral compromise state on a terminated incarnation does not automatically transfer to a newly scheduled incarnation.
*   **`P6.3-15` (Logical Risk Accumulation):** Repeated compromise across multiple incarnations of the same logical workload elevates logical and deployment risk.
*   **`P6.3-16` (Scoped Version Comparison):** Versions and generations can only be compared within their defined resource namespace and semantic versioning grammar.
*   **`P6.3-17` (Identity Non-Equivalence to Behavioral Trust):** A valid cryptographic identity proves authenticated membership under its authority model; it does not prove benign runtime behavior.

---

## 5. State 4: P6.4 — Conflict, Supersession, and Invalidation Semantics

### 5.1 The Core Principle: Conflict is Not "Winner Selection"

In naive distributed architectures, conflicting updates are collapsed via simplistic heuristics such as Last-Write-Wins (LWW) or highest source ID. In an adversarial, security-critical runtime, **forcing a single winner creates catastrophic vulnerabilities**: an attacker with a forward-skewed clock permanently suppresses alarms, or a partition clobbers authentic evidence.

K-ARGUS establishes that conflict is not a binary decision to pick a winner:
$$\boxed{ C_1, C_2 \longrightarrow \text{Relationship}(C_1, C_2) \longrightarrow \text{ResolutionPolicy} \longrightarrow \text{StateProjection} }$$

When two claims appear contradictory:
$$\text{Claim}_1: X = \mathbf{HEALTHY} \quad \text{vs} \quad \text{Claim}_2: X = \mathbf{COMPROMISED}$$
There are **six distinct semantic explanations**:
1.  **Case A (Temporal Succession):** $X = \mathbf{HEALTHY} \in [10{:}00, 10{:}05)$ and $X = \mathbf{COMPROMISED} \in [10{:}05, 10{:}10)$. There is zero conflict; the physical state legitimately transitioned over time.
2.  **Case B (Delayed Observation):** Both claims concern the exact same time interval, but one arrived late over a congested link. This is a genuine distributed state conflict.
3.  **Case C (Asymmetric Scopes):** Claim 1 asserts $X$ is healthy from the host kernel perspective; Claim 2 asserts $X$ is compromised from an external network IDS perspective. Both claims coexist simultaneously because they describe different observation predicates.
4.  **Case D (Different Incarnations):** Claim 1 applies to $X_{g=1}$ (terminated Pod instance); Claim 2 applies to $X_{g=2}$ (recreated Pod instance). There is zero conflict.
5.  **Case E (Revocation):** Claim 1 was signed by a sensor whose key was subsequently revoked. Claim 1 is invalidated and removed from current operational usability.
6.  **Case F (Unresolved Contradiction):** Both claims remain validly attributed, correctly scoped, and overlapping, with no causal dominance. The state engine **MUST PRESERVE THIS CONFLICT AS UNRESOLVED**:
    $$\boxed{ \text{Resolve}(C_1, C_2) = \mathbf{UNRESOLVED} }$$

---

### 5.2 Cross-Domain Technical Grounding

*   **Kubernetes Concurrency vs Security Truth:** Kubernetes uses `resourceVersion` for optimistic locking (HTTP 409 Conflict) and Server-Side Apply for field ownership. However:
    $$\boxed{ \text{ConcurrencyConflict} \neq \text{TruthConflict} \quad \text{and} \quad \text{FieldOwnership} \neq \text{OwnerOfTruth} }$$
    An agent owning an observation field in Kubernetes does not make its contents ground truth in physical reality.
*   **Git Three-Way Merge:** Git compares $\text{Base}, A, B$. Disjoint property changes merge cleanly; overlapping incompatible modifications are explicitly flagged as unresolved conflicts. K-ARGUS adopts explicit conflict retention rather than pretending all security state merges cleanly.
*   **Riak Dotted Version Vectors & Siblings:** Riak uses Dotted Version Vectors (DVV) to distinguish causal descendants ($C_1 \prec C_2$) from concurrent claims ($C_1 \parallel C_2$). When concurrent claims exist, Riak preserves them as siblings.
*   **Causal Dominance is NOT Truth:**
    $$\boxed{ C_1 \prec C_2 \;\not\Longrightarrow\; \text{Truth}(C_2) }$$
    If an attacker compromises a host at $t_2$, the attacker's false claim $C_2$ causally succeeds the honest claim $C_1$, but $C_2$ is not true.
*   **Rejection of Last-Write-Wins (LWW):** DynamoDB uses LWW for eventually consistent tables. In security state, LWW enables Threat $T_{29}$ (attacker clock manipulation) and Threat $T_{30}$ (silent overwrite of compromise alerts). LWW is banned for security assertions.

---

### 5.3 The Five Primary Conflict Classes

K-ARGUS formally classifies pairs of competing claims into five distinct semantic outcomes:

```
┌────────────────────────────────────────────────────────────────────────────────────────┐
│                                 THE FIVE CONFLICT CLASSES                              │
├───────────────┬──────────────────────────────┬─────────────────────────────────────────┤
│ Class         │ Formal Algebraic Relation    │ Operational Semantics & State Action    │
├───────────────┼──────────────────────────────┼─────────────────────────────────────────┤
│ C0 Compatible │ Compatible(C_A, C_B)         │ Both claims coexist without friction    │
│               │                              │ (e.g., disjoint attributes or scopes).  │
├───────────────┼──────────────────────────────┼─────────────────────────────────────────┤
│ C1 Superseded │ C_old ≺ C_new                │ C_new is an established successor of    │
│               │                              │ C_old; C_old becomes historical.        │
├───────────────┼──────────────────────────────┼─────────────────────────────────────────┤
│ C2 Concurrent │ C_A ∥ C_B                    │ Both claims apply to the same slot but   │
│               │                              │ have no causal order. Preserved as      │
│               │                              │ competing siblings in V_competing.      │
├───────────────┼──────────────────────────────┼─────────────────────────────────────────┤
│ C3 Invalidated│ Invalidate(C, t)             │ An authoritative condition revokes the  │
│               │                              │ claim. Historical record preserved;     │
│               │                              │ current usability set to false.         │
├───────────────┼──────────────────────────────┼─────────────────────────────────────────┤
│ C4 Unresolved │ Resolve(C_A, C_B) =          │ Contradictory claims cannot be reconciled│
│               │ UNRESOLVED                   │ by policy. Escalates conflict mass m_c. │
└───────────────┴──────────────────────────────┴─────────────────────────────────────────┘
```

---

### 5.4 Supersession vs Invalidation: The Fundamental Distinction

A foundational rule of K-ARGUS is that **supersession and invalidation are distinct operations**:

```
           SUPERSESSION (C_old ≺ C_new)                      INVALIDATION (Revocation of C)
┌───────────────────────────────────────────────┐   ┌───────────────────────────────────────────────┐
│ • A newer, valid value replaces an older one. │   │ • An authoritative revocation condition acts │
│ • Example: DesiredReplicas = 3 becomes 5.     │   │   on a previously accepted claim.             │
│ • C_old was valid in past; C_new valid now.   │   │ • Example: Sensor signing key compromised.    │
│ • HistoricalValidity = True                   │   │ • HistoricalValidity = True (It happened!)    │
│ • CurrentUsability(C_old) = False             │   │ • CurrentUsability(C) = False (Do not trust!) │
└───────────────────────────────────────────────┘   └───────────────────────────────────────────────┘
```

$$\boxed{ \text{HistoricalValidity} \neq \text{CurrentUsability} }$$

#### Invalidation NEVER Erases Historical Evidence
$$\boxed{ \text{Invalidation NEVER Erases Historical Evidence} }$$
When a sensor key is revoked, the state engine does **not** delete historical observations. It records:
$$\text{Claim } C \implies \text{status} = \mathbf{INVALIDATED}, \quad \text{reason} = \text{KEY\_COMPROMISE}, \quad t_{\text{inval}} = t_{\text{revoke}}$$
Erasing historical telemetry would corrupt the audit trail and prevent post-incident forensics.

#### Explicit Revocation Scopes
A revocation descriptor must explicitly define its target scope:
$$\text{RevocationScope} \in \{ \text{Claim}, \, \text{EvidenceSource}, \, \text{Assessment}, \, \text{Credential}, \, \text{Capability}, \, \text{Entity}, \, \text{Generation}, \, \text{PolicyVersion}, \, \text{AuthorityEpoch} \}$$

---

### 5.5 Bounded Siblings and Conflict Mass as First-Class State

To prevent Threat $T_{40}$ (*State Graph Explosion*) where an adversary manufactures millions of synthetic concurrent claims to trigger out-of-memory panics (as seen in Riak sibling explosions), K-ARGUS enforces a **Conflict Cardinality Budget**:

$$\text{SiblingCount}(v) \le K_{\text{max\_siblings}} \quad (\text{Default } K = 16)$$
$$\text{Cost}_{\text{conflict}}(T) \le B_{\text{conflict}}$$

When the conflict budget is exceeded:
$$\boxed{ \text{Budget Exceeded} \;\Longrightarrow\; \text{StateProjection} \leftarrow \mathbf{UNRESOLVED} + \mathbf{DEGRADED\_MODE} }$$
The state engine halts sibling accumulation, caps memory usage, sets conflict mass $m_{\text{conflict}} = 1.0$, and notifies the runtime shield to fail closed.

#### Conflict Mass Descriptor
Conflict is maintained as a first-class state descriptor:
$$\mathcal{C} = \langle \text{ConflictCount}, \, \text{ConflictTypes}, \, \text{ConflictScope}, \, \text{ConflictAge}, \, \text{ConflictSources}, \, m_{\text{conflict}} \rangle$$
An anomalous spike in conflict mass ($m_{\text{conflict}} > 0.5$) triggers automated containment holds without guessing a winner.

---

### 5.6 Anti-Pattern: Rejection of "Trusted Source Wins"

$$\boxed{ \text{HigherSourceTrust} \;\not\Longrightarrow\; \text{AutomaticallyCorrectClaim} }$$
If Sensor A (trust score 0.95) asserts $X = \mathbf{BENIGN}$ while Sensor B (trust score 0.70) asserts $X = \mathbf{COMPROMISED}$, the state engine **does not** automatically pick Sensor A. Sensor A may be network-blind, stale, or experiencing eBPF filter drops, while Sensor B has direct kernel syscall tracepoint visibility. Trust scores shape Subjective Logic fusion; they do not erase semantic conflict.

---

### 5.7 Typed Conflict Algebra & The 10-Step Resolution Pipeline

Conflict resolution is strictly type-dependent:
*   **Set-Valued Attributes (e.g., observed IP connections):** Merge via Set Union ($\cup$).
*   **Monotonic Counters (e.g., packet drops, invocation counts):** Merge via Monotonic Max or Addition ($\max(c_1, c_2)$).
*   **Lifecycle States (e.g., Pod phases):** Merge via Valid State-Machine Transitions ($\mathbf{PENDING} \to \mathbf{RUNNING} \to \mathbf{TERMINATED}$). Invalid backwards transitions are rejected as stale.
*   **Security Assessments (e.g., threat posture):** Preserve competing opinions in $\mathcal{V}_{\text{competing}}$, trigger evidential fusion (Subjective Logic).
*   **Revocation / Tombstones:** Merge via Monotonic Invalidation ($\mathbf{INVALIDATED} \sqcup \mathbf{ACTIVE} = \mathbf{INVALIDATED}$).

```
                             THE 10-STEP RESOLUTION PIPELINE
                                            │
     1. Bind(C) ────────────────────────────┼──► Resolves Entity Incarnation UID & gen
     2. TemporalValid(C) ───────────────────┼──► Verifies 5-point temporal interval
     3. HistoryRel(C, C_existing) ──────────┼──► Identifies stream epoch & sequence
     4. ScopePredicate(C) ──────────────────┼──► Matches semantic property slot
     5. ValidityCheck(C) ───────────────────┼──► Verifies signature & revocation status
     6. CausalRelation(C_i, C_j) ───────────┼──► Checks DVV causal dots (prec vs parallel)
     7. Classify(C_i, C_j) ─────────────────┼──► Maps to C0, C1, C2, C3, or C4
     8. Resolve_schema(C_i, C_j) ───────────┼──► Applies typed algebra (Set, Counter, FSM)
     9. AppendHistory(C) ───────────────────┼──► Writes immutable claim to audit ledger H_t
    10. MaterializeProjection(S_t) ─────────┴──► Computes usable operational projection P_t
```

---

### 5.8 Dual Output Architecture: Immutable History vs Operational Projection

The conflict engine maintains two strictly decoupled representations:

$$\boxed{ \text{Immutable History } H_t \quad \text{vs} \quad \text{Operational Projection } P_t = \text{Resolve}(H_t, \text{Policy}_t) }$$

The set of active, usable claims for semantic slot $x$ at time $t$ is:
$$U_x(t) = \{ c \in H_x(t) \mid \text{Valid}(c, t) = 1 \;\land\; \neg\exists c' [c' \succ_{\text{super}} c] \;\land\; \neg\text{Invalidated}(c, t) \}$$
*   If $|U_x(t)| = 1$: Projection is $\mathbf{RESOLVED}$ ($P_x(t) = c.\text{value}$).
*   If $|U_x(t)| > 1$: Projection is $\mathbf{CONTESTED}$ ($P_x(t) = \mathbf{UNRESOLVED}$, $\mathcal{V}_{\text{competing}} = U_x(t)$).

---

### 5.9 State 4 Conflict Invariants (`P6.4-01` to `P6.4-17`)

*   **`P6.4-01` (No Universal Winner):** There is no globally valid Last-Write-Wins (LWW) resolver for K-ARGUS security state.
*   **`P6.4-02` (Causal Dominance Non-Truth):** Causal succession does not prove epistemic truth: $C_1 \prec C_2 \not\implies \text{Truth}(C_2)$.
*   **`P6.4-03` (Classification Precedes Resolution):** Competing claims must be classified into a formal conflict class (C0–C4) before any merge rule is applied.
*   **`P6.4-04` (Schema-Specific Conflict Algebra):** State fields must resolve conflicts according to their declared schema algebra (set, counter, FSM, belief mass).
*   **`P6.4-05` (Concurrent Claim Preservation):** Concurrent claims ($C_1 \parallel C_2$) must be preserved as competing siblings rather than arbitrarily discarded.
*   **`P6.4-06` (Explicit Supersession Basis):** A claim supersedes another only under an explicit semantic rule (causal dominance, valid FSM transition, or generation bump).
*   **`P6.4-07` (Historical Permanence under Invalidation):** Authoritative invalidation changes current usability to false, but never deletes the claim from historical history.
*   **`P6.4-08` (Invalidation-Expiry Decoupling):** Temporal expiration ($t_v$) and authoritative invalidation (revocation) are distinct, decoupled operations.
*   **`P6.4-09` (Tombstone Immortality):** Deletion tombstones must prevent stale historical telemetry from resurrecting terminated workloads.
*   **`P6.4-10` (Preservation of the Unknown):** Unresolvable contradictions must evaluate to $\mathbf{UNRESOLVED}$ or $\mathbf{UNKNOWN}$, never an arbitrary coin-flip winner.
*   **`P6.4-11` (Replication Non-Resolution):** The number of gossip peers holding an assertion carries zero weight in resolving a conflict.
*   **`P6.4-12` (Source Trust Non-Resolution):** Higher source trust scores do not automatically select a winning claim during semantic conflict.
*   **`P6.4-13` (Identity Precedence):** Claims referencing different incarnation generations are not in conflict, regardless of identical human-readable names.
*   **`P6.4-14` (Resource-Bounded Conflict Resolution):** Sibling accumulation and conflict processing costs must be strictly bounded ($K_{\text{max\_siblings}}$) to prevent DoS.
*   **`P6.4-15` (History-Projection Separation):** The state engine must maintain immutable observation history ($H_t$) separately from the materialized operational projection ($P_t$).
*   **`P6.4-16` (Monotonic Security Invalidation):** Once authority or evidence is invalidated, stale replicas cannot silently restore its validity.
*   **`P6.4-17` (Action Conflict Isolation):** Competing action proposals must be resolved through Problem 5's authorization state machine, never by generic state merge logic.

---

## 6. State 5: P6.5 — Freshness, Staleness, and Missingness Semantics

### 6.1 The Core Principle: Freshness is Not Age

In naive telemetry systems, freshness is calculated as a single scalar age: $\text{Age}(c, t) = t - t_{\text{observed}}$.  
**This abstraction fails in adversarial security environments:**
*   A Kubernetes desired replica count observed 60 seconds ago is operationally fresh.
*   A Linux kernel process execution tracepoint observed 3 seconds ago may already be dangerously stale during a fast multi-stage exploit.
*   A sensor sending heartbeats every second may be alive, but silently dropping syscall telemetry.

Therefore, K-ARGUS formalizes:
$$\boxed{ \text{Freshness} \neq f(\text{Age}) }$$
$$\boxed{ \text{Freshness} = f(\text{Age}, \, \text{Volatility}, \, \text{Coverage}, \, \text{Source Liveness}, \, \text{Revision}, \, \text{Identity}, \, \text{Validity}, \, \text{Revocation Freshness}) }$$

---

### 6.2 Three Freshness Concepts in Cloud-Native Systems

Synthesizing Kubernetes watch bookmarks, OpenTelemetry event models, and stream-processing watermarks:
1.  **$\text{Freshness}_{\text{object}}$:** How recently the underlying entity physically changed.
2.  **$\text{Freshness}_{\text{stream}}$:** How far the local consumer has caught up with the provider's change stream.
3.  **$\text{Freshness}_{\text{history}}$:** Whether the history buffer is intact without HTTP 410 Gone compaction gaps.

$$\boxed{ \text{Version} \neq \text{Time} \neq \text{Freshness} }$$
A claim can carry revision version 10,000 but be completely stale if the consumer missed subsequent security updates.

---

### 6.3 Missingness Semantics: The Eight Kinds of "Nothing"

A central vulnerability in runtime security is treating absence of telemetry as proof of health.  
K-ARGUS establishes two foundational invariants:
$$\boxed{ \text{NoObservation} \;\not\Longrightarrow\; \text{NegativeObservation} \quad \text{and} \quad \text{Missing} \;\not\Longrightarrow\; \text{Benign} }$$

When the state engine has no current telemetry for entity $X$, it classifies the condition into one of **eight explicit semantic states**:

```
┌────────────────────────────────────────────────────────────────────────────────────────┐
│                              THE EIGHT KINDS OF "NOTHING"                              │
├───────────────────┬────────────────────────────────────────────────────────────────────┤
│ Semantic State    │ Formal Operational Meaning                                         │
├───────────────────┼────────────────────────────────────────────────────────────────────┤
│ 1. ABSENT         │ Verified proof of non-existence (e.g., cgroup directory deleted,   │
│                   │ container runtime emits authenticated termination exit code).      │
├───────────────────┼────────────────────────────────────────────────────────────────────┤
│ 2. NOT_OBSERVED   │ Sensor probe operational and healthy, but no event was generated.  │
├───────────────────┼────────────────────────────────────────────────────────────────────┤
│ 3. UNKNOWN        │ Insufficient telemetry to determine presence or absence.           │
├───────────────────┼────────────────────────────────────────────────────────────────────┤
│ 4. STALE          │ Telemetry exists, but exceeds the query's freshness requirement Δ. │
├───────────────────┼────────────────────────────────────────────────────────────────────┤
│ 5. EXPIRED        │ Explicit validity interval V = [t_s, t_f) has elapsed.            │
├───────────────────┼────────────────────────────────────────────────────────────────────┤
│ 6. GAP            │ Explicit observation gap detected in sequence stream: [t_1, t_2). │
├───────────────────┼────────────────────────────────────────────────────────────────────┤
│ 7. PARTITIONED    │ Sensor node or network route is unreachable / timed out.           │
├───────────────────┼────────────────────────────────────────────────────────────────────┤
│ 8. REVOKED        │ Telemetry arrived, but its signing authority has been invalidated. │
└───────────────────┴────────────────────────────────────────────────────────────────────┘
```

---

### 6.4 Observation Completeness vs Gaps

A consumer that missed events during a network partition must not pretend it has continuous history:
$$\text{Coverage} = [t_0, t_1] \cup [t_2, t_3], \quad \text{Gap} = [t_1, t_2)$$

```
     10:00: Telemetry OK           10:01 - 10:04: Network Partition           10:05: Reconnected
───────────┼────────────────────────────────────┼─────────────────────────────────────┼──────────► Time
           │                                    │                                     │
     Observed Benign                    ATTACK OCCURS IN GAP!                  Telemetry resumes:
                                      (Attacker steals keys)                    Reports Benign
                                                                                      │
                                                                                      ▼
                                            ┌──────────────────────────────────────────────────┐
                                            │ NAIVE SYSTEM: "Last known was benign, latest is  │
                                            │ benign, so target is HEALTHY!" ──► FATAL BREACH! │
                                            ├──────────────────────────────────────────────────┤
                                            │ K-ARGUS: CoverageGap = [10:01, 10:05)            │
                                            │ State = UNKNOWN_DUE_TO_GAP (Shield blocks action)│
                                            └──────────────────────────────────────────────────┘
```

Gaps must **never** be filled with inferred benign state.

---

### 6.5 The Multidimensional Freshness Vector ($\Phi$)

K-ARGUS strictly rejects compressing freshness into a single scalar score ($F \in [0, 1]$). A single number destroys explainability: a score of `0.85` does not tell the authorization engine whether the timestamp is 2 seconds old or the revocation list is 3 hours expired.

Freshness is represented as an explicit **7-dimensional vector**:

$$\boxed{ \Phi(C, t, Q) = \langle F_t, \, F_{\text{cov}}, \, F_{\text{id}}, \, F_{\text{rev}}, \, F_{\text{policy}}, \, F_{\text{dep}}, \, F_{\text{src}} \rangle }$$

1.  **$F_t$ (Temporal Freshness):** Observation age relative to volatility ($\Delta t = t - t_o$).
2.  **$F_{\text{cov}}$ (Coverage Freshness):** Completeness of required sensor paths ($\text{Complete}, \text{Partial}, \text{Gap}$).
3.  **$F_{\text{id}}$ (Identity Freshness):** Status of target entity incarnation binding ($\mathbf{EXACT}, \mathbf{AMBIGUOUS}, \mathbf{INVALIDATED}$).
4.  **$F_{\text{rev}}$ (Revocation Freshness):** Elapsed time since the active revocation list / CRL / SPIFFE bundle was synced.
5.  **$F_{\text{policy}}$ (Policy Freshness):** Verification that the applied policy matches the current authorization epoch.
6.  **$F_{\text{dep}}$ (Dependency Freshness):** Age and stability of the upstream dependency graph $\Phi(D)$.
7.  **$F_{\text{src}}$ (Source Health):** Heartbeat liveness and buffer saturation of the capturing sensor probe.

---

### 6.6 Query-Scoped Freshness Predicate: Point-of-Use Evaluation

Freshness is evaluated **at the point of use** against the specific requirements of the consuming query or action:

$$\boxed{ \text{Fresh}(S, Q, t) \iff \Phi(S, t, Q) \models \mathcal{R}(Q) }$$

```
┌────────────────────────────────────────────────────────────────────────────────────────┐
│                        ACTION-ASYMMETRIC FRESHNESS REQUIREMENTS                        │
├──────────────────────────┬─────────────────────────────┬───────────────────────────────┤
│ Consuming Operation (Q)  │ Required Freshness Bounds   │ Action upon Freshness Failure │
├──────────────────────────┼─────────────────────────────┼───────────────────────────────┤
│ UI Dashboard Render      │ F_t ≤ 30s, F_cov = Partial  │ Render with "Stale" indicator │
├──────────────────────────┼─────────────────────────────┼───────────────────────────────┤
│ Anomaly Correlation (P4) │ F_t ≤ 5s, F_cov = Complete  │ Widen counterfactual          │
│                          │                             │ uncertainty set M_t           │
├──────────────────────────┼─────────────────────────────┼───────────────────────────────┤
│ Low-Impact Action (E1)   │ F_t ≤ 5s, F_rev ≤ 60s       │ Require local re-check        │
├──────────────────────────┼─────────────────────────────┼───────────────────────────────┤
│ Destructive Action (E5)  │ F_t ≤ 1s, F_cov = Complete, │ STRICT EXECUTION REJECTION    │
│ (Kill Pod / Cgroup Drop) │ F_rev = Live, F_id = EXACT  │ (Target PEP Shield Blocks)    │
└──────────────────────────┴─────────────────────────────┴───────────────────────────────┘
```

#### Dual Temporal Gate: Proposal Time vs Execution Time
$$\text{Safety} \iff \text{FreshAtProposal}(t_{\text{prop}}) \;\land\; \text{FreshAtExecution}(t_{\text{exec}})$$
A capability ($O_5$) minted under fresh state becomes invalid if the target state stales before execution.

---

### 6.7 State Freshness State Machine

Every state variable transitions across an explicit 4-stage lifecycle:

$$\mathbf{FRESH} \xrightarrow[\Delta t > \tau_{\text{warn}}]{} \mathbf{AGING} \xrightarrow[\Delta t > \tau_{\text{stale}}]{} \mathbf{STALE} \xrightarrow[t > t_v]{} \mathbf{EXPIRED}$$
*   **$\mathbf{FRESH}$:** Meets all query requirements $\mathcal{R}(Q)$.
*   **$\mathbf{AGING}$:** Approaching freshness horizon; triggers background telemetry refresh.
*   **$\mathbf{STALE}$:** Fails high-impact execution requirements; remains usable for low-risk analytical queries.
*   **$\mathbf{EXPIRED}$:** Validity interval $V$ ended; unusable without full resynchronization.
*   **Orthogonal Transitions:** Invalidation immediately forces $\mathbf{INVALIDATED}$; sequence gaps force $\mathbf{UNKNOWN\_DUE\_TO\_GAP}$.

---

### 6.8 Integration with Problem 4 (Counterfactual Engine) and Problem 5 (PEP Gate)

1.  **Counterfactual Uncertainty Expansion (Problem 4):**  
    Problem 4 simulates future worlds $P(S_{t+1} \mid S_t, \text{do}(A))$. When freshness degrades:
    $$\mathcal{M}_t = \mathcal{M}(S_t, \, \Phi_t)$$
    $$\boxed{ \text{Degraded Freshness / Coverage} \;\Longrightarrow\; \text{Widen Counterfactual Uncertainty Set } \mathcal{M}_t }$$
    Poor freshness forces Problem 4 to account for a broader set of worst-case adversarial futures, preventing aggressive containment under stale visibility.
2.  **Monotonic Authority Degradation (Problem 5):**
    $$\boxed{ \text{Coverage} \downarrow \;\lor\; \text{Freshness} \downarrow \;\Longrightarrow\; \text{PermittedActionSet} \not\uparrow }$$
    Loss of visibility must **never** expand autonomous execution authority. If freshness fails, the Target PEP admission gate ($\Phi_{\text{admit}}$) blocks actuation.

---

### 6.9 Partition Recovery & Resynchronization Protocol

When a partitioned sensor node reconnects, K-ARGUS executes a strict 7-step resynchronization workflow:

```
    Node Reconnects ──► 1. Authenticate SPIFFE Credential & Trust Bundle
                            │
                            ▼
                        2. Verify StreamEpoch & Sequence Continuity
                            │
                            ▼
                        3. Calculate Coverage Gap [t_disconnect, t_reconnect)
                            │
                            ▼
                        4. Replay Buffered Telemetry if Retained by Sensor
                            │
                            ▼
                        5. Mark Unbuffered Intervals as EXPLICIT GAPS
                            │
                            ▼
                        6. Recompute State Projections & Invalidate Stale Views
                            │
                            ▼
                        7. Transition from DEGRADED to NORMAL Operation
```

Reconnection does not automatically restore freshness; unbuffered gaps remain permanently marked as $\mathbf{UNKNOWN\_DUE\_TO\_GAP}$.

---

### 6.10 State 5 Freshness Invariants (`P6.5-01` to `P6.5-16`)

*   **`P6.5-01` (Age Non-Equivalence to Freshness):** Freshness cannot be determined solely from elapsed wall-clock time; volatility and coverage are mandatory factors.
*   **`P6.5-02` (Unknown Non-Equivalence to Benign):** Absence of observation cannot be recorded as benign operational health without an authoritative completeness proof.
*   **`P6.5-03` (Stale State Transparency):** Stale state must never silently masquerade as current reality; it must carry its explicit freshness vector $\Phi$.
*   **`P6.5-04` (Query-Scoped Freshness Evaluation):** State freshness must be evaluated at the point of use against the specific requirements $\mathcal{R}(Q)$ of the consuming action.
*   **`P6.5-05` (Multidimensional Freshness Vector):** Freshness must be maintained as a 7-dimensional vector $\Phi$; compression into a single scalar score is prohibited.
*   **`P6.5-06` (Liveness Non-Equivalence to Observability):** A sensor probe emitting heartbeats does not prove that it has successfully observed all kernel security events.
*   **`P6.5-07` (Coverage Non-Equivalence to Truth):** Complete observation coverage across sensor paths does not prove that the reported observations are truthful.
*   **`P6.5-08` (Frontier Non-Finality):** A State Temporal Frontier ($F_{S, Q}$) represents a bounded progress horizon; it does not guarantee the absence of late-arriving telemetry.
*   **`P6.5-09` (Typed Missingness Semantics):** Missing observations must distinguish between non-occurrence, packet drop, delay, partition, compaction, and revocation.
*   **`P6.5-10` (Explicit Gap Retention):** Telemetry gaps resulting from partitions or buffer overflow must be explicitly recorded; interpolating benign state is prohibited.
*   **`P6.5-11` (Monotonic Authority Degradation):** Degradation of observation freshness or coverage must never expand permitted autonomous action authority.
*   **`P6.5-12` (Mandatory Revocation Freshness):** High-impact containment execution requires live, synchronized revocation state; cached revocation lists past TTL are rejected.
*   **`P6.5-13` (Identity Freshness Independence):** Recent telemetry referencing an obsolete entity incarnation generation is strictly stale and unusable.
*   **`P6.5-14` (Non-Destructive Projection Revision):** Late evidence arriving after a gap modifies the current state projection, but cannot rewrite historical containment receipts ($O_6$).
*   **`P6.5-15` (Mandatory Resynchronization on Reconnection):** Partition reconnection does not automatically restore freshness; missing intervals must be audited and reconciled.
*   **`P6.5-16` (Action-Asymmetric Usability):** Stale state may remain usable for background analytics and auditing while being strictly blocked from high-impact containment.

---

## 7. State 6: P6.6 — Replication, Convergence, and Tiered Consistency Models

### 7.1 The Fallacy of Monolithic Consistency in Runtime Security

In distributed systems design, architects often attempt to enforce a single, uniform consistency model across the entire application stack:
*   **Attempt 1: "Put all security state in Raft / etcd (Linearizability / SMR)":**  
    In a Kubernetes cluster with 10,000 pods where eBPF sensors generate 500,000 telemetry events per second, passing raw telemetry through a consensus log causes catastrophic write amplification, disk fsync bottlenecks, and election thrashing. Furthermore, under network partitions, Raft refuses writes in the minority partition, blinding local Policy Enforcement Points (PEPs) and disabling local defense.
*   **Attempt 2: "Put all security state in pure CRDTs / Eventual Consistency":**  
    Pure Conflict-Free Replicated Data Types (CRDTs) accept all local writes and merge them asynchronously. However, in security-critical state, **authority, revocation, and replay protection cannot be eventually consistent**. If a revocation tombstone or capability replay cache is eventually consistent, an adversary can exploit replication lag to execute containment with revoked keys or replay capability nonces across partitioned nodes (`P5.6`).
*   **Attempt 3: "Use Pure Event Sourcing for everything":**  
    While append-only event logs provide immutable history ($H_t$), computing operational state projections ($P_t$) by replaying millions of raw telemetry events from the beginning of time is computationally prohibitive at runtime. Local snapshots without causal coordination drift apart, violating invariants when cross-node correlation is required.

#### The PACELC Theorem Reality in K-ARGUS
The project explicitly recognizes that security state spans the entire PACELC spectrum:

$$\begin{aligned}
\textbf{Plane 3 (Security Authority \& Revocation):} \quad & \mathbf{PC / EC} \quad (\text{If Partition, choose Consistency; Else, choose Consistency}) \\
\textbf{Plane 2 (Topology \& State Reconstruction):} \quad & \mathbf{PA / EC} \quad (\text{If Partition, choose Availability; Else, choose Causal Consistency}) \\
\textbf{Plane 4 (Telemetry Observation Stream):} \quad & \mathbf{PA / EL} \quad (\text{If Partition, choose Availability; Else, choose Low Latency}) \\
\textbf{Plane 1 (Immutable Evidence Ledger):} \quad & \mathbf{Append-Only} \quad (\text{Cryptographic Merkle-DAG; Offline Verifiable})
\end{aligned}$$

A monolithic consistency model is mathematically fatal for K-ARGUS. The architecture must adopt a **Tiered Consistency Model** where distinct semantic state layers operate on dedicated, mathematically grounded distributed primitives.

---

### 7.2 Cross-Domain Comparative Analysis of Distributed Primitives

To establish an unassailable systems foundation, K-ARGUS evaluates seven distributed consistency and replication paradigms against its core invariants:

```
┌────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────┐
│                                 DISTRIBUTED CONSISTENCY PRIMITIVES: COMPARATIVE ANALYSIS                               │
├──────────────────────┬──────────────────────┬────────────────────┬────────────────────┬────────────────────────────────┤
│ Distributed Paradigm │ Underlying Mechanism │ Throughput/Latency │ Partition Behavior │ K-ARGUS Role & Suitability     │
├──────────────────────┼──────────────────────┼────────────────────┼────────────────────┼────────────────────────────────┤
│ 1. State Machine     │ Leader-based quorum  │ Moderate / High    │ Minority fails     │ Plane 3: Strict Authority,     │
│    Replication (SMR) │ log (Raft, Paxos,    │ latency (1–10ms);  │ closed; stops      │ Capability Nonces, Revocation  │
│    (Linearizable)    │ etcd cluster).       │ disk fsync bound.  │ writes.            │ Lists, Epochs. (Mandatory)     │
├──────────────────────┼──────────────────────┼────────────────────┼────────────────────┼────────────────────────────────┤
│ 2. Byzantine Fault   │ Multi-round quorum   │ Low / High latency │ Halts if > 1/3     │ Too slow for raw telemetry;    │
│    Tolerant (BFT)    │ consensus (PBFT,     │ (50–500ms); CPU    │ Byzantine nodes;   │ Evaluated for multi-cluster    │
│    Consensus         │ HotStuff, Bullshark).│ crypto bound.      │ stops on partition.│ federation in P6.7.            │
├──────────────────────┼──────────────────────┼────────────────────┼────────────────────┼────────────────────────────────┤
│ 3. State-based CRDTs │ Join-semilattice     │ High / Zero        │ Always writable;   │ Unbounded state payloads       │
│    (CvRDTs)          │ merge (⊔); full state│ latency; bandwidth │ merges upon        │ on high churn; rejected for    │
│                      │ gossip.              │ heavy (O(|State|)).│ reconnection.      │ high-frequency telemetry.      │
├──────────────────────┼──────────────────────┼────────────────────┼────────────────────┼────────────────────────────────┤
│ 4. Delta-State CRDTs │ Incremental delta    │ Very High / Zero   │ Always writable;   │ Plane 2: Causal State Conver-  │
│    (δ-CRDTs) + DVV   │ (δs) gossip with     │ latency; bandwidth │ merges deltas      │ gence (Workload state, topology│
│                      │ Dotted Version Vector│ efficient (O(1)).  │ upon healing.      │ edges, identity mappings).     │
├──────────────────────┼──────────────────────┼────────────────────┼────────────────────┼────────────────────────────────┤
│ 5. Kubernetes Watch  │ ResourceVersion +    │ High / Low latency;│ Reconnects via     │ Informs Plane 2 & 4 streaming; │
│    & DeltaFIFO       │ HTTP/2 stream +      │ bounded by API     │ 410 Gone fallback; │ Bookmark pattern adopted for   │
│    Informer Pattern  │ Bookmarks + Compaction│ server memory.    │ local relist.      │ sequence watermarks.           │
├──────────────────────┼──────────────────────┼────────────────────┼────────────────────┼────────────────────────────────┤
│ 6. Event Sourcing    │ Immutable append log │ Extremely High /   │ Append locally;    │ Plane 1: Immutable Evidence    │
│    & Merkle-DAGs     │ of typed events;     │ Zero latency;      │ global DAG sync    │ Ledger (O_2 DSSE envelopes,    │
│    (Git, Sigstore)   │ content-addressed.   │ replay cost high.  │ post-partition.    │ enforcement receipts O_6).     │
├──────────────────────┼──────────────────────┼────────────────────┼────────────────────┼────────────────────────────────┤
│ 7. Epidemic Gossip   │ Randomized peer      │ Very High / Low    │ Partitions create  │ Plane 4: High-frequency        │
│    with Anti-Entropy │ exchange (Plumtree,  │ latency; O(log N)  │ temporary gaps;    │ metrics, eBPF telemetry,       │
│    (Scuttlebutt)     │ Merkle range sync).  │ dissemination.     │ anti-entropy heals.│ heartbeat streams.             │
└──────────────────────┴──────────────────────┴────────────────────┴────────────────────┴────────────────────────────────┘
```

---

### 7.3 The 4-Plane Tiered Consistency Architecture

K-ARGUS establishes an explicit, four-plane tiered replication and convergence architecture. Each plane guarantees the exact mathematical consistency semantics required by its state objects:

```
┌──────────────────────────────────────────────────────────────────────────────────────────────────┐
│                             THE 4-PLANE TIERED CONSISTENCY ARCHITECTURE                          │
├──────────────────────────────────────────────────────────────────────────────────────────────────┤
│                                                                                                  │
│   PLANE 3: STRICT AUTHORITY & REVOCATION PLANE (Linearizable / SMR / Raft Quorum)                │
│   ┌──────────────────────────────────────────────────────────────────────────────────────────┐   │
│   │ • Authority Epochs (E)  • Capability Replay Nonce Cache (N)  • Monotonic Revocation CRLs │   │
│   │ • Semantics: Strict Serializability / Linearizability; Fail-Closed under Partition       │   │
│   │ • Storage: Zone 3 Quorum Cluster (etcd / Raft Consensus Engine)                          │   │
│   └─────────────────────────────────────────────┬────────────────────────────────────────────┘   │
│                                                 │ Monotonic Invalidation Barriers                │
│                                                 ▼                                                │
│   PLANE 2: CAUSAL STATE CONVERGENCE PLANE (Epistemic δ-CRDTs + Dotted Version Vectors)           │
│   ┌──────────────────────────────────────────────────────────────────────────────────────────┐   │
│   │ • Workload Incarnations • Dependency Topology Φ(D) • Identity Graph • Behavioral Claims  │   │
│   │ • Semantics: Causal Consistency with Convergence (CCvC); Deterministic δ-Join (⊔)        │   │
│   │ • Key Innovation: Epistemic Multi-Value Register (δ-EMVR) Preserves Conflict Mass m_c    │   │
│   └─────────────────────────────────────────────┬────────────────────────────────────────────┘   │
│                                                 │ Materialized Projections (P_t)                 │
│                                                 ▼                                                │
│   PLANE 1: IMMUTABLE EVIDENCE LEDGER (Event-Sourced Cryptographic Merkle-DAG)                    │
│   ┌──────────────────────────────────────────────────────────────────────────────────────────┐   │
│   │ • DSSE Evidence Objects (O_2) • Action Proposals (O_4) • Enforcement Receipts (O_6)      │   │
│   │ • Semantics: Append-Only, Content-Addressed, Tamper-Evident, Non-Repudiable              │   │
│   │ • Storage: Local Node Append-Only Log + Background Cryptographic Merkle Sync             │   │
│   └─────────────────────────────────────────────┬────────────────────────────────────────────┘   │
│                                                 │ Observation Attestations                       │
│                                                 ▼                                                │
│   PLANE 4: EPISTEMIC OBSERVATION STREAM (Bounded-Staleness Authenticated Gossip)                 │
│   ┌──────────────────────────────────────────────────────────────────────────────────────────┐   │
│   │ • eBPF Syscall Streams • Socket Flow Counters • Metric Probes • Heartbeat Liveness       │   │
│   │ • Semantics: Bounded Staleness (Δ ≤ τ_bound), Bounded Lateness Watermarks (F_S,Q)        │   │
│   │ • Transport: Epidemic Gossip over SPIFFE-Authenticated mTLS Overlay                      │   │
│   └──────────────────────────────────────────────────────────────────────────────────────────┘   │
└──────────────────────────────────────────────────────────────────────────────────────────────────┘
```

#### Cross-Plane Interaction Boundaries
1.  **Monotonic Invalidation Barrier ($\mathcal{P}_3 \to \mathcal{P}_2$):** When Plane 3 records an authoritative revocation (e.g., sensor signing key compromise or capability epoch bump), it acts as an immediate monotonic barrier over Plane 2. Even if a Plane 2 CRDT replica has not finished causal sync, any claim signed by the revoked principal is instantly disqualified from the operational projection ($P_t$).
2.  **Projection Separation ($\mathcal{P}_1 \to \mathcal{P}_2$):** Plane 1 maintains the append-only ledger of historical observations ($H_t$). Plane 2 computes the current operational projection ($P_t = \text{Resolve}(H_t, \text{Policy}_t)$). Reconstructing $P_t$ does not alter or compact Plane 1.
3.  **Observation Attestation ($\mathcal{P}_4 \to \mathcal{P}_1$):** High-volume telemetry in Plane 4 is filtered, aggregated into temporal intervals, wrapped in DSSE envelopes ($O_2$), and committed to Plane 1 before influencing high-impact security evaluations.

---

### 7.4 The Epistemic Delta-State CRDT ($\delta$-CRDT) Formalism

#### 7.4.1 The Conflict-Free Join Semilattice
Classical Conflict-Free Replicated Data Types (CRDTs) guarantee strong eventual consistency via join-semilattices:

$$\langle \mathcal{S}, \, \sqcup, \, \le \rangle$$

Where the binary merge operator $\sqcup: \mathcal{S} \times \mathcal{S} \to \mathcal{S}$ satisfies three foundational algebraic laws:
1.  **Idempotence:** $\forall x \in \mathcal{S}, \; x \sqcup x = x$ (Duplicate messages have zero effect).
2.  **Commutativity:** $\forall x, y \in \mathcal{S}, \; x \sqcup y = y \sqcup x$ (Message arrival order does not matter).
3.  **Associativity:** $\forall x, y, z \in \mathcal{S}, \; (x \sqcup y) \sqcup z = x \sqcup (y \sqcup z)$ (Message batching and routing topologies do not alter final state).

#### 7.4.2 The Critical Departure: Converging on Dissent, Not Epistemic Truth
Standard CRDT registers (such as Last-Write-Wins Registers or Multi-Value Registers) have a fatal flaw when applied to security state:  
*   LWW-Registers arbitrarily discard authentic alerts based on timestamps.
*   MV-Registers preserve all concurrent siblings without bound, enabling adversarial resource exhaustion (Riak sibling explosions).

K-ARGUS designs the **Epistemic Multi-Value Register with Bounded Sibling Cardinality ($\delta$-EMVR)**:

$$\boxed{ \mathcal{S}_{\text{EMVR}} = \langle \mathcal{V}, \, \mathcal{D}, \, m_{\text{conflict}}, \, \sigma \rangle }$$

Where:
*   $\mathcal{V} = \{ \langle c_1, d_1 \rangle, \, \langle c_2, d_2 \rangle, \, \dots, \, \langle c_k, d_k \rangle \}$ is the set of concurrent, active state claims tagged with causal dots $d_k = (i, n)$.
*   $\mathcal{D}$ is the causal context (Dotted Version Vector) representing all causally observed dots.
*   $m_{\text{conflict}} \in [0, 1]$ is the quantified conflict mass.
*   $\sigma \in \{ \mathbf{RESOLVED}, \, \mathbf{CONTESTED}, \, \mathbf{DEGRADED\_UNRESOLVED} \}$ is the epistemic projection status.

#### 7.4.3 Causal Dots and Dotted Version Vectors (DVV)
*   A **dot** $d = (i, n) \in \mathcal{I} \times \mathbb{N}^+$ represents an event generated by replica $i$ at local sequence $n$.
*   A **causal context** $\mathcal{D} = \langle V, D_{\text{dots}} \rangle$ consists of a compact vector clock $V$ representing contiguous dot intervals and an auxiliary set $D_{\text{dots}}$ representing non-contiguous dots.

#### 7.4.4 The Epistemic Join Operator ($\sqcup_{\delta\text{-EMVR}}$)
Given two replica states $S_1 = \langle \mathcal{V}_1, \mathcal{D}_1, m_1, \sigma_1 \rangle$ and $S_2 = \langle \mathcal{V}_2, \mathcal{D}_2, m_2, \sigma_2 \rangle$:

1.  **Union Causal Contexts:**
    $$\mathcal{D}' = \mathcal{D}_1 \cup \mathcal{D}_2$$
2.  **Filter Causally Dominated Claims:**
    A claim $\langle c, d \rangle \in \mathcal{V}_1$ survives if and only if its dot $d$ is **not** causally dominated by $\mathcal{D}_2$, or if it is already present in $\mathcal{V}_2$:
    $$\mathcal{V}' = \{ \langle c, d \rangle \in \mathcal{V}_1 \mid d \notin \mathcal{D}_2 \lor \langle c, d \rangle \in \mathcal{V}_2 \} \cup \{ \langle c, d \rangle \in \mathcal{V}_2 \mid d \notin \mathcal{D}_1 \lor \langle c, d \rangle \in \mathcal{V}_1 \}$$
3.  **Enforce Sibling Cardinality Bounds ($K_{\text{max\_siblings}} = 16$):**
    *   **Case A ($|\mathcal{V}'| \le 1$):**
        $$\sigma' = \mathbf{RESOLVED}, \quad m_{\text{conflict}}' = 0.0$$
    *   **Case B ($1 < |\mathcal{V}'| \le K_{\text{max\_siblings}}$):**
        $$\sigma' = \mathbf{CONTESTED}, \quad m_{\text{conflict}}' = \min\left(1.0, \, \frac{|\mathcal{V}'| - 1}{K_{\text{max\_siblings}} - 1} + \Delta_{\text{semantic}}\right)$$
    *   **Case C ($|\mathcal{V}'| > K_{\text{max\_siblings}}$ — Sibling Explosion Defense):**  
        An adversary or severe network bifurcation has injected more concurrent claims than the budget allows. To prevent memory exhaustion:
        $$\mathcal{V}' \leftarrow \text{Truncate}(\mathcal{V}', K_{\text{max\_siblings}}), \quad \sigma' = \mathbf{DEGRADED\_UNRESOLVED}, \quad m_{\text{conflict}}' = 1.0$$
        The node immediately raises an alert, sets conflict mass to maximum, and triggers runtime safety shielding (Problem 4 fail-closed behavior).

#### 7.4.5 Proof of Semilattice Convergence
Because causal context union ($\cup$) is commutative, associative, and idempotent, and the dot-retention condition is symmetric with respect to $S_1$ and $S_2$, the operator $\sqcup_{\delta\text{-EMVR}}$ forms a bounded join-semilattice. **All replicas receiving the same set of delta updates converge to the exact same state $\mathcal{S}_{\text{EMVR}}$, identical sibling set $\mathcal{V}'$, and identical conflict mass $m_{\text{conflict}}'$.**

---

### 7.5 Merkle-DAG Anti-Entropy Synchronization & Gossip Bounds

To propagate $\delta$-CRDT mutations and Merkle-DAG event roots across the cluster mesh, K-ARGUS employs a Scuttlebutt-inspired epidemic gossip protocol with Merkle range synchronization:

```
    Node A (Replica 1)                                            Node B (Replica 2)
   ┌───────────────────┐                                         ┌───────────────────┐
   │ Local Causal DVV  │                                         │ Local Causal DVV  │
   │ Merkle Range Tree │                                         │ Merkle Range Tree │
   └─────────┬─────────┘                                         └─────────┬─────────┘
             │                                                             │
             │ 1. Digest Exchange: Root Hash + Peer Vector Clocks          │
             ├────────────────────────────────────────────────────────────►│
             │                                                             │
             │ 2. Range Difference Detection: Identify Divergent Epochs    │
             │◄────────────────────────────────────────────────────────────┤
             │                                                             │
             │ 3. Delta Transmission: Send ONLY Missing δ-CRDT Mutators    │
             ├────────────────────────────────────────────────────────────►│
             │                                                             │
             │ 4. Deterministic Join: Both Apply S' = S_local ⊔ δ_remote   │
             │    State Converges in O(log N) Gossip Rounds!               │
             │                                                             │
```

#### Theoretical Dissemination Latency Bound
In an expander overlay topology of $N$ nodes where each node gossips with $k$ peers per period $\tau_{\text{period}}$:

$$T_{\text{sync}} \le \frac{\ln(N) + \ln(1/\epsilon)}{\beta \cdot k} \cdot \tau_{\text{period}}$$

For a cluster of $N = 1,000$ nodes with fanout $k = 4$ and period $\tau_{\text{period}} = 250\text{ms}$, state convergence occurs in $T_{\text{sync}} \le 1.8\text{ seconds}$ with probability $1 - \epsilon \ge 0.999$.

#### Sybil-Proof Gossip Defense
To defeat Threat $T_{31}$ (*Gossip Poisoning & Eclipse Attacks*):
1.  **Cryptographic Peer Discovery:** Nodes can only peer over mutual TLS with verified SPIFFE SVIDs issued by the cluster trust domain.
2.  **Bounded Regular Overlays:** Gossip peering is restricted to a structured $k$-regular expander graph generated deterministically from node identity hashes, preventing malicious peers from monopolizing connections.
3.  **Delta Rate Limiting:** Each peer is rate-limited to $M_{\text{max\_deltas}} / \text{sec}$. Excess delta bursts are dropped and flagged as potential state exhaustion attacks.

---

### 7.6 Partition Healing, Resynchronization, and Split-Brain Containment

When network partitions divide a cluster into isolated partitions $\Pi_A$ and $\Pi_B$, K-ARGUS maintains strict security boundaries:

```
┌────────────────────────────────────────────────────────────────────────────────────────┐
│                              PARTITION BEHAVIOR & HEALING PROTOCOL                     │
├────────────────────────────────────────────────────────────────────────────────────────┤
│ 1. DURING PARTITION:                                                                   │
│    • Plane 3 (Authority Quorum): Partition containing majority quorum remains active;  │
│      minority partition CANNOT issue new capabilities or verify fresh revocation.      │
│    • Local PEP Autonomy: Partitioned nodes can execute low-impact containment          │
│      (Tiers E0–E2, cgroup throttling, Netlink socket drops) under LOCAL LEASES.       │
│    • High-Impact Containment (Tiers E4–E5, Pod kill, Cordon) is STRICTLY BLOCKED.     │
│    • Plane 2 (State Reconstruction): Nodes record local δ-CRDT updates with local dots.│
├────────────────────────────────────────────────────────────────────────────────────────┤
│ 2. PARTITION RECONNECTION & HEALING (5-Step Sequence):                                 │
│    Step 1: Re-authenticate SPIFFE mutual TLS across partition boundary.                │
│    Step 2: Enforce Monotonic Revocation Barrier (Apply Plane 3 CRL tombstones first;    │
│            INVALIDATED ⊔ ACTIVE = INVALIDATED).                                        │
│    Step 3: Execute Plane 2 δ-CRDT Merkle Anti-Entropy: Exchange missing deltas and     │
│            evaluate epistemic join (⊔_δ-EMVR).                                         │
│    Step 4: Reconcile Local Actions taken during partition: If a partitioned node       │
│            executed E2 containment on Pod X while majority partition terminated Pod X, │
│            invoke Compensating Saga (Problem 5 O_6) to clean up stale local state.     │
│    Step 5: Audit observation gaps [t_part_start, t_part_end) and log explicit GAPs     │
│            in Plane 1 historical ledger (P6.5-10).                                     │
└────────────────────────────────────────────────────────────────────────────────────────┘
```

---

### 7.7 State 6 Replication & Convergence Invariants (`P6.6-01` to `P6.6-18`)

*   **`P6.6-01` (Monolithic Consistency Rejection):** K-ARGUS strictly rejects applying a single consistency model across all state objects; replication must be segregated into the 4-Plane Tiered Consistency Architecture.
*   **`P6.6-02` (Tiered Plane Isolation):** Failures or partitions in one consistency plane must not corrupt the formal guarantees of orthogonal planes.
*   **`P6.6-03` (Linearizable Authority and Revocation):** Capability issuance ($O_5$), target admission replay caches ($\mathcal{N}$), authority epochs ($\mathcal{E}$), and revocation tombstones must be replicated via linearizable quorum consensus (Plane 3).
*   **`P6.6-04` (Causal State Convergence via Delta-CRDTs):** Entity state, dependency topology $\Phi(D)$, and incarnation mappings must replicate via causal delta-state CRDTs ($\delta$-CRDTs) with Dotted Version Vectors (Plane 2).
*   **`P6.6-05` (Immutable Evidence Merkle-DAG):** Evidence objects ($O_2$), action proposals ($O_4$), and enforcement receipts ($O_6$) must be stored in an append-only, content-addressed cryptographic Merkle-DAG (Plane 1).
*   **`P6.6-06` (Bounded-Staleness Telemetry Stream):** High-frequency metrics and raw eBPF traces must propagate via authenticated gossip with bounded staleness $\Delta \le \tau_{\text{bound}}$ and event-time frontiers $F_{S, Q}$ (Plane 4).
*   **`P6.6-07` (Epistemic Join Preserving Conflict Mass):** The CRDT merge operator $\sqcup$ must preserve concurrent competing claims up to $K_{\text{max\_siblings}}$ and compute conflict mass $m_{\text{conflict}}$; silently discarding dissent via LWW is prohibited.
*   **`P6.6-08` (Bounded Sibling Cardinality under Adversarial Replicas):** When concurrent sibling claims exceed $K_{\text{max\_siblings}} = 16$, the register must truncate accumulation, transition to $\mathbf{DEGRADED\_UNRESOLVED}$, set $m_{\text{conflict}} = 1.0$, and fail closed.
*   **`P6.6-09` (Monotonic Revocation Barrier on Reconnection):** Upon partition reconnection, Plane 3 revocation tombstones must be merged before restoring operational projections; stale replicas cannot restore revoked credentials.
*   **`P6.6-10` (Partitioned Authority Attenuation):** Nodes disconnected from the Plane 3 quorum can only execute low-impact local defense (Tiers $E0-E2$) under local leases; high-impact containment ($E4-E5$) is strictly prohibited.
*   **`P6.6-11` (Anti-Entropy Deterministic Convergence):** Periodic anti-entropy Merkle synchronization must guarantee that two connected honest nodes converge to identical causal states in $O(\log N)$ rounds.
*   **`P6.6-12` (Sybil-Proof Gossip Overlay):** Gossip connections must require mutual TLS with verified SPIFFE SVIDs; peer topologies must enforce bounded $k$-regular expander structures.
*   **`P6.6-13` (Compensating Saga Reification for Partition Dissent):** Conflicting local actions taken during network partitions must trigger automated compensating sagas ($O_6$) upon partition healing.
*   **`P6.6-14` (Anti-Equivocation State Dot Binding):** Every delta-state mutator must bind to an authentic replica ID and monotonically increasing dot sequence; duplicate dots with divergent payloads are flagged as Byzantine equivocation.
*   **`P6.6-15` (Convergence Non-Equivalence to Truth):** Mathematical convergence of CRDT replicas proves state agreement across nodes; it does not prove that the agreed state reflects ground physical truth.
*   **`P6.6-16` (Quorum Independence from Metric Telemetry):** Telemetry storms or eBPF probe surges must not impact the latency, availability, or disk I/O of Plane 3 linearizable authority quorums.
*   **`P6.6-17` (Deterministic Serialization of Delta Payloads):** Delta-state mutators must serialize under deterministic canonical encoding (RFC 8785) before hashing and cryptographic transmission.
*   **`P6.6-18` (Action Containment Isolation during Degraded Sync):** If a node's local operational projection status is $\mathbf{DEGRADED\_UNRESOLVED}$ or carries conflict mass $m_{\text{conflict}} > 0.5$, automated autonomous containment actions are suspended.

---

## 8. State 7: P6.7 — Byzantine-Resilient State Reconstruction and Anti-Equivocation

### 8.1 The Tripartite Distinction: Consistency vs Integrity vs Epistemic Reconstruction

The central challenge of Byzantine state reconstruction is not merely solving classical Byzantine consensus (making replicas agree on a value despite faulty nodes). In runtime security, **consensus gives agreement about a value; it does not establish that the value is factually true in physical reality**:

$$\boxed{ \text{Replica Agreement} \;\not\Longrightarrow\; \text{Epistemic Truth} }$$

Byzantine State-Machine Replication (BFT-SMR, e.g., PBFT, HotStuff) ensures that honest replicas transition through identical states given identical inputs, but if the inputs themselves are fabricated or collusive telemetry, BFT-SMR faithfully replicates the malicious lie across every node.

K-ARGUS decomposes Byzantine state processing into three distinct orthogonal layers:

```
┌────────────────────────────────────────────────────────────────────────────────────────────────────────┐
│                          THE THREE PROBLEMS OF BYZANTINE STATE PROCESSING                              │
├──────────────────────────┬──────────────────────────────────────┬──────────────────────────────────────┤
│ Problem Layer            │ Core Architectural Question          │ Primary Distributed / Cryptographic  │
│                          │                                      │ Mechanism                            │
├──────────────────────────┼──────────────────────────────────────┼──────────────────────────────────────┤
│ 1. Consistency           │ Did distributed replicas receive the │ Causal replication, Byzantine        │
│                          │ same validated history and messages? │ Reliable Broadcast (BRB), BFT-SMR.   │
├──────────────────────────┼──────────────────────────────────────┼──────────────────────────────────────┤
│ 2. Integrity             │ Did a specific source behave consis- │ Digital signatures, sequence numbers,│
│                          │ tently with its declared protocol?   │ hash chains, equivocation proofs.    │
├──────────────────────────┼──────────────────────────────────────┼──────────────────────────────────────┤
│ 3. Epistemic             │ What physical operational state is   │ Dependency analysis (P2/P3), bounded │
│    Reconstruction        │ justified by all available evidence? │ support, admissible state sets 𝒮_t.  │
└──────────────────────────┴──────────────────────────────────────┴──────────────────────────────────────┘
```

The first two are classical distributed-systems problems. **The third is the load-bearing K-ARGUS security problem.** K-ARGUS strictly forbids equating consensus agreement with evidentiary truth (`P6.7-02`).

---

### 8.2 Taxonomy of Byzantine Behaviors in Security Telemetry

K-ARGUS formally models and defends against six distinct adversarial behaviors exhibited by compromised state producers:

```
┌────────────────────────────────────────────────────────────────────────────────────────────────────────┐
│                                 THE SIX BYZANTINE PRODUCER BEHAVIORS                                   │
├──────────────────────┬──────────────────────────────────────┬──────────────────────────────────────────┤
│ Byzantine Behavior   │ Concrete Attack Mechanism            │ K-ARGUS Defense & Architectural Contract │
├──────────────────────┼──────────────────────────────────────┼──────────────────────────────────────────┤
│ B1. Fabrication      │ A compromised sensor signs a false   │ Authentication ≠ Truth (P6.7-01). Signa- │
│                      │ alert: "Workload X is compromised".  │ tures prove authorship, not ground truth.│
│                      │                                      │ Claim requires independent corroboration.│
├──────────────────────┼──────────────────────────────────────┼──────────────────────────────────────────┤
│ B2. Replay           │ An attacker resends an authentic,    │ Historical Validity ≠ Current Usability  │
│                      │ signed observation from 7 days ago   │ (P6.7-05). Target incarnation check      │
│                      │ to trigger false containment.        │ (P6.3) and Freshness Vector Φ (P6.5).    │
├──────────────────────┼──────────────────────────────────────┼──────────────────────────────────────────┤
│ B3. Selective        │ An attacker intentionally withholds  │ Missingness ≠ Malice (P6.7-06). In asyn- │
│     Omission         │ critical breach telemetry (events    │ chronous networks (FLP theorem), omis-   │
│                      │ 104–106) and reports 107.            │ sion defaults to Coverage Gap, not guilt.│
├──────────────────────┼──────────────────────────────────────┼──────────────────────────────────────────┤
│ B4. Equivocation     │ A producer signs incompatible values │ Cryptographic Equivocation Proofs (P6.7- │
│                      │ for the same protocol slot: e_A to   │ 04). Generates non-repudiable misbehavior│
│                      │ Node 1, e_B to Node 2 (split-brain). │ evidence; instantly quarantines source.  │
├──────────────────────┼──────────────────────────────────────┼──────────────────────────────────────────┤
│ B5. Collusion /      │ Multiple compromised nodes sign the  │ Collusion ≠ Independence (P6.7-08). Con- │
│     Sybil Swarm      │ exact same false claim to outvote    │ sumes continuous Neff and tripartite     │
│                      │ honest sensors in naive quorums.     │ projection Φ(D) from Problems 2 and 3.   │
├──────────────────────┼──────────────────────────────────────┼──────────────────────────────────────────┤
│ B6. Resource / Flood │ An adversary floods 10^6 validly     │ Bounded Byzantine CRDTs & Quotas (P6.7-  │
│     Exhaustion       │ signed updates to exhaust memory and │ 15). Valid message ≠ unbounded processing│
│                      │ force state graph panics.            │ entitlement; rate limits cap influence.  │
└──────────────────────┴──────────────────────────────────────┴──────────────────────────────────────────┘
```

---

### 8.3 Signed Causal Hash Chains and Cryptographic Equivocation Proofs

#### 8.3.1 Canonical Source Stream Record Structure
To make equivocation mathematically provable and non-repudiable, every observation emitted by a sensor probe is structured as a cryptographically signed causal link:

$$\boxed{ x_i = \langle \text{SourceID}, \, \text{StreamEpoch}, \, \text{Sequence}, \, \text{EntityGeneration}, \, \text{PrevDigest}, \, \text{PayloadDigest}, \, \text{Payload}, \, \sigma_{\text{source}} \rangle }$$

Where:
*   $\text{PrevDigest} = \text{Hash}(x_{i-1})$ anchors each record to its strict causal antecedent.
*   $\sigma_{\text{source}} = \text{Sign}_{SK_{\text{source}}}(\text{Canonicalize}(\langle \text{SourceID}, \dots, \text{PayloadDigest} \rangle))$.

```
      Honest Unforked Stream:
      ┌────────────────┐       ┌────────────────┐       ┌────────────────┐
      │ Seq: 91        │◄──────│ Seq: 92        │◄──────│ Seq: 93        │
      │ PrevDigest: h90│       │ PrevDigest: h91│       │ PrevDigest: h92│
      └────────────────┘       └────────────────┘       └────────────────┘

      Byzantine Fork (Equivocation):
                               ┌────────────────┐ (Sent to Node B)
                               │ Seq: 92A (X)   │
                               │ PrevDigest: h91│
      ┌────────────────┐      ┌┴────────────────┘
      │ Seq: 91        │◄─────┤
      │ PrevDigest: h90│      └┬────────────────┐
      └────────────────┘       │ Seq: 92B (Y)   │
                               │ PrevDigest: h91│ (Sent to Node C)
                               └────────────────┘
```

#### 8.3.2 Cryptographic Equivocation Proof ($\text{EP}$)
An **Equivocation Proof** for source $P$ at stream sequence $k$ is formally defined as:

$$\boxed{ \text{EP}(P, k) = \{ x_a, \, x_b \} }$$

Satisfying four strict verification predicates:
1.  **Identity Matching:** $x_a.\text{SourceID} = x_b.\text{SourceID} = P \land x_a.\text{StreamEpoch} = x_b.\text{StreamEpoch}$.
2.  **Sequence Collision:** $x_a.\text{Sequence} = x_b.\text{Sequence} = k$.
3.  **Payload Incompatibility:** $\text{Hash}(x_a) \neq \text{Hash}(x_b)$.
4.  **Cryptographic Authenticity:** $\text{VerifySig}(x_a, PK_P) = \mathbf{TRUE} \land \text{VerifySig}(x_b, PK_P) = \mathbf{TRUE}$.

Upon detecting $\text{EP}(P, k)$, the proof is packaged into a DSSE envelope ($O_2$) and disseminated via Plane 3 linearizable gossip. It constitutes **mathematically undeniable proof of Byzantine misbehavior**.

---

### 8.4 Rejection of Robust Numerical Aggregation as General State Engine

A tempting shortcut in distributed systems is adopting statistical Byzantine-robust aggregation (e.g., coordinate-wise median, trimmed mean, Krum, geometric median, Bulyan).  
**K-ARGUS explicitly rejects statistical aggregation as the foundation for security state reconstruction:**

1.  **Heterogeneous Structural Ontology:** K-ARGUS state consists of typed discrete entities: cgroups, process trees, cryptographic capability nonces, policy epochs, and graph dependency edges. These cannot be mapped to continuous IID Gaussian random vectors.
2.  **Failure under Asymmetric Attacks:** Statistical estimators assume an underlying benign distribution with bounded variance. In advanced persistent threats (APTs), compromised sensors deliberately inject correlated, time-lagged structural mutations that completely bypass median and trimmed-mean bounds.
3.  **Scope of Robust Aggregation:** Coordinate-wise median is strictly restricted to low-level continuous metrics (e.g., smoothing CPU usage or packet counters in Plane 4); it is **strictly prohibited from deciding behavioral security states** (e.g., determining whether a workload is compromised).

---

### 8.5 The Central Conceptual Breakthrough: The Admissible State Set ($\mathcal{S}_t$)

Rather than attempting to force incomplete, conflicting, and Byzantine telemetry into a single, fictitious global state $S_t$, **K-ARGUS reconstructs a set of mathematically admissible states**:

$$\boxed{ \mathcal{S}_t = \text{AdmissibleStates}\left( H_t, \, \mathcal{B}_t, \, \Phi_t, \, \Gamma_t, \, \Theta_t \right) }$$

Where:
*   $H_t$ is the validated immutable history up to time $t$ (Plane 1).
*   $\mathcal{B}_t = \{ B \subseteq \text{Sources} \mid |B| \le f \}$ is the set of permitted Byzantine source configurations under fault bound $f$.
*   $\Phi_t$ is the multidimensional Freshness Vector (State 5).
*   $\Gamma_t$ is the replication and causal context (State 6).
*   $\Theta_t$ is the structural dependency and provenance model from Problems 2 and 3.

```
       Available Telemetry:
       • Sensor A: Workload X Compromised (Valid Sig)
       • Sensor B: Workload X Benign      (Valid Sig)
       • Sensor C: Network Trace Missing  (Gap [t1, t2])
                               │
                               ▼
       ┌──────────────────────────────────────────────────────────────┐
       │ NAIVE PARADIGMS: Force a Single Winner                       │
       │ • Last-Write-Wins: Pick Sensor B because timestamp is newer  │
       │ • Majority Voting: Coin flip / Stale quorum                  │
       │ ──► RESULTS IN FATAL BLIND SPOTS OR FALSE CONTAINMENT!       │
       ├──────────────────────────────────────────────────────────────┤
       │ K-ARGUS ADMISSIBLE STATE SET:                                │
       │                ┌────────────────────────────┐                │
       │                │  𝒮_t = { S_compromised,    │                │
       │                │          S_benign_in_gap } │                │
       │                └──────────────┬─────────────┘                │
       │                               │                              │
       │    Preserves Dissent: Fed directly to Problem 4's            │
       │    counterfactual uncertainty envelope 𝓜_t!                  │
       └──────────────────────────────────────────────────────────────┘
```

#### Set-Valued State Projections
For any security query or property $q$ evaluated against $\mathcal{S}_t$:

$$V_t(q) = \{ q(S) \mid S \in \mathcal{S}_t \}$$

For binary security properties ($q \in \{0, 1\}$):
*   **Case A ($V_t(q) = \{ 1 \}$):** The property holds in **all** admissible states $\implies \mathbf{CONFIRMED}$.
*   **Case B ($V_t(q) = \{ 0 \}$):** The property fails in **all** admissible states $\implies \mathbf{REFUTED}$.
*   **Case C ($V_t(q) = \{ 0, 1 \}$):** Available evidence is consistent with both hypotheses $\implies \boxed{\mathbf{CONTESTED} \;/\; \mathbf{UNKNOWN}}$.

$$\boxed{ \text{State Reconstruction Must Preserve Unresolved Alternatives Rather Than Manufacture Certainty} }$$

---

### 8.6 Byzantine Support Bounds and Support Intervals

#### 8.6.1 Lower Bound on Byzantine Support ($N_{\text{BR}}^{-}$)
When evaluating proposition $q$, naive systems count signatures ($3 > 1$). K-ARGUS bridges the continuous independent support metric ($N_{\text{eff}}$) from Problem 2 across all allowable Byzantine failure assignments $\mathcal{B}_t$:

$$\boxed{ N_{\text{BR}}^{-}(q) = \min_{B \in \mathcal{B}_t} N_{\text{eff,low}}(q \mid \text{Sources} \setminus B) }$$

**Interpretation:** $N_{\text{BR}}^{-}(q)$ calculates the minimum independent evidentiary support that survives even if an adversary strategically controls the worst-case subset of $f$ Byzantine sources. If $N_{\text{BR}}^{-}(q) = 0$, the system has **zero robust independent support** for $q$, preventing autonomous high-impact containment.

#### 8.6.2 Support Intervals ($\Sigma_t$)
Rather than computing a single pseudo-probability, the state engine maintains explicit **support intervals**:

$$\Sigma_t(q) = [L_t(q), \, U_t(q)] \subseteq [0, 1]$$

Where $L_t(q)$ is the conservative lower support bound and $U_t(q)$ is the maximum plausible support. An interval of $[0.0, 1.0]$ represents **extreme epistemic ignorance**, not a $50\%$ probability.

---

### 8.7 Scoped Byzantine Source Lifecycle & Quarantine Semantics

To prevent cascading false accusations while neutralizing malicious actors, K-ARGUS defines an explicit **5-stage source status lifecycle**:

$$\mathbf{ACTIVE} \xrightarrow[\text{Anomalies}]{} \mathbf{SUSPECT} \xrightarrow[\text{Equivocation Proof}]{\text{EP}(P, k)} \mathbf{EQUIVOCATING} \xrightarrow[\text{Plane 3 Barrier}]{} \mathbf{QUARANTINED} \xrightarrow[\text{Key Rotation}]{} \mathbf{RECOVERED}$$

```
┌────────────────────────────────────────────────────────────────────────────────────────┐
│                                 SCOPED SOURCE STATUS MODEL                             │
├─────────────────┬──────────────────────────────────────────────────────────────────────┤
│ Status          │ Operational Semantics & Enforcement Boundary                         │
├─────────────────┼──────────────────────────────────────────────────────────────────────┤
│ 1. ACTIVE       │ Fully operational; telemetry eligible for evidential fusion.         │
├─────────────────┼──────────────────────────────────────────────────────────────────────┤
│ 2. SUSPECT      │ Telemetry exhibits sequence skips, clock skew, or high conflict mass;│
│                 │ triggers increased verification audits without revoking authority.   │
├─────────────────┼──────────────────────────────────────────────────────────────────────┤
│ 3. EQUIVOCATING │ Cryptographically proven fork EP(P, k) verified; immediately halted. │
├─────────────────┼──────────────────────────────────────────────────────────────────────┤
│ 4. QUARANTINED  │ TrustEffect(P) = 0; prohibited from expanding execution authority.  │
│                 │ HISTORICAL TELEMETRY IS PRESERVED for forensic audit trails.         │
├─────────────────┼──────────────────────────────────────────────────────────────────────┤
│ 5. RECOVERED    │ Workload re-attested under fresh SPIFFE SVID and new StreamEpoch.    │
└─────────────────┴──────────────────────────────────────────────────────────────────────┘
```

#### The Quarantine Invariant: Data $\neq$ Authority
$$\boxed{ \text{Quarantine}(P) \;\Longrightarrow\; \text{TrustEffect}(P) = 0 \quad \text{while} \quad \text{HistoricalValue}(P) \ge 0 }$$
Quarantining a Byzantine node strips its ability to escalate autonomous action authority, but **never deletes its past observations from Plane 1 ($H_t$)**. The Byzantine data remains essential for post-incident timeline reconstruction and contradiction mapping.

---

### 8.8 The 10-Stage Byzantine State Reconstruction Algorithm

```
                             THE 10-STAGE BR-STATE-RECONSTRUCT PIPELINE
                                                 │
    Incoming Object (o) ─────────────────────────┼──► 1. Authenticate Signature & DSSE Envelope
                                                 │
                         2. Scope & Target Identity Binding (P6.3: LID, IID, Generation)
                                                 │
                         3. Freshness & Staleness Evaluation (P6.5: 7D Vector Φ)
                                                 │
                         4. Replay & Incarnation Verification (Reject stale epoch/seq)
                                                 │
                         5. Equivocation Fork Detection (Match against local stream log)
                                                 │
                         6. Append Valid Object to Immutable Ledger H_t (Plane 1)
                                                 │
                         7. Update Conflict & Lineage Graph (P6.4: C0–C4 Conflict Classes)
                                                 │
                         8. Transition Source State (Flag SUSPECT or QUARANTINED if EP found)
                                                 │
                         9. Recompute P2/P3 Independent Support (N_BR^-(q) across f faults)
                                                 │
                        10. Materialize Admissible State Set 𝒮_t ──► Fed to Problem 4!
```

---

### 8.9 State 7 Byzantine Invariants (`P6.7-01` to `P6.7-18`)

*   **`P6.7-01` (Authentication Non-Equivalence to Truth):** A cryptographically valid signature authenticates source authorship; it does not establish ground truth.
*   **`P6.7-02` (Consistency Non-Equivalence to Truth):** Agreement across Byzantine consensus replicas proves state synchronization; it does not prove that the synchronized state is factually correct.
*   **`P6.7-03` (Equivocation Evidentiary Requirement):** A producer cannot be declared equivocating without an explicit cryptographic equivocation proof $\text{EP}(P, k)$ containing two conflicting signed records for the same stream slot.
*   **`P6.7-04` (Monotonic Equivocation Proof Retention):** Once an equivocation proof is verified, it is permanently recorded in Plane 1 ($H_t$); it can never be deleted or superseded.
*   **`P6.7-05` (Replay Invalidation of Current State):** Historical validity of an observation does not confer current-state validity; telemetry referencing terminated incarnations cannot influence active workloads.
*   **`P6.7-06` (Missingness Non-Equivalence to Malice):** Missing telemetry resulting from network partitions, packet drops, or crash-delays must evaluate to observation gaps, not malicious omission, without an explicit protocol proof.
*   **`P6.7-07` (Scoped Byzantine Attribution):** Protocol violations affect authority strictly within their defined stream epoch and scope; global entity deletion based on local stream faults is prohibited.
*   **`P6.7-08` (Collusion Non-Equivalence to Independence):** Multiple Byzantine sources emitting identical claims do not increase evidential support without verified structural independence from Problem 2.
*   **`P6.7-09` (Evidentiary Independence Authority):** Evidential independence must be evaluated through Problems 2 and 3; the Byzantine reconstruction layer is prohibited from inventing ad-hoc independence metrics.
*   **`P6.7-10` (Unresolved Conflict Preservation):** Contradictory claims from competing sources must be preserved in the admissible state set $\mathcal{S}_t$ rather than arbitrarily resolved via tie-breaking heuristics.
*   **`P6.7-11` (First-Class Preservation of the Unknown):** Insufficient or contested telemetry must evaluate to $\mathbf{UNKNOWN}$ or $\mathbf{CONTESTED}$; coercing uncertainty into binary true/false is strictly banned.
*   **`P6.7-12` (Historical Ledger Immutability):** Operational state projections ($P_t$) may adapt to new evidence, but the underlying historical evidence ledger ($H_t$) is immutable and append-only.
*   **`P6.7-13` (Replication Non-Escalation of Weight):** The number of gossip peers holding a copy of an evidence object does not increase its epistemic weight or independence score.
*   **`P6.7-14` (Quarantine Non-Destruction of Forensics):** Quarantining a compromised source strips its execution authority ($\text{TrustEffect} = 0$), but preserves its telemetry in $H_t$ for audit trails.
*   **`P6.7-15` (Bounded Byzantine Resource Consumption):** Well-formedness of signed messages does not confer unbounded processing rights; per-source rate limits and conflict budgets strictly constrain adversarial influence.
*   **`P6.7-16` (Set-Valued Admissible State Representation):** Under partial, conflicting, or Byzantine visibility, reconstructed state must be represented as the set of all admissible states $\mathcal{S}_t$.
*   **`P6.7-17` (Causality Explicit Proof Requirement):** Temporal precedence or cryptographic sequence numbers do not establish physical causality without explicit structural evidence.
*   **`P6.7-18` (Target State Authoritative Gate):** Distributed Byzantine state reconstruction influences action proposals ($O_4$), but target-side hardware admission ($\Phi_{\text{admit}}$ from Problem 5) remains the final authoritative gate.

---

## 9. State 8: P6.8 — Uncertainty-Preserving Projection into the Counterfactual Model

### 9.1 The Bridge: Why Naive $\mathcal{S}_t \to P4$ Projection Fails

State 7 provided K-ARGUS with its foundational epistemic object: the **Admissible State Set** $\mathcal{S}_t$, representing all concrete system states consistent with available evidence, temporal validity, conflict classifications, and Byzantine constraints.

However, passing $\mathcal{S}_t$ directly into Problem 4's counterfactual simulation engine ($P(S_{t+1} \mid S_t, \text{do}(A))$) introduces a fatal flaw if treated naively:
$$\boxed{ \text{State Uncertainty} \;+\; \text{Model Uncertainty} \;+\; \text{Disturbance Uncertainty} }$$
A counterfactual intervention does not merely evaluate across an uncertain current state $s \in \mathcal{S}_t$; it also contends with:
1.  **Structural Graph Uncertainty:** Uncertain dependency edges and missing topology links.
2.  **Causal Transition Uncertainty:** Uncalibrated propagation probabilities and stale model parameters.
3.  **Adversarial / Disturbance Uncertainty:** Strategic attacker reactions and stochastic environmental noise.

#### The Double-Counting Trap
In naive probabilistic architectures, an analyst might observe evidence $E$, compute $P(\text{Compromised}) = 0.8$ and $P(\text{Edge Exists}) = 0.9$, and multiply them ($0.8 \times 0.9 = 0.72$) as though they were independent random variables.  
**K-ARGUS strictly prohibits this:** because both assertions derive from shared provenance, sensors, and network links (Problems 2 & 3), multiplying probabilities double-counts uncertainty and fabricates ungrounded precision.

#### Theoretical Grounding
*   **Robust POMDPs (Osogami 2015):** Rather than assuming a single known transition kernel, robust Partially Observable Markov Decision Processes evaluate policies against an uncertainty set of transition/observation models.
*   **Distributionally Robust Optimization (DRO):** Ambiguity sets over probability distributions are optimized against worst-case realization.
*   **Imprecise Probability Theory:** Sets of probability measures (credal sets) represent epistemic ignorance without manufacturing scalar priors.

---

### 9.2 The Action-Relevant Projection Function ($\mathcal{P}_t(Q, A)$)

The counterfactual engine does not need the complete, global cluster state to evaluate a surgical intervention. K-ARGUS introduces the **Action-Relevant Projection**:

$$\boxed{ \mathcal{P}_t(Q, A) = \alpha_{Q, A}(\mathcal{S}_t) }$$

Where $\alpha_{Q, A}$ is an action-specific abstraction function that slices out only the state dimensions relevant to candidate action $A$ and safety query $Q$:
*   Target entity identity, incarnation UID, and generation (`P6.3`).
*   Direct and indirect dependency edges reachable from the target within the action horizon $H_A$.
*   Failure semantics of reachable nodes (redundancy, failovers, and critical SLO paths).
*   Active freshness horizons ($V_A$) and revocation statuses.

```
┌────────────────────────────────────────────────────────────────────────────────────────┐
│                        SOUNDNESS VS PRECISION IN ACTION PROJECTION                     │
├────────────────────────────────────────────────────────────────────────────────────────┤
│ 1. Sound Over-Approximation (Safety Requirement):                                      │
│    γ(𝒫_t(Q, A)) ⊇ RelevantStates(𝒮_t, Q, A)                                            │
│    The projection may be conservative, but it MUST NEVER silently omit a plausible     │
│    admissible dangerous scenario (P6.8-04).                                            │
├────────────────────────────────────────────────────────────────────────────────────────┤
│ 2. Action-Relevant Precision (Utility Requirement):                                    │
│    Crude over-approximation (e.g., expanding every dependency to [0, 1]) causes        │
│    permanent containment paralysis (ESCALATE). Projection must preserve tight bounds   │
│    for supported structural relationships (P6.8-05).                                   │
└────────────────────────────────────────────────────────────────────────────────────────┘
```

---

### 9.3 The Action Uncertainty Set ($\Omega_t(A)$)

K-ARGUS formally defines the central mathematical object bridging Problem 6 into Problem 4: the **Action Uncertainty Set** $\Omega_t(A)$.

$$\boxed{ \Omega_t(A) = \left\{ (s, \, m, \, \theta, \, P_W, \, w_{\text{adv}}) \;\middle|\; \begin{aligned} &s \in \mathcal{S}_t^A, \; m \in \mathcal{M}_t^A, \; \theta \in \Theta_t^A, \; P_W \in \mathcal{P}_W, \; w_{\text{adv}} \in \mathcal{W}_{\text{adv}}, \\ &C_t(s, m, \theta, P_W, w_{\text{adv}}), \; \text{Fresh}_t(s, A), \; \text{GenerationValid}(s, A) \end{aligned} \right\} }$$

Where:
*   $s \in \mathcal{S}_t^A$: Admissible current state slice.
*   $m \in \mathcal{M}_t^A$: Admissible structural/causal graph model.
*   $\theta \in \Theta_t^A$: Admissible transition parameters.
*   $P_W \in \mathcal{P}_W$: Validated stochastic disturbance distribution.
*   $w_{\text{adv}} \in \mathcal{W}_{\text{adv}}$: Strategic adversarial action choice.
*   $C_t(\dots)$: Explicit compatibility constraints binding state to model (eliminates impossible combinations).

$$\boxed{ \Omega_t(A) \;\neq\; \mathcal{S}_t \times \mathcal{M}_t \times \Theta_t \times \mathcal{W}_t \quad (\text{Constrained Joint Set; Prevents Double-Counting}) }$$

#### Separation of Uncertainty Types
1.  **Epistemic / Model Uncertainty $\to$ Sets / Credal Ambiguity:** Evaluated over admissible bounded sets; never forced into a scalar prior.
2.  **Aleatory Disturbance $\to$ Probability (Where Justified):** Calibrated noise distributions $P_W$ model stochastic packet drops.
3.  **Adversarial Choice $\to$ Worst-Case Supremum ($\sup$):** Strategic attacker moves are optimized adversarially, not modeled as random noise.

---

### 9.4 Robust Safety and Security Consequence Bounds

Under $\Omega_t(A)$, Problem 4 evaluates interventions against worst-case safety envelopes and conservative security benefits:

#### 1. Robust Unsafe Consequence ($R_A^+$)
$$R_A^+ = \sup_{\omega \in \Omega_t(A)} R_A(\omega) = \sup_{(s, m, \theta) \in \Omega_t(A)} \sup_{P_W \in \mathcal{P}_W(s, m, \theta)} P_W(U_A \mid \text{do}(A))$$

#### 2. Conservative Security Benefit ($B_A^-$)
$$B_A^- = \inf_{\omega \in \Omega_t(A)} B_{\text{sec}}(A, \omega)$$

#### 3. Same-Baseline Comparison Against No-Action ($A_0$)
To prevent comparing an intervention under pessimistic assumptions against an optimistic no-action baseline, both are evaluated over the identical uncertainty set $\Omega_t$:

$$\Delta B_A^- = \inf_{\omega \in \Omega_t(A)} \left[ B(A, \omega) - B(A_0, \omega) \right]$$
$$\Delta H_A^+ = \sup_{\omega \in \Omega_t(A)} \left[ H_{\text{avail}}(A, \omega) - H_{\text{avail}}(A_0, \omega) \right]$$

An action is admitted to the **Feasible Action Set** $\mathcal{F}_t$ if and only if hard safety constraints hold across all admissible worlds:

$$\boxed{ \mathcal{F}_t = \left\{ A \;\middle|\; R_A^+ \le \epsilon, \; \Delta B_A^- \ge B_{\text{min}}, \; \text{Preconditions}(A), \; \text{Fresh}(A) \right\} }$$

Preference ranking and Pareto optimization (LMORL from Problem 4) operate strictly within $\mathcal{F}_t$.

---

### 9.5 Temporal Validity Horizons ($V_A$) & Target Revalidation Gate

Because operational state evolves dynamically, an action projection carries an explicit **Validity Horizon**:

$$\boxed{ V_A = f(\Phi_t, \, \text{Volatility}, \, \text{ActionTTL}) }$$

If the elapsed time between projection generation and target-side execution admission exceeds $V_A$:

$$t_{\text{execute}} - t_{\text{projection}} > V_A \;\Longrightarrow\; \boxed{\mathbf{PROJECTION\_EXPIRED}}$$

Execution is blocked by the Target PEP gate ($\Phi_{\text{admit}}$ from Problem 5), forcing a re-evaluation of $\Omega_t(A)$.

---

### 9.6 State 8 Counterfactual Projection Invariants (`P6.8-01` to `P6.8-18`)

*   **`P6.8-01` (No Point-State Collapse):** An uncertain admissible state set $\mathcal{S}_t$ must never be collapsed into a single point estimate before counterfactual simulation.
*   **`P6.8-02` (Joint Uncertainty Representation):** State, model, parameter, and disturbance uncertainties must be maintained as a jointly constrained set $\Omega_t(A)$.
*   **`P6.8-03` (No Independent Uncertainty Multiplication):** Uncertainty variables sharing evidence provenance must not be multiplied as independent random variables.
*   **`P6.8-04` (Sound Action Projection):** The action-relevant projection $\mathcal{P}_t(Q, A)$ must contain every admissible state scenario relevant to the safety inquiry ($\gamma(\mathcal{P}_t) \supseteq \mathcal{S}_t$).
*   **`P6.8-05` (Action-Relevant Precision):** Projections must be constructed with sufficient structural precision to avoid false containment paralysis (`ESCALATE`).
*   **`P6.8-06` (Query- and Action-Specific Slicing):** The projection function $\alpha_{Q, A}$ slices only the subgraph and state slots relevant to candidate action $A$.
*   **`P6.8-07` (Causal Status Preservation):** Correlation, topological dependency, structural lineage, and interventional causal status ($do(A)$) must remain distinct.
*   **`P6.8-08` (Identical Baseline Evaluation):** Candidate interventions and the no-action baseline ($A_0$) must be evaluated across the identical uncertainty set $\Omega_t(A)$.
*   **`P6.8-09` (Worst-Case Epistemic Safety Constraints):** Hard safety constraints (SLO violations, catastrophic cascade) must be satisfied under the worst-case supremum $R_A^+ \le \epsilon$.
*   **`P6.8-10` (Probabilistic Rigor):** A calibrated scalar probability must not be manufactured from evidentiary support scores without formal distribution justification.
*   **`P6.8-11` (Aleatory vs Epistemic Separation):** Stochastic noise is modeled conditionally via $P_W$; epistemic ignorance over models and states remains set-valued.
*   **`P6.8-12` (Adversarial Non-Stochasticity):** Strategic attacker actions must be evaluated via worst-case optimization, not modeled as random environmental noise.
*   **`P6.8-13` (Staleness Uncertainty Expansion):** Stale or missing telemetry expands the uncertainty envelope $\Omega_t(A)$; it cannot directly imply maliciousness or health.
*   **`P6.8-14` (Bounded Validity Horizon):** Every action projection carries a strict validity horizon $V_A$; expired projections must be recomputed before actuation.
*   **`P6.8-15` (Evidentiary Independence Authority):** Problem 4 directly consumes P2/P3 Support Certificates; it is prohibited from inventing secondary independence metrics.
*   **`P6.8-16` (No ML-to-Authority Bypass):** Machine-learned graph predictions can inform model hypotheses ($\hat{M} \in \mathcal{M}_t$), but cannot independently authorize containment.
*   **`P6.8-17` (Observation Actions as First-Class Interventions):** Information-gathering actions ($A_{\text{obs}}$) consume time and resources and must satisfy their own safety envelopes.
*   **`P6.8-18` (Fail-Closed Computational Limits):** If computing $\Omega_t(A)$ exceeds resource bounds, the engine must return $\mathbf{UNKNOWN}$ or $\mathbf{ESCALATE}$, never an optimistic assumption of safety.

---

## 10. State 9: P6.9 — Master Protocol Freeze, Mathematical Equation Summary, and Empirical Bounds

### 10.1 The Master Reconstruction Protocol Architecture ($\mathcal{R}_{\text{master}}$)

State 9 represents the final synthesis and operational freeze of Problem 6. It integrates the ten distinct semantic layers developed across States 1 through 8 into a single, unified, deterministic execution engine: **The Master Distributed Security State Reconstruction Protocol** ($\mathcal{R}_{\text{master}}$).

The master pipeline coordinates data across the **Four Architectural Planes** established in State 6:
*   **Plane 4 (Epistemic Observation Stream):** Epidemic gossip ingesting signed eBPF probes, socket counters, and telemetry.
*   **Plane 3 (Strict Authority & Revocation Plane):** Linearizable consensus (etcd/Raft) maintaining Authority Epochs ($E$) and Monotonic Revocation CRLs.
*   **Plane 2 (Causal State Convergence Plane):** Epistemic $\delta$-CRDTs ($\sqcup_{\delta\text{-EMVR}}$) resolving causal partial orders and preserving concurrent conflict mass.
*   **Plane 1 (Immutable Evidence Ledger):** Content-addressed Merkle-DAG recording append-only DSSE envelopes ($O_2$), action proposals ($O_4$), and execution receipts ($O_6$).

```
┌──────────────────────────────────────────────────────────────────────────────────────────────────┐
│                     THE 10-STAGE MASTER STATE RECONSTRUCTION PIPELINE                            │
├──────────────────────────────────────────────────────────────────────────────────────────────────┤
│                                                                                                  │
│   STAGE 1: OBSERVATION INGESTION & DSSE ATTESTATION                                              │
│   ┌──────────────────────────────────────────────────────────────────────────────────────────┐   │
│   │ • Verify DSSE cryptographic signature, envelope digest, and SPIFFE X.509 cert chain.     │   │
│   │ • Stamp multi-temporal coordinate: T(e) = ⟨t_e, t_o, t_r, t_p, t_c, [t_s, t_f)⟩.         │   │
│   │ • Verify local sequence monotonicity: ⟨stream_epoch, seq_num⟩ ≺_local.                   │   │
│   └─────────────────────────────────────────────┬────────────────────────────────────────────┘   │
│                                                 │ Valid Observation Envelope                     │
│                                                 ▼                                                │
│   STAGE 2: ENTITY BINDING & INCARNATION DISAMBIGUATION                                           │
│   ┌──────────────────────────────────────────────────────────────────────────────────────────┐   │
│   │ • Anchor Linux process: ⟨HostID, BootUUID, cgroup_uuid, pidfd_birth_time_ns⟩.             │   │
│   │ • Resolve target identity tuple: ⟨Scope, Kind, LID, IID, RID, AuthorityEpoch⟩.           │   │
│   │ • Classify assurance: EXACT (pidfd/UID verified) vs DERIVED vs AMBIGUOUS (fail-closed).  │   │
│   └─────────────────────────────────────────────┬────────────────────────────────────────────┘   │
│                                                 │ Disambiguated Entity Binding                   │
│                                                 ▼                                                │
│   STAGE 3: CAUSAL CONTEXTUALIZATION & DOT ASSIGNMENT                                             │
│   ┌──────────────────────────────────────────────────────────────────────────────────────────┐   │
│   │ • Assign Dotted Version Vector (DVV) causal dot: d = ⟨producer_node_id, counter⟩.        │   │
│   │ • Assign Causal Assurance Tier: C0 (none) → C2 (reported) → C4 (eBPF in-kernel proven).   │   │
│   └─────────────────────────────────────────────┬────────────────────────────────────────────┘   │
│                                                 │ Causal Claim Context                           │
│                                                 ▼                                                │
│   STAGE 4: MONOTONIC REVOCATION & AUTHORITY BARRIER                                              │
│   ┌──────────────────────────────────────────────────────────────────────────────────────────┐   │
│   │ • Query Plane 3 Linearizable Revocation CRL and current Authority Epoch (E).             │   │
│   │ • Monotonic Revocation Barrier: if Signer(e) ∈ CRL ∨ Epoch(e) < E_current:                │   │
│   │   → Mark claim INVALIDATED; bypass Plane 2 projection; retain in Plane 1 ledger.         │   │
│   └─────────────────────────────────────────────┬────────────────────────────────────────────┘   │
│                                                 │ Unrevoked Causal Claim                         │
│                                                 ▼                                                │
│   STAGE 5: BYZANTINE FILTERING & EQUIVOCATION AUDIT                                              │
│   ┌──────────────────────────────────────────────────────────────────────────────────────────┐   │
│   │ • Audit sequence gaps; inspect duplicate slot claims from producer P.                    │   │
│   │ • If P signed conflicting claims for slot k:                                             │   │
│   │   → Mint Equivocation Proof EP(P, k); revoke P authority; demote weight to TrustEffect=0.│   │
│   │ • Enforce per-source conflict rate limit budget (B_conflict).                            │   │
│   └─────────────────────────────────────────────┬────────────────────────────────────────────┘   │
│                                                 │ Byzantine-Sanitized Claim                      │
│                                                 ▼                                                │
│   STAGE 6: EPISTEMIC DELTA-CRDT JOIN (⊔_δ-EMVR)                                                  │
│   ┌──────────────────────────────────────────────────────────────────────────────────────────┐   │
│   │ • Execute Join Semilattice: S_new = S_local ⊔_δ-EMVR Δ_incoming.                         │   │
│   │ • Causal Dominance: if c_1 ≺_causal c_2 → c_2 supersedes c_1.                            │   │
│   │ • Concurrent Sibling Retention: if c_1 ∥ c_2 → retain both siblings (up to K_max=16).    │   │
│   │ • Compute explicit Conflict Mass: m_c = 1 - (b_agree + u).                               │   │
│   └─────────────────────────────────────────────┬────────────────────────────────────────────┘   │
│                                                 │ Converged Convergent State Projection P_t      │
│                                                 ▼                                                │
│   STAGE 7: MULTIDIMENSIONAL FRESHNESS & SILENCE EVALUATION                                       │
│   ┌──────────────────────────────────────────────────────────────────────────────────────────┐   │
│   │ • Evaluate 7-vector: Φ(C, t, Q) = ⟨F_t, F_cov, F_id, F_rev, F_policy, F_dep, F_src⟩.     │   │
│   │ • Audit silence: evaluate State Temporal Frontier F_S; tag silent nodes S_silent.        │   │
│   │ • Staleness Rule: stale telemetry widens uncertainty bounds; NEVER implies malice.       │   │
│   └─────────────────────────────────────────────┬────────────────────────────────────────────┘   │
│                                                 │ Freshness-Annotated State Graph                │
│                                                 ▼                                                │
│   STAGE 8: EVIDENTIAL FUSION & ADMISSIBLE STATE SET GENERATION (𝒮_t)                            │
│   ┌──────────────────────────────────────────────────────────────────────────────────────────┐   │
│   │ • Compute non-independent support bounds N_BR^-(q) using P2/P3 Support Certificates.     │   │
│   │ • Fuse opinions via Subjective Logic consensus (⊕) preserving explicit ignorance (u).    │   │
│   │ • Construct Admissible State Set 𝒮_t: all operational states compatible with evidence.   │   │
│   └─────────────────────────────────────────────┬────────────────────────────────────────────┘   │
│                                                 │ Admissible Distributed State Set 𝒮_t           │
│                                                 ▼                                                │
│   STAGE 9: ACTION-RELEVANT SOUND PROJECTION (𝒫_t(Q, A) → Ω_t(A))                                │
│   ┌──────────────────────────────────────────────────────────────────────────────────────────┐   │
│   │ • Sound Subgraph Slicing: G_A = Slice(G_t, Target(A), H_A).                              │   │
│   │ • Construct Action Uncertainty Set Ω_t(A) ⊆ 𝒮_t^A × ℳ_t^A × Θ_t^A × 𝒫_W × 𝒲_adv.        │   │
│   │ • Enforce compatibility constraints C_t (eliminates double-counting and phantom states).  │   │
│   └─────────────────────────────────────────────┬────────────────────────────────────────────┘   │
│                                                 │ Action Uncertainty Set Ω_t(A)                  │
│                                                 ▼                                                │
│   STAGE 10: COUNTERFACTUAL READINESS & MERKLE SEALING                                            │
│   ┌──────────────────────────────────────────────────────────────────────────────────────────┐   │
│   │ • Calculate Action Validity Horizon: V_A = f(Φ_t, Volatility, ActionTTL).                │   │
│   │ • Seal State Merkle Digest Root: digest = Root(MerkleTree(𝒮_t, G_A, Ω_t(A))).            │   │
│   │ • Dispatch certified Ω_t(A) to Problem 4 with fail-closed timeout guards.                │   │
│   └──────────────────────────────────────────────────────────────────────────────────────────┘   │
│                                                                                                  │
└──────────────────────────────────────────────────────────────────────────────────────────────────┘
```

---

### 10.2 Algorithmic Formulation: Algorithm $\mathcal{R}_{\text{master}}$

```python
def ReconstructDistributedSecurityState(
    incoming_stream: List[ObservationEnvelope],
    plane1_ledger: MerkleLedger,
    plane2_crdt_store: EpistemicCRDTStore,
    plane3_authority: SMRAuthorityClient,
    candidate_action: Action,
    safety_query: Query
) -> Tuple[ActionUncertaintySet, MerkleSealReceipt]:
    """
    Algorithm R_master: End-to-end distributed state reconstruction.
    Guarantees sound over-approximation without double-counting.
    """
    current_time = GetPhysicalClockWithDispersion() # t_phys ± epsilon_disp
    
    # -------------------------------------------------------------
    # STAGE 1: INGESTION, DSSE ATTESTATION & TEMPORAL STAMPING
    # -------------------------------------------------------------
    validated_claims = []
    for env in incoming_stream:
        if not VerifyDSSESignature(env.payload, env.signatures, env.spiffe_cert_chain):
            plane1_ledger.AppendAuditLog("REJECT_INVALID_SIGNATURE", env)
            continue
        
        t_coords = TemporalCoordinate(
            t_event=env.event_time,
            t_obs=env.observation_time,
            t_recv=current_time.t,
            dispersion=current_time.dispersion,
            validity_interval=env.validity_window
        )
        
        # Verify local stream sequence monotonicity
        if not plane2_crdt_store.VerifyStreamMonotonicity(env.producer_id, env.stream_epoch, env.seq_num):
            plane1_ledger.AppendAuditLog("STREAM_SEQUENCE_VIOLATION", env)
            continue
            
        validated_claims.append((env, t_coords))

    # -------------------------------------------------------------
    # STAGE 2 & 3: ENTITY BINDING, INCARNATION ANCHORING & CAUSAL DOTS
    # -------------------------------------------------------------
    anchored_claims = []
    for env, t_coords in validated_claims:
        anchor = ResolveRuntimeEntityAnchor(
            host_id=env.host_id,
            boot_uuid=env.boot_uuid,
            cgroup_uuid=env.cgroup_uuid,
            pidfd_birth_time=env.pidfd_birth_time_ns
        )
        
        # Identity assurance check
        if anchor.assurance_level == IdentityAssurance.AMBIGUOUS:
            plane1_ledger.AppendAuditLog("AMBIGUOUS_IDENTITY_BLOCKED", env)
            continue
            
        causal_dot = plane2_crdt_store.AllocateCausalDot(env.producer_id)
        causal_tier = DetermineCausalAssurance(env.provenance_chain)
        
        claim = SecurityClaim(
            entity_anchor=anchor,
            target_identity=env.target_identity, # <Scope, Kind, LID, IID, RID>
            temporal_coords=t_coords,
            causal_dot=causal_dot,
            causal_tier=causal_tier,
            predicate=env.predicate,
            value=env.value,
            provenance=env.provenance
        )
        anchored_claims.append(claim)

    # -------------------------------------------------------------
    # STAGE 4: MONOTONIC REVOCATION & AUTHORITY BARRIER (PLANE 3)
    # -------------------------------------------------------------
    active_epoch = plane3_authority.GetActiveEpoch()
    revocation_crl = plane3_authority.GetRevocationList()
    
    unrevoked_claims = []
    for claim in anchored_claims:
        if claim.provenance.signer_id in revocation_crl:
            plane1_ledger.AppendInvalidationRecord(claim, "SIGNER_REVOKED")
            continue
        if claim.target_identity.authority_epoch < active_epoch:
            plane1_ledger.AppendInvalidationRecord(claim, "EPOCH_STALE")
            continue
        unrevoked_claims.append(claim)

    # -------------------------------------------------------------
    # STAGE 5: BYZANTINE FILTERING & EQUIVOCATION AUDIT
    # -------------------------------------------------------------
    sanitized_claims = []
    for claim in unrevoked_claims:
        equivocation_detected, conf_claim = plane2_crdt_store.DetectEquivocation(claim)
        if equivocation_detected:
            equivocation_proof = GenerateEquivocationProof(claim, conf_claim)
            plane3_authority.PublishEquivocationProof(equivocation_proof) # Linearizable quarantine
            plane1_ledger.AppendEquivocationProof(equivocation_proof)
            continue
            
        if not plane2_crdt_store.ConsumeConflictBudget(claim.provenance.producer_id):
            plane1_ledger.AppendAuditLog("CONFLICT_BUDGET_EXCEEDED", claim)
            continue
            
        sanitized_claims.append(claim)
        plane1_ledger.Append(claim) # Append to Immutable Merkle-DAG (Plane 1)

    # -------------------------------------------------------------
    # STAGE 6: EPISTEMIC DELTA-CRDT JOIN (PLANE 2)
    # -------------------------------------------------------------
    for claim in sanitized_claims:
        plane2_crdt_store.JoinDeltaEMVR(
            key=claim.target_identity,
            claim=claim,
            max_siblings=16
        )
    operational_projection = plane2_crdt_store.MaterializeProjection()

    # -------------------------------------------------------------
    # STAGE 7: MULTIDIMENSIONAL FRESHNESS & SILENCE SCORING
    # -------------------------------------------------------------
    freshness_evaluated_graph = EvaluateMultidimensionalFreshness(
        state_graph=operational_projection,
        current_time=current_time,
        safety_query=safety_query,
        frontier=plane2_crdt_store.GetTemporalFrontier()
    )

    # -------------------------------------------------------------
    # STAGE 8: EVIDENTIAL FUSION & ADMISSIBLE STATE SET GENERATION
    # -------------------------------------------------------------
    admissible_state_set = ConstructAdmissibleStateSet(
        fresh_graph=freshness_evaluated_graph,
        independence_oracle=Problem2OracleClient(), # Evaluates N_eff
        subjective_logic_engine=SubjectiveLogicEngine()
    ) # Yields 𝒮_t

    # -------------------------------------------------------------
    # STAGE 9: ACTION-RELEVANT SOUND PROJECTION (𝒫_t(Q, A) -> Ω_t(A))
    # -------------------------------------------------------------
    subgraph_slice = ExtractSoundActionSlice(
        global_graph=freshness_evaluated_graph,
        target=candidate_action.target,
        horizon=candidate_action.horizon
    ) # G_A = Slice(G_t, Target(A), H_A)
    
    action_uncertainty_set = ProjectJointActionUncertaintySet(
        admissible_states=admissible_state_set,
        subgraph=subgraph_slice,
        candidate_action=candidate_action,
        safety_query=safety_query
    ) # Constructs constrained joint set Ω_t(A)

    # -------------------------------------------------------------
    # STAGE 10: VALIDITY HORIZON ASSIGNMENT & MERKLE SEALING
    # -------------------------------------------------------------
    validity_horizon_seconds = ComputeValidityHorizon(
        freshness_vector=freshness_evaluated_graph.GetTargetFreshness(candidate_action.target),
        action_ttl=candidate_action.ttl
    )
    
    merkle_seal = plane1_ledger.SealStateSnapshot(
        state_set=admissible_state_set,
        action_uncertainty=action_uncertainty_set,
        validity_horizon=validity_horizon_seconds
    )
    
    action_uncertainty_set.validity_horizon = validity_horizon_seconds
    action_uncertainty_set.merkle_seal_digest = merkle_seal.root_digest

    return action_uncertainty_set, merkle_seal
```

---

### 10.3 Comprehensive Mathematical Equation Summary (The Master Dictionary)

Problem 6 resolves distributed runtime state by standardizing the following foundational mathematical formulations:

#### 1. Multi-Temporal Coordinate Tuple (`P6.2`)
$$T(e) = \langle t_e, \, t_o, \, t_r, \, t_p, \, t_c, \, [t_s, \, t_f) \rangle \quad \text{where } t_e \neq t_o \neq t_r \neq t_p \neq t_c$$

#### 2. Four-Valued Causal Ordering Relation (`P6.2`)
$$\text{Order}(e_i, e_j) \in \{ \mathbf{BEFORE}, \, \mathbf{AFTER}, \, \mathbf{INCOMPARABLE}, \, \mathbf{UNKNOWN} \}$$
$$e_1 \prec_{\text{physical}} e_2 \iff (t_o(e_1) + \epsilon_{\text{disp}}(e_1)) < (t_o(e_2) - \epsilon_{\text{disp}}(e_2))$$

#### 3. Decoupled Runtime Entity Anchor (`P6.3`)
$$\text{ProcessAnchor} = \langle \text{HostID}, \, \text{BootUUID}, \, \text{cgroup\_uuid}, \, \text{pidfd\_birth\_time\_ns} \rangle$$
$$\text{Target} = \langle \text{Scope}, \, \text{Kind}, \, LID, \, IID, \, RID, \, \text{AuthorityEpoch} \rangle$$

#### 4. Epistemic $\delta$-CRDT Join Operator (`P6.6`)
$$S_{\text{merged}} = S_A \sqcup_{\delta\text{-EMVR}} S_B$$
$$\text{Siblings}(R) = \left\{ (v, d) \in S_A \cup S_B \;\middle|\; \forall (v', d') \in S_A \cup S_B: d \not\prec_{\text{causal}} d' \right\}$$
$$\text{Conflict Mass: } m_c = 1 - (b_{\text{agree}} + u) \quad \text{retained as explicit second-order mass}$$

#### 5. Seven-Dimensional Freshness Function (`P6.5`)
$$\Phi(C, t, Q) = \langle F_t, \, F_{\text{cov}}, \, F_{\text{id}}, \, F_{\text{rev}}, \, F_{\text{policy}}, \, F_{\text{dep}}, \, F_{\text{src}} \rangle$$
$$F_t = \exp\left( -\lambda_Q \cdot \max(0, \, t_{\text{eval}} - (t_o + \epsilon_{\text{disp}})) \right)$$

#### 6. Byzantine-Resilient Evidentiary Support Lower Bound (`P6.7`)
$$N_{\text{BR}}^{-}(q) = \sum_{j \in \mathcal{V}_{\text{honest}}} w_j \, s_j(q) \quad \text{where } |\mathcal{V}_{\text{Byz}}| \le f < \frac{N}{3}$$
$$\text{Equivocation Proof: } \text{EP}(P, k) = \langle P, \, k, \, m_1, \, \sigma_P(m_1), \, m_2, \, \sigma_P(m_2) \rangle \quad (m_1 \neq m_2)$$

#### 7. Admissible State Set (`P6.7`)
$$\mathcal{S}_t = \left\{ s \in \mathcal{S}_{\text{universe}} \;\middle|\; \forall c \in H_t^{\text{valid}}: \text{Compatible}(s, c) \land \text{Fresh}(c, t) \land \text{Unrevoked}(c) \right\}$$

#### 8. Joint Action Uncertainty Set (`P6.8`)
$$\Omega_t(A) = \left\{ (s, \, m, \, \theta, \, P_W, \, w_{\text{adv}}) \;\middle|\; \begin{aligned} &s \in \mathcal{S}_t^A, \; m \in \mathcal{M}_t^A, \; \theta \in \Theta_t^A, \; P_W \in \mathcal{P}_W, \; w_{\text{adv}} \in \mathcal{W}_{\text{adv}}, \\ &C_t(s, m, \theta, P_W, w_{\text{adv}}), \; \text{Fresh}_t(s, A), \; \text{GenerationValid}(s, A) \end{aligned} \right\}$$
$$\Omega_t(A) \neq \mathcal{S}_t \times \mathcal{M}_t \times \Theta_t \times \mathcal{W}_t \quad (\text{Constrained Joint Set; No Independent Multiplication})$$

#### 9. Same-Baseline Consequence Bounds (`P6.8`)
$$R_A^+ = \sup_{\omega \in \Omega_t(A)} R_A(\omega) \le \epsilon$$
$$\Delta B_A^- = \inf_{\omega \in \Omega_t(A)} \left[ B_{\text{sec}}(A, \omega) - B_{\text{sec}}(A_0, \omega) \right] \ge B_{\text{min}}$$

---

### 10.4 Empirical Complexity Envelope & Polynomial Tractability Proofs

A distributed security state engine must maintain strict computational tractability under adversarial loads. Problem 6 guarantees formal polynomial runtime and storage bounds.

#### 10.4.1 Theorem 6.1 (Polynomial Time CRDT Convergence)
Let $K_{\text{max\_siblings}}$ denote the maximum sibling register cap ($K_{\text{max\_siblings}} = 16$). For any two state replicas $S_A, S_B$ with $|V|$ state keys:
$$\text{TimeComplexity}(\sqcup_{\delta\text{-EMVR}}) = O(|V| \cdot K_{\text{max\_siblings}}^2) = O(|V|)$$
*Proof:* Merging each state key requires pairwise causal dot dominance comparisons across at most $2 K_{\text{max\_siblings}}$ dots. Because $K_{\text{max\_siblings}}$ is bounded by a constant ($16$), dominance testing requires at most $16^2 = 256$ vector-clock comparisons per key. Total convergence time scales strictly linearly with $|V|$. $\blacksquare$

#### 10.4.2 Theorem 6.2 (Gossip Convergence & Communication Scalability)
Across a cluster of $N$ nodes connected via an epidemic gossip overlay with peer fanout $k = O(1)$ and spectral expansion parameter $\lambda > 0$:
$$\text{DisseminationLatency} = O\left( \frac{\log N}{\lambda} \right) \text{ message rounds}$$
$$\text{Per-Node Network Bandwidth} = O(k \cdot |\Delta_S|) = O(1) \text{ per gossip interval}$$
*Proof:* Epidemic delta-state gossip transmits only diffs $|\Delta_S|$ rather than complete state graphs. In an expander topology, information spreads in logarithmic rounds with high probability ($1 - N^{-c}$), guaranteeing deterministic convergence bounds without centralized bottlenecking. $\blacksquare$

#### 10.4.3 Theorem 6.3 (Action Projection Tractability)
For any candidate containment action $A$ with action horizon $H_A$, target node $v$, and dynamic dependency graph $G_t = \langle V_t, E_t \rangle$:
$$\text{TimeComplexity}(\alpha_{Q, A}) = O(|V_A| + |E_A|)$$
Where $V_A \subseteq V_t$ and $E_A \subseteq E_t$ are the forward and backward dependency reachable slices within propagation latency $H_A$:
$$|V_A| \ll |V_t| \quad \text{and} \quad |E_A| \ll |E_t|$$
*Proof:* The action-specific projection function $\alpha_{Q, A}$ executes a bounded Dijkstra/BFS traversal parameterized by edge latency weights $\Delta t_{\text{prop}}(e)$. Edges where cumulative propagation time exceeds $H_A$ are pruned from traversal, ensuring that cluster-scale graphs ($10^5$ nodes) yield localized slices ($10^1$ to $10^2$ nodes) evaluatable in $< 5\text{ ms}$. $\blacksquare$

#### 10.4.4 Memory Bounding & Deterministic Garbage Collection
1.  **Tombstone Pruning:** Deleted entity tombstones are preserved for interval $\Delta t_{\text{tombstone}} = 2 \times \max(\Delta t_{\text{gossip\_timeout}}, \Delta t_{\text{drift\_max}})$. Upon expiry, Plane 2 prunes the tombstone, while Plane 1 permanently retains the cryptographic deletion record.
2.  **Sibling Overflow Defense:** When adversarial concurrent claims exceed $K_{\text{max\_siblings}} = 16$:
    *   The register transitions to $\mathbf{REGISTER\_SATURATED}$.
    *   Operational projection demotes state to $\mathbf{CONTESTED}$ / $\mathbf{UNKNOWN}$.
    *   The state variable is flagged for SOC operator review; automated execution is blocked (`P6.4-15`).

---

### 10.5 Master Protocol Invariants (`P6.9-01` to `P6.9-18`)

*   **`P6.9-01` (End-to-End Pipeline Determinism):** Given an identical sequence of inputs from Planes 1, 3, and 4, the master reconstruction protocol $\mathcal{R}_{\text{master}}$ produces bit-for-bit deterministic state projections $P_t$.
*   **`P6.9-02` (Plane Isolation Invariant):** High-frequency gossip operations in Plane 4 can never stall linearizable authority decisions in Plane 3; failure in Plane 4 degrades freshness, never correctness.
*   **`P6.9-03` (Monotonic Revocation Propagation):** An invalidation committed to Plane 3 immediately disqualifies the target credential or claim from all future Plane 2 projections within $t \le \Delta t_{\text{barrier}}$.
*   **`P6.9-04` (Linear SMR Authority Caching):** Target PEPs may cache linearizable epoch counters $E$ for bounded intervals, but must revalidate against Plane 3 upon receiving any conflicting claim.
*   **`P6.9-05` (Strict Bound on Sibling Explosion):** No register in Plane 2 may retain more than $K_{\text{max\_siblings}} = 16$ concurrent claims; excess claims trigger $\mathbf{SATURATED}$ and fail-closed escalation.
*   **`P6.9-06` (Linear Complexity Join Guarantee):** Delta-CRDT join operations must execute in $O(|V|)$ time and $O(|\Delta|)$ message size.
*   **`P6.9-07` (Soundness Over Precision Priority):** The master projection $\Omega_t(A)$ must satisfy $\gamma(\mathcal{P}_t) \supseteq \mathcal{S}_t$; omitting a plausible unsafe scenario is strictly prohibited.
*   **`P6.9-08` (Same-Baseline Enforcement):** Candidate action $A$ and no-action $A_0$ must be projected through the identical state snapshot $S(t, \Delta)$ and uncertainty set $\Omega_t$.
*   **`P6.9-09` (Bounded Validity Horizon Enforcement):** Every emitted action projection carries an absolute expiry horizon $V_A$; execution past $t_{\text{proj}} + V_A$ is rejected by target PEPs.
*   **`P6.9-10` (Merkle State Seal Verification):** Every action uncertainty set $\Omega_t(A)$ delivered to Problem 4 must carry a cryptographic Merkle root digest matching Plane 1 ledger state.
*   **`P6.9-11` (Adversarial Budget Enforcement):** A sensor source consuming more than its allocated conflict budget $B_{\text{conflict}}$ is rate-limited and deprioritized without modifying historical ledger records.
*   **`P6.9-12` (No Manufactured Probabilities):** State reconstruction must never convert uncalibrated conflict mass $m_c$ or ignorance $u$ into synthetic Bayesian point probabilities.
*   **`P6.9-13` (Fail-Closed Execution Gate):** If $\mathcal{R}_{\text{master}}$ experiences timeouts, memory exhaustion, or network partitions during evaluation, it must emit $\mathbf{ESCALATE}$, never an optimistic clear.
*   **`P6.9-14` (Preservation of Forensic Artifacts):** Invalidation, revocation, and Byzantine sanitization remove claims from operational usability, but never delete them from the Plane 1 append-only ledger.
*   **`P6.9-15` (Logarithmic Gossip Dissemination):** Epidemic gossip propagation must be configured over an expander overlay guaranteeing $O(\log N)$ dissemination rounds.
*   **`P6.9-16` (Kernel-Anchored Exact Assurance):** High-impact containment actions ($E4$–$E5$) are admitted only if the target entity possesses verified $\mathbf{EXACT}$ kernel anchor assurance.
*   **`P6.9-17` (Reversibility and Sagas Independence):** Historical physical actuations ($O_6$) are immutable; late-arriving state updates trigger compensating sagas, never historical ledger mutation.
*   **`P6.9-18` (Formal Master Freeze):** Changes to the ten-stage reconstruction pipeline or its mathematical operators require a formal specification version bump and security review.

---

### 10.6 Conclusion and Problem 6 Freeze Declaration

Problem 6 is formally completed, verified, and frozen.

Across **Nine States** and **158 Formal Invariants**, K-ARGUS has established an unassailable, mathematically rigorous foundation for distributed security state reconstruction under partial, delayed, conflicting, and adversarial conditions.

```
┌──────────────────────────────────────────────────────────────────────────────────────────────────┐
│                           PROBLEM 6 SPECIFICATION FREEZE MATRIX                                  │
├─────────┬────────────────────────────────────────────────────────┬─────────────┬─────────────────┤
│ State   │ Semantic Focus                                         │ Invariants  │ Status          │
├─────────┼────────────────────────────────────────────────────────┼─────────────┼─────────────────┤
│ P6.1    │ Formal State Ontology & Claim-Based Semantics          │ P6.1-01..24 │ 🟢 FROZEN       │
│ P6.2    │ Temporal & Causal State Semantics                      │ P6.2-01..12 │ 🟢 FROZEN       │
│ P6.3    │ Identity, Incarnation, Generation & Version Semantics  │ P6.3-01..17 │ 🟢 FROZEN       │
│ P6.4    │ Conflict, Supersession & Invalidation Semantics        │ P6.4-01..17 │ 🟢 FROZEN       │
│ P6.5    │ Freshness, Staleness & Missingness Semantics           │ P6.5-01..16 │ 🟢 FROZEN       │
│ P6.6    │ Replication, Convergence & Tiered Consistency Models   │ P6.6-01..18 │ 🟢 FROZEN       │
│ P6.7    │ Byzantine-Resilient Reconstruction & Anti-Equivocation │ P6.7-01..18 │ 🟢 FROZEN       │
│ P6.8    │ State Exposition Interface to Problem 4 (Projection)   │ P6.8-01..18 │ 🟢 FROZEN       │
│ P6.9    │ Master Protocol Freeze, Math Summary & Empirical Bounds│ P6.9-01..18 │ 🟢 FROZEN       │
├─────────┴────────────────────────────────────────────────────────┼─────────────┼─────────────────┤
│ TOTAL PROBLEM 6 FORMAL INVARIANTS                                │ 158         │ 🟢 FROZEN v1.0.0│
└──────────────────────────────────────────────────────────────────┴─────────────┴─────────────────┘
```

$$\boxed{\textbf{PROBLEM 6 IS OFFICIALLY COMPLETE AND FROZEN (VERSION 1.0.0)}}$$






