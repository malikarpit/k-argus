# Core Problems & Algorithmic Evolution Registry
## K-MESH / K-ARGUS Dedicated Research Workspace

**Location:** `/Users/arpit/projects/k-mesh/Core_Problems/`  
**Purpose:** Single source of truth for the sequential resolution, formal definition, steel-manned stress-testing, and mathematical finalization of the project's core research problems before software implementation.

---

## 1. Evolution Protocol & Operating Principles

To prevent premature implementation sprawl and avoid building on ungrounded mathematical heuristics, all architectural components must be designed and frozen through this workspace according to four mandatory rules:

1. **Sequential Resolution (One Problem at a Time):**  
   We do not move to problem $N+1$ until problem $N$ has a defensible definition, a formal data contract, and a frozen decision.
2. **Mandatory Steel-Manned Adversarial Rule:**  
   For every major architectural or algorithmic decision, the documentation must provide the **strongest possible argument AGAINST the decision** before recommending and freezing it.
3. **Formal Separation of Concerns:**  
   Explicitly separate raw observation, cryptographic evidence, analytical claims, action proposals, and execution authority. Never conflate an alert with ground truth.
4. **Epistemic Honesty:**  
   Never label a heuristic as a theorem. If a parameter or formula is a heuristic design choice, it must be explicitly classified as such and assigned an empirical validation plan.

---

## 2. Master Problem Registry & Granular Status Matrix

| Problem ID | Problem Title & Scope | Primary Deliverables / Invariants | Status | Canonical Specification File |
| :--- | :--- | :--- | :--- | :--- |
| **Problem 1** | **Evidence Object Semantics & Canonical DSSE Schema** | 7-Stage pipeline ($O_0$–$O_6$), Real DSSE Envelope, Decoupled Provenance Architecture, Invariants `INV-E01` to `INV-E07`, Guardrails G-01 & G-02 | 🟢 **RESOLVED & FROZEN (v2.1)** | [01_Problem_1_Evidence_Object_Semantics.md](file:///Users/arpit/projects/k-mesh/Core_Problems/01_Problem_1_Evidence_Object_Semantics.md) |
| **Problem 2** | **Mathematical Definition of "Independent Evidence"** | Axiomatic foundation of independence, Dependency Vector $D(E_i, E_j)$, Lineage DAG vs Shared Failure Domains | 🟡 **ACTIVE / NEXT** | `02_Problem_2_Independence_Definition.md` *(In Progress)* |
| **Problem 3** | **Projection of Dependency Vector to Metric Space** | Evaluation of Noisy-OR vs Max-Coupling vs L2-Norm; sensitivity analysis and attacker threshold evasion | ⚪ *Queued* | `03_Problem_3_Dependency_Metric_Projection.md` |
| **Problem 4** | **Clustering Algebra for $N_{\text{eff}}$ & Chaining Defense** | Replacement of Single-Linkage clustering with Complete-Linkage / Clique Partitioning to defeat bridge alert attacks | ⚪ *Queued* | `04_Problem_4_Clustering_Algebra_and_Neff.md` |
| **Problem 5** | **Two-Level Subjective Logic Belief Fusion (ABF / CBF)** | Formal mapping of detector scores to Dirichlet priors; Averaging Belief Fusion (intra) and Cumulative Belief Fusion (inter) | ⚪ *Queued* | `05_Problem_5_Subjective_Logic_Fusion.md` |
| **Problem 6** | **State Graph Compaction & Ephemeral Identity Invariants** | Causal DAG pruning algorithms, memory bounds, and immutable binding to Kubernetes Pod UIDs | ⚪ *Queued* | `06_Problem_6_State_Graph_Compaction.md` |
| **Problem 7** | **Deterministic Graph Reachability vs Counterfactual Claims** | Formalizing blast-radius calculation; stripping ungrounded Bayesian claims to deterministic topology reachability | ⚪ *Queued* | `07_Problem_7_Graph_Reachability_Simulation.md` |
| **Problem 8** | **Multi-Objective Response Scoring & Deadlock Prevention** | Formulation of $\mathcal{S}(A) = \alpha \Delta \text{Sec} - \beta \text{Cost} - \gamma \text{Irrev}$; bounding containment to prevent self-inflicted outages | ⚪ *Queued* | `08_Problem_8_Multi_Objective_Optimization.md` |
| **Problem 9** | **Target-Side Revalidation Protocol & Bounded Actuation** | Capability token verification, nonce replay cache, and local cgroup v2 / Netlink actuators (Tiers E0–E5) | ⚪ *Queued* | `09_Problem_9_Target_Side_Revalidation.md` |

---

### Problem 1 Granular Status Breakdown (v2.1 Freeze)
```text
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

---

## 3. Directory Layout

```text
Core_Problems/
├── README.md                                      <-- (This registry and tracking dashboard)
├── 01_Problem_1_Evidence_Object_Semantics.md      <-- [FROZEN v2.1] The atomic Evidence Object
├── 02_Problem_2_Independence_Definition.md        <-- [ACTIVE] Formal meaning of independence
├── 03_Problem_3_Dependency_Metric_Projection.md   <-- [QUEUED] Mapping vector to scalar
├── 04_Problem_4_Clustering_Algebra_and_Neff.md    <-- [QUEUED] Clustering without chaining
├── 05_Problem_5_Subjective_Logic_Fusion.md        <-- [QUEUED] ABF/CBF belief fusion
├── 06_Problem_6_State_Graph_Compaction.md         <-- [QUEUED] Graph memory bounds
├── 07_Problem_7_Graph_Reachability_Simulation.md  <-- [QUEUED] Topology blast radius
├── 08_Problem_8_Multi_Objective_Optimization.md   <-- [QUEUED] Response scoring
└── 09_Problem_9_Target_Side_Revalidation.md       <-- [QUEUED] Safe actuation protocol
```
