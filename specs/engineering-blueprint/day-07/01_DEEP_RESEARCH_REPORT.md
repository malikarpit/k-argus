# Day 07: Deep Research Report — Incremental Evidence Graph, Declarative DAG Execution Engine & Multi-Baseline Comparative Evaluation (B0–B3)

**Document Version:** `2.0.0-ULTIMATE-RESEARCH`  
**Classification:** 🔒 **PROPRIETARY & CONFIDENTIAL** — K-ARGUS Core Architecture Specification  
**Status:** Canonical Architectural Foundation for Phase `ENG-07` (Maturity Increment `MVP-2: Distributed Mesh`)  
**Principal Architect & Engineering Lead:** **Arpit**  
**Governing Architecture Decision Records (ADRs):**  
- [ADR-0002](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0002) — Zone 2 Assessment Language (Open Gate: C++ High-Performance Analytical Engine)  
- [ADR-0004](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0004) — Contract Schema & Signed Wire Bytes (Deterministic Protobuf / FlatBuffers Framing)  
- [ADR-0006](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0006) — IPC & Peer Transport (Local Unix Domain Socket Stream IPC)  
- [ADR-0007](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0007) — Process Topology Isolation (`kargus-assess` UID 10002, Zero Linux Capabilities, Seccomp Sandboxed)  
- [ADR-0011](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0011) — Test/CI Execution Model (Deterministic Golden Fixture Validation)  
- [ADR-0014](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0014) — Declarative DAG State Reconciliation Engine (Terraform/OpenTofu-Grade Dependency Resolution)  
- [ADR-0016](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0016) — Confidentiality & Air-Gapped Policy (Zero External Telemetry Beacons, Air-Gapped Local Reproducibility)  
- [ADR-0018](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0018) — Scoped Independence & Non-PSD Proof (Rejection of Quorum Voting; Coupling Factor Projection)  
- [ADR-0019](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0019) — Paraconsistent State Unification (4 Planes, Conflict Mass $m_c$, Banned Last-Write-Wins)  
- [ADR-0020](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0020) — Target PEP Absolute Sovereignty (Assessment Engine Computes Consequences, Never Mints Capabilities)  
- [ADR-0021](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0021) — Rejection of Quorum Voting ("Voting on Truth" Formally Rejected; Implemented Strictly as Baseline B2)  
- [ADR-0022](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0022) — State-First Dynamic Tri-Graph Model ($G_\pi$ Policy, $G_I$ Influence, $G_A$ Assurance)  
- [ADR-0023](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0023) — Counterfactual SCM Graph Surgery ($do(A)$ Interventional Simulation)  

**Parent Specifications & Invariant Alignment:**  
- [`specs/foundation/02_System_Architecture_Trust_Model_and_Technical_Design_v2.md`](file:///Users/arpit/projects/k-mesh/specs/foundation/02_System_Architecture_Trust_Model_and_Technical_Design_v2.md) (Zone 2 Analytic & Assessment Engine)  
- [`specs/foundation/03_Implementation_Roadmap_Validation_Research_and_Enhancements_v2.md`](file:///Users/arpit/projects/k-mesh/specs/foundation/03_Implementation_Roadmap_Validation_Research_and_Enhancements_v2.md) (§11 Baseline Ladder, §12 Adversarial Matrix)  
- [`specs/foundation/05_Evidence_Independence_Formal_Model.md`](file:///Users/arpit/projects/k-mesh/specs/foundation/05_Evidence_Independence_Formal_Model.md) (§13 Formal Contrast with Baselines B0–B3)  
- [`specs/core-problems/02_Problem_2_Independence_Definition.md`](file:///Users/arpit/projects/k-mesh/specs/core-problems/02_Problem_2_Independence_Definition.md) (`INV-IND-01` through `INV-IND-11`)  
- [`specs/core-problems/03_Problem_3_Dependency_Metric_Projection.md`](file:///Users/arpit/projects/k-mesh/specs/core-problems/03_Problem_3_Dependency_Metric_Projection.md) (`INV-PROJ-01` through `INV-PROJ-18`)  
- [`specs/core-problems/04_Problem_4_Counterfactual_Action_Evaluation.md`](file:///Users/arpit/projects/k-mesh/specs/core-problems/04_Problem_4_Counterfactual_Action_Evaluation.md) (Consequence Simulation & SCM Slicing)  
- [`specs/core-problems/06_Problem_6_Distributed_Security_State_Reconstruction.md`](file:///Users/arpit/projects/k-mesh/specs/core-problems/06_Problem_6_Distributed_Security_State_Reconstruction.md) (`P6.8-01..18` State Exposition, `P6.9-01..18` Master Protocol Freeze)  
- [`specs/core-problems/08_Problem_8_Strategic_Adversary_Aware_Policy_Adaptation.md`](file:///Users/arpit/projects/k-mesh/specs/core-problems/08_Problem_8_Strategic_Adversary_Aware_Policy_Adaptation.md) ($G_\pi, G_I$ Topological Resolution)  
- [`specs/core-problems/09_Problem_9_Cross_Problem_Global_Security_Semantics.md`](file:///Users/arpit/projects/k-mesh/specs/core-problems/09_Problem_9_Cross_Problem_Global_Security_Semantics.md) ($G_A$ Assurance Graph)  
- [`specs/core-problems/12_Problem_12_Performance_and_Scalability.md`](file:///Users/arpit/projects/k-mesh/specs/core-problems/12_Problem_12_Performance_and_Scalability.md) (Baseline Ladder B0–B4, Campaign Instances)  
- [`specs/engineering-blueprint/01_ENGINEERING_ROADMAP.md`](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/01_ENGINEERING_ROADMAP.md) (Phase `ENG-07`: Batches B01 through B05)  

---

## 0. Prime Directives & Foundational Doctrine

> **The Sovereign Triad of Distributed Distrust:**  
> $$\boxed{ \text{Authentication} \ne \text{Trust} \quad\land\quad \text{Evidence} \ne \text{Authority} \quad\land\quad \text{Assessment} \ne \text{Execution} }$$
> $$\boxed{ \text{ResearchClaim} \subseteq \text{ObservedEvidence} }$$
> *Single-component compromise must never expand privileged action authority. Assessment evaluates consequences over causal graphs; it never mints tokens or commands actuation. Uncertainty sets must never collapse into uncalibrated point estimates.*

Phase `ENG-07` represents the core analytical heart of K-ARGUS: the **Zone 2 Analytical Assessment Engine**. While Phase `ENG-06` established authenticated peer evidence exchange across the network boundary, Phase `ENG-07` converts disparate raw evidence streams into a structured, typed, and causally connected **Incremental Evidence Graph**, executes declarative DAG topological evaluations, and subjects the entire system to a rigorous, fair comparison against the classical baseline ladder (**B0–B3**).

To uphold the **Ultimate Final Contender Standard**, the Phase `ENG-07` engine is anchored by four architectural tenets:

1. **Terraform / OpenTofu-Grade Declarative State Reconciliation (`ADR-0014`):** Security posture and evidence relationships are evaluated as a directed acyclic dependency graph. Execution is decoupled into pure analytical planning (Zone 2) versus target actuation (Zone 3). Independent branches are parallelized across worker arenas, cycles are eliminated with formal typed rejections, and state drift is continuously tracked.
2. **Explicit Edge Semantics & Uncertainty Preservation (`P6.8-01`, `P6.8-07`):** Edges are never monolithic "connections". Every relationship asserts an explicit semantic mode (`supports`, `contradicts`, `duplicates`, `derives-from`, `causal/temporal`) alongside its provenance and confidence bounds. State uncertainty sets $\Omega_t(A)$ are strictly preserved; they are never artificially collapsed into point probabilities (`P6.8-10`, `P6.9-12`).
3. **Rigorous, Fair Baseline Comparative Evaluation (`ENG-07-B03`, `DOC-05 §13`):** To avoid the widespread research pitfall of "strawman comparisons", K-ARGUS implements Baselines B0, B1, B2, and B3 as first-class, versioned evaluators running on **identical golden fixtures**. B2 ("Voting on Truth" / Quorum) and B3 (Trust-weighted Quorum) are parameterized as special cases of the general pipeline, allowing empirical quantification of malicious collusion gains under controlled injection.
4. **Microsecond Graph Budget & Strict Bounded Memory ($L_{\text{assess}} \le 5\text{ ms}$, $\text{RSS} \le 32\text{ MB}$):** Graph queries, cycle detection, topological sorting, and baseline evaluations must execute in $\le 5\text{ ms}$ over benchmark graph instances ($N \ge 1{,}000$ nodes). Under burst evidence floods, bounded query windows and epoch ring buffers discard stale telemetry with audit trails, guaranteeing that the engine never violates its $32\text{ MB}$ memory ceiling (`ENG-07-B02`).

---

## 1. Invariant Reconciliation Matrix: Evidence Graph & DAG Engine

Every component implemented in Phase `ENG-07` enforces the canonical mathematical and operational invariants defined across Problems P2, P3, P4, P6, P8, and P9:

| Invariant ID | Formal Name | Operational Enforcement in Phase `ENG-07` |
|---|---|---|
| **`P6.8-01`** | **No Point-State Collapse** | State uncertainty $\mathcal{S}_t$ is maintained as a multi-hypothesis candidate set; never collapsed into a single point estimate before DAG evaluation. |
| **`P6.8-02`** | **Joint Uncertainty Representation** | State, model, parameter, and disturbance uncertainties are tracked jointly in $\Omega_t(A)$. |
| **`P6.8-03`** | **No Independent Uncertainty Multiplication** | Uncertainty variables sharing evidence provenance are coupled via structural factor sets; never multiplied as independent random variables. |
| **`P6.8-04`** | **Sound Action Projection** | The projection $\mathcal{P}_t(Q, A)$ must contain every admissible state scenario relevant to safety ($\gamma(\mathcal{P}_t) \supseteq \mathcal{S}_t$). |
| **`P6.8-06`** | **Query- and Action-Specific Slicing** | SCM graph surgery slices only the causal subgraph and dependency slots relevant to candidate action $A$. |
| **`P6.8-07`** | **Causal Status Preservation** | Topological correlation, structural lineage, and interventional causal status ($do(A)$) remain strictly segregated edge types. |
| **`P6.8-08`** | **Identical Baseline Evaluation** | All candidate interventions, baselines B0–B3, and the no-action baseline ($A_0$) are evaluated across the **identical uncertainty set $\Omega_t$ and fixture input**. |
| **`P6.8-10`** | **No Manufactured Probabilities** | Evidentiary support scores are never converted into synthetic scalar probabilities without formal distribution justification. |
| **`P6.8-14`** | **Bounded Validity Horizon** | Action consequence certificates carry an absolute expiry horizon $V_A$; expired certificates trigger fail-closed re-evaluation. |
| **`P6.8-18`** | **Fail-Closed Limits** | If graph query or DAG traversal exceeds memory or latency budgets, the engine emits `UNKNOWN` or `ESCALATE`, never optimistic safety. |
| **`P6.9-01`** | **Pipeline Determinism** | Bit-for-bit identical outputs produced on identical fixture streams across Linux and macOS platforms. |
| **`P6.9-05`** | **Strict Sibling Bound** | No entity register in the evidence graph may retain $>16$ concurrent conflicting hypotheses; excess triggers `SATURATED` escalation. |
| **`P6.9-06`** | **Linear Join Complexity** | Graph integration and delta-state joins execute in $O(\|V\| + \|E\|)$ time and $O(\|\Delta\|)$ space. |
| **`INV-IND-01`** | **Authentication $\ne$ Trust** | Authenticated evidence items from external nodes enter the graph as unverified observation claims; trust is computed via epistemic independence. |
| **`INV-IND-04`** | **Shared Provenance Coupling** | Evidence sharing common host IDs, boot UUIDs, or causal ancestors is assigned non-zero dependency coefficients $\kappa_{ij} > 0$. |
| **`ADR-0014`** | **Declarative DAG Engine** | Execution orders topologically sorted; independent branches evaluated concurrently; cycles eliminated with typed diagnostics. |
| **`ADR-0021`** | **Rejection of Quorum Voting** | Quorum voting ("voting on truth") is banned from core architecture; implemented exclusively in baseline evaluator B2 as a negative control. |
| **`ADR-0022`** | **State-First Tri-Graph Model** | Models continuous relationship evolution across $G_\pi$ (policy rules), $G_I$ (influence/dependence), and $G_A$ (assurance roots). |

---

## 2. Architectural Alternative Evaluations: Systematic Multi-Option Tradeoff Analysis

To engineer an assessment engine of world-class caliber, we conduct an exhaustive tradeoff evaluation across four foundational architectural dimensions:

```text
┌─────────────────────────────────────────────────────────────────────────────────────────────────┐
│                               ARCHITECTURAL EVALUATION MATRIX SUMMARY                           │
├─────────────────────────┬───────────────────────────────┬───────────────────────────────────────┤
│ Design Dimension        │ Competing Alternatives        │ Selected Champion (K-ARGUS)           │
├─────────────────────────┼───────────────────────────────┼───────────────────────────────────────┤
│ 1. Evidence Graph Data  │ • Option A: Node Pointer Tree │ Option C: Compressed Flat Arena with  │
│    Structure & Storage  │ • Option B: Embedded SQLite   │ Generational Handles & CSR Topology.  │
│                         │                               │ Zero pointer chasing, sub-microsecond.│
├─────────────────────────┼───────────────────────────────┼───────────────────────────────────────┤
│ 2. DAG Engine Execution │ • Option A: Recursive DFS     │ Option B: Kahn's Parallel Topological │
│    & Cycle Elimination  │ • Option B: Kahn's Algorithm  │ Sorting with Work-Stealing Workers.   │
│                         │ • Option C: Static Compiler   │ Terraform-grade, cycle-free, lock-free│
├─────────────────────────┼───────────────────────────────┼───────────────────────────────────────┤
│ 3. Multi-Baseline       │ • Option A: Independent Apps  │ Option B: Parameterized Special-Case  │
│    Harness Architecture │ • Option B: Unified Framework │ Strategy Framework on Shared Fixtures.│
│                         │ • Option C: Post-Hoc Scripts  │ Identical inputs, bit-for-bit parity. │
├─────────────────────────┼───────────────────────────────┼───────────────────────────────────────┤
│ 4. Bounded Retention &  │ • Option A: Unbounded Ingest  │ Option C: Dual-Tier Epoch Ring Buffer │
│    Query Windowing      │ • Option B: Global Stop-Flush │ with Hard 32 MB Budget & Audit Tomb.  │
│                         │                               │ Predictable latency, zero OOM risk.   │
└─────────────────────────┴───────────────────────────────┴───────────────────────────────────────┘
```

---

### 2.1 Evidence Graph Data Structure & Memory Topology

#### Option A: Heap-Allocated Adjacency List with Pointer Nodes (Standard Academic Graph)
- **Mechanism:** Every evidence item is a `std::shared_ptr<EvidenceNode>` containing `std::vector<std::shared_ptr<Edge>>`. Nodes and edges are individually allocated on the heap via `malloc`/`new`.
- **Strengths:** Intuitive object-oriented design; straightforward graph mutations.
- **Critical Flaws & Vulnerabilities:**
  1. *Severe Cache Invalidation (Pointer Chasing):* Traversal hops between disjoint heap pages, incurring constant L1/L2 data cache misses. At 10,000 nodes, graph queries slow down by $15\times$ to $25\times$.
  2. *Memory Fragmentation & Overhead:* 64-bit pointers and `std::shared_ptr` control blocks consume 32 bytes of overhead per edge. Storing 50,000 edges incurs over 3 MB of pure heap metadata overhead, risking the 32 MB RSS budget.
  3. *Thread Contention:* Shared pointer reference-counting requires atomic increments/decrements across threads, destroying parallel evaluation scaling.
- **Verdict:** **REJECTED.** Violates the microsecond performance doctrine and memory ceiling.

#### Option B: Embedded In-Memory Relational Engine (e.g. SQLite In-Memory / DuckDB)
- **Mechanism:** Stores nodes and edges in SQL tables (`nodes`, `edges`, `provenance`) and queries causal paths via recursive Common Table Expressions (`WITH RECURSIVE`).
- **Strengths:** Declarative SQL queries; built-in transaction semantics and indexing.
- **Critical Flaws & Vulnerabilities:**
  1. *Excessive Query Latency:* Recursive CTE graph traversal in SQLite requires query parsing, bytecode interpretation, and B-Tree lookups, taking 10 ms to 50 ms for moderately sized graphs (exceeding our $\le 5\text{ ms}$ total budget by an order of magnitude).
  2. *Binary Bloat & Attack Surface:* Adds thousands of lines of third-party C code into Zone 2, expanding the vulnerability footprint.
- **Verdict:** **REJECTED.** Violates latency invariants and least-privilege attack surface principles.

#### Option C: Champion Selection — Forward-Star Arena with Index-Linked Chunks and Snapshot CSR Compaction (`ADR-0014`)
- **Mechanism:** All graph nodes are stored in contiguous, pre-allocated memory arenas (`std::vector<EvidenceNodeSlot>`). Node identifiers are 64-bit generational handles (`index: u32`, `generation: u32`), eliminating dangling pointer and use-after-free bugs. To support real-time dynamic edge arrival without $O(|E|)$ memmove copying overhead, edges are stored in a contiguous `EdgeEntry` arena with index-linked Forward-Star pointers (`head_edge_idx`, `head_rev_edge_idx`, `next_edge_idx`, `next_rev_edge_idx`). Both forward dependencies and reverse adjacencies are indexed, enabling $O(1)$ streaming edge insertion and bidirectional traversal. A periodic epoch compaction step packs frozen slices into canonical Compressed Sparse Row (CSR) blocks for high-throughput batch queries.
- **Strengths:**
  1. *Extreme Hardware Efficiency:* Contiguous memory layout guarantees maximum L1/L2 cache prefetching; zero raw pointer chasing.
  2. *O(1) Streaming Insertion:* New edges for existing nodes append to the edge arena and update head indices without shifting existing edge entries.
  3. *Bidirectional Dependency Resolution:* Dual indexing (forward and reverse) enables Kahn's algorithm to resolve both roots and dependent children in $O(1)$ per edge.
  4. *Zero Heap Fragmentation:* Memory is pre-allocated once at daemon startup; zero dynamic allocations in the hot path.
  5. *O(1) Generational Reclamation:* Stale or pruned nodes are marked with an incremented generation tag; memory slots are reused without heap churn.
- **Verdict:** **SELECTED (CHAMPION).**

---

### 2.2 DAG Engine Execution & Topological Resolution

#### Option A: Recursive Depth-First Search (DFS) with Visited Sets
- **Mechanism:** Standard textbook topological sort using recursive function calls and a visited bitset.
- **Critical Flaws & Vulnerabilities:**
  1. *Stack Overflow Exploit:* An adversarial peer submitting a deep, linear dependency chain (e.g. 5,000 chained derivations) exhausts the operating system thread stack, causing a hard segmentation fault / daemon crash.
  2. *Zero Branch Concurrency:* Recursion executes strictly on a single thread, leaving multi-core hardware idle.
- **Verdict:** **REJECTED.**

#### Option B: Champion Selection — Kahn's Algorithm with Parallel Task Evaluation & Iterative Tarjan SCC (Terraform/OpenTofu-Grade)
- **Mechanism:** Evaluates DAGs in-memory using an execution-local scratchpad (`ExecutionContext`), completely isolating concurrent queries from shared-state race conditions. Kahn's algorithm initializes in-degrees across all nodes in $O(\|V\| + \|E\|)$ using the reverse adjacency index. Enqueues all root nodes (in-degree = 0) into a lock-free work queue. Worker threads concurrently evaluate independent branches. As each node completes, the in-degrees of its dependent children are atomically decremented; children reaching in-degree = 0 are immediately scheduled.
- **Cycle Elimination via Stack-Safe Iterative Tarjan SCC:** If the count of processed nodes upon queue exhaustion is less than $\|V\|$, an explicit cycle exists. To prevent adversarial call-stack exhaustion on deep recursive chains ($FM-07-04$), the engine isolates Strongly Connected Components using an **explicit, iterative Tarjan SCC state machine** backed by a pre-allocated vector stack (`std::vector<TarjanFrame>`). It emits an irrefutable cycle diagnostic error (`CYCLE_DETECTED`) identifying all participating node handles.
- **Counterfactual Consequence Simulation $do(A)$:** Executes interventional graph surgery via a non-destructive `InterventionOverlay` that masks incoming edges to the target action node and assigns the counterfactual state, preserving the underlying evidence graph unaltered for subsequent queries.
- **Strengths:**
  1. *Maximum Multi-Core Utilization:* Automatically parallelizes completely independent evidence validation branches.
  2. *Deterministic Order:* Sibling branches are sorted by deterministic node identifiers, guaranteeing 100% reproducible execution.
  3. *Strictly Bounded Call Stack:* Iterative queue-based execution and explicit-stack Tarjan SCC eliminate stack overflow vulnerabilities.
  4. *Non-Destructive SCM Surgery:* Transactional overlays allow multiple what-if simulations without mutating live graph state.
- **Verdict:** **SELECTED (CHAMPION).**

---

### 2.3 Multi-Baseline Comparison Architecture (B0–B3)

#### Option A: Disjoint Standalone Binaries
- **Mechanism:** Implement B0, B1, B2, and B3 as completely separate standalone CLI programs, each with its own input parser and data structures.
- **Critical Flaws & Vulnerabilities:**
  1. *Input Drift & Measurement Bias:* Separate parsers and configurations inevitably drift, undermining the scientific validity of empirical claims (`ResearchClaim` $\subseteq$ `ObservedEvidence`).
  2. *Code Duplication:* Quadruples testing and maintenance overhead.
- **Verdict:** **REJECTED.**

#### Option B: Champion Selection — Unified Evaluator Strategy Pattern on Shared Golden Fixtures
- **Mechanism:** A single unified analytical testbed framework loads identical golden evidence fixtures (`contracts/fixtures/`) and evaluates them through four parameterized baseline strategies alongside candidate model T1:
  - **B0 (Local-Only Heuristic):** Evaluates strictly local observations ($r = \text{local}$); discards all remote mesh evidence ($N_{\text{eff}} \le 1$).
  - **B1 (Centralized Authority):** Evaluates claims strictly if signed by a designated centralized root authority; ignores all decentralized peer corroboration.
  - **B2 (Simple Quorum / Majority Voting):** Performs unweighted peer counting where every distinct signing key counts as an independent vote ($\tau = 1 \implies N_{\text{eff}} = N$). Represents the classical "voting on truth" approach explicitly banned by `ADR-0021`.
  - **B3 (Trust-Weighted Aggregation):** Weights claims by static peer reputation scores ($w_i$), but performs no structural dependency clustering ($\tau = 1 \implies$ colluding sources accumulate additive weight).
  - **T1 (Candidate Epistemic Model):** Evaluates pairwise coupling factors ($\kappa_{ij}$), forms dependency clusters, and fuses via two-level Anchor/Corroboration Fusion.
- **Strengths:** Guarantees 100% identical inputs, zero configuration drift, and produces an automated side-by-side comparison matrix with mathematical precision.
- **Verdict:** **SELECTED (CHAMPION).**

---

### 2.4 Bounded Retention & Memory Ingestion Protections

#### Option C: Champion Selection — Two-Tier Sliding Epoch Arena with Audit Tombstones (`ENG-07-B02`)
- **Mechanism:** The evidence graph memory arena is divided into:
  1. *Active Working Window:* Contiguous arena storing up to $W_{\max} = 10{,}000$ active nodes and $E_{\max} = 50{,}000$ edges.
  2. *Epoch Eviction, Edge Compaction & Tombstone Ring:* When the active window exceeds its capacity or temporal horizon ($T_{\max} = 60.0\text{ s}$), oldest nodes outside active DAG dependency chains are pruned, and orphaned edge slots are compacted via `compact_edges()` to eliminate arena leakage (FM-07-02). Pruned nodes leave a compact 24-byte tombstone record (`node_id`, `slot_index`, `evicted_generation`, `payload_digest`, `prune_timestamp_ns`) in a circular ring buffer.
  3. *Incomplete Context Flagging:* Any DAG query that traverses into an edge referencing a pruned tombstone is explicitly marked with `ContextStatus::INCOMPLETE_PRUNED_CONTEXT`, alerting downstream consumers that historical antecedents were aged out.
- **Memory Ceiling:** Maximum memory footprint is mathematically capped at $18.4\text{ MB}$, well within the $32\text{ MB}$ resident constraint.
- **Verdict:** **SELECTED (CHAMPION).**

---

## 3. Deep Technical Domain Analysis

```text
┌─────────────────────────────────────────────────────────────────────────────────────────────────┐
│                    ZONE 2 EVIDENCE GRAPH & DAG EXECUTION ENGINE ARCHITECTURE                     │
│                                                                                                 │
│   UNIX DOMAIN SOCKET IPC (/run/kargus/assess.sock)                                              │
│         │                                                                                       │
│         ▼                                                                                       │
│   ┌─────────────────────────────────────────────────────────────────────────────────────────┐   │
│   │ 1. STREAM INGRESS & DESERIALIZATION ARENA                                              │   │
│   │    • 4-byte BE length framed Protobuf decoding                                          │   │
│   │    • Memory bounds check (Raw bytes <= 64 KB per INV-E07)                               │   │
│   └────────────────────────────────────────┬────────────────────────────────────────────────┘   │
│                                            │                                                    │
│                                            ▼                                                    │
│   ┌─────────────────────────────────────────────────────────────────────────────────────────┐   │
│   │ 2. INCREMENTAL EVIDENCE GRAPH (Arena Storage)                                           │   │
│   │    • Generational Node Handles <Index, Generation>                                      │   │
│   │    • Edge Relations: SUPPORTS | CONTRADICTS | DUPLICATES | DERIVES_FROM | CAUSAL        │   │
│   │    • Provenance Binding: <HostBootUUID, cgroup_uuid, pidfd_birth_ns, host_pid>         │   │
│   └────────────────────┬────────────────────────────────────────────────────┬───────────────┘   │
│                        │                                                    │                   │
│                        ▼                                                    ▼                   │
│   ┌──────────────────────────────────────────────┐   ┌──────────────────────────────────────┐   │
│   │ 3. DECLARATIVE DAG EXECUTION ENGINE          │   │ 4. MULTI-BASELINE EVALUATION SUITE   │   │
│   │    • In-degree Dependency Calculation        │   │    • B0: Local-Only Baseline         │   │
│   │    • Kahn's Algorithm Topological Sorter     │   │    • B1: Centralized Authority       │   │
│   │    • Parallel Independent Branch Workers     │   │    • B2: Simple Quorum (Voting)      │   │
│   │    • Cycle Elimination (Tarjan SCC Isolation)│   │    • B3: Trust-Weighted Quorum       │   │
│   │    • SCM Interventional Graph Slicing do(A)  │   │    • T1: Candidate Model Harness     │   │
│   └────────────────────┬─────────────────────────┘   └──────────────────────┬───────────────┘   │
│                        │                                                    │                   │
│                        └─────────────────────┬──────────────────────────────┘                   │
│                                              ▼                                                  │
│   ┌─────────────────────────────────────────────────────────────────────────────────────────┐   │
│   │ 5. STATE EXPOSITION & CONSEQUENCE CERTIFICATE (P6.8 / P6.9)                             │   │
│   │    • Bounded Validity Horizon V_A                                                       │   │
│   │    • Joint Uncertainty Set Ω_t(A)                                                       │   │
│   │    • Zero Local Actuation Authority (ADR-0020)                                          │   │
│   └─────────────────────────────────────────────────────────────────────────────────────────┘   │
└─────────────────────────────────────────────────────────────────────────────────────────────────┘
```

### 3.1 Edge Semantics & Graph Relationship Taxonomy

In K-ARGUS, edges represent rigorous semantic claims between evidence nodes. Every edge carries an immutable relation type:

1. **`RELATION_SUPPORTS`:** Evidence $E_2$ corroborates the factual claim asserted by $E_1$. Requires identical or compatible target entities, attributes, and temporal intervals ($t_1 \cap t_2 \ne \emptyset$).
2. **`RELATION_CONTRADICTS`:** Evidence $E_2$ asserts an incompatible state or physical observation for the same entity and timestamp (e.g. $E_1$ asserts process `nginx` executed `/bin/sh`, while $E_2$ asserts process `nginx` executed `/usr/bin/python3` for the exact same process birth anchor). Automatically triggers paraconsistent conflict mass assignment ($m_c > 0$) per `ADR-0019`.
3. **`RELATION_DUPLICATES`:** Evidence $E_2$ represents a re-transmission, replay, or mirror of $E_1$ (identical Blake3 payload digest or identical observation coordinate). Deduplicated in $O(1)$; zero additive epistemic weight.
4. **`RELATION_DERIVES_FROM`:** Evidence $E_2$ was generated as an analytical or aggregated consequence of prior evidence $E_1$. Forms an explicit causal lineage chain.
5. **`RELATION_CAUSAL_TEMPORAL`:** Physical or logical causal link: event $E_1$ caused or preceded event $E_2$ ($t_{e, 1} \le t_{e, 2}$) within the local kernel or distributed execution trace. Relativistic causality requires $t_e(E_2) \ge t_e(E_1) - (\epsilon_{E_1} + \epsilon_{E_2})$; violations beyond clock dispersion bounds are rejected as inverted causality (INV-E03, FM-07-05).

### 3.2 Formal Mathematical Formulation of Baselines B0–B3

To satisfy `P6.8-08` ("Identical Baseline Evaluation") and `DOC-05 §13`, the analytical engine parameterizes baselines B0–B3 as formal mathematical transformations over the evidence set $\mathcal{E} = \{e_1, \dots, e_N\}$:

#### Baseline B0 — Local-Only Heuristic Control
- **Mathematical Definition:**
  $$\mathcal{E}_{\text{B0}} = \{ e_i \in \mathcal{E} \mid \text{node}(e_i) = \text{local\_node} \}$$
  $$\text{Score}_{\text{B0}}(H) = \sum_{e_i \in \mathcal{E}_{\text{B0}}} w_{\text{local}}(e_i) \cdot \mathbf{1}(e_i \models H)$$
  $$m_c^{\text{B0}} = \begin{cases} \frac{2 \cdot \min(S_{\text{B0}}^+, S_{\text{B0}}^-)}{S_{\text{B0}}^+ + S_{\text{B0}}^-} & \text{if } (S_{\text{B0}}^+ + S_{\text{B0}}^-) > 0 \\ 0.0 & \text{otherwise} \end{cases}$$
- **Operational Reality:** Completely blind to peer observations; immune to remote network adversary injection, but fails to detect distributed coordinated attacks.

#### Baseline B1 — Centralized Authority Control
- **Mathematical Definition:**
  $$\mathcal{E}_{\text{B1}} = \{ e_i \in \mathcal{E} \mid \text{issuer}(e_i) = \text{CentralAuthorityRoot} \}$$
  $$\text{Score}_{\text{B1}}(H) = \begin{cases} \max_{e_i \in \mathcal{E}_{\text{B1}}} \text{Confidence}(e_i) & \text{if } |\mathcal{E}_{\text{B1}}| > 0 \\ 0.0 & \text{otherwise} \end{cases}$$
  $$m_c^{\text{B1}} = 0.0 \quad (\text{authoritative point-claim})$$
- **Operational Reality:** Single point of failure; introduces multi-millisecond centralized roundtrips and complete blindness during WAN partitions.

#### Baseline B2 — Classical Quorum / Majority Voting ("Voting on Truth")
- **Mathematical Definition (with Zero-Division Guard):**
  $$\tau = 1 \implies N_{\text{eff}} = N$$
  $$\text{Score}_{\text{B2}}(H) = \begin{cases} \frac{1}{N} \sum_{i=1}^N \mathbf{1}(e_i \models H) & \text{if } N > 0 \\ 0.0 & \text{if } N = 0 \end{cases}$$
  $$m_c^{\text{B2}} = \begin{cases} \frac{2 \cdot \min(N_+, N_-)}{N} & \text{if } N > 0 \\ 0.0 & \text{if } N = 0 \end{cases}$$
  $$\text{Decision}_{\text{B2}} = \begin{cases} \text{ADMIT/TRUE} & \text{if } N > 0 \land \text{Score}_{\text{B2}}(H) \ge \frac{2}{3} \\ \text{REJECT/FALSE} & \text{otherwise} \end{cases}$$
- **Operational Reality:** Naively assumes independent identically distributed (i.i.d.) observations. Vulnerable to Sybil injection: an adversary controlling $k$ signing keys achieves $k$-fold linear vote scaling. B2 completely ignores conflict mass $m_c^{\text{B2}}$ during decision-making, admitting truth if majority $\ge 2/3$ even under severe contradictory evidence (`ADR-0021`).

#### Baseline B3 — Trust-Weighted Aggregation
- **Mathematical Definition (with Zero-Weight Guard):**
  $$\tau = 1 \implies N_{\text{eff}} = N$$
  $$W_{\text{total}} = \sum_{i=1}^N T(\text{peer}_i)$$
  $$\text{Score}_{\text{B3}}(H) = \begin{cases} \frac{\sum_{i=1}^N T(\text{peer}_i) \cdot \mathbf{1}(e_i \models H)}{W_{\text{total}}} & \text{if } W_{\text{total}} > 10^{-9} \\ 0.0 & \text{otherwise} \end{cases}$$
  $$m_c^{\text{B3}} = \begin{cases} \frac{2 \cdot \min(W_+, W_-)}{W_{\text{total}}} & \text{if } W_{\text{total}} > 10^{-9} \\ 0.0 & \text{otherwise} \end{cases}$$
- **Operational Reality:** Improves on B2 by weighting reputable nodes higher, but fails entirely when multiple correlated feeds originating from the same compromised host or hypervisor report redundant claims. Ignores structural coupling and conflict mass $m_c$.

#### Contrast with Target Model T1 (Preview for ENG-08)
- **Mathematical Definition:**
  $$C_{ij} = f(\text{shared\_host}, \text{shared\_cgroup}, \text{shared\_lineage}, \Delta t)$$
  $$\mathcal{E} \xrightarrow{\text{clustering}(\tau = 0.5)} \{ \mathcal{C}_1, \dots, \mathcal{C}_M \}, \quad M = N_{\text{eff}} \le N$$
  $$\text{Score}_{\text{T1}}(H) = \frac{1}{M} \sum_{k=1}^M \text{CentroidConfidence}(\mathcal{C}_k)$$
  $$m_c^{\text{T1}} = \text{BelnapDunnConflict}(\{ \mathcal{C}_1, \dots, \mathcal{C}_M \})$$
  $$\text{Decision}_{\text{T1}} = \begin{cases} \text{ADMIT} & \text{if } \text{Score}_{\text{T1}}(H) \ge \theta_{\text{admit}} \land m_c^{\text{T1}} \le \theta_{\text{conflict}} \\ \text{HOLD/CONTRADICTION} & \text{if } m_c^{\text{T1}} > \theta_{\text{conflict}} \quad (\text{Plane } \mathbf{\top}) \\ \text{REJECT} & \text{otherwise} \end{cases}$$
- **Operational Reality:** Collapsing correlated items into cluster centroids reduces malicious injection advantage from linear $O(k)$ to bounded $O(1)$. When contradiction exceeds $\theta_{\text{conflict}}$ ($0.20$), state is forced into $\mathbf{\top}$ (Contradiction/Both), blocking automated actuation and alerting operators.

---

## 4. Failure Modes and Effects Analysis (FMEA)

| Failure ID | Failure Mode | Root Cause | Impact | Mitigation in Phase `ENG-07` |
|---|---|---|---|---|
| **`FM-07-01`** | Cyclic Evidence Deadlock | Adversary constructs circular derivation ($A \to B \to C \to A$) | Infinite loop in graph traversal, engine hang | Iterative Tarjan SCC algorithm isolates cycles; rejects with `CYCLE_DETECTED`. |
| **`FM-07-02`** | Evidence Flood Memory OOM | Attacker bursts 100,000 valid frames/sec | Daemon resident memory exceeds 32 MB ceiling | Dual-tier sliding window arena drops oldest non-critical items; limits arena to 10,000 nodes. |
| **`FM-07-03`** | Sibling Hypothesis Explosion | Byzantine node emits 100 conflicting claims for same process | State space combinatorial explosion | `P6.9-05` enforces $K_{\max} = 16$ sibling cap; excess triggers `SATURATED` fail-closed. |
| **`FM-07-04`** | Stack Overflow on Deep Chains | Adversary sends 10,000 linear causal links or deep cyclic graphs | Call stack overflow, process SIGSEGV | Kahn's algorithm and Tarjan's SCC are implemented iteratively using arena-backed vector stacks; zero call-stack recursion. |
| **`FM-07-05`** | Stale Context Contamination | Query evaluates evidence from past system boots | Inverted causality, invalid containment | Epoch and validity horizon checks ($V_A$); expired nodes flagged as pruned with tombstone records. |
| **`FM-07-06`** | Cross-Baseline Data Leakage | Memory state from B2 pollutes B0 evaluation | Biased scientific measurements | Isolated per-baseline query passes over immutable shared const fixture arena. |
| **`FM-07-07`** | Dynamic CSR Contiguity Rupture | Streaming edge arrival interleaves edges across distinct nodes | In-place shifting stalls ingestion or corrupts edge spans | Forward-Star index-linked edge entries (`next_edge_idx`, `next_rev_edge_idx`) allow $O(1)$ dynamic edge append with cache locality; periodic snapshot compaction into static CSR. |
| **`FM-07-08`** | Counterfactual State Corruption | SCM graph surgery $do(A)$ severs edges directly on live graph | Permanent corruption of evidence graph for subsequent queries | SCM surgery evaluates through a transactional `InterventionOverlay` mask; live evidence graph remains immutable. |

---

## 5. Latency Budget Allocation ($L_{\text{assess}} \le 5\text{ ms}$)

The end-to-end containment budget enforces $L_{\text{assess}} \le 5{,}000\ \mu\text{s}$. The stagewise microsecond budget is allocated as follows:

| Stage | Operation | Time Budget | Complexity | Implementation Guarantee |
|---|---|---|---|---|
| **Stage 1** | IPC Ingress & Deserialization | $\le 200\ \mu\text{s}$ | $O(N)$ | Pre-allocated protobuf arena buffer, zero heap churn |
| **Stage 2** | Graph Node/Edge Arena Insertion | $\le 400\ \mu\text{s}$ | $O(1)$ amortized | Contiguous flat vector append with index mapping |
| **Stage 3** | Cycle Detection & Pruning Check | $\le 500\ \mu\text{s}$ | $O(\|V\| + \|E\|)$ | In-degree scan + Tarjan SCC fallback |
| **Stage 4** | DAG Topological Resolution | $\le 1{,}200\ \mu\text{s}$ | $O(\|V\| + \|E\|)$ | Kahn's algorithm parallelized across threadpool |
| **Stage 5** | Baseline Evaluator Runs (B0–B3) | $\le 1{,}500\ \mu\text{s}$ | $O(\|V\|)$ per baseline | Vectorized array traversal over active slice |
| **Stage 6** | State Exposition & Cert Assembly | $\le 300\ \mu\text{s}$ | $O(1)$ | Immutable struct assembly with validity horizon $V_A$ |
| **Buffer** | Scheduling & IPC Serialization | $\le 900\ \mu\text{s}$ | - | Bounded latency headroom |
| **Total** | **End-to-End Assessment ($L_{\text{assess}}$)** | **$\le 5{,}000\ \mu\text{s}$ (5.0 ms)** | - | **Strict SLA Guaranteed** |

---

## 6. Test Matrix & Verification Coverage Mapping

Phase `ENG-07` establishes a comprehensive test matrix spanning unit, property, adversarial, and performance layers:

- **Layer L1 (Unit Tests):** Graph arena insertion, edge semantic classification, Kahn topological order verification, Tarjan cycle rejection.
- **Layer L2 (Property-Based Tests):** Random DAG generation; verify no valid DAG is ever rejected and any injected cycle is 100% caught.
- **Layer L3 (Integration Tests):** Shared fixture execution; verify B0, B1, B2, and B3 produce exact expected outputs on identical inputs.
- **Layer L6 (Adversarial Fixtures):** Golden fixture testing covering ATK-05 (duplicate flooding), ATK-06 (colluding nodes on same host), and circular derivation injection.
- **Layer L7 (Resource Exhaustion Tests):** 100,000-packet evidence flood; verify memory RSS stays strictly $\le 32\text{ MB}$.
- **Layer L8 (Performance Benchmarking):** 1,000-node graph traversal; verify $L_{\text{assess}} \le 5\text{ ms}$ under multi-core execution.
