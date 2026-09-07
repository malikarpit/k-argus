# Day 08: Deep Research Report — Scoped Independence Model T1, Continuous Redundancy Matrix R, and Two-Level Hierarchical Evidence Fusion (ABF/CBF)

**Document Version:** `2.0.0-ULTIMATE-RESEARCH`  
**Classification:** 🔒 **PROPRIETARY & CONFIDENTIAL** — K-ARGUS Core Architecture Specification  
**Status:** Canonical Architectural Foundation for Phase `ENG-08` (Maturity Increment `MVP-2: Distributed Mesh`)  
**Principal Architect & Engineering Lead:** **Arpit**  
**Governing Architecture Decision Records (ADRs):**  
- [ADR-0002](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0002) — Zone 2 Assessment Language (High-Performance C++20 Analytical Engine)  
- [ADR-0004](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0004) — Contract Schema & Signed Wire Bytes (Deterministic Protobuf Framing)  
- [ADR-0006](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0006) — IPC & Peer Transport (Local Unix Domain Socket Stream IPC)  
- [ADR-0007](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0007) — Process Topology Isolation (`kargus-assess` UID 10002, Zero Capabilities, Seccomp Sandboxed)  
- [ADR-0011](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0011) — Test/CI Execution Model (Deterministic Golden Fixture Validation)  
- [ADR-0014](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0014) — Declarative DAG State Reconciliation Engine (Terraform/OpenTofu-Grade Dependency Resolution)  
- [ADR-0016](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0016) — Confidentiality & Air-Gapped Policy (Zero External Telemetry Beacons, Air-Gapped Local Reproducibility)  
- [ADR-0018](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0018) — Scoped Independence Model & Non-PSD Higham Rejection (Authoritative Hybrid Layer, Theorem 1 Quadratic Proof)  
- [ADR-0019](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0019) — Paraconsistent State Unification (4 Planes, Conflict Mass $m_c$, Banned Last-Write-Wins)  
- [ADR-0020](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0020) — Target PEP Absolute Sovereignty (Assessment Engine Computes Consequences, Never Mints Capabilities)  
- [ADR-0021](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0021) — Rejection of Quorum Voting ("Voting on Truth" Permanently Banned; Replaced by Pairwise $N_{\text{eff}}$)  
- [ADR-0022](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0022) — State-First Dynamic Tri-Graph Model ($G_\pi$ Policy, $G_I$ Influence, $G_A$ Assurance)  

**Parent Specifications & Invariant Alignment:**  
- [`specs/foundation/01_Project_Foundation_Problem_Definition_and_System_Vision_v2.md`](file:///Users/arpit/projects/k-mesh/specs/foundation/01_Project_Foundation_Problem_Definition_and_System_Vision_v2.md) (§27 Evidence Independence as Central Contribution)  
- [`specs/foundation/02_System_Architecture_Trust_Model_and_Technical_Design_v2.md`](file:///Users/arpit/projects/k-mesh/specs/foundation/02_System_Architecture_Trust_Model_and_Technical_Design_v2.md) (§13 Independence Engine, §14 Compromise Hypothesis)  
- [`specs/foundation/05_Evidence_Independence_Formal_Model.md`](file:///Users/arpit/projects/k-mesh/specs/foundation/05_Evidence_Independence_Formal_Model.md) (DOC-05: Formal Independence Model, ABF/CBF Fusion Algebra)  
- [`specs/core-problems/02_Problem_2_Independence_Definition.md`](file:///Users/arpit/projects/k-mesh/specs/core-problems/02_Problem_2_Independence_Definition.md) (`INV-IND-01` through `INV-IND-11`, Theorem 1 Quadratic Safety Proof)  
- [`specs/core-problems/03_Problem_3_Dependency_Metric_Projection.md`](file:///Users/arpit/projects/k-mesh/specs/core-problems/03_Problem_3_Dependency_Metric_Projection.md) (`INV-PROJ-01` through `INV-PROJ-18`, Informational vs Failure Split)  
- [`specs/core-problems/06_Problem_6_Distributed_Security_State_Reconstruction.md`](file:///Users/arpit/projects/k-mesh/specs/core-problems/06_Problem_6_Distributed_Security_State_Reconstruction.md) (`P6.1-22` Plane 4 Assessment Fusion Bridge)  
- [`specs/core-problems/07_Problem_7_End_to_End_Safety_Composition.md`](file:///Users/arpit/projects/k-mesh/specs/core-problems/07_Problem_7_End_to_End_Safety_Composition.md) (§6.3 Support Interface Bridge $N_{\text{eff}} \longleftrightarrow \mathcal{L}_C(\phi)$)  
- [`specs/engineering-blueprint/01_ENGINEERING_ROADMAP.md`](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/01_ENGINEERING_ROADMAP.md) (Phase `ENG-08`: Batches B01 through B05)  

---

## 0. Prime Directives & Foundational Doctrine

> **The Central Research Doctrine of K-ARGUS:**  
> $$\boxed{ \text{The goal is to experimentally determine whether evidence independence is a better signal for safe security authorization than raw node count.} }$$
> $$\boxed{ \text{Authentication} \ne \text{Trust} \quad\land\quad \text{Evidence} \ne \text{Authority} \quad\land\quad \text{Assessment} \ne \text{Execution} }$$
> $$\boxed{ \text{ResearchClaim} \subseteq \text{ObservedEvidence} }$$
> *Single-component compromise must never expand privileged action authority. High-impact authorization requires diverse, independent corroboration. Quorum voting ("voting on truth") is mathematically vulnerable to Sybil collusion and correlated sensor cascades. Independence is not a metaphysical boolean; it is a scoped assurance claim projected into a bounded redundancy metric.*

Phase `ENG-08` delivers the scientific and algorithmic core of K-ARGUS: the **Candidate Independence Model (T1)** and the **$N_{\text{eff}}$ Fusion Engine**. 

In Phase `ENG-07`, the system established the causal and relational substrate: the **Incremental Evidence Graph**, the **Forward-Star Adjacency Arena**, and the four baseline evaluators (**B0–B3**). Now, Phase `ENG-08` introduces the mathematical engine that calculates how much distinct, independent weight a body of evidence actually carries, preventing attackers from synthesizing consensus out of duplicate, replayed, or colluding observations.

To satisfy the **Ultimate Final Contender Standard**, Phase `ENG-08` enforces five core architectural pillars:

1. **The Authoritative Hybrid Architecture (`ADR-0018`, Problem 2 §1):** Epistemic independence is governed by the 6-dimensional semantic assurance layer $\mathcal{I}_{ij} = \langle I_L, I_M, I_U, I_F, I_T, I_S \rangle$. The continuous effective support metric $N_{\text{eff}}$ is the derived quantitative projection beneath it. We reject naive clustering as well as unconstrained numerical correlation matrices.
2. **Theorem 1 Non-Negative Quadratic Safety & Higham Rejection (`ADR-0018`, Problem 2 §4):** We formally prove that for any symmetric bounded redundancy matrix $R$ ($0 \le R_{ij} \le 1, R_{ii} = 1.0$) and non-negative weights $\mathbf{a}$, the quadratic form is strictly positive ($\mathbf{a}^T R \mathbf{a} \ge \sum a_i^2 > 0$), guaranteeing $1.0 \le N_{\text{eff}} \le N$ without requiring Positive Semi-Definiteness (PSD). Higham nearest-PSD spectral projection is **strictly rejected** because global eigenvalue redistribution corrupts established domain security relations.
3. **Orthogonal Separation of Informational vs. Failure Independence (`INV-IND-03`, `INV-PROJ-01`):** Informational redundancy $R^{\text{info}}_{ij}$ (mutual informational overlap) is strictly segregated from common failure/compromise coupling $C^{\text{fail}}_{ij}$ (shared vulnerability to joint subversion under threat model $\mathcal{F}$). Two sensors observing the same attack from distinct physical modalities are informationally independent, even if they reside on the same operating system.
4. **Two-Level Hierarchical Fusion Algebra (ABF $\to$ CBF, DOC-05 §9):** Evidence items sharing a common coupling factor are treated as dependent and combined via **Averaging Belief Fusion (ABF)**, preventing $k$ duplicate retellings of an event from inflating confidence. Across distinct clusters, independent lines of evidence are fused additively via **Cumulative Belief Fusion (CBF)**.
5. **Sybil Collapse & Hypothesis Scoping (`INV-IND-09`, `INV-IND-11`):** In a coordinated Sybil attack where $k$ colluding identities emit duplicate claims, continuous support collapses to $N_{\text{eff}} \to 1.0$ (or the background common-mode ceiling $\frac{1}{\rho}$), while naive majority voting (B2) linearly blows up to $k$. Sybil dilution (flooding unrelated benign alerts to inflate the numerator) is defeated by strictly scoping evidence selection to the active tuple $\mathcal{E}(H, T, P, \Delta t)$.

---

## 1. Invariant Reconciliation Matrix: Independence & Projection Engine

Every component implemented in Phase `ENG-08` enforces the canonical mathematical and operational invariants defined across Problem 2, Problem 3, Problem 6, and Problem 7:

| Invariant ID | Formal Name | Operational Enforcement in Phase `ENG-08` |
|---|---|---|
| **`INV-IND-01`** | **Scoped Assurance** | Independence is evaluated strictly scoped to $\langle H, Z, \mathcal{F} \rangle$; universal scalar independence is rejected. |
| **`INV-IND-02`** | **Conditional Independence** | Shared observation of attack phenomenon does not imply evidentiary dependence ($P(E_1, E_2 \mid H) = P(E_1 \mid H)P(E_2 \mid H)$). |
| **`INV-IND-03`** | **Dimensional Separation** | Fusion/informational independence ($R^{\text{info}}$) and failure/compromise independence ($C^{\text{fail}}$) are orthogonal. |
| **`INV-IND-04`** | **No Independence by Absence** | Absence of detected coupling is candidate unlinked status, never metaphysical proof of universal independence. |
| **`INV-IND-05`** | **Context is Not Lineage** | Shared infrastructure context does not make observations duplicates without a shared causal parent. |
| **`INV-IND-06`** | **Monotonic Evidence** | Discovering new shared dependencies cannot increase $N_{\text{eff}}$; $R_{ij}$ is monotonically non-decreasing in shared factors. |
| **`INV-IND-07`** | **Non-Transitivity** | Independence is non-transitive ($A \sim B \land B \sim C \not\implies A \sim C$); continuous quadratic form preserves partial overlap. |
| **`INV-IND-08`** | **Conservative Uncertainty** | Missing lineage or provenance is explicitly tagged `UNKNOWN` ($I_0$) and assigned maximal uncertainty penalty. |
| **`INV-IND-09`** | **Bounded Redundancy Matrix** | $0 \le R_{ij} \le 1, R_{ij} = R_{ji}, R_{ii} = 1.0$; guarantees scalar stability $1.0 \le N_{\text{eff}} \le N$ without PSD. |
| **`INV-IND-10`** | **Support Metric Separation** | $N_{\text{eff}}$ quantifies diversity of independent corroboration, not absolute epistemic truth ($\text{Low redundancy} \not\implies \text{truth}$). |
| **`INV-IND-11`** | **Hypothesis Scoping** | Evidence admission is strictly restricted to $\mathcal{E}(H, T, P, \Delta t)$, defeating Sybil dilution attacks. |
| **`INV-PROJ-01`** | **Tripartite Projection** | Projection outputs tuple $\langle R^{\text{info}}_{ij}, C^{\text{fail}}_{ij}, U_{ij} \rangle$; never collapses into a single scalar. |
| **`INV-PROJ-03`** | **Bounded Epistemic Interval** | Uncertainty interval $U_{ij} = [R^-_{ij}, R^+_{ij}] \subseteq [0, 1]$; conservative safety evaluates upper bound $R^+$. |
| **`INV-PROJ-06`** | **Higham Regularization Rejection** | Rejects nearest-PSD spectral projection; semantic security relations must never be mutated by mathematical regularization. |
| **`INV-PROJ-07`** | **Missingness is Uncertainty** | Stripping or missing metadata defaults to `UNKNOWN` ($I_0$) and forces upper bound $R^+_{ij} = 1.0$ (Algorithm P3-MISS). |
| **`INV-PROJ-08`** | **Direct Causal Derivation Bound** | Verified lineage edge $E_j \in \text{lineage}(E_i)$ enforces hard informational bound $R^{\text{info}}_{ij} = 1.0$. |
| **`INV-PROJ-13`** | **Conservative Support Gating** | Safety-critical automated response actions gate strictly on conservative lower bound $N_{\text{eff}}^{\text{low}}$. |
| **`INV-PROJ-14`** | **Failure Diversity Gate** | High informational diversity cannot override low failure diversity; $N_{\text{div}}^{\text{fail}}$ is evaluated as an independent gate. |
| **`INV-PROJ-15`** | **Computational Fail-Closed** | Pair budget $B = 5{,}000$ exhaustion defaults unresolved pairs to $R^+ = 1.0$ via Theorem 3 sparse accumulation. |
| **`INV-PROJ-18`** | **GraphRAG Zero-Authority Boundary** | Contextual/RAG systems are restricted to explanation; possess zero authority in computing $R$ or $N_{\text{eff}}$. |
| **`P6.1-22`** | **Plane 4 Assessment Fusion Bridge** | Effective support $N_{\text{eff}}$ scales candidate mass allocations in paraconsistent assessment lattices. |
| **`P6.9-05`** | **Strict Sibling Bound** | Max 16 conflicting hypotheses per target entity; excess triggers `SATURATED_SIBLINGS` fail-closed hold. |
| **`ADR-0019`** | **Paraconsistent State Unification** | Exposes conflict mass $m_c \in [0.0, 1.0]$; dogmatic disagreement routes to Belnap-Dunn $\top$ and `CONFLICTED`. |

---

## 2. Architectural Alternative Evaluations: Systematic Tradeoff Analysis

To engineer an independence and fusion engine worthy of the **Ultimate Final Contender Standard**, we conduct a rigorous comparative evaluation across four architectural dimensions:

```text
┌─────────────────────────────────────────────────────────────────────────────────────────────────┐
│                               ARCHITECTURAL EVALUATION MATRIX SUMMARY                           │
├─────────────────────────┬───────────────────────────────┬───────────────────────────────────────┤
│ Design Dimension        │ Competing Alternatives        │ Selected Champion (K-ARGUS)           │
├─────────────────────────┼───────────────────────────────┼───────────────────────────────────────┤
│ 1. Independence Model   │ • Option A: Discrete Cluster  │ Option C: Hybrid Authoritative Layer  │
│    Formulation          │ • Option B: Pure Correlation  │ Semantic 6-dim vector + Continuous    │
│                         │ • Option C: Hybrid Model      │ Quadratic N_eff over Scoped Sets      │
├─────────────────────────┼───────────────────────────────┼───────────────────────────────────────┤
│ 2. Matrix Regularization│ • Option A: Higham PSD        │ Option B: Direct Semantic Projection  │
│    & PSD Enforcement    │ • Option B: Direct Semantic   │ Proved non-negative quadratic form;   │
│                         │ • Option C: Mercer Kernels    │ Higham rejected (prevents distortion) │
├─────────────────────────┼───────────────────────────────┼───────────────────────────────────────┤
│ 3. Evidence Fusion      │ • Option A: Dempster-Shafer   │ Option C: Two-Level Subjective Logic  │
│    Algebra              │ • Option B: Bayesian Updating │ Intra-cluster ABF (averaging) +       │
│                         │ • Option C: Two-Level SL      │ Inter-cluster CBF (cumulative)        │
├─────────────────────────┼───────────────────────────────┼───────────────────────────────────────┤
│ 4. Implementation       │ • Option A: Dynamic Scripting │ Option C: Pure C++20 Header-Only Lib  │
│    Boundary & Sandboxing│ • Option B: Coupled Daemon    │ Zero-allocation, thread-safe, pure    │
│                         │ • Option C: Pure C++ Library  │ functional math with zero OS hooks    │
└─────────────────────────┴───────────────────────────────┴───────────────────────────────────────┘
```

### 2.1 Tradeoff Analysis 1: Discrete Clustering vs. Pure Correlation vs. Hybrid Model

```text
               ┌────────────────────────────────────────────────────────┐
               │             INDEPENDENCE FORMULATION SPECTRUM          │
               └────────────────────────────────────────────────────────┘
                    ▲
                    │  Option B: Pure Correlation (External Report)
                    │  - Continuous N_eff = N^2 / (1^T R 1)
                    │  - Pure numeric correlation matrix
                    │  - Flaw: Conflates failure with information; lacks semantics
                    │
                    │  ★ OPTION C: K-ARGUS HYBRID CHAMPION (ADR-0018)
                    │  - Layer A: Authoritative Semantic Assurance (6-dim vector)
                    │  - Layer B: Bounded Redundancy Matrix R (0 <= R_ij <= 1)
                    │  - Layer C: Continuous N_eff over Scoped Set E(H, T, P, Δt)
                    │
                    │  Option A: Discrete Clustering (Legacy DOC-05)
                    │  - Noisy-OR -> Single-Linkage -> Cluster Count k
                    │  - Flaw: Bridge alert chaining; artificial integer rounding
                    ▼
```

- **Option A (Discrete Clustering — Legacy DOC-05):** Single-linkage agglomerative clustering merges items if pairwise dependency $c_{ij} \ge \tau$. $N_{\text{eff}} = k \in \mathbb{N}$.  
  *Fatal Flaw:* Suffers from **bridge alert chaining** (if $A \sim B$ at 0.9 and $B \sim C$ at 0.9, but $A \not\sim C$ at 0.1, single-linkage merges all three into 1 cluster, artificially destroying $C$'s independence). Forces non-transitive relations into artificial equivalence partitions.
- **Option B (Pure Correlation Matrix — External Report):** Treats $R$ as an empirical correlation matrix and computes $N_{\text{eff}} = \frac{N^2}{\mathbf{1}^T R \mathbf{1}}$.  
  *Fatal Flaw:* Conflates failure domains with informational overlap. Fails to distinguish between a shared attack phenomenon (conditionally independent) and sensor replication (dependent). Lacks semantic grounding.
- **Option C (K-ARGUS Hybrid Champion — `ADR-0018`, Problem 2):** Semantic assurance governs the qualitative state; continuous quadratic redundancy provides the quantitative metric beneath it. Bridge chaining is eliminated because the quadratic denominator $\mathbf{1}^T R \mathbf{1} = N + 2 \sum_{i<j} R_{ij}$ naturally accounts for pairwise non-transitive couplings without forced clustering.

---

### 2.2 Tradeoff Analysis 2: Matrix Regularization & The Higham PSD Rejection

The external report claimed that non-PSD matrices would yield $\mathbf{1}^T R \mathbf{1} \le 0$, producing negative, infinite, or overflowing support ($N_{\text{eff}} > N$), and asserted that Higham's nearest-PSD projection ($R_{\text{PSD}} = \arg\min_{S \in \mathcal{S}_+^N} \|R - S\|_F$) was mandatory.

**K-ARGUS conclusively refutes this claim and rejects Higham projection:**

#### Theorem 1 (Non-Negative Quadratic Safety Proof)
Let $R \in \mathbb{R}^{N \times N}$ be any symmetric matrix satisfying:
$$R_{ii} = 1.0 \quad \text{and} \quad R_{ij} \ge 0 \quad (\forall i, j)$$
Let base evidence weights $\mathbf{a} \in \mathbb{R}^N$ satisfy $a_i \ge 0$ with $\sum a_i > 0$. Then:
$$\mathbf{a}^T R \mathbf{a} = \sum_{i=1}^N a_i^2 + 2 \sum_{i < j} a_i a_j R_{ij} \ge \sum_{i=1}^N a_i^2 > 0$$

*Proof:*  
Expanding the quadratic form:
$$\mathbf{a}^T R \mathbf{a} = \sum_{i=1}^N \sum_{j=1}^N a_i R_{ij} a_j = \sum_{i=1}^N a_i^2 R_{ii} + 2 \sum_{i < j} a_i a_j R_{ij}$$
Since $R_{ii} = 1.0$:
$$\mathbf{a}^T R \mathbf{a} = \sum_{i=1}^N a_i^2 + 2 \sum_{i < j} a_i a_j R_{ij}$$
Because all weights $a_i \ge 0$ and all off-diagonal entries $R_{ij} \ge 0$, the cross-term $2 \sum_{i < j} a_i a_j R_{ij} \ge 0$.  
Therefore, the quadratic sum is strictly bounded below:
$$\mathbf{a}^T R \mathbf{a} \ge \sum_{i=1}^N a_i^2$$
Since $\sum a_i > 0$, at least one $a_k > 0$, guaranteeing $\sum_{i=1}^N a_i^2 > 0$.  
The denominator is strictly positive, non-zero, and finite for all admissible matrices. $\blacksquare$

#### Corollary 1.1 (Strict Support Enclosure)
For equal-weight evidence ($a_i = 1.0$ for all $i$):
$$\mathbf{1}^T R \mathbf{1} = N + 2 \sum_{i < j} R_{ij} \ge N$$
Therefore:
$$N_{\text{eff}} = \frac{N^2}{\mathbf{1}^T R \mathbf{1}} = \frac{N^2}{N + 2 \sum_{i < j} R_{ij}} \le \frac{N^2}{N} = N$$
And since $R_{ij} \le 1.0$:
$$\mathbf{1}^T R \mathbf{1} \le N + 2 \frac{N(N-1)}{2} = N^2 \implies N_{\text{eff}} \ge \frac{N^2}{N^2} = 1.0$$
$$\boxed{\forall R \in \{R \in \mathbb{R}^{N \times N} \mid 0 \le R_{ij} \le 1, R_{ii} = 1\}: \quad 1.0 \le N_{\text{eff}} \le N}$$

#### Why Higham Spectral Projection is a Security Defect (`ADR-0018`)
Higham projection solves $\min \|R - S\|_F$ subject to $S \succeq 0$. While mathematically standard in quantitative finance, applying it to distributed security introduces an exploitable vulnerability:
1. Suppose the semantic analyzer verifies that Sensor $A$ and Sensor $B$ reside on the same compromised host, yielding verified redundancy $R_{AB} = 0.95$.
2. Suppose Sensor $C$ and Sensor $D$ reside on physically isolated nodes in different clouds, yielding verified redundancy $R_{CD} = 0.00$.
3. If an adversary introduces colluding sensors that make $R$ non-PSD, Higham projection redistributes eigenvalues across the entire matrix to force PSD:
   - $R_{AB}$ might be artificially deflated from $0.95 \to 0.71$ (under-discounting known colluders).
   - $R_{CD}$ might be artificially inflated from $0.00 \to 0.22$ (penalizing genuine independent witnesses).
4. **Core Security Invariant:** **Semantic domain security relationships must remain authoritative; mathematical regularization must never rewrite verified security facts.**

---

### 2.3 Tradeoff Analysis 3: Evidence Fusion Algebra Comparison

```text
┌──────────────────────────────┬──────────────────────────────┬──────────────────────────────┐
│  Dempster-Shafer (Classic)   │   Bayesian Updating (Beta)   │ Two-Level Subjective Logic   │
├──────────────────────────────┼──────────────────────────────┼──────────────────────────────┤
│ • Conflict catastrophe       │ • Requires strict priors     │ • Explicit uncertainty mass  │
│ • Assumes full independence  │ • Single point probability   │ • ABF for dependent sources  │
│ • Violates fail-closed       │ • Conflates redundancy       │ • CBF for independent lines  │
│ • REJECTED                   │ • REJECTED                   │ • CHAMPION (DOC-05 §9)       │
└──────────────────────────────┴──────────────────────────────┴──────────────────────────────┘
```

- **Dempster-Shafer Theory (DST):** Uses Dempster's rule of combination with normalization $\frac{1}{1 - K}$. Suffers from **Zadeh's Paradox**: when two sources strongly disagree (e.g., $m_1(A)=0.99, m_1(B)=0.01$ and $m_2(C)=0.99, m_2(B)=0.01$), normalization forces 100% belief onto the tiny common intersection $B$, producing catastrophically incorrect decisions.
- **Pure Bayesian Updating:** Updates beta distribution parameters $\alpha, \beta$. Assumes observations are conditional draws from a static parameter. Fails to model epistemic ignorance (distinguishing between "we have tested 1,000 times and observed 50/50" versus "we have zero observations").
- **Two-Level Subjective Logic (K-ARGUS Champion):** Represents opinions as 4-tuples $\omega = (b, d, u, a)$ where $b + d + u = 1.0$:
  - **Level 1 (Intra-Cluster — ABF):** Within a dependency cluster ($R_{ij} \ge \tau$), opinions are combined via **Averaging Belief Fusion (ABF)**. Additional sources do not add evidence; they average out measurement noise.
  - **Level 2 (Inter-Cluster — CBF):** Across distinct clusters ($N_{\text{eff}}$), opinions are combined via **Cumulative Belief Fusion (CBF)**. Distinct lines of corroboration additively accumulate evidence, reducing uncertainty $u \to 0$.

---

## 3. Mathematical Foundations: The Complete Formulation

### 3.1 The 6-Dimensional Independence Vector $\mathcal{I}_{ij}$

For any pair of evidence objects $(E_i, E_j)$ bearing on hypothesis $H$, the relationship is evaluated across 6 structural dimensions:
$$\mathcal{I}_{ij} = \langle I_L, I_M, I_U, I_F, I_T, I_S \rangle$$

1. **Lineage Independence ($I_L$):**
   $$I_L(E_i, E_j) = \begin{cases} 0.0 & \text{if } E_j \in \text{ancestors}(E_i) \lor E_i \in \text{ancestors}(E_j) \lor E_i.\text{parent\_id} = E_j.\text{parent\_id} \\ 1.0 & \text{otherwise} \end{cases}$$
2. **Measurement-Path Independence ($I_M$):**
   $$I_M(E_i, E_j) = \begin{cases} 0.0 & \text{if } E_i.\text{sensor\_id} = E_j.\text{sensor\_id} \\ 0.5 & \text{if same class (e.g. both host eBPF), distinct sensor instances} \\ 1.0 & \text{if heterogeneous modalities (e.g. kernel LSM vs external network tap)} \end{cases}$$
3. **Upstream-Input Independence ($I_U$):**
   $$I_U(E_i, E_j) = \begin{cases} 0.0 & \text{if observing identical underlying socket buffer or CPU ring} \\ 1.0 & \text{if isolated data acquisition streams} \end{cases}$$
4. **Failure-Domain Independence ($I_F$):**
   $$I_F(E_i, E_j) = \begin{cases} 0.0 & \text{if } E_i.\text{host\_uuid} = E_j.\text{host\_uuid} \text{ (same kernel)} \\ 0.5 & \text{if distinct hosts, same administrative cloud/tenant domain} \\ 1.0 & \text{if disjoint physical hosts, hypervisors, and power zones} \end{cases}$$
5. **Trust / Key Management Independence ($I_T$):**
   $$I_T(E_i, E_j) = \begin{cases} 0.0 & \text{if signed by identical private key or shared credential} \\ 0.5 & \text{if distinct keys under identical intermediate CA} \\ 1.0 & \text{if completely disjoint trust roots / distinct SPIFFE trust domains} \end{cases}$$
6. **Statistical Independence ($I_S$):**
   $$I_S(E_i, E_j) = \begin{cases} 0.0 & \text{if historical false-positive correlation exceeds } \alpha_{\text{thresh}} \\ 1.0 & \text{otherwise} \end{cases}$$

---

### 3.2 Tripartite Projection: Orthogonal Separation of $R^{\text{info}}$, $C^{\text{fail}}$, and $U_{ij}$ (`INV-PROJ-01`, `INV-PROJ-06`)

Conforming to Problem 3 §1 and `INV-PROJ-01`, K-ARGUS strictly rejects collapsing all dependencies into a single scalar. The projection engine maps $\mathcal{I}_{ij}$ into a **Tripartite Tuple**:
$$\Phi(X_{ij}) \longrightarrow \Big\langle R^{\text{info}}_{ij}, \; C^{\text{fail}}_{ij}, \; U_{ij} \Big\rangle$$

#### 1. Informational Redundancy ($R^{\text{info}}_{ij}$):
Quantifies mutual informational overlap to prevent alert double-counting. Evaluated strictly over the informational feature set $F_{\text{info}} = \{ \text{lineage}, \text{sensor}, \text{input}, \text{temporal} \}$:
$$R^{\text{info}}_{ij} = 1 - \prod_{f \in F_{\text{info}}} \Big(1 - w_f \cdot \big(1 - I_f(E_i, E_j)\big)\Big)$$
Where:
- $w_{\text{lineage}} = 0.90$ (Same causal root / derivation chain)
- $w_{\text{sensor}} = 0.70$ (Same collection instrument / probe)
- $w_{\text{input}} = 0.85$ (Shared upstream socket buffer or ring buffer)
- $w_{\text{temporal}} = 0.15$ (Temporal proximity within window $\Delta t$, strictly scoped to identical target workload $T$ per `INV-IND-05` & `INV-IND-11`)

*Scoped Temporal Decoupling:* If $E_i$ and $E_j$ observe distinct target entities ($E_i.\text{target\_id} \ne E_j.\text{target\_id}$), $I_{\text{temporal}} \equiv 1.0$ unconditionally, preventing background time coincidence across different workloads from inducing false coupling.

#### 2. Common Failure / Compromise Coupling ($C^{\text{fail}}_{ij}$):
Quantifies shared vulnerability to joint subversion under threat model $\mathcal{F}$. Evaluated strictly over the failure-domain feature set $F_{\text{fail}} = \{ \text{host}, \text{domain}, \text{trust} \}$:
$$C^{\text{fail}}_{ij} = \begin{cases} 1.0 & \text{if } i = j \\ 1 - \prod_{f \in F_{\text{fail}}} \Big(1 - w_f \cdot \big(1 - I_f(E_i, E_j)\big)\Big) & \text{if } i \ne j \end{cases}$$
Where:
- $w_{\text{host}} = 0.50$ (Shared physical host / operating system kernel)
- $w_{\text{domain}} = 0.20$ (Shared administrative tenant / namespace)
- $w_{\text{trust}} = 0.80$ (Shared cryptographic signing key or intermediate CA)

*Unit Diagonal Invariant (`INV-PROJ-01`):* For all $i$, $C^{\text{fail}}_{ii} \equiv 1.0$ and $R^{\text{info}}_{ii} \equiv 1.0$. The diagonal is strictly pinned to 1.0 and never computed via factor aggregation, ensuring Theorem 1 holds unconditionally ($\mathbf{a}^T C^{\text{fail}} \mathbf{a} \ge \sum a_i^2 > 0$).

#### 3. Epistemic Uncertainty Interval & Algorithm P3-MISS (`INV-PROJ-03`, `INV-PROJ-07`):
To prevent **Adversarial Provenance Stripping (`ATK-08-07`)** where an attacker deliberately deletes provenance headers to manufacture false independence:
- If a provenance field is missing, empty, or unverified, it is assigned `EpistemicState::UNKNOWN` ($I_0$).
- `Algorithm P3-MISS` enforces conservative bounds:
  $$\boxed{v_k = \text{MISSING} \implies R^-_{ij} = R^{\text{info}}_{ij}, \quad R^+_{ij} = 1.0}$$
  Missing provenance **never** decreases redundancy; it expands the uncertainty interval $U_{ij} = [R^-_{ij}, R^+_{ij}]$ and caps conservative support at $R^+ = 1.0$.

---

### 3.3 Continuous Support, Failure Diversity, and Theorem 3 Sparse Denominator Identity

#### 1. Continuous Informational Effective Support ($N_{\text{eff}}^{\text{info}}$):
Given base weights $\mathbf{a} = (a_1, \dots, a_N)^T$ with total mass $S = \sum_{i=1}^N a_i$:
$$N_{\text{eff}}^{\text{info}} = \frac{S^2}{\sum_{i=1}^N a_i^2 + 2 \sum_{i < j} a_i a_j R^{\text{info}}_{ij}} = \frac{(\mathbf{a}^T \mathbf{1})^2}{\mathbf{a}^T R^{\text{info}} \mathbf{a}}$$

#### 2. Failure-Domain Diversity ($N_{\text{div}}^{\text{fail}}$) (`INV-PROJ-14`):
Quantifies physical host and failure boundary diversity across reporting witnesses:
$$N_{\text{div}}^{\text{fail}} = \frac{S^2}{\sum_{i=1}^N a_i^2 + 2 \sum_{i < j} a_i a_j C^{\text{fail}}_{ij}} = \frac{(\mathbf{a}^T \mathbf{1})^2}{\mathbf{a}^T C^{\text{fail}} \mathbf{a}}$$
*Authorization Rule:* A safety-critical action requires BOTH high informational corroboration ($N_{\text{eff}}^{\text{info}} \ge \tau_{\text{info}}$) AND high failure-domain diversity ($N_{\text{div}}^{\text{fail}} \ge \tau_{\text{fail}}$). Two sensors on the same host may have $N_{\text{eff}}^{\text{info}} \approx 1.8$, but will be strictly clamped to $N_{\text{div}}^{\text{fail}} \le 1.33$, preventing single-host compromise from escalating privileges.

#### 3. Theorem 3 (Exact Sparse Denominator Identity & Computational DoS Defense, `INV-PROJ-15`):
Evaluating $\binom{N}{2}$ pairs during burst alert storms creates $O(N^2)$ CPU churn and risks allocating an $N \times N$ matrix ($800\text{ MB}$ at $N = 10{,}000$, violating the $32\text{ MB}$ RSS ceiling).
When $N > N_{\max} = 128$, or when computational budget $B$ is reached, let $\mathcal{K}$ be the set of successfully evaluated pairs, and $\mathcal{U}$ be unresolved pairs. By defaulting unresolved pairs to conservative worst-case redundancy $R^+_{ij} = 1.0$ (`INV-PROJ-15`), the denominator reduces to an exact closed form:

$$\boxed{\mathbf{a}^T R^+ \mathbf{a} = S^2 - 2 \sum_{(i,j) \in \mathcal{K}} a_i a_j \Big( 1 - R^+_{ij} \Big)}$$

*Conservative Effective Support:*
$$\boxed{N_{\text{eff}}^{\text{low}} = \begin{cases} 0.0 & \text{if } S \le 10^{-9} \\ \frac{S^2}{S^2 - 2 \sum_{(i,j) \in \mathcal{K}} a_i a_j (1 - R^+_{ij})} & \text{if } S > 10^{-9} \end{cases}}$$
*Zero-Mass Denominator Guard:* If total weight mass $S \le 10^{-9}$ (e.g. empty evidence set or all-zero confidence/trust products), the evaluator safely short-circuits to $N_{\text{eff}} = 0.0$, preventing floating-point `NaN` and arithmetic faults.
*Computational Advantage:* The engine begins at worst-case support ($N_{\text{eff}} = 1.0$) and evaluates active candidate pairs up to budget $B$. Every evaluated non-redundant pair incrementally subtracts $2 a_i a_j (1 - R^+_{ij})$, safely raising support. Unresolved pairs require **zero iteration and zero matrix allocation**, executing in $O(|\mathcal{K}|)$ time and under $1.5\text{ MB}$ memory.

#### 4. Reconciling the Canonical DOC-01 Running Example:
- **Scenario A (Complete Duplicate / Forwarded Mirror, $R_{AB} = R_{BC} = R_{AC} = 1.0$):**
  $$\mathbf{1}^T R \mathbf{1} = 4 + 2(1.0 + 1.0 + 1.0 + 0 + 0 + 0) = 10.0 \implies N_{\text{eff}} = \frac{16}{10.0} = \mathbf{1.60}$$
- **Scenario B (Shared Causal Root with Lineage Weight $w_{\text{lineage}} = 0.90$):**
  $$\mathbf{1}^T R \mathbf{1} = 4 + 2(0.90 + 0.90 + 0.90 + 0 + 0 + 0) = 9.40 \implies N_{\text{eff}} = \frac{16}{9.40} \approx \mathbf{1.702}$$
Both cases collapse the 3-node colluding group to $\approx 1$ effective source ($N_{\text{eff}} < 2.0$), yielding `CONTESTED` against the single independent benign witness.

---

### 3.4 Subjective Logic Opinion Representation & Dogmatic Singularity Resolution

Each evidence item $E_i$ is mapped to an opinion $\omega_i = (b_i, d_i, u_i, a_i)$ over hypothesis $H$ using the Dirichlet prior with non-informative weight $W = 2.0$:
$$b_i = \frac{r_i}{r_i + s_i + W}, \quad d_i = \frac{s_i}{r_i + s_i + W}, \quad u_i = \frac{W}{r_i + s_i + W}$$
Where $r_i \ge 0$ is positive evidence mass, $s_i \ge 0$ is negative evidence mass, and $a_i = 0.5$ is base rate. To prevent division by zero in dogmatic detectors ($u_i \to 0$), uncertainty is bounded below by numerical smoothing epsilon $\epsilon = 10^{-6}$: $u_i = \max(u_i, \epsilon)$.

#### Step 1: Averaging Belief Fusion (ABF) — Intra-Cluster
For $M$ dependent opinions within cluster $C$, evidence masses are averaged:
$$\bar{r}_C = \frac{1}{M} \sum_{i=1}^M \frac{W \cdot b_i}{u_i}, \quad \bar{s}_C = \frac{1}{M} \sum_{i=1}^M \frac{W \cdot d_i}{u_i}$$
$$b_C = \frac{\bar{r}_C}{\bar{r}_C + \bar{s}_C + W}, \quad d_C = \frac{\bar{s}_C}{\bar{r}_C + \bar{s}_C + W}, \quad u_C = \frac{W}{\bar{r}_C + \bar{s}_C + W}$$
*(Preserves epistemic uncertainty; multiple dependent re-tellings do not artificially diminish $u$).*

#### Step 2: Cumulative Belief Fusion (CBF) & Cardinality Base Cases
Across $K$ independent cluster opinions ($C_1, \dots, C_K$):

1. **Cardinality Base Cases ($K \le 1$):**
   - **$K = 0$ (Empty Cluster Set):** Returns vacuous prior opinion $\omega_H = (0.0, 0.0, 1.0, 0.5)$ with zero belief, zero disbelief, and maximal epistemic uncertainty.
   - **$K = 1$ (Single Independent Cluster):** Returns cluster opinion $\omega_1$ directly without computing partial products, preventing floating-point roundoff and underflow.

2. **Multi-Cluster Cumulative Denominator ($K \ge 2$):**
   Let the denominator be:
   $$\kappa = \sum_{j=1}^K \prod_{m \ne j} u_m - (K - 1) \prod_{j=1}^K u_j$$

3. **The Dogmatic Consensus Singularity Guard:** When multiple clusters have near-zero uncertainty ($u_j \to 0$), $\kappa \to 0$. Dividing by $\kappa$ produces an arithmetic explosion or `NaN`. K-ARGUS enforces formal limits:
   - **Consensus Case ($\kappa \le 10^{-9}$ and All Agree):** If $\max(d_j) < 10^{-3}$, set $b_H = 1.0, d_H = 0.0, u_H = 0.0$. If $\max(b_j) < 10^{-3}$, set $b_H = 0.0, d_H = 1.0, u_H = 0.0$.
   - **Contradiction Case ($\kappa \le 10^{-9}$ and Dogmatic Conflict):** If both dogmatic belief ($b_i \approx 1$) and dogmatic disbelief ($d_j \approx 1$) coexist across independent clusters, this represents a paraconsistent contradiction ($\top$). The engine emits Paraconsistent Conflict Mass $m_c = 1.0$ and forces state `CONFLICTED` per `ADR-0019`, safely rejecting optimistic consensus.
   - **Standard Case ($\kappa > 10^{-9}$):**
     $$b_H = \frac{\sum_{j=1}^K b_j \prod_{m \ne j} u_m}{\kappa}, \quad d_H = \frac{\sum_{j=1}^K d_j \prod_{m \ne j} u_m}{\kappa}, \quad u_H = \frac{\prod_{j=1}^K u_j}{\kappa}$$

#### Step 3: Paraconsistent Conflict Mass ($m_c$) & Projected Probability (`ADR-0019`)
$$P(H) = b_H + a_H \cdot u_H$$
$$m_c = \begin{cases} \frac{2 \cdot \min(b_H, d_H)}{b_H + d_H} & \text{if } (b_H + d_H) > 10^{-9} \\ 0.0 & \text{otherwise} \end{cases}$$
Exposing $m_c \in [0.0, 1.0]$ guarantees that downstream Zone 2 assessment and Plane 4 Paraconsistent Lattices can cleanly distinguish between total epistemic ignorance ($u_H = 1.0, m_c = 0.0$) and violent multi-witness contradiction ($b_H \approx 0.5, d_H \approx 0.5, u_H \approx 0.0 \implies m_c = 1.0$).

---

### 3.5 Forward-Star Graph Bridge Extraction (`INV-IND-01`, `ADR-0017`)

To bridge Day 7's Forward-Star flat arena graph (`IncrementalEvidenceGraph`) with Day 8's mathematical evaluator without memory copying or deserialization overhead, `EvidenceItemView::from_graph_node` defines a canonical zero-copy translation:
```cpp
EvidenceItemView EvidenceItemView::from_graph_node(
    const EvidenceNodeSlot& slot,
    const std::string& target_id) {
    EvidenceItemView item;
    item.evidence_id = slot.message_id;
    item.target_entity_id = target_id.empty() ? uuid_to_hex(slot.process_anchor.cgroup_uuid) : target_id;
    item.causal_root_id = slot.message_id;
    item.source_sensor_id = slot.claim_type;
    item.upstream_input_id = slot.claim_type + "_" + std::to_string(slot.process_anchor.host_pid);
    item.host_identity = uuid_to_hex(slot.process_anchor.host_boot_uuid);
    item.administrative_domain_id = slot.issuer_node_id;
    item.signing_key_id = slot.issuer_node_id + "_key";
    item.occurred_at_ns = slot.temporal.t_e;
    item.confidence = slot.confidence;
    item.trust_rating = 1.0;
    item.is_malicious_claim = (slot.claim_value == "MALICIOUS" || slot.claim_value == "COMPROMISED");
    return item;
}
```
This guarantees 100% interoperability between the causal DAG in Day 7 and the mathematical independence fusion engine in Day 8.

---

## 4. Adversarial Attack Matrix: Limits & Failure Modes

In accordance with Prime Directive 0.4 and `ADR-0018`, we explicitly document the failure modes and security boundaries of the Phase `ENG-08` model:

| Attack ID | Adversarial Threat Model | Model Response under Phase `ENG-08` | Empirical Limitation & Boundary |
|---|---|---|---|
| **`ATK-08-01`** | **Single-Host Alert Flood:** Attacker on 1 compromised host generates $1{,}000$ distinct process alerts. | `INV-IND-04`: $I_F = 0 \implies C^{\text{fail}}_{ij} \ge 0.50$. $N_{\text{div}}^{\text{fail}}$ collapses to $\le 1.33$. Gating denies action. | **DEFENDED:** Physical host binding is enforced via unforgeable kernel process anchor. |
| **`ATK-08-02`** | **Causal Replay Storm:** Replaying a genuine alert across $100$ forwarder nodes. | `INV-IND-01`: $I_L = 0 \implies R^{\text{info}}_{ij} = 0.90$. Replicas merge under ABF. $N_{\text{eff}} \approx 1.1$. | **DEFENDED:** Causal ancestor IDs and DSSE digests match upstream root. |
| **`ATK-08-03`** | **Sybil Dilution Attack:** Flooding $50{,}000$ unrelated benign alerts to inflate numerator $N^2$. | `INV-IND-11`: Hypotheses strictly scoped to $\mathcal{E}(H, T, P, \Delta t)$. Unrelated alerts rejected at intake. | **DEFENDED:** Strict 5-tuple filtering prevents out-of-scope evidence admission. |
| **`ATK-08-04`** | **Bridge Chaining Evasion:** Attacker crafts alerts $A, B, C$ with $R_{AB}=0.9, R_{BC}=0.9, R_{AC}=0.1$. | Continuous quadratic form evaluates $\mathbf{1}^T R \mathbf{1} = 6.8$, yielding $N_{\text{eff}} = 1.32$. | **DEFENDED:** Eliminates single-linkage clustering's all-or-nothing collapse. |
| **`ATK-08-05`** | **Multi-Identity Enrolled Sybil (The Hard Bound):** Attacker controls $k$ distinct valid SVID keys across $k$ separate VMs, reporting fabricated claims with forged disjoint parent IDs. | All provenance fields report honestly distinct values. $R_{ij} = 0.0 \implies N_{\text{eff}} = k$. | **UNDEFENDED BY STRUCTURE ALONE:** Structural provenance cannot distinguish this from genuine independence. Requires behavioral trust evolution (Phase ENG-11, P11). |
| **`ATK-08-06`** | **Computational DoS / Matrix Explosion:** Flooding $10{,}000$ alerts to force $10^8$ pair comparisons and $800\text{ MB}$ matrix allocation. | `INV-PROJ-15`: Pair budget $B = 5{,}000$ + Theorem 3 sparse accumulator. Unresolved pairs default to $R^+ = 1.0$ in $O(1)$. | **DEFENDED:** Memory capped at $\le 1.5\text{ MB}$, latency strictly $\le 5\text{ ms}$. |
| **`ATK-08-07`** | **Provenance Stripping / Tampering:** Attacker deletes `causal_parent_ids` or `sensor_id` to trick model into $I = 1.0 \implies R = 0.0$. | `INV-PROJ-07`: `Algorithm P3-MISS` catches missing fields, assigns `UNKNOWN`, and forces $R^+ = 1.0$. | **DEFENDED:** Stripping provenance strictly inflates redundancy upper bound, lowering $N_{\text{eff}}^{\text{low}}$. |

---

## 5. Verification Gate & Acceptance Criteria

To clear Phase `ENG-08` and satisfy Exit Gate **G-INV** and **G-PERF**:

1. **Gate ENG-08-G1 (Pure Mathematical Safety):**
   - Theorem 1 verified: $\mathbf{a}^T R \mathbf{a} \ge \sum a_i^2 > 0$ for all non-negative weight vectors and matrices $0 \le R_{ij} \le 1, R_{ii} = 1.0$.
   - Zero occurrences of `NaN`, `Inf`, or unnormalized probabilities ($b + d + u = 1.0 \pm 10^{-9}$).
2. **Gate ENG-08-G2 (Golden Example Exact Match):**
   - The canonical DOC-01 §27 A/B/C/D running example produces exact results:
     - Complete duplicate scenario ($R=1.0$): $N_{\text{eff}} = 1.60$.
     - Shared causal root scenario ($w_{\text{lineage}}=0.90$): $N_{\text{eff}} \approx 1.702$.
     - Discrete clustering ($\tau = 0.50$): $k = 2.0$.
     - Naive quorum B2 admits malicious verdict (3 vs 1); T1 declares a contested state.
3. **Gate ENG-08-G3 (Higham Rejection & Semantic Invariance):**
   - Explicit property test proving that non-PSD matrices evaluate safely without Higham regularizer distortion.
4. **Gate ENG-08-G4 (Microsecond Datapath Performance & Sparse Scaling):**
   - Independence matrix evaluation and two-level fusion across $N = 100$ nodes executes in $L_{\text{assess}} \le 200\ \mu\text{s}$ ($\le 5\text{ ms}$ total budget).
   - Theorem 3 sparse accumulation matches dense matrix calculation exactly while maintaining resident memory $\le 1.5\text{ MB}$.
5. **Gate ENG-08-G5 (Uncalibrated Parameter Declaration):**
   - All weights ($w_{\text{lineage}}, w_{\text{sensor}}, w_{\text{input}}, w_{\text{host}}, w_{\text{domain}}, w_{\text{trust}}, w_{\text{temporal}}$) are explicitly tagged `UNCALIBRATED` in code, maintaining strict scientific integrity until P13 empirical evaluation.
6. **Gate ENG-08-G6 (Dogmatic Singularity & Paraconsistent Conflict):**
   - Dogmatic opinions ($u_i \to 0$) and consensus singularity ($\kappa \le 10^{-9}$) execute safely without floating point exceptions; dogmatic conflict escalates to $m_c = 1.0$ and `CONFLICTED`.
7. **Gate ENG-08-G7 (Tripartite Dual-Diversity Output):**
   - Engine outputs both Informational Effective Support ($N_{\text{eff}}^{\text{info}}$) and Failure Diversity ($N_{\text{div}}^{\text{fail}}$), correctly differentiating multi-sensor single-host configurations from distributed independent witnesses.
8. **Gate ENG-08-G8 (Provenance Stripping Robustness):**
   - Stripping or omitting lineage metadata inflates uncertainty interval $U_{ij}$ and depresses $N_{\text{eff}}^{\text{low}}$, proving zero attacker advantage from metadata deletion.
