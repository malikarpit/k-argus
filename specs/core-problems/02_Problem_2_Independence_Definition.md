# Problem 2: Mathematical Definition of Evidentiary Independence & Scoped Assurance Architecture

**Document ID:** PROB-02  
**Specification Version:** `2.1.0` (Authoritative Hybrid Assurance & Continuous Redundancy Formulation)  
**Status:** **FROZEN / FULLY RESOLVED**  
**Directory Path:** `/Users/arpit/projects/k-mesh/specs/core-problems/02_Problem_2_Independence_Definition.md`  
**Dependencies:** [01_Problem_1_Evidence_Object_Semantics.md](file:///Users/arpit/projects/k-mesh/specs/core-problems/01_Problem_1_Evidence_Object_Semantics.md)  
**Parent Task:** Core Algorithmic & Mathematical Evolution of K-ARGUS  

---

## 1. Executive Summary: The Final Nail in the Coffin

Problem 2 defines what it mathematically and semantically means for two or more security evidence items to be "independent" in K-ARGUS. 

Historically, this was the central failure point of K-MeshShield and legacy specifications (e.g., DOC-05):
* Legacy DOC-05 forced a naive pipeline: dependency factors $\to$ Noisy-OR $\to$ single-linkage clustering $\to$ cluster count $N_{\text{eff}} = k \in \mathbb{N}$ $\to$ Subjective Logic ABF/CBF.
* That formulation was fatally vulnerable to bridge alert chaining, conflated absence of dependency with proof of independence, and falsely penalized corroborating sensors observing the same attack.

An external independent report proposed continuous effective support $N_{\text{eff}} = \frac{N^2}{\mathbf{1}^T R \mathbf{1}}$ and identified the Sybil dilution attack, but introduced critical errors: it claimed Positive Semi-Definiteness (PSD) was mandatory to prevent negative/infinite support, recommended Higham spectral projection (which corrupts semantic security relations), and reduced epistemic independence to a pure numerical correlation exercise.

### The Hybrid Consensus
Neither model is adopted exactly as originally written. The final, frozen Problem 2 is a rigorous hybrid:
$$\boxed{\textbf{Our Independence-Assurance Model is the authoritative semantic layer; the continuous } N_{\text{eff}} \textbf{ is the derived support metric beneath it.}}$$

```text
┌────────────────────────────────────────────────────────────────────────────────────────┐
│                              THE 3-LAYER PROBLEM 2 MODEL                               │
├──────────────────────────────────────────┬─────────────────────────────────────────────┤
│ Layer A: Semantic Independence Assurance │ Authoritative security state machine.       │
│ (The Epistemic Core)                     │ Evaluates 6 dimensions: Lineage, Mechanism, │
│                                          │ Input, Failure Domain, Trust, and Stats:    │
│                                          │ I_ij = (I_L, I_M, I_U, I_F, I_T, I_S)       │
│                                          │ State ∈ {DEPENDENT, UNKNOWN, SUPPORTED}     │
├──────────────────────────────────────────┼─────────────────────────────────────────────┤
│ Layer B: Bounded Redundancy Matrix R     │ Maps semantic assurance into a bounded,     │
│ (The Quantitative Metric Space)          │ symmetric matrix: 0 ≤ R_ij ≤ 1, R_ii = 1.   │
│                                          │ Guaranteed strictly positive quadratic sum. │
├──────────────────────────────────────────┼─────────────────────────────────────────────┤
│ Layer C: Hypothesis-Scoped Support       │ Computes continuous effective support:      │
│ (The Authorization Input)                │ N_eff = (∑ a_i)^2 / (∑ a_i R_ij a_j)        │
│                                          │ strictly over scoped set E(H, T, P, Δt).    │
└──────────────────────────────────────────┴─────────────────────────────────────────────┘
```

$$\boxed{\text{K-ARGUS does not prove metaphysical independence. It establishes Scoped Independence Assurance projected into bounded redundancy.}}$$

---

## 2. Core Epistemic Foundations

### 2.1 Conditional Independence (The Sensor Fusion Principle)
In Bayesian multisensor fusion, observations of the same underlying physical phenomenon are **conditionally independent given the state**:
$$P(E_1, E_2 \mid H) = P(E_1 \mid H) P(E_2 \mid H)$$

* **The Historical Error:** Legacy DOC-05 declared that if two sensors observe the same causal root, their dependence is $0.90$.
* **The Frozen Principle:** A host eBPF process monitor and an external network tap observing the same intrusion $H$ do NOT duplicate each other; they provide conditionally independent corroboration across disparate modalities.
* **Invariant:** **Shared attack phenomenon $\not\implies$ evidentiary dependence.**

### 2.2 Scoping to $\langle H, Z, \mathcal{F} \rangle$
Independence is mathematically undefinable as a universal boolean. It is strictly evaluated as:
$$\boxed{\mathcal{I}(E_i, E_j \mid H, Z, \mathcal{F})}$$
* $H$ = Target hypothesis being assessed (e.g., "Pod $T$ compromised via stolen service account token").
* $Z$ = Operating context and shared infrastructure state.
* $\mathcal{F}$ = Threat and failure model (attacker capabilities, assumed compromise boundaries).

### 2.3 Separation of Fusion Independence from Failure Independence
Two pieces of evidence must be evaluated across two distinct, orthogonal failure modes:
1. **Fusion Independence (Information Overlap):** Do $E_1$ and $E_2$ carry distinct informational content, or is one a derivative, summary, or mirror of the other? (Defends against alert double-counting).
2. **Failure / Compromise Independence (Common-Mode Fault):** Can a single hardware failure, kernel exploit, compromised node, or shared secret falsify or corrupt both channels simultaneously? (Defends against Byzantine subversion).

$$\boxed{\text{Fusion Independence} \neq \text{Failure / Compromise Independence}}$$

*Example:* On a single host, an eBPF process trace and a network tap log are fusion-independent (different modalities), but if both depend on an uncompromised local kernel, they share a common failure domain under a kernel-level adversary $\mathcal{F}_{\text{kernel}}$.

---

## 3. The Semantic Independence Assurance Layer (Layer A)

### 3.1 The 6-Dimensional Independence Vector
For any pair of evidence objects $(E_i, E_j)$, the relationship is evaluated across 6 structural dimensions:
$$\mathcal{I}_{ij} = \langle I_L, I_M, I_U, I_F, I_T, I_S \rangle$$

| Dimension | Name | Meaning & Verification Criterion |
| :--- | :--- | :--- |
| $I_L$ | **Lineage Independence** | Causal DAG verification: $E_j \notin \text{ancestors}(E_i) \land E_i \notin \text{ancestors}(E_j)$. Not an aggregation/derivative. |
| $I_M$ | **Measurement-Path Independence** | Heterogeneity of observation mechanism (e.g., eBPF LSM hook vs pcap vs hypervisor introspection). |
| $I_U$ | **Upstream-Input Independence** | Isolation of underlying observed queues (e.g., distinct socket buffers, independent CPU rings). |
| $I_F$ | **Failure-Domain Independence** | Physical and OS isolation: disjoint host kernels, VM boundaries, failure zones, power/network fabrics. |
| $I_T$ | **Trust / Compromise Independence** | Disjoint cryptographic key management, distinct admission credentials, isolated root of trust. |
| $I_S$ | **Statistical Independence Evidence** | Empirical population validation: bound on Hilbert-Schmidt Independence Criterion ($\text{HSIC}$) or CMI. |

### 3.2 The Epistemic State Machine
Pairwise evaluation terminates in one of three mutually exclusive epistemic states:
$$\mathcal{I}(E_i, E_j \mid H, Z, \mathcal{F}) \in \{\text{DEPENDENT}, \, \text{UNKNOWN}, \, \text{INDEPENDENCE\_SUPPORTED}\}$$

* **`DEPENDENT`:** Verified structural overlap, shared unisolated input, derivation ancestry, or common compromise path under $\mathcal{F}$.
* **`UNKNOWN`:** Unobserved dependencies, missing provenance, or unverified environment.  
  $$\boxed{\text{UNKNOWN} \neq \text{INDEPENDENT}}$$
  `UNKNOWN` is never defaulted to independent. It represents epistemic uncertainty.
* **`INDEPENDENCE_SUPPORTED`:** Positive, verified evidence of disjoint measurement, failure, and trust domains under active model $\mathcal{F}$.

### 3.3 The 6 Independence Assurance Levels ($I_0$ to $I_5$)
```text
I0 — UNKNOWN:                  Missing lineage or unverified provenance envelope.
I1 — NON-DERIVED:              Distinct observation_id; proven not an echo, forward, or derivative.
I2 — STRUCTURALLY DISTINCT:    I1 + Heterogeneous observation modalities (e.g., kernel hook vs network).
I3 — FAILURE-DOMAIN DISTINCT:  I2 + Disjoint physical host kernels, OS instances, and signing keys.
I4 — STATISTICALLY VALIDATED:  I3 + Population conditional independence bound verified: U_{1-α} ≤ ε.
I5 — HIGH-ASSURANCE:           I4 + Validated hardware platform attestation (TPM 2.0 / DICE quote).
```

---

## 4. The Quantitative Redundancy Matrix ($R$) & Mathematical Proofs (Layer B)

The qualitative assurance vector $\mathcal{I}_{ij}$ is projected into a scalar redundancy coefficient $R_{ij} \in [0, 1]$.

### 4.1 Core Invariants of the Redundancy Matrix
1. **Bounded Range:** $0 \le R_{ij} \le 1$ for all $i, j$.
2. **Symmetry:** $R_{ij} = R_{ji}$.
3. **Self-Redundancy (Unit Diagonal):** $R_{ii} = 1.0$.
4. **Hard-Dependence Dominance:** If $E_i \equiv E_j$ or $E_j \in \text{lineage}(E_i)$, then $R_{ij} = 1.0$.
5. **Zero-Redundancy Interpretation:** $R_{ij} = 0.0$ denotes absence of modeled redundancy, **never** metaphysical proof of universal independence.

### 4.2 Mathematical Proof: Why Positive Semi-Definiteness (PSD) is NOT Required
The external report claimed that non-PSD matrices could yield $\mathbf{1}^T R \mathbf{1} \le 0$, producing negative, infinite, or overflowing $N_{\text{eff}} > N$, and therefore argued that Mercer kernels or Higham PSD projections were strictly required.

**This claim is mathematically false for the bounded redundancy matrix defined above.**

#### Theorem 1 (Non-Negative Quadratic Safety)
*Let $R \in \mathbb{R}^{N \times N}$ be any symmetric matrix satisfying $R_{ii} = 1$ and $R_{ij} \ge 0$ for all $i, j$. Let base weights $\mathbf{a} \in \mathbb{R}^N$ satisfy $a_i \ge 0$ with $\sum a_i > 0$. Then:*
$$\mathbf{a}^T R \mathbf{a} \ge \sum_{i=1}^N a_i^2 > 0$$

*Proof:*
$$\mathbf{a}^T R \mathbf{a} = \sum_{i=1}^N \sum_{j=1}^N a_i R_{ij} a_j = \sum_{i=1}^N a_i^2 R_{ii} + 2 \sum_{i < j} a_i a_j R_{ij}$$
Since $R_{ii} = 1$:
$$\mathbf{a}^T R \mathbf{a} = \sum_{i=1}^N a_i^2 + 2 \sum_{i < j} a_i a_j R_{ij}$$
Because $a_i \ge 0$, $a_j \ge 0$, and $R_{ij} \ge 0$, the second term $2 \sum_{i < j} a_i a_j R_{ij} \ge 0$.  
Therefore:
$$\mathbf{a}^T R \mathbf{a} \ge \sum_{i=1}^N a_i^2$$
Since $\sum a_i > 0$, at least one $a_i > 0$, so $\sum_{i=1}^N a_i^2 > 0$. The denominator is strictly positive. $\blacksquare$

#### Corollary 1.1 (Strict Support Bounds for Equal Weights)
*For equal-weight evidence ($a_i = 1$ for all $i$):*
$$\mathbf{1}^T R \mathbf{1} = N + 2 \sum_{i < j} R_{ij} \ge N$$
Therefore:
$$N_{\text{eff}} = \frac{N^2}{\mathbf{1}^T R \mathbf{1}} = \frac{N^2}{N + 2 \sum_{i < j} R_{ij}} \le \frac{N^2}{N} = N$$
And since $R_{ij} \le 1$:
$$\mathbf{1}^T R \mathbf{1} \le N + 2 \frac{N(N-1)}{2} = N^2 \implies N_{\text{eff}} \ge \frac{N^2}{N^2} = 1.0$$

$$\boxed{\forall R \text{ satisfying } [0 \le R_{ij} \le 1 \land R_{ii} = 1]: \quad 1.0 \le N_{\text{eff}} \le N}$$

**Conclusion:** PSD is **not** required to guarantee mathematical stability or valid scalar bounds for $N_{\text{eff}}$. PSD is only required if $R$ is interpreted as a statistical covariance/correlation matrix. For K-ARGUS, $R$ is an **evidentiary redundancy matrix**.

### 4.3 Why Higham Spectral Projection is Explicitly Rejected
The external report proposed projecting any heuristic matrix $R$ to the nearest PSD matrix using Higham's algorithm:
$$R_{\text{PSD}} = \arg\min_{S \in \mathcal{S}_+^N} \|R - S\|_F$$

While mathematically elegant for financial asset correlations, this creates a **critical security vulnerability**:
* Suppose the semantic analyzer verifies that sensors $A$ and $B$ reside on the same compromised host, yielding $R_{AB} = 0.95$.
* A global spectral projection redistributes eigenvalues across the entire matrix to enforce PSD, potentially shifting $R_{AB}$ to $0.71$ or inflating $R_{CD}$ from $0.05$ to $0.22$.
* **Security Failure:** Regularization mutates established domain security facts.

$$\boxed{\text{Semantic domain relationships must remain authoritative; mathematical regularization must not rewrite security facts.}}$$

Therefore, Higham projection is **rejected as a mandatory core operation**. $R$ remains the direct projection of semantic assurance.

---

## 5. Continuous Effective Support ($N_{\text{eff}}$) (Layer C)

### 5.1 Continuous Support Formulation
Instead of forcing a non-transitive relation into discrete clusters ($N_{\text{eff}} = k \in \mathbb{N}$), effective support is computed continuously:

$$\boxed{N_{\text{eff}} = \frac{\left(\sum_{i=1}^N a_i\right)^2}{\sum_{i=1}^N a_i^2 + 2 \sum_{i < j} a_i a_j R_{ij}} = \frac{(\mathbf{a}^T \mathbf{1})^2}{\mathbf{a}^T R \mathbf{a}}}$$

For equal-weight evidence ($a_i = 1$):
$$\boxed{N_{\text{eff}} = \frac{N^2}{N + 2 \sum_{i < j} R_{ij}}}$$

### 5.2 Edge-Case Validation
1. **Perfect Independence ($R_{ij} = 0, \forall i \neq j$):**
   $$N_{\text{eff}} = \frac{N^2}{N + 0} = N$$
2. **Complete Redundancy / Duplication ($R_{ij} = 1, \forall i, j$):**
   $$N_{\text{eff}} = \frac{N^2}{N + 2 \frac{N(N-1)}{2}} = \frac{N^2}{N^2} = 1.0$$
3. **Partial Overlap ($N = 2, R_{12} = 0.5$):**
   $$N_{\text{eff}} = \frac{4}{2 + 2(0.5)} = \frac{4}{3} \approx 1.33$$
4. **The 3-vs-1 Sybil Attack ($A, B, C$ duplicate, $D$ independent):**
   $$N = 4, \quad R_{AB}=R_{BC}=R_{AC}=1.0, \quad R_{xD}=0.0$$
   $$\sum_{i < j} R_{ij} = 3.0 \implies N_{\text{eff}} = \frac{16}{4 + 2(3.0)} = \frac{16}{10} = 1.6$$
   *(Legacy voting counted 3-to-1 majority; continuous quadratic support collapses the 3 colluding alerts to 1 effective source, yielding $N_{\text{eff}} < 2$ and denying automated containment).*
5. **Bridge Alert Chaining ($R_{AB} = 0.9, R_{BC} = 0.9, R_{AC} = 0.1$):**
   $$\sum_{i < j} R_{ij} = 1.9 \implies N_{\text{eff}} = \frac{9}{3 + 2(1.9)} = \frac{9}{6.8} \approx 1.32$$
   *(Legacy single-linkage clustering merged $A, B, C$ into 1 cluster ($N_{\text{eff}} = 1.0$). Continuous support preserves partial non-transitive distinctness).*

### 5.3 Asymptotic Information Saturation vs Containment Safety
For a cluster where all nodes share a constant background common-mode failure correlation $\rho > 0$:
$$N_{\text{eff}} = \frac{N^2}{N + N(N-1)\rho} = \frac{N}{1 + (N-1)\rho}$$
Taking the asymptotic limit as $N \to \infty$:
$$\boxed{\lim_{N \to \infty} N_{\text{eff}} = \frac{1}{\rho}}$$

* **Information Ceiling:** If all nodes share a 10% common-mode infrastructure risk ($\rho = 0.10$), independent evidentiary support saturates at $10.0$, regardless of whether 50 or 5,000 nodes alert.
* **The Safety Distinction:** The external report claimed this saturation proves correlated alert storms cannot trigger catastrophic false containment. **This interpretation is dangerously overconfident:**
  * If the containment policy triggers at threshold $N_{\text{eff}} \ge 3.0$, an asymptotic ceiling of $10.0$ is still more than enough to trigger false containment!
  * **Core Invariant:** Common-mode redundancy limits evidentiary growth; it does **NOT** by itself guarantee containment safety.
  * Real containment safety requires authorization policy gating, blast-radius limits, and target-side revalidation.

### 5.4 Support Metric Separation: Support $\neq$ Truth
$$\boxed{\text{Low Redundancy } (N_{\text{eff}} \text{ high}) \not\implies \text{Epistemic Truth}}$$
* Four independent sensors reporting from four distinct nodes could yield $N_{\text{eff}} = 4.0$, yet all be wrong due to an unmodeled zero-day or identical firmware bug.
* $N_{\text{eff}}$ quantifies the **diversity of independent corroboration**, not the infallible truth of the underlying claim.

---

## 6. Sybil Dilution Defense: Hypothesis-Scoped Evidence Selection

Evaluating $N_{\text{eff}}$ cluster-wide creates a severe vulnerability: the **Sybil Dilution / Inflation Attack**, where an adversary floods the system with unrelated benign alerts to blow up the numerator $N^2$.

### Security Invariant `INV-IND-11`: Strictly Scoped Evidence Sets
$$N_{\text{eff}} \text{ is evaluated exclusively over } \mathcal{E}(H, T, P, \Delta t)$$

A candidate evidence object $E$ is admitted to the evaluation set if and only if:
$$\text{Admit}(E) \iff \text{Relevant}(E, H, T, P, \Delta t) \land \text{ValidProvenance}(E)$$

Where relevance requires all of the following criteria:
1. **Target Identity ($T$):** Evidence explicitly asserts observations against target workload $T$ (or its direct cryptographic alias).
2. **Predicate Compatibility ($P$):** The asserted observation predicate aligns with compromise hypothesis $H$.
3. **Temporal Validity ($\Delta t$):** Observations fall within the active sliding correlation epoch $[t_{\text{now}} - \Delta t, t_{\text{now}}]$.
4. **Causal / Lineage Coherence:** The evidence is not a decoupled descendant from an unrelated trace.
5. **Freshness & Provenance:** Cryptographic DSSE envelope and sequence epoch are strictly verified.

---

## 7. Deferred Items & The Subjective Logic Bridge Boundary

The external report proposed immediately replacing Subjective Logic fusion (ABF/CBF) with a continuous scaling bridge:
$$\eta = \frac{N_{\text{eff}}}{N}, \quad r_{\text{eff}} = \eta r_{\text{raw}}, \quad s_{\text{eff}} = \eta s_{\text{raw}}, \quad u = \frac{W}{r_{\text{eff}} + s_{\text{eff}} + W}$$

### Why This Bridge is NOT Frozen in Problem 2:
1. **Uniform Scaling Flaw:** A single scalar $\eta$ applies an identical discount to both positive evidence ($r$) and contradictory/negative evidence ($s$). If evidence set contains 3 duplicate positive alerts and 1 independent negative alert, scalar $\eta$ corrupts the evidential balance.
2. **Mathematical Correction:** The external report mistakenly claimed uncertainty decreases "exponentially" with evidence. The Subjective Logic uncertainty formula $u = \frac{W}{N+W}$ exhibits **reciprocal-like ($O(1/N)$) decay**, not exponential decay.
3. **Architectural Boundary:** How $N_{\text{eff}}$ integrates into Dirichlet priors and Subjective Logic opinion masses belongs strictly in **Problem 6 (Distributed Security State Reconstruction & Assessment Fusion, `P6.1-22`)** and the **Problem 7 §6.3 Support Interface Bridge ($N_{\text{eff}} \longleftrightarrow \mathcal{L}_C(\phi)$)**. Problem 2 terminates by producing $(R_{ij}, N_{\text{eff}})$.

---

## 8. Architectural Comparison: Our Model vs Independent Report

| Evaluation Dimension | Our Original Model | Independent Report | Final Problem 2 Resolution (Hybrid) |
| :--- | :--- | :--- | :--- |
| **Independence Definition** | Scoped assurance claim $\mathcal{I}(E_i, E_j \mid H, Z, \mathcal{F})$ | Matrix correlation/redundancy | **Our Model** (Authoritative semantic foundation) |
| **Threat/Failure Scoping** | Explicit $\langle H, Z, \mathcal{F} \rangle$ | Implicit / Global | **Our Model** (Mandatory for security) |
| **Fusion vs Failure Split** | Rigorously distinguished | Conflated | **Our Model** (Orthogonal dimensions) |
| **Epistemic States** | Explicit $\{\text{DEP}, \text{UNK}, \text{SUP}\}$ | Numeric continuous | **Our Model** (`UNKNOWN` never defaulted) |
| **Redundancy Metric** | Heuristic / Discrete | Continuous matrix quadratic | **Report** (Continuous quadratic form) |
| **Effective Support** | Discrete clusters ($N_{\text{eff}} = k$) | Continuous $N_{\text{eff}} = N^2 / (\mathbf{1}^T R \mathbf{1})$ | **Report** (Continuous quadratic formulation) |
| **PSD Requirement** | Not treated | Claimed mandatory; Higham projection | **Our Correction** (Proved unnecessary; Higham rejected) |
| **Hypothesis Scoping** | Broad clustering | Hypothesis-specific bounding | **Hybrid** (Hypothesis-scoped $\mathcal{E}(H, T, P, \Delta t)$) |
| **Containment Safety** | Multi-gate defense in depth | Relies on $N_{\text{eff}} \to 1/\rho$ | **Our Model** ($N_{\text{eff}}$ limits growth, does not prove safety) |
| **Belief Fusion Bridge** | Discrete ABF / CBF | Scalar $\eta$-scaling bridge | **Subsumed into Problem 6 (Plane 4 Assessment Fusion) & Problem 7 (§6.3 Support Bridge)** |

---

## 9. The End-to-End Problem 2 Pipeline

```text
                  EVIDENCE SET E(H, T, P, Δt)
                              │
                              ▼
                 [RELATIONSHIP ANALYZER]
                 • Lineage check (derived_from DAG)
                 • Measurement mechanism heterogeneity
                 • Upstream input queue isolation
                 • Failure domain & trust boundary separation
                 • Statistical population history
                              │
                              ▼
            [INDEPENDENCE ASSURANCE EVALUATOR]
            Emits scoped assurance I(E_i, E_j | H, Z, F):
            {DEPENDENT, UNKNOWN, INDEPENDENCE_SUPPORTED}
            with Assurance Level (I0 - I5)
                              │
                              ▼
                 [REDUNDANCY PROJECTION Φ]
                 Maps assurance to R_ij ∈ [0, 1]
                 (Diagonal R_ii = 1.0, Symmetric R_ij = R_ji)
                              │
                              ▼
                 [EFFECTIVE SUPPORT CALCULATION]
                 N_eff = (∑ a_i)^2 / (∑ a_i R_ij a_j)
                              │
                              ▼
                 [ZONE 2 ASSESSMENT ENGINE]
                 Gated by Action-Dependent Assurance Policies:
                 - Tier E1/E2 Action: Requires I1
                 - Tier E3 Action:    Requires I3 + N_eff ≥ 2.0
                 - Tier E4/E5 Action: Requires I4+ + Target Approval
                              │
                              ▼
                 [TARGET-SIDE REVALIDATION & ACTUATION]
```

---

## 10. The Frozen Invariants of Problem 2

1. **`INV-IND-01` (Scoped Assurance):** Independence is an assurance claim scoped to $\langle H, Z, \mathcal{F} \rangle$, not a universal scalar property.
2. **`INV-IND-02` (Conditional Independence):** Shared attack phenomena do NOT imply evidentiary dependence ($P(E_1, E_2 \mid H) = P(E_1 \mid H)P(E_2 \mid H)$).
3. **`INV-IND-03` (Dimensional Separation):** Fusion independence and failure/compromise independence are orthogonal dimensions.
4. **`INV-IND-04` (No Independence by Absence):** Unobserved dependency $\not\implies$ proven real-world independence.
5. **`INV-IND-05` (Context is Not Lineage):** Shared failure domains or infrastructure context do not make observations duplicates.
6. **`INV-IND-06` (Monotonic Evidence):** Discovering new shared dependencies cannot increase independent support.
7. **`INV-IND-07` (Non-Transitivity):** $I_{AB} \land I_{BC} \not\implies I_{AC}$; eliminates mandatory clustering partitions.
8. **`INV-IND-08` (Conservative Uncertainty):** Missing dependency data must remain explicitly `UNKNOWN`.
9. **`INV-IND-09` (Bounded Redundancy Matrix):** $0 \le R_{ij} \le 1, R_{ij} = R_{ji}, R_{ii} = 1$. Guarantees $1.0 \le N_{\text{eff}} \le N$ without requiring Positive Semi-Definiteness.
10. **`INV-IND-10` (Support Metric Separation):** $N_{\text{eff}}$ is a measure of evidentiary support, not an epistemic proof of truth ($\text{Low redundancy} \not\Rightarrow \text{truth}$).
11. **`INV-IND-11` (Hypothesis Scoping):** Evidence selection is strictly bounded to $\mathcal{E}(H, T, P, \Delta t)$, defeating Sybil dilution.

---

## 11. Final Freezing Declaration & Boundary to Problem 3

```text
Problem 2 Granular Status (v2.1):
├── Scoped Independence Model I(E_i, E_j | H, Z, F) 🟢 FROZEN
├── Conditional Independence Invariant (IND-02)     🟢 FROZEN
├── Fusion vs Failure Independence Separation       🟢 FROZEN (IND-03)
├── Epistemic States {DEP, UNK, SUP} & Levels I0-I5 🟢 FROZEN
├── Bounded Redundancy Matrix Constraints (IND-09)  🟢 FROZEN
├── Non-PSD Mathematical Safety Proof               🟢 FROZEN
├── Rejection of Higham Spectral Mutation           🟢 FROZEN
├── Continuous Effective Support N_eff Formulation 🟢 FROZEN
├── Hypothesis-Scoped Evidence Selection (IND-11)   🟢 FROZEN
├── Asymptotic Information Saturation Theorem       🟢 FROZEN
│
├── Exact Projection Function Φ(D) -> R_ij          🟡 PROBLEM 3
├── Evaluation of Noisy-OR vs Max-Coupling          🟡 PROBLEM 3
└── Subjective Logic Evidential Bridge (N_eff -> ω_Θ) 🟢 SUBSUMED IN PROBLEM 6 (P6.1-22) & PROBLEM 7 (§6.3)
```

$$\boxed{\text{PROBLEM 2 IS FULLY RESOLVED, MATHEMATICALLY VERIFIED, AND FROZEN.}}$$

### Why There Are Zero Unwanted Gaps
1. **The definition of independence is frozen:** Scoped assurance $\mathcal{I}(E_i, E_j \mid H, Z, \mathcal{F})$ across 6 dimensions.
2. **The state machine is frozen:** Three epistemic states $\{\text{DEPENDENT}, \text{UNKNOWN}, \text{INDEPENDENCE\_SUPPORTED}\}$.
3. **The data contract of the redundancy matrix is frozen:** Bounded, symmetric, unit-diagonal $R_{ij} \in [0, 1]$.
4. **The mathematical support formula is frozen:** Continuous quadratic form $N_{\text{eff}} = \frac{(\mathbf{a}^T \mathbf{1})^2}{\mathbf{a}^T R \mathbf{a}}$ with proved stability bounds $[1.0, N]$.
5. **The Sybil defense is frozen:** Scope bounding to $\mathcal{E}(H, T, P, \Delta t)$.
6. **The boundaries to subsequent problems are cleanly defined:** Problem 2 establishes *what* $R_{ij}$ means and how $N_{\text{eff}}$ is computed from it. Problem 3 determines *how* the vector of dependency factors $D$ projects mathematically into $R_{ij}$. Problem 6 determines *how* $N_{\text{eff}}$ bridges into Subjective Logic opinion masses (Plane 4 Assessment State, `P6.1-22`), Problem 5 enforces capability-bounded authorization, and Problem 7 unifies the end-to-end safety composition.

We can now cleanly advance to **Problem 3 (`03_Problem_3_Dependency_Metric_Projection.md`)**.
