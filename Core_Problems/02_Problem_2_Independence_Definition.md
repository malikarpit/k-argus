# Problem 2: Mathematical Definition of Evidentiary Independence & Scoped Assurance Architecture

**Document ID:** PROB-02  
**Specification Version:** `2.0.0` (Reconciled, Scoped Assurance & Statistical Grounding)  
**Status:** **FROZEN / RESOLVED**  
**Directory Path:** `/Users/arpit/projects/k-mesh/Core_Problems/02_Problem_2_Independence_Definition.md`  
**Dependencies:** [01_Problem_1_Evidence_Object_Semantics.md](file:///Users/arpit/projects/k-mesh/Core_Problems/01_Problem_1_Evidence_Object_Semantics.md)  
**Parent Task:** Core Algorithmic & Mathematical Evolution of K-ARGUS  

---

## 1. Executive Summary & The Paradigm Shift

Legacy DOC-05 attempted to resolve independence by computing a heuristic scalar similarity score using Noisy-OR, running single-linkage clustering, and equating the integer cluster count to independent evidence ($N_{\text{eff}} = k$). 

**That approach is permanently rejected.**

In open, adversarial distributed systems:
1. **"No observed dependency" is NOT proof of independence.** Unmodeled dependencies (shared libraries, hypervisor bugs, strategic attackers) always exist.
2. **"Same attack" is NOT evidentiary dependence.** In Bayesian multisensor fusion, observations of the same underlying event are **conditionally independent given the state**:
   $$P(E_1, E_2 \mid H) = P(E_1 \mid H) P(E_2 \mid H)$$
   A process execution sensor and a network socket sensor observing the same attack provide distinct, conditionally independent evidence channels. Legacy DOC-05's rule ("same causal root = 0.90 dependence") was flatly wrong.
3. **Independence is NOT a universal scalar property.** It is an **assurance claim** scoped to a specific hypothesis $H$, a common context $Z$, and an adversary/failure model $\mathcal{F}$.

$$\boxed{\text{K-ARGUS does not calculate an absolute independence score; it issues a scoped Independence Assurance Certificate: } \mathcal{I}(E_i, E_j \mid H, Z, \mathcal{F})}$$

---

## 2. The Four Distinct Types of Independence

Independence must not be collapsed into a single boolean or scalar. K-ARGUS explicitly separates:

```text
┌──────────────────────────────────────────────────────────────────────────────────┐
│                           THE FOUR INDEPENDENCE TYPES                            │
├─────────────────────┬──────────────────────────┬─────────────────────────────────┤
│ Independence Type   │ Core Question Evaluated  │ Security / Operational Meaning  │
├─────────────────────┼──────────────────────────┼─────────────────────────────────┤
│ A. Lineage          │ Are these distinct       │ Detects duplicate, forwarded,   │
│    Independence     │ evidence records?        │ or echoed evidence objects.     │
├─────────────────────┼──────────────────────────┼─────────────────────────────────┤
│ B. Measurement      │ Are observations made by │ Detects shared sensor instances,│
│    Independence     │ distinct mechanisms?     │ identical parser rules/probes.  │
├─────────────────────┼──────────────────────────┼─────────────────────────────────┤
│ C. Failure          │ Can a single fault make  │ Detects shared infrastructure,  │
│    Independence     │ both sensors falsely lie?│ kernel bugs, common libraries.  │
├─────────────────────┼──────────────────────────┼─────────────────────────────────┤
│ D. Compromise       │ Can one adversary capability│ Detects shared keys, trust   │
│    Independence     │ subvert both channels?   │ domains, co-located privileges. │
└─────────────────────┴──────────────────────────┴─────────────────────────────────┘
```

**Crucial Distinction:**
* **Fusion Independence (Goals A & B):** Are the sensors providing distinct informational signals?
* **Adversarial Independence (Goals C & D):** Could the same attacker or kernel exploit forge both signals?
* *Example:* eBPF process tracing and network flow monitoring have **HIGH Fusion Independence** but **LOW Compromise Independence** with respect to a host kernel rootkit.

---

## 3. The Reconciled Independence Assurance Vector

Pairwise relationship evaluation produces a 6-dimensional **Independence Assurance Vector**:

$$\mathbf{I}_{ij} = \begin{pmatrix} I_L \\ I_M \\ I_F \\ I_T \\ I_U \\ I_S \end{pmatrix}$$

```text
┌─────────────────┬────────────────────────────────┬───────────────────────────────────────────┐
│ Component       │ Semantic Name                  │ Evaluation Mechanism                      │
├─────────────────┼────────────────────────────────┼───────────────────────────────────────────┤
│ I_L             │ Lineage Independence           │ derived_from DAG acyclicity & hash unicity│
│ I_M             │ Measurement Independence       │ Heterogeneous hook types & capture points │
│ I_F             │ Failure-Domain Independence    │ Disjoint crash domains (OS, host, cluster)│
│ I_T             │ Trust / Compromise Independence│ Disjoint signing keys & SPIFFE domains    │
│ I_U             │ Upstream-Input Independence    │ Disjoint event queues & kernel data paths │
│ I_S             │ Statistical Conditional Indep. │ Nonparametric conditional independence    │
│                 │                                │ test (HSIC / CMI) over population windows │
└─────────────────┴────────────────────────────────┴───────────────────────────────────────────┘
```

---

## 4. The 12 Fundamental Axioms of Independence

These 12 axioms govern all independence, redundancy, and fusion algorithms in K-ARGUS:

| Axiom ID | Axiom Name | Formal Statement | Epistemic & Security Invariant |
| :--- | :--- | :--- | :--- |
| **`IND-01`** | **Conditional Scoping** | $I(E_i, E_j \mid H, Z, \mathcal{F})$ | Independence has no meaning outside a declared hypothesis and threat model. |
| **`IND-02`** | **Conditional Non-Triviality** | $P(E_i, E_j \mid H) = P(E_i \mid H)P(E_j \mid H) \not\implies \text{Dependent}$ | Shared hypothesis causes do NOT imply evidentiary dependence. |
| **`IND-03`** | **Dimensional Separation** | Lineage $\neq$ Measurement $\neq$ Failure $\neq$ Compromise | Conflating these dimensions destroys common-mode failure modeling. |
| **`IND-04`** | **No Independence by Absence** | $\text{Unobserved}(D) \not\implies \text{Independent}$ | Failure to observe a link does not prove independence. |
| **`IND-05`** | **Context is Not Lineage** | $\text{Host}(E_i) = \text{Host}(E_j) \not\implies R_{ij} = 1.0$ | Shared failure domains do not make observations duplicate. |
| **`IND-06`** | **Monotonic Evidence** | $D' \supseteq D \implies R'(E_i, E_j) \ge R(E_i, E_j)$ | Discovering new shared dependencies cannot increase independent support. |
| **`IND-07`** | **Provenance Honesty** | $\text{Unverified}(f) \implies \text{Cannot increase } I_{ij}$ | Self-reported unverified metadata cannot inflate independence claims. |
| **`IND-08`** | **Non-Transitivity** | $I_{AB} \land I_{BC} \not\implies I_{AC}$ | Independence and redundancy are non-transitive; eliminates single-linkage clustering. |
| **`IND-09`** | **No Truth Claim** | $I(E_i, E_j) = \text{HIGH} \not\implies \text{Truthful}$ | Multiple independent compromised nodes can still tell identical lies (Sybil). |
| **`IND-10`** | **Conservative Uncertainty** | $\text{Missing}(D) \implies I_{ij} = \text{UNKNOWN}$ | Unknown dependencies must remain explicitly UNKNOWN; never defaulted to true. |
| **`IND-11`** | **Positive Semi-Definiteness** | $\forall R \in \mathbb{R}^{N \times N}: R \in \mathbb{S}_+^N$ | Any redundancy matrix used in quadratic forms must be Positive Semi-Definite. |
| **`IND-12`** | **Hypothesis Bounding** | $\mathcal{E}(H) \equiv \{E \mid E \text{ asserts } H\}$ | Independence support is evaluated strictly over evidence asserting hypothesis $H$. |

---

## 5. Independence Assurance Levels ($I_0$ to $I_5$)

Rather than a subjective float score (e.g., $0.83$), K-ARGUS evaluates evidence pairs into an **Assurance Level**:

```text
┌──────────────────────────────────────────────────────────────────────────────────┐
│                           INDEPENDENCE ASSURANCE LEVELS                          │
├───────┬──────────────────────────┬───────────────────────────────────────────────┤
│ Level │ Designation              │ Mandatory Verification Criteria               │
├───────┼──────────────────────────┼───────────────────────────────────────────────┤
│ I0    │ UNKNOWN                  │ Insufficient provenance or unverified metadata│
├───────┼──────────────────────────┼───────────────────────────────────────────────┤
│ I1    │ NON-DERIVED              │ Verified distinct observation_id;             │
│       │                          │ not an echo, forwarded copy, or replay.       │
├───────┼──────────────────────────┼───────────────────────────────────────────────┤
│ I2    │ STRUCTURALLY DISTINCT    │ I1 + Distinct measurement mechanisms (eBPF    │
│       │                          │ process vs network socket; no shared probe).   │
├───────┼──────────────────────────┼───────────────────────────────────────────────┤
│ I3    │ FAILURE-DOMAIN DISTINCT  │ I2 + Disjoint OS instances, physical hosts,   │
│       │                          │ and separate node signing keys.               │
├───────┼──────────────────────────┼───────────────────────────────────────────────┤
│ I4    │ STATISTICALLY VALIDATED  │ I3 + Population-level conditional dependence  │
│       │                          │ test bound: U_{1-α}(D_stat) ≤ ε.              │
├───────┼──────────────────────────┼───────────────────────────────────────────────┤
│ I5    │ HIGH-ASSURANCE           │ I4 + Validated platform attestation (TPM/DICE)│
│       │                          │ proving reference software integrity.        │
└───────┴──────────────────────────┴───────────────────────────────────────────────┘
```

---

## 6. The Independence Certificate Data Contract

```rust
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct IndependenceCertificate {
    pub certificate_id: String,
    pub hypothesis_id: String,
    pub threat_model_id: String,
    pub context_model_id: String,

    /// Structural & Provenance Checks
    pub lineage_verified: bool,
    pub measurement_path_distinct: bool,
    pub failure_domain_isolated: bool,
    pub trust_domain_isolated: bool,

    /// Optional Attestation Anchors
    pub attestation_refs: Vec<String>,

    /// Offline Population Statistical Validation
    pub statistical_validation: Option<StatisticalValidationRecord>,

    /// Validity & Epistemic Level
    pub valid_from_epoch: u64,
    pub valid_until_epoch: u64,
    pub assurance_level: IndependenceAssuranceLevel,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub enum IndependenceAssuranceLevel {
    I0_Unknown = 0,
    I1_NonDerived = 1,
    I2_StructurallyDistinct = 2,
    I3_FailureDomainDistinct = 3,
    I4_StatisticallyValidated = 4,
    I5_HighAssurance = 5,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StatisticalValidationRecord {
    pub test_method: String,           // e.g., "Kernel-HSIC-Permutation" or "Conditional-MI"
    pub reference_dataset_hash: String,
    pub estimated_dependence: f64,     // D_stat
    pub upper_confidence_bound: f64,   // U_{1-α}
    pub epsilon_threshold: f64,        // ε tolerance
    pub significance_alpha: f64,       // α (e.g., 0.01)
}
```

---

## 7. Operational Architecture: Three-Layer Independence Pipeline

To eliminate the computational bottleneck of running heavy nonparametric tests online, statistical testing is **strictly decoupled from runtime containment**:

```text
               OFFLINE / ASYNCHRONOUS PIPELINE
 ┌─────────────────────────────────────────────────────────────┐
 │ Historical Multi-Sensor Dataset (Normal, Attacks, Faults)   │
 └──────────────────────────────┬──────────────────────────────┘
                                │
                                ▼
 ┌─────────────────────────────────────────────────────────────┐
 │ Population-Level Conditional Independence Testing           │
 │ Tests: H0: D_stat ≥ ε vs H1: D_stat < ε via HSIC / CMI      │
 │ Computes Upper Confidence Bound: U_{1-α}(D_stat) ≤ ε        │
 └──────────────────────────────┬──────────────────────────────┘
                                │
                                ▼
 ┌─────────────────────────────────────────────────────────────┐
 │ Issues Pre-Certified Independence Certificates (I4 / I5)    │
 │ Bound to (Sensor_A, Sensor_B, Rule_Set_Version, Epoch_TTL)  │
 └──────────────────────────────┬──────────────────────────────┘
                                │
════════════════════════════════╪════════════════════════════════
                                │ Certificate Distribution
                                ▼
                 ONLINE RUNTIME SECURITY MESH
 ┌─────────────────────────────────────────────────────────────┐
 │ Incoming Evidence Set: E(H) = {E1, ..., EN}                 │
 └──────────────────────────────┬──────────────────────────────┘
                                │
                                ▼
 ┌─────────────────────────────────────────────────────────────┐
 │ Runtime Architectural Verification Engine (O(1) Lookup)     │
 │ 1. Checks Lineage (derived_from DAG unicity)                │
 │ 2. Validates Scoped Identity <NodeID, Epoch, Inode>         │
 │ 3. Retrieves Cached Independence Certificate                │
 └──────────────────────────────┬──────────────────────────────┘
                                │
                                ▼
 ┌─────────────────────────────────────────────────────────────┐
 │ Evaluates Assurance Level Against Policy Threshold:         │
 │ - Tier E1/E2 Action: Requires I1 (Non-Derived)              │
 │ - Tier E3 Action:    Requires I3 (Failure-Domain Distinct)  │
 │ - Tier E4/E5 Action: Requires I4+ (Statistically Validated) │
 └─────────────────────────────────────────────────────────────┘
```

---

## 8. Continuous Effective Support ($N_{\text{eff}}$) & The Dirichlet Bridge

While the **Independence Certificate** governs categorical policy gating (e.g., "Tier E3 requires $I_3$"), mathematical evidence fusion requires an effective sample size metric.

### 8.1 Continuous Effective Support Formulation
$$N_{\text{eff}} = \frac{N^2}{\mathbf{1}^T R \mathbf{1}} = \frac{N^2}{N + 2 \sum_{i < j} R_{ij}}$$
where $R_{ij} = 1 - \text{AssuranceDiscount}(\mathcal{I}_{ij})$.

* If $\mathcal{I}_{ij} \ge I_3$: $R_{ij} = 0 \implies N_{\text{eff}} = N$ (Complete independent support).
* If $\mathcal{I}_{ij} = I_1$: $R_{ij} = 1 \implies N_{\text{eff}} = 1$ (Duplicate echo collapses).
* If $\mathcal{I}_{ij} = I_2$: $R_{ij} = 0.5 \implies N_{\text{eff}} \in (1, N)$ (Partial support).

### 8.2 The Dirichlet Subjective Logic Bridge
Instead of attempting to partition non-transitive evidence into discrete clusters for ABF/CBF, the continuous redundancy ratio:
$$\eta = \frac{N_{\text{eff}}}{N_{\text{raw}}} = \frac{N}{\mathbf{1}^T R \mathbf{1}} \in (0, 1]$$
directly scales the Dirichlet evidence accumulation parameters:
$$r_{\text{eff}} = \eta \cdot \sum_{i=1}^N r_i, \quad s_{\text{eff}} = \eta \cdot \sum_{i=1}^N s_i$$
$$b = \frac{r_{\text{eff}}}{r_{\text{eff}} + s_{\text{eff}} + W}, \quad u = \frac{W}{r_{\text{eff}} + s_{\text{eff}} + W} \quad (W = 2.0)$$

This preserves mathematical continuity, avoids clustering artifacts, and scales uncertainty $u$ smoothly with genuinely independent evidence.

---

## 9. Security Evaluation Metrics for Problem 2

To measure the effectiveness of the independence engine against baselines:

1. **False Independence Rate (FIR):**
   $$\text{FIR} = \frac{|\{(i, j) \mid \text{Classified } \ge I_3 \land \text{Ground Truth: Dependent}\}|}{|\text{All Dependent Pairs}|}$$
   *(Measures vulnerability to correlated false alarms and Sybil exploits).*
2. **False Dependence Rate (FDR):**
   $$\text{FDR} = \frac{|\{(i, j) \mid \text{Classified } \le I_1 \land \text{Ground Truth: Independent}\}|}{|\text{All Independent Pairs}|}$$
   *(Measures loss of genuine corroboration).*
3. **Unsafe Independence Rate (UIR):**
   $$\text{UIR} = P(\text{System issues Tier E3+ containment based on falsely certified independent sources})$$
   *(Primary safety metric; target: } \text{UIR} < 10^{-5}\text{).*

---

## 10. Final Freezing Declaration

```text
Problem 2 Granular Status (v2.0):
├── Epistemic Scoping I(E_i, E_j | H, Z, F) 🟢 FROZEN
├── Conditional Independence Invariant     🟢 FROZEN (IND-02)
├── 4-Way Independence Separation           🟢 FROZEN (Lineage, Meas, Fail, Trust)
├── 6-Dimensional Assurance Vector          🟢 FROZEN (I_L, I_M, I_F, I_T, I_U, I_S)
├── Independence Assurance Levels (I0 - I5) 🟢 FROZEN
├── Independence Certificate Data Contract  🟢 FROZEN
├── 12 Core Axioms (IND-01 to IND-12)       🟢 FROZEN
├── Decoupled Offline Testing Pipeline      🟢 FROZEN
├── Continuous Neff Dirichlet Bridge        🟢 FROZEN
└── Action-Dependent Assurance Policies     🟢 FROZEN
```

$$\boxed{\text{PROBLEM 2 IS FORMALLY RESOLVED AND FROZEN.}}$$

We have established a mathematically sound, sensor-fusion grounded, and safety-audited foundation. We can now transition to **Problem 3 (`03_Problem_3_Dependency_Metric_Projection.md`)**: *Evaluating projection functions $\Phi(D)$ and testing the PSD matrix constraint under adversarial conditions.*
