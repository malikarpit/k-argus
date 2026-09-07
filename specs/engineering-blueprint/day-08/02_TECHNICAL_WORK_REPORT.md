# Day 08: Technical Work Report — Candidate Independence Model T1, Redundancy Matrix R, and Two-Level Fusion Engine (ABF/CBF)

**Document Version:** `2.0.0-ULTIMATE-TECHNICAL`  
**Classification:** 🔒 **PROPRIETARY & CONFIDENTIAL** — K-ARGUS Engineering Blueprint  
**Status:** Canonical Implementation Architecture for Phase `ENG-08` (Maturity Increment `MVP-2: Distributed Mesh`)  
**Principal Architect & Engineering Lead:** **Arpit**  
**Target Subsystems:**  
- `services/kargus-assess/include/kargus/assess/independence.hpp` (Pure Independence Core)  
- `services/kargus-assess/src/independence.cpp` (Noisy-OR, $N_{\text{eff}}$, and Two-Level Fusion Engine)  
- `services/kargus-assess/tests/test_independence_t1.cpp` (Comprehensive L1/L2 Unit & Property Test Suite)  
- `contracts/fixtures/day-08/` (Golden Adversarial & Independence Test Fixtures)  

---

## 1. Executive Summary & Batch Allocation

Phase `ENG-08` delivers the scientific centerpiece of K-ARGUS: the **Candidate Independence Model T1** and the **$N_{\text{eff}}$ Fusion Engine**. 

Following the successful completion of the Incremental Evidence Graph, Forward-Star Adjacency Arena, and Baseline Ladder (B0–B3) in Phase `ENG-07`, Phase `ENG-08` introduces the mathematical module that evaluates pairwise epistemic independence across evidence items, constructs the bounded redundancy matrix $R$, computes continuous effective support $N_{\text{eff}}$, and executes two-level Subjective Logic fusion (ABF $\to$ CBF).

The engineering execution is structured across 5 concrete, dependency-ordered batches:

```text
┌─────────────────────────────────────────────────────────────────────────────────────────────────┐
│                                 PHASE ENG-08 BATCH BREAKDOWN MATRIX                             │
├─────────────┬─────────────────────────────────┬───────────────────────────────────┬─────────────┤
│ Batch ID    │ Functional Focus                │ Deliverables                      │ Invariants  │
├─────────────┼─────────────────────────────────┼───────────────────────────────────┼─────────────┤
│ ENG-08-B01  │ Pure Reference Implementation   │ independence.hpp / .cpp           │ INV-IND-01  │
│             │ of Independence Model T1        │ Noisy-OR, N_eff, ABF/CBF fusion   │ INV-IND-09  │
├─────────────┼─────────────────────────────────┼───────────────────────────────────┼─────────────┤
│ ENG-08-B02  │ Golden Examples & Named         │ test_independence_t1.cpp          │ INV-IND-02  │
│             │ Edge Cases (A/B/C/D Reference)  │ 8 named boundary edge cases       │ DOC-05 §2/6 │
├─────────────┼─────────────────────────────────┼───────────────────────────────────┼─────────────┤
│ ENG-08-B03  │ Numerical Properties, Non-PSD   │ Property tests (100K fuzz trials) │ ADR-0018    │
│             │ Safety & Quadratic Boundedness  │ Theorem 1 proof verification      │ INV-PROJ-06 │
├─────────────┼─────────────────────────────────┼───────────────────────────────────┼─────────────┤
│ ENG-08-B04  │ Adversarial Limitations & Sybil │ ATK-08-01..05 test scenarios      │ INV-IND-11  │
│             │ Collapse Dynamics               │ Bridge chaining & flood proofs    │ INV-PROJ-08 │
├─────────────┼─────────────────────────────────┼───────────────────────────────────┼─────────────┤
│ ENG-08-B05  │ Sensitivity Analysis &          │ Parametric sweep runner           │ INV-IND-10  │
│             │ Uncalibrated Weight Ledger      │ Declarative config & audit ledger │ INV-IND-11  │
└─────────────┴─────────────────────────────────┴───────────────────────────────────┴─────────────┘
```

---

## 2. Batch 1: Pure Reference Implementation (`ENG-08-B01`)

### 2.1 Technical Goal
Implement `independence.hpp` and `independence.cpp` in `services/kargus-assess/` as a pure, side-effect-free mathematical module. It must have **zero dependencies** on network sockets, file I/O, eBPF loaders, or OS system calls, ensuring 100% deterministic portability between macOS and Linux.

### 2.2 Data Structures & C++20 Header Specification

```cpp
// services/kargus-assess/include/kargus/assess/independence.hpp
#pragma once

#include <cstdint>
#include <string>
#include <vector>
#include <cmath>
#include <algorithm>
#include <optional>
#include <iostream>

namespace kargus::assess {

/// Epistemic assurance states defined in Problem 2 §3.2
enum class EpistemicState : uint8_t {
    DEPENDENT = 0,               ///< Verified structural overlap or shared failure path
    UNKNOWN = 1,                 ///< Missing provenance or unverified environment (INV-IND-08)
    INDEPENDENCE_SUPPORTED = 2   ///< Verified disjoint measurement, failure, and trust domains
};

/// 6-Dimensional Independence Assurance Vector (Problem 2 §3.1)
struct IndependenceVector {
    double lineage{1.0};         ///< I_L: Causal derivation and ancestor check
    double measurement_path{1.0};///< I_M: Sensor mechanism heterogeneity
    double upstream_input{1.0};  ///< I_U: Input queue and buffer isolation
    double failure_domain{1.0};  ///< I_F: Host kernel and physical failure isolation
    double trust_domain{1.0};    ///< I_T: Cryptographic key and authority isolation
    double statistical{1.0};     ///< I_S: Statistical population independence

    [[nodiscard]] bool is_structurally_unlinked() const noexcept {
        return lineage >= 0.99 && measurement_path >= 0.99 &&
               upstream_input >= 0.99 && failure_domain >= 0.99 &&
               trust_domain >= 0.99 && statistical >= 0.99;
    }
};

/// Tripartite Projection Output (Problem 3 §1, INV-PROJ-01, INV-PROJ-06)
struct TripartiteProjection {
    double r_info{0.0};  ///< Informational redundancy [0.0, 1.0]
    double c_fail{0.0};  ///< Common failure/compromise coupling [0.0, 1.0]
    double u_low{0.0};   ///< Epistemic uncertainty lower bound (R^-)
    double u_high{1.0};  ///< Epistemic uncertainty upper bound (R^+ = 1.0 under missingness)
};

/// Uncalibrated coupling weights declared in DOC-05 §4 and Problem 3 §5
struct CouplingWeights {
    // Informational redundancy factor weights (F_info)
    double w_lineage{0.90};      ///< Same causal root / derivation chain
    double w_sensor{0.70};       ///< Same sensor / collection mechanism
    double w_input{0.85};        ///< Shared upstream socket buffer / queue (Problem 3 §5.1)
    double w_temporal{0.15};     ///< Temporal proximity within correlation epoch (same target T)

    // Failure/compromise domain coupling weights (F_fail)
    double w_host{0.50};         ///< Same host / physical OS kernel
    double w_domain{0.20};       ///< Same administrative tenant / cloud domain
    double w_trust{0.80};        ///< Shared signing key / intermediate CA

    double tau{0.50};            ///< Single-linkage clustering threshold
    size_t max_matrix_dim{128};  ///< Max dense matrix dimension (prevents memory explosion)
    size_t pair_budget{5000};    ///< Max pair evaluation budget B (INV-PROJ-15)
    bool is_calibrated{false};   ///< Explicitly UNCALIBRATED pending P13 evaluation
};

/// Subjective Logic Opinion (b, d, u, a) where b + d + u = 1.0 (DOC-05 §8)
struct SubjectiveOpinion {
    double belief{0.0};          ///< b: Belief mass for hypothesis H
    double disbelief{0.0};       ///< d: Disbelief mass for hypothesis H
    double uncertainty{1.0};     ///< u: Epistemic uncertainty mass
    double base_rate{0.5};       ///< a: Prior probability absent evidence
    static constexpr double EPSILON_U = 1e-6; ///< Smoothing floor to prevent dogmatic division by zero

    [[nodiscard]] double projected_probability() const noexcept {
        return belief + base_rate * uncertainty;
    }

    [[nodiscard]] bool is_valid(double epsilon = 1e-7) const noexcept {
        if (belief < -epsilon || disbelief < -epsilon || uncertainty < -epsilon) return false;
        if (base_rate < 0.0 || base_rate > 1.0) return false;
        const double sum = belief + disbelief + uncertainty;
        return std::abs(sum - 1.0) <= epsilon;
    }
};

/// Lightweight view over an evidence item for pure mathematical evaluation
struct EvidenceItemView {
    std::string evidence_id;
    std::string target_entity_id;        ///< Scoped workload/cgroup ID (enforces INV-IND-05 & INV-IND-11)
    std::string causal_root_id;
    std::string source_sensor_id;
    std::string upstream_input_id;       ///< ID of socket/ring buffer feed (Problem 3 §5.1)
    std::string host_identity;
    std::string administrative_domain_id;
    std::string signing_key_id;          ///< SPIFFE Key ID / Certificate Serial
    uint64_t occurred_at_ns{0};
    double confidence{1.0};              ///< [0.0, 1.0] detector confidence score
    double trust_rating{1.0};            ///< [0.0, 1.0] node static trust rating
    bool is_malicious_claim{true};

    /// Factory bridging Day 7 Forward-Star arena slot to Day 8 mathematical view.
    /// If graph is provided, resolves multi-hop causal root via Forward-Star incoming edges.
    static EvidenceItemView from_graph_node(
        const struct EvidenceNodeSlot& slot,
        const std::string& target_id = "",
        const class IncrementalEvidenceGraph* graph = nullptr);

    static EvidenceItemView from_graph_node(
        const struct EvidenceNodeSlot& slot,
        const class IncrementalEvidenceGraph* graph,
        const std::string& target_id = "") {
        return from_graph_node(slot, target_id, graph);
    }
};

/// Result of evaluating Candidate Independence Model T1 over an evidence set
struct IndependenceEvaluationResult {
    size_t raw_evidence_count{0};
    double n_eff_info{0.0};                      ///< Continuous effective support N_eff^info
    double n_div_fail{0.0};                      ///< Failure-domain diversity N_div^fail (INV-PROJ-14)
    double n_eff_low{0.0};                       ///< Conservative lower bound support (INV-PROJ-13)
    double conflict_mass{0.0};                   ///< Paraconsistent conflict mass m_c in [0, 1] (ADR-0019)
    size_t discrete_cluster_count{0};            ///< Discrete cluster count k (for baseline comparison)
    std::vector<std::vector<size_t>> clusters;   ///< Partition indices
    std::vector<double> redundancy_matrix_flat;  ///< N x N bounded redundancy matrix R_info
    std::vector<double> failure_coupling_flat;   ///< N x N failure coupling matrix C_fail
    SubjectiveOpinion fused_opinion;             ///< Result of two-level fusion (ABF -> CBF)
    double projected_probability{0.0};          ///< P(H) = b_H + a_H * u_H
    std::string verdict;                         ///< ADMIT, REJECT, or CONTESTED
    bool budget_exhausted{false};                ///< True if pair budget B was reached (INV-PROJ-15)
    uint64_t duration_ns{0};
};

/// Candidate Independence Model T1 Evaluator
class CandidateIndependenceModel {
public:
    explicit CandidateIndependenceModel(CouplingWeights weights = CouplingWeights{}) noexcept
        : weights_(weights) {}

    /// Evaluates pairwise independence vector between two evidence items
    [[nodiscard]] IndependenceVector compute_independence_vector(
        const EvidenceItemView& a,
        const EvidenceItemView& b,
        uint64_t temporal_window_ns = 5'000'000'000ULL) const noexcept;

    /// Computes full Tripartite Projection: <R_info, C_fail, U_ij> with Algorithm P3-MISS
    [[nodiscard]] TripartiteProjection project_tripartite(
        const EvidenceItemView& a,
        const EvidenceItemView& b,
        uint64_t temporal_window_ns = 5'000'000'000ULL) const noexcept;

    /// Backward-compatible pairwise redundancy coefficient R_info in [0, 1]
    [[nodiscard]] double compute_pairwise_redundancy(
        const EvidenceItemView& a,
        const EvidenceItemView& b,
        uint64_t temporal_window_ns = 5'000'000'000ULL) const noexcept;

    /// Populates both dense R_info and C_fail matrices (INV-PROJ-01, INV-PROJ-14)
    void compute_redundancy_matrices(
        const std::vector<EvidenceItemView>& evidence_set,
        std::vector<double>& out_r_matrix,
        std::vector<double>& out_c_fail_matrix,
        uint64_t temporal_window_ns = 5'000'000'000ULL) const;

    /// Calculates Continuous Effective Support N_eff = (a^T 1)^2 / (a^T R a)
    [[nodiscard]] double compute_continuous_n_eff(
        const std::vector<EvidenceItemView>& evidence_set,
        const std::vector<double>& r_matrix) const noexcept;

    /// Theorem 3 Exact Closed-Form Sparse Accumulator (for large N, avoiding N x N allocation)
    [[nodiscard]] double compute_sparse_n_eff_low(
        const std::vector<EvidenceItemView>& evidence_set,
        size_t budget = 5000,
        uint64_t temporal_window_ns = 5'000'000'000ULL) const noexcept;

    /// Performs single-linkage agglomerative clustering using threshold tau
    [[nodiscard]] std::vector<std::vector<size_t>> cluster_evidence(
        size_t n,
        const std::vector<double>& r_matrix,
        double tau) const;

    /// Maps evidence item confidence to subjective logic opinion with smoothing
    [[nodiscard]] SubjectiveOpinion to_opinion(
        const EvidenceItemView& item,
        double dirichlet_prior_w = 2.0) const noexcept;

    /// Averaging Belief Fusion (ABF) for dependent opinions within a cluster
    [[nodiscard]] SubjectiveOpinion fuse_abf(
        const std::vector<SubjectiveOpinion>& opinions,
        double dirichlet_prior_w = 2.0) const noexcept;

    /// Cumulative Belief Fusion (CBF) with Cardinality Base Cases and Singularity Guard
    [[nodiscard]] SubjectiveOpinion fuse_cbf(
        const std::vector<SubjectiveOpinion>& cluster_opinions) const noexcept;

    /// Full end-to-end evaluation pipeline over a hypothesis-scoped evidence set
    [[nodiscard]] IndependenceEvaluationResult evaluate(
        const std::vector<EvidenceItemView>& evidence_set,
        double admission_threshold = 0.70,
        uint64_t temporal_window_ns = 5'000'000'000ULL) const;

    [[nodiscard]] const CouplingWeights& weights() const noexcept { return weights_; }
    void set_weights(const CouplingWeights& w) noexcept { weights_ = w; }

private:
    CouplingWeights weights_;
};

} // namespace kargus::assess
```

### 2.3 Architectural Safeguards & Vulnerability Hardening

The analytical engine incorporates 5 critical architectural safeguards identified during formal design audit:

1. **Safeguard 1: Enforced Unit Diagonal Invariant on Common Failure Coupling ($C^{\text{fail}}_{ii} \equiv 1.0$):**
   - *Vulnerability:* If $C^{\text{fail}}$ is computed by factor aggregation without pinning the diagonal, identical host identity or non-zero factor scores could yield $C_{ii} < 1.0$, violating Theorem 1.
   - *Hardening:* In `project_tripartite`, identity check `if (&a == &b || a.evidence_id == b.evidence_id)` immediately returns $R^{\text{info}} = 1.0, C^{\text{fail}} = 1.0$, guaranteeing $\mathbf{a}^T C^{\text{fail}} \mathbf{a} \ge \sum a_i^2 > 0$ unconditionally.

2. **Safeguard 2: Zero-Mass Denominator Guard in Theorem 3 ($S \le 10^{-9} \implies N_{\text{eff}} = 0.0$):**
   - *Vulnerability:* In `compute_sparse_n_eff_low`, if the evidence set is empty or all weights are zero, $S = 0$, leading to a $0 / 0$ division producing floating-point `NaN`.
   - *Hardening:* Explicit check `if (total_mass <= 1e-9) return 0.0;` prevents arithmetic faults and safely returns zero effective support.

3. **Safeguard 3: Cardinality Boundary Cases in Cumulative Belief Fusion ($K \le 1$):**
   - *Vulnerability:* Multi-cluster CBF computes $\kappa = \sum \prod_{m \ne j} u_m - (K-1)\prod u_j$. For $K = 0$, this causes out-of-bounds indexing. For $K = 1$, $(K-1)\prod u_j = 0$ while the partial product is empty, creating redundant math and precision drift.
   - *Hardening:* Explicit branches:
     - $K = 0 \implies$ returns vacuous prior opinion $(0.0, 0.0, 1.0, 0.5)$.
     - $K = 1 \implies$ returns `cluster_opinions[0]` directly.

4. **Safeguard 4: Workload Scoping for Temporal Coupling (`INV-IND-05` & `INV-IND-11`):**
   - *Vulnerability:* Applying temporal proximity ($w_{\text{temporal}} = 0.15$) indiscriminately couples concurrent alerts across completely unrelated workloads running on the same node.
   - *Hardening:* `compute_independence_vector` strictly scopes temporal coupling:
     ```cpp
     if (!a.target_entity_id.empty() && !b.target_entity_id.empty() &&
         a.target_entity_id == b.target_entity_id) { ... }
     else { vec.temporal = 1.0; } // Distinct targets -> isolated
     ```

5. **Safeguard 5: Zero-Copy Bridge from Day 7 Forward-Star Evidence Graph:**
   - *Vulnerability:* Day 7 uses a flat Forward-Star arena (`EvidenceNodeSlot`) while Day 8 evaluates `EvidenceItemView`. Deserialization or heap copying would violate the sub-millisecond datapath.
   - *Hardening:* `EvidenceItemView::from_graph_node` performs a lightweight zero-allocation view extraction, mapping the 5-tuple process anchor directly to `host_identity`, `target_entity_id`, and `occurred_at_ns`.

---

## 3. Batch 2: Golden Examples & Named Edge Cases (`ENG-08-B02`)

### 3.1 The Canonical A/B/C/D Running Example (DOC-01 §27 & DOC-05 §2/§6)
The implementation must reproduce the canonical running example with mathematical precision:
- **Node A, Node B, Node C:** Derive from common upstream causal root `R1` on physical host `H1`.
  - Share `w_lineage = 0.90` (causal derivation) and `w_host = 0.50` (shared kernel).
  - All report `is_malicious_claim = true`.
- **Node D:** Independent causal root `R2` on isolated host `H2`, independent sensor.
  - Cross-pair dependencies: $R^{\text{info}}_{xD} = 0.00, C^{\text{fail}}_{xD} = 0.00$.
  - Reports `is_malicious_claim = false` (benign).

#### Target Mathematical Outputs:
- **Continuous Effective Support ($N_{\text{eff}}^{\text{info}}$):**
  - **Scenario A (Complete Duplicate / Forwarded Mirror, $R_{AB} = R_{BC} = R_{AC} = 1.0$):**
    $$\mathbf{1}^T R \mathbf{1} = 4 + 2(1.0 + 1.0 + 1.0 + 0 + 0 + 0) = 10.0 \implies N_{\text{eff}} = \frac{16}{10.0} = \mathbf{1.60}$$
  - **Scenario B (Shared Causal Root with Lineage Weight $w_{\text{lineage}} = 0.90$):**
    $$\mathbf{1}^T R \mathbf{1} = 4 + 2(0.90 + 0.90 + 0.90 + 0 + 0 + 0) = 4 + 2(2.70) = 9.40$$
    $$N_{\text{eff}}^{\text{info}} = \frac{4^2}{9.40} = \frac{16}{9.40} \approx \mathbf{1.702}$$
- **Failure-Domain Diversity ($N_{\text{div}}^{\text{fail}}$) (`INV-PROJ-14`):**
  - With $C^{\text{fail}}_{AB} = C^{\text{fail}}_{BC} = C^{\text{fail}}_{AC} = 0.50$ (shared host) and $C^{\text{fail}}_{xD} = 0.00$:
    $$\mathbf{1}^T C \mathbf{1} = 4 + 2(0.50 + 0.50 + 0.50 + 0 + 0 + 0) = 4 + 3.0 = 7.0 \implies N_{\text{div}}^{\text{fail}} = \frac{16}{7.0} \approx \mathbf{2.286}$$
- **Discrete Clusters ($\tau = 0.50$):**
  - Cluster 1: $\{A, B, C\}$ (merged because $0.90 \ge 0.50$).
  - Cluster 2: $\{D\}$.
  - $N_{\text{eff}}^{\text{discrete}} = 2.0$.
- **Verdicts & Paraconsistent State:**
  - Naive majority quorum (B2): Counts 3 vs 1 $\implies$ Malicious (admitted).
  - Candidate Model T1: 1 independent malicious line vs 1 independent benign line $\implies$ **`CONTESTED`** with paraconsistent conflict mass $m_c \approx 1.0$ (denying automated containment).

### 3.2 The 10 Mandatory Named Edge Cases

```text
┌────────────────────────────────────────────────────────────────────────────────────────┐
│                              THE 10 MANDATORY NAMED EDGE CASES                         │
├──────┬──────────────────────────────┬─────────────────────────────┬────────────────────┤
│ #    │ Edge Case Scenario           │ Expected Output Formulation │ Invariant Enforced │
├──────┼──────────────────────────────┼─────────────────────────────┼────────────────────┤
│ E1   │ Zero Factors Shared          │ N_eff = N (exact identity)  │ INV-IND-02         │
├──────┼──────────────────────────────┼─────────────────────────────┼────────────────────┤
│ E2   │ Single Factor Shared (w_f)   │ N_eff = 4 / (2 + 2 w_f)     │ DOC-05 §6          │
├──────┼──────────────────────────────┼─────────────────────────────┼────────────────────┤
│ E3   │ Complete Duplication (R=1.0) │ N_eff = 1.0 (exact floor)   │ INV-IND-09         │
├──────┼──────────────────────────────┼─────────────────────────────┼────────────────────┤
│ E4   │ Threshold Boundary (τ ± ε)   │ Continuity verified         │ DOC-05 §7          │
├──────┼──────────────────────────────┼─────────────────────────────┼────────────────────┤
│ E5   │ Equal Timestamps, No Causality│ Shared Δt only (R_ij=0.15) │ INV-IND-05         │
├──────┼──────────────────────────────┼─────────────────────────────┼────────────────────┤
│ E6   │ Missing Provenance Metadata  │ UNKNOWN penalty (R^+ = 1.0) │ INV-IND-08, PROJ-07│
├──────┼──────────────────────────────┼─────────────────────────────┼────────────────────┤
│ E7   │ Empty Evidence Set (N = 0)   │ N_eff = 0.0, zero-division  │ Mathematical safety│
├──────┼──────────────────────────────┼─────────────────────────────┼────────────────────┤
│ E8   │ Single Evidence Item (N = 1) │ N_eff = 1.0 (exact unity)   │ Trivial base case  │
├──────┼──────────────────────────────┼─────────────────────────────┼────────────────────┤
│ E9   │ Dogmatic Consensus/Conflict  │ κ ≤ 1e-9 safe; m_c = 1.0    │ ADR-0019 (Belnap ⊤)│
├──────┼──────────────────────────────┼─────────────────────────────┼────────────────────┤
│ E10  │ Multi-Sensor Same Host       │ R_info ≈ 0, C_fail = 0.50   │ INV-IND-03, PROJ-06│
└──────┴──────────────────────────────┴─────────────────────────────┴────────────────────┘
```

---

## 4. Batch 3: Numerical Properties, Non-PSD Safety & Fuzzing (`ENG-08-B03`)

### 4.1 Automated Theorem 1 Verification
We construct a dedicated property-based test harness that executes $100{,}000$ randomized fuzz trials:
- Generate random symmetric matrices $R \in [0, 1]^{N \times N}$ with unit diagonal $R_{ii} = 1.0$ (deliberately generating non-PSD matrices with negative eigenvalues $\lambda_{\min} < 0$).
- Generate random positive weight vectors $\mathbf{a} \in (0, 1]^N$.
- Compute denominator $D = \mathbf{a}^T R \mathbf{a}$.
- **Assert:**
  $$\mathbf{a}^T R \mathbf{a} \ge \sum_{i=1}^N a_i^2 > 0 \quad (\text{strictly verified on every trial})$$
  $$1.0 \le N_{\text{eff}} \le N \quad (\text{bounded without exception})$$

### 4.2 Non-PSD Safety vs. Higham Distortion Demonstration
To empirically justify `ADR-0018`:
1. Construct a non-PSD redundancy matrix with known security facts ($R_{AB} = 0.95$ same host, $R_{CD} = 0.00$ isolated).
2. Show that K-ARGUS computes valid $N_{\text{eff}} \in [1.0, N]$ directly without throwing or failing.
3. Show that applying Higham's nearest-PSD projection distorts $R_{AB}$ down to $\approx 0.75$ and inflates $R_{CD}$ up to $\approx 0.15$, proving mathematically that Higham spectral projection corrupts security ground truth.

### 4.3 Theorem 3 Sparse Accumulator Verification
Validate that the closed-form identity:
$$\mathbf{a}^T R^+ \mathbf{a} = S^2 - 2 \sum_{(i,j) \in \mathcal{K}} a_i a_j \Big( 1 - R^+_{ij} \Big)$$
yields bit-for-bit identical results to dense quadratic matrix evaluation across all test instances while consuming zero memory for unresolved pairs.

---

## 5. Batch 4: Adversarial Limitations & Sybil Collapse (`ENG-08-B04`)

### 5.1 The Coordinated Sybil Flood (ATK-08-01)
- **Injection:** 1 honest benign report ($a = 1.0$) vs. $k \in \{2, 5, 10, 25, 50, 100\}$ colluding malicious reports on the same host ($R^{\text{info}}_{ij} = 0.90, C^{\text{fail}}_{ij} = 0.50$).
- **Comparative Behavior:**
  - Under Baseline B2 (Voting on Truth): Malicious vote fraction is $\frac{k}{k+1} \to 1.0$. At $k = 10$, $90.9\%$ majority admits containment!
  - Under Candidate T1: Effective support of colluders is capped at $\frac{1}{0.90} \approx 1.11$, and failure diversity caps at $\frac{1}{0.50} = 2.0$. The benign node carries equal weight to the entire $100$-node flood, correctly yielding `CONTESTED`.

### 5.2 Bridge Chaining Evasion (ATK-08-04)
- **Injection:** 3 alerts where $A \sim B$ ($R_{AB} = 0.9$), $B \sim C$ ($R_{BC} = 0.9$), but $A \not\sim C$ ($R_{AC} = 0.1$).
- **Verification:**
  - Legacy single-linkage clustering merged all three into 1 cluster ($N_{\text{eff}} = 1.0$).
  - Continuous quadratic support evaluates $\mathbf{1}^T R \mathbf{1} = 3 + 2(0.9 + 0.9 + 0.1) = 6.8$, giving:
    $$N_{\text{eff}} = \frac{9}{6.8} \approx 1.32$$
  - Accurately captures that $A$ and $C$ provide partial distinct information through intermediate bridge $B$.

### 5.3 Computational DoS & Matrix Explosion Defense (ATK-08-06)
- **Injection:** Burst flood of $10{,}000$ incoming evidence items to trigger $\approx 50{,}000{,}000$ pairwise evaluations and $800\text{ MB}$ matrix allocation.
- **Verification:**
  - Enforce candidate pair budget $B = 5{,}000$ (`INV-PROJ-15`).
  - Unresolved pairs default safely to $R^+ = 1.0$.
  - Evaluation executes in $\le 5\text{ ms}$, with resident memory strictly $\le 1.5\text{ MB}$.

### 5.4 Adversarial Provenance Stripping Defense (ATK-08-07)
- **Injection:** Attacker strips `causal_parent_ids` and sensor metadata to masquerade as an independent source.
- **Verification:**
  - `Algorithm P3-MISS` intercepts missing fields and forces `UNKNOWN` ($I_0$), setting $R^+_{ij} = 1.0$.
  - Conservative support $N_{\text{eff}}^{\text{low}}$ remains clamped to $1.0$, denying containment authority escalation (`INV-PROJ-07`).

---

## 6. Batch 5: Sensitivity Analysis & Parameter Declaration (`ENG-08-B05`)

### 6.1 Parametric Sweeps
A dedicated sweep runner evaluates the sensitivity of $N_{\text{eff}}^{\text{info}}$, $N_{\text{div}}^{\text{fail}}$, and $P(H)$ across:
- Clustering threshold $\tau \in [0.10, 0.90]$ in steps of $0.05$.
- Lineage coupling weight $w_{\text{lineage}} \in [0.50, 1.00]$.
- Sensor coupling weight $w_{\text{sensor}} \in [0.30, 0.90]$.
- Upstream input coupling weight $w_{\text{input}} \in [0.50, 1.00]$.
- Host coupling weight $w_{\text{host}} \in [0.20, 0.80]$.
- Domain coupling weight $w_{\text{domain}} \in [0.10, 0.50]$.
- Trust coupling weight $w_{\text{trust}} \in [0.50, 1.00]$.

### 6.2 Scientific Integrity Declaration
All parameters are recorded in a versioned, declarative configuration struct with the field:
```cpp
bool is_calibrated = false; // UNCALIBRATED
```
Conforming strictly to Invariant `INV-IND-11`, no weight is claimed to be empirically calibrated until Phase `ENG-15` (Problem 13) runs against physical testbed ground truth.

---

## 7. Performance Budget & Resource Allocation

| Metric | Budget Ceiling | Target in Phase `ENG-08` | Architectural Mechanism |
|---|---|---|---|
| **Pairwise Tripartite Computation** | $\le 1\ \mu\text{s}$ per pair | $\approx 25\text{ ns}$ | Bitwise factor comparison + dual Noisy-OR product |
| **Matrix Construction ($N=100$)** | $\le 200\ \mu\text{s}$ | $\approx 45\ \mu\text{s}$ | Flat contiguous `std::vector<double>` cache locality |
| **Continuous $N_{\text{eff}}$ Sum** | $\le 50\ \mu\text{s}$ | $\approx 10\ \mu\text{s}$ | Single triangular loop with vectorization |
| **Theorem 3 Sparse Accumulation** | $\le 100\ \mu\text{s}$ | $\approx 15\ \mu\text{s}$ | Exact closed-form $O(\|\mathcal{K}\|)$ accumulator |
| **Two-Level Fusion (ABF $\to$ CBF)** | $\le 100\ \mu\text{s}$ | $\approx 25\ \mu\text{s}$ | Closed-form Dirichlet multi-source arithmetic + dogmatic guards |
| **Total Assessment Overhead** | $\le 5\text{ ms}$ ($5{,}000\ \mu\text{s}$) | $\le 150\ \mu\text{s}$ | **30x faster than budget** |
| **Memory Resident Footprint (RSS)** | $\le 32\text{ MB}$ | $\le 1.5\text{ MB}$ | Zero dynamic heap allocation in inner loops |

