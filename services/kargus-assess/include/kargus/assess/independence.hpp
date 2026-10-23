#pragma once

#include <cstdint>
#include <string>
#include <vector>
#include <cmath>
#include <algorithm>
#include <optional>
#include <iostream>
#include <limits>

namespace kargus::assess {

// Forward declaration of Day 7 EvidenceNodeSlot and IncrementalEvidenceGraph
struct EvidenceNodeSlot;
class IncrementalEvidenceGraph;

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
    double temporal{1.0};        ///< Temporal isolation within correlation epoch

    [[nodiscard]] bool is_structurally_unlinked() const noexcept {
        return lineage >= 0.99 && measurement_path >= 0.99 &&
               upstream_input >= 0.99 && failure_domain >= 0.99 &&
               trust_domain >= 0.99 && statistical >= 0.99 &&
               temporal >= 0.99;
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
    double min_support_low{1.50};        ///< Minimum conservative lower-bound support N_eff^low (EV-F03)
    double min_failure_diversity{1.20};  ///< Minimum failure-domain diversity gate N_div^fail (EV-F02, EV-F05)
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

    /// Bridge factory: extracts an EvidenceItemView from a Day 7 EvidenceNodeSlot.
    /// If graph is provided, resolves multi-hop causal root via Forward-Star incoming edges.
    [[nodiscard]] static EvidenceItemView from_graph_node(
        const EvidenceNodeSlot& slot,
        const std::string& target_id = "",
        const IncrementalEvidenceGraph* graph = nullptr);

    [[nodiscard]] static EvidenceItemView from_graph_node(
        const EvidenceNodeSlot& slot,
        const IncrementalEvidenceGraph* graph,
        const std::string& target_id = "") {
        return from_graph_node(slot, target_id, graph);
    }
};

/// Cryptographic support certificate binding evaluated evidence to an exact hypothesis and window
struct SupportCertificate {
    std::string certificate_id;                  ///< Unique certificate UUID / ID
    std::string target_entity_id;                ///< Scoped workload/cgroup ID (enforces INV-IND-05 & INV-IND-11)
    std::string hypothesis;                      ///< e.g. "MALICIOUS", "BENIGN", "SUSPICIOUS"
    uint64_t window_start_ns{0};
    uint64_t window_end_ns{0};
    std::vector<std::string> evidence_ids;       ///< Exact admitted evidence IDs
    std::string analytical_model_version{"T1-v2.1.0"}; ///< Analytical model version
    double n_eff_info{0.0};                      ///< Continuous support N_eff^info
    double n_eff_low{0.0};                       ///< Conservative lower bound support N_eff^low
    double n_div_fail{0.0};                      ///< Failure-domain diversity N_div^fail
    double conflict_mass{0.0};                   ///< Conflict mass m_c in [0, 1]
    SubjectiveOpinion fused_opinion;             ///< Result of two-level fusion (ABF -> CBF)
    std::string verdict;                         ///< ADMIT, REJECT, or CONTESTED
    std::string canonical_digest;                ///< Canonical BLAKE3 hex digest

    [[nodiscard]] std::string compute_digest() const;
    [[nodiscard]] bool authorizes_target(const std::string& target, const std::string& required_hypothesis) const noexcept {
        return verdict == "ADMIT" && target_entity_id == target && hypothesis == required_hypothesis && conflict_mass < 0.50;
    }
};

/// Result of evaluating Candidate Independence Model T1 over an evidence set
struct IndependenceEvaluationResult {
    size_t raw_evidence_count{0};
    std::string target_entity_id;                ///< Validated target entity scope
    bool scope_violation{false};                 ///< True if evidence spans mismatched target scopes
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
    SupportCertificate certificate;              ///< Tamper-evident cryptographic support certificate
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

    /// Projects tripartite tuple <R_info, C_fail, U_ij> for a pair of evidence items
    [[nodiscard]] TripartiteProjection project_tripartite(
        const EvidenceItemView& a,
        const EvidenceItemView& b,
        uint64_t temporal_window_ns = 5'000'000'000ULL) const noexcept;

    /// Computes pairwise informational redundancy R_ij in [0, 1] using Noisy-OR coupling
    [[nodiscard]] double compute_pairwise_redundancy(
        const EvidenceItemView& a,
        const EvidenceItemView& b,
        uint64_t temporal_window_ns = 5'000'000'000ULL) const noexcept;

    /// Computes pairwise common failure coupling C_fail_ij in [0, 1] using failure feature set
    [[nodiscard]] double compute_pairwise_failure_coupling(
        const EvidenceItemView& a,
        const EvidenceItemView& b) const noexcept;

    /// Constructs the full N x N Bounded Redundancy Matrices R_info and C_fail
    void compute_redundancy_matrices(
        const std::vector<EvidenceItemView>& evidence_set,
        std::vector<double>& out_r_info,
        std::vector<double>& out_c_fail,
        uint64_t temporal_window_ns = 5'000'000'000ULL) const;

    /// Calculates Continuous Effective Support N_eff = (a^T 1)^2 / (a^T R a)
    /// Guarantees: 1.0 <= N_eff <= N without requiring PSD (Theorem 1, ADR-0018).
    /// If total weight S <= 1e-9, safely returns 0.0.
    [[nodiscard]] double compute_continuous_n_eff(
        const std::vector<EvidenceItemView>& evidence_set,
        const std::vector<double>& matrix) const noexcept;

    /// Direct weight vector overload of Continuous Effective Support N_eff
    [[nodiscard]] double compute_continuous_n_eff(
        const std::vector<double>& weights,
        const std::vector<double>& matrix) const noexcept;

    /// Theorem 3 Exact Closed-Form Sparse Accumulator (INV-PROJ-15)
    /// N_eff^low = S^2 / (S^2 - 2 * sum_{(i,j) in K} a_i * a_j * (1 - R^+_{ij}))
    /// Unresolved pairs beyond budget B default safely to R^+ = 1.0 in O(1).
    [[nodiscard]] double compute_sparse_n_eff_low(
        const std::vector<EvidenceItemView>& evidence_set,
        size_t pair_budget = 5000,
        uint64_t temporal_window_ns = 5'000'000'000ULL) const noexcept;

    /// Direct weight vector overload of Theorem 3 Sparse Accumulator
    [[nodiscard]] double compute_sparse_n_eff_low(
        const std::vector<double>& weights,
        const std::vector<std::pair<std::pair<size_t, size_t>, double>>& evaluated_r_high,
        size_t pair_budget = 5000) const noexcept;

    /// Performs single-linkage agglomerative clustering using threshold tau
    [[nodiscard]] std::vector<std::vector<size_t>> cluster_evidence(
        size_t n,
        const std::vector<double>& r_matrix,
        double tau) const;

    /// Maps evidence item confidence to subjective logic opinion with Dirichlet prior W
    [[nodiscard]] SubjectiveOpinion to_opinion(
        const EvidenceItemView& item,
        double dirichlet_prior_w = 2.0) const noexcept;

    /// Averaging Belief Fusion (ABF) for dependent opinions within a cluster
    [[nodiscard]] SubjectiveOpinion fuse_abf(
        const std::vector<SubjectiveOpinion>& opinions,
        double dirichlet_prior_w = 2.0) const noexcept;

    /// Cumulative Belief Fusion (CBF) across independent cluster opinions
    /// Implements Dogmatic Consensus Singularity Guard (kappa <= 1e-9).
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
