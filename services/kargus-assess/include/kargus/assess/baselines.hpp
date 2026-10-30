#pragma once

#include "kargus/assess/evidence_graph.hpp"
#include "kargus/assess/independence.hpp"
#include <cstdint>
#include <string>
#include <vector>
#include <unordered_map>
#include <memory>
#include <algorithm>
#include <chrono>
#include <cmath>

namespace kargus::assess {

/// Mathematical Helpers for Division-by-Zero and Conflict Mass Bounds
inline double safe_score(double numerator, double denominator) noexcept {
    if (std::isnan(numerator) || std::isnan(denominator) ||
        !std::isfinite(numerator) || !std::isfinite(denominator) ||
        denominator <= 1e-9) return 0.0;
    return numerator / denominator;
}

inline double compute_conflict_mass(double pos_weight, double neg_weight) noexcept {
    if (std::isnan(pos_weight) || std::isnan(neg_weight) ||
        !std::isfinite(pos_weight) || !std::isfinite(neg_weight) ||
        pos_weight <= 0.0 || neg_weight <= 0.0) return 0.0;
    const double total = pos_weight + neg_weight;
    if (total <= 1e-9) return 0.0;
    return std::clamp((2.0 * std::min(pos_weight, neg_weight)) / total, 0.0, 1.0);
}

/// Structured Output for Baseline Evaluation (DOC-05 §13, Problem P12)
struct EvaluationResult {
    std::string baseline_id; // "B0", "B1", "B2", "B3"
    std::string decision;    // "ADMIT", "REJECT", "HOLD"
    double score{0.0};
    double conflict_mass{0.0};
    size_t evidence_considered{0};
    uint64_t evaluation_duration_ns{0};
    std::string justification;
};

/// Abstract Evaluator Interface conforming to P6.8-08 & DOC-05 §13
class IBaselineEvaluator {
public:
    virtual ~IBaselineEvaluator() = default;
    [[nodiscard]] virtual std::string id() const = 0;
    [[nodiscard]] virtual EvaluationResult evaluate(
        const IncrementalEvidenceGraph& graph,
        const std::string& target_entity,
        const std::string& claim_hypothesis) = 0;
};

/// Baseline B0: Local-Only Heuristic (Completely blind to peer observations)
class BaselineB0GraphEvaluator : public IBaselineEvaluator {
public:
    explicit BaselineB0GraphEvaluator(std::string local_node_id = "local-node");
    [[nodiscard]] std::string id() const override { return "B0"; }
    [[nodiscard]] EvaluationResult evaluate(
        const IncrementalEvidenceGraph& graph,
        const std::string& target_entity,
        const std::string& claim_hypothesis) override;

private:
    std::string local_node_id_;
};

/// Baseline B1: Centralized Authority Control (Single root issuer)
class BaselineB1Evaluator : public IBaselineEvaluator {
public:
    explicit BaselineB1Evaluator(std::string central_authority_id = "CentralAuthorityRoot");
    [[nodiscard]] std::string id() const override { return "B1"; }
    [[nodiscard]] EvaluationResult evaluate(
        const IncrementalEvidenceGraph& graph,
        const std::string& target_entity,
        const std::string& claim_hypothesis) override;

private:
    std::string central_authority_id_;
};

/// Baseline B2: Classical Quorum / Majority Voting ("Voting on Truth", tau = 1, Neff = N)
class BaselineB2Evaluator : public IBaselineEvaluator {
public:
    BaselineB2Evaluator() = default;
    [[nodiscard]] std::string id() const override { return "B2"; }
    [[nodiscard]] EvaluationResult evaluate(
        const IncrementalEvidenceGraph& graph,
        const std::string& target_entity,
        const std::string& claim_hypothesis) override;
};

/// Baseline B3: Trust-Weighted Quorum (Weighted by peer trust ratings)
class BaselineB3Evaluator : public IBaselineEvaluator {
public:
    BaselineB3Evaluator() = default;
    explicit BaselineB3Evaluator(std::unordered_map<std::string, double> peer_trust_ratings);

    void set_peer_trust(const std::string& peer_id, double trust_rating);
    [[nodiscard]] std::string id() const override { return "B3"; }
    [[nodiscard]] EvaluationResult evaluate(
        const IncrementalEvidenceGraph& graph,
        const std::string& target_entity,
        const std::string& claim_hypothesis) override;

private:
    std::unordered_map<std::string, double> peer_trust_ratings_;
};

/// Candidate Independence Model T1 (Tripartite projection, conservative support, failure diversity & paraconsistent fusion)
class BaselineT1Evaluator : public IBaselineEvaluator {
public:
    explicit BaselineT1Evaluator(CouplingWeights weights = CouplingWeights{});
    [[nodiscard]] std::string id() const override { return "T1"; }
    [[nodiscard]] EvaluationResult evaluate(
        const IncrementalEvidenceGraph& graph,
        const std::string& target_entity,
        const std::string& claim_hypothesis) override;

    [[nodiscard]] const CandidateIndependenceModel& model() const noexcept { return model_; }
    CandidateIndependenceModel& model() noexcept { return model_; }

private:
    CandidateIndependenceModel model_;
};

/// Multi-Baseline Comparative Runner
class MultiBaselineRunner {
public:
    MultiBaselineRunner();
    void register_evaluator(std::unique_ptr<IBaselineEvaluator> evaluator);
    [[nodiscard]] std::vector<EvaluationResult> run_all(
        const IncrementalEvidenceGraph& graph,
        const std::string& target_entity,
        const std::string& claim_hypothesis) const;

    /// Factory that returns a MultiBaselineRunner with B0, B1, B2, B3 AND T1 registered
    [[nodiscard]] static MultiBaselineRunner with_t1(CouplingWeights weights = CouplingWeights{});

private:
    std::vector<std::unique_ptr<IBaselineEvaluator>> evaluators_;
};

} // namespace kargus::assess
