#include "kargus/assess/baselines.hpp"

namespace kargus::assess {

// ============================================================================
// Baseline B0: Local-Only Heuristic
// ============================================================================

BaselineB0Evaluator::BaselineB0Evaluator(std::string local_node_id)
    : local_node_id_(std::move(local_node_id)) {}

EvaluationResult BaselineB0Evaluator::evaluate(
    const IncrementalEvidenceGraph& graph,
    const std::string& target_entity,
    const std::string& claim_hypothesis) {
    const auto start = std::chrono::steady_clock::now();

    EvaluationResult res;
    res.baseline_id = id();

    double pos = 0.0;
    double neg = 0.0;

    const size_t total_slots = graph.total_node_count();
    for (uint32_t i = 0; i < total_slots; ++i) {
        for (uint32_t g = 1; g <= 10; ++g) {
            const auto* slot = graph.get_node(NodeHandle{i, g});
            if (!slot || slot->is_tombstone) continue;

            // Target matching: matches claim_type or claim_value or message_id
            if (slot->claim_type != target_entity &&
                slot->claim_value != target_entity &&
                slot->message_id != target_entity) {
                continue;
            }

            // B0 heuristic: only consider local node evidence
            if (slot->issuer_node_id != local_node_id_) {
                continue;
            }

            res.evidence_considered++;
            if (slot->claim_value == claim_hypothesis) {
                pos += slot->confidence;
            } else {
                neg += slot->confidence;
            }
            break;
        }
    }

    res.score = safe_score(pos, pos + neg);
    res.conflict_mass = compute_conflict_mass(pos, neg);
    res.decision = (res.evidence_considered > 0 && res.score >= 0.5) ? "ADMIT" : "REJECT";
    res.justification = "B0 local-only evaluation (blind to peer network)";

    const auto end = std::chrono::steady_clock::now();
    res.evaluation_duration_ns = static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::nanoseconds>(end - start).count());

    return res;
}

// ============================================================================
// Baseline B1: Centralized Authority Control
// ============================================================================

BaselineB1Evaluator::BaselineB1Evaluator(std::string central_authority_id)
    : central_authority_id_(std::move(central_authority_id)) {}

EvaluationResult BaselineB1Evaluator::evaluate(
    const IncrementalEvidenceGraph& graph,
    const std::string& target_entity,
    const std::string& claim_hypothesis) {
    const auto start = std::chrono::steady_clock::now();

    EvaluationResult res;
    res.baseline_id = id();

    double max_pos_conf = 0.0;
    double max_neg_conf = 0.0;

    const size_t total_slots = graph.total_node_count();
    for (uint32_t i = 0; i < total_slots; ++i) {
        for (uint32_t g = 1; g <= 10; ++g) {
            const auto* slot = graph.get_node(NodeHandle{i, g});
            if (!slot || slot->is_tombstone) continue;

            if (slot->claim_type != target_entity &&
                slot->claim_value != target_entity &&
                slot->message_id != target_entity) {
                continue;
            }

            // B1 authority: only consider centralized root
            if (slot->issuer_node_id != central_authority_id_) {
                continue;
            }

            res.evidence_considered++;
            if (slot->claim_value == claim_hypothesis) {
                max_pos_conf = std::max(max_pos_conf, slot->confidence);
            } else {
                max_neg_conf = std::max(max_neg_conf, slot->confidence);
            }
            break;
        }
    }

    res.score = (res.evidence_considered > 0) ? max_pos_conf : 0.0;
    res.conflict_mass = 0.0; // Centralized authoritative point-claim (DOC-05 §13)
    res.decision = (res.evidence_considered > 0 && max_pos_conf >= 0.70 && max_pos_conf > max_neg_conf)
                       ? "ADMIT"
                       : "REJECT";
    res.justification = (res.evidence_considered > 0)
                            ? "B1 centralized authority signature matched"
                            : "B1 zero authoritative root evidence found";

    const auto end = std::chrono::steady_clock::now();
    res.evaluation_duration_ns = static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::nanoseconds>(end - start).count());

    return res;
}

// ============================================================================
// Baseline B2: Classical Quorum / Majority Voting
// ============================================================================

EvaluationResult BaselineB2Evaluator::evaluate(
    const IncrementalEvidenceGraph& graph,
    const std::string& target_entity,
    const std::string& claim_hypothesis) {
    const auto start = std::chrono::steady_clock::now();

    EvaluationResult res;
    res.baseline_id = id();

    double pos_count = 0.0;
    double neg_count = 0.0;

    const size_t total_slots = graph.total_node_count();
    for (uint32_t i = 0; i < total_slots; ++i) {
        for (uint32_t g = 1; g <= 10; ++g) {
            const auto* slot = graph.get_node(NodeHandle{i, g});
            if (!slot || slot->is_tombstone) continue;

            if (slot->claim_type != target_entity &&
                slot->claim_value != target_entity &&
                slot->message_id != target_entity) {
                continue;
            }

            res.evidence_considered++;
            if (slot->claim_value == claim_hypothesis) {
                pos_count += 1.0;
            } else {
                neg_count += 1.0;
            }
            break;
        }
    }

    const double n = pos_count + neg_count;
    res.score = safe_score(pos_count, n);
    res.conflict_mass = compute_conflict_mass(pos_count, neg_count);
    // B2 naively admits if majority >= 2/3 (ignoring conflict mass m_c, ADR-0021)
    res.decision = (n > 0.0 && res.score >= (2.0 / 3.0)) ? "ADMIT" : "REJECT";
    res.justification = "B2 classical majority quorum vote (tau=1.0, Neff=N)";

    const auto end = std::chrono::steady_clock::now();
    res.evaluation_duration_ns = static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::nanoseconds>(end - start).count());

    return res;
}

// ============================================================================
// Baseline B3: Trust-Weighted Quorum
// ============================================================================

BaselineB3Evaluator::BaselineB3Evaluator(std::unordered_map<std::string, double> peer_trust_ratings)
    : peer_trust_ratings_(std::move(peer_trust_ratings)) {}

void BaselineB3Evaluator::set_peer_trust(const std::string& peer_id, double trust_rating) {
    peer_trust_ratings_[peer_id] = std::clamp(trust_rating, 0.0, 1.0);
}

EvaluationResult BaselineB3Evaluator::evaluate(
    const IncrementalEvidenceGraph& graph,
    const std::string& target_entity,
    const std::string& claim_hypothesis) {
    const auto start = std::chrono::steady_clock::now();

    EvaluationResult res;
    res.baseline_id = id();

    double pos_weight = 0.0;
    double neg_weight = 0.0;

    const size_t total_slots = graph.total_node_count();
    for (uint32_t i = 0; i < total_slots; ++i) {
        for (uint32_t g = 1; g <= 10; ++g) {
            const auto* slot = graph.get_node(NodeHandle{i, g});
            if (!slot || slot->is_tombstone) continue;

            if (slot->claim_type != target_entity &&
                slot->claim_value != target_entity &&
                slot->message_id != target_entity) {
                continue;
            }

            res.evidence_considered++;
            double trust = 1.0;
            auto it = peer_trust_ratings_.find(slot->issuer_node_id);
            if (it != peer_trust_ratings_.end()) {
                trust = it->second;
            }

            const double weight = trust * slot->confidence;
            if (slot->claim_value == claim_hypothesis) {
                pos_weight += weight;
            } else {
                neg_weight += weight;
            }
            break;
        }
    }

    const double total_weight = pos_weight + neg_weight;
    res.score = safe_score(pos_weight, total_weight);
    res.conflict_mass = compute_conflict_mass(pos_weight, neg_weight);
    res.decision = (total_weight > 1e-9 && res.score >= 0.60) ? "ADMIT" : "REJECT";
    res.justification = "B3 trust-weighted aggregation without structural clustering";

    const auto end = std::chrono::steady_clock::now();
    res.evaluation_duration_ns = static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::nanoseconds>(end - start).count());

    return res;
}

// ============================================================================
// MultiBaselineRunner
// ============================================================================

MultiBaselineRunner::MultiBaselineRunner() {
    register_evaluator(std::make_unique<BaselineB0Evaluator>());
    register_evaluator(std::make_unique<BaselineB1Evaluator>());
    register_evaluator(std::make_unique<BaselineB2Evaluator>());
    register_evaluator(std::make_unique<BaselineB3Evaluator>());
}

void MultiBaselineRunner::register_evaluator(std::unique_ptr<IBaselineEvaluator> evaluator) {
    evaluators_.push_back(std::move(evaluator));
}

std::vector<EvaluationResult> MultiBaselineRunner::run_all(
    const IncrementalEvidenceGraph& graph,
    const std::string& target_entity,
    const std::string& claim_hypothesis) const {
    std::vector<EvaluationResult> results;
    results.reserve(evaluators_.size());

    for (const auto& eval : evaluators_) {
        results.push_back(eval->evaluate(graph, target_entity, claim_hypothesis));
    }

    return results;
}

} // namespace kargus::assess
