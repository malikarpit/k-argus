// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
// Copyright (c) 2026 Arpit. All rights reserved.

#include "kargus/assess/crdt.hpp"

namespace kargus::assess {

bool DottedVersionVector::contains(const CausalDot& dot) const noexcept {
    auto it = vector_clock_.find(dot.replica_id);
    if (it != vector_clock_.end() && dot.sequence <= it->second) {
        return true;
    }
    return detached_dots_.find(dot) != detached_dots_.end();
}

void DottedVersionVector::add_dot(const CausalDot& dot) {
    if (dot.sequence == 0) return;

    auto it = vector_clock_.find(dot.replica_id);
    uint64_t current_seq = (it != vector_clock_.end()) ? it->second : 0;

    if (dot.sequence == current_seq + 1) {
        vector_clock_[dot.replica_id] = dot.sequence;
        // Absorb any contiguous detached dots
        while (true) {
            CausalDot next_dot{dot.replica_id, vector_clock_[dot.replica_id] + 1};
            auto d_it = detached_dots_.find(next_dot);
            if (d_it != detached_dots_.end()) {
                vector_clock_[dot.replica_id] = next_dot.sequence;
                detached_dots_.erase(d_it);
            } else {
                break;
            }
        }
    } else if (dot.sequence > current_seq + 1) {
        detached_dots_.insert(dot);
    }
}

DottedVersionVector DottedVersionVector::union_with(const DottedVersionVector& other) const {
    DottedVersionVector result;

    // Merge contiguous vector clocks taking component-wise maximum
    for (const auto& [rep, seq] : vector_clock_) {
        result.vector_clock_[rep] = seq;
    }
    for (const auto& [rep, seq] : other.vector_clock_) {
        result.vector_clock_[rep] = std::max(result.vector_clock_[rep], seq);
    }

    // Merge detached dots that are not dominated by the merged vector clock
    for (const auto& dot : detached_dots_) {
        if (!result.contains(dot)) {
            result.detached_dots_.insert(dot);
        }
    }
    for (const auto& dot : other.detached_dots_) {
        if (!result.contains(dot)) {
            result.detached_dots_.insert(dot);
        }
    }

    return result;
}

void EpistemicMultiValueRegister::update(
    const std::string& target,
    const std::string& assertion,
    double confidence,
    uint64_t timestamp_ns,
    const std::string& replica_id,
    uint64_t sequence) {

    CausalDot dot{replica_id, sequence};
    causal_context_.add_dot(dot);

    StateClaim new_claim{target, assertion, confidence, timestamp_ns, dot};

    // Filter out prior claims causally dominated by this replica's update
    std::vector<StateClaim> retained;
    for (const auto& c : siblings_) {
        if (c.dot.replica_id == replica_id && c.dot.sequence < sequence) {
            continue; // Dominated by new update from same replica
        }
        retained.push_back(c);
    }
    retained.push_back(std::move(new_claim));
    siblings_ = std::move(retained);

    recompute_conflict_mass();
}

EpistemicMultiValueRegister EpistemicMultiValueRegister::join(
    const EpistemicMultiValueRegister& other) const {

    EpistemicMultiValueRegister result;
    // 1. Union causal contexts
    result.causal_context_ = causal_context_.union_with(other.causal_context_);

    // 2. Filter causally dominated claims (Problem 6 §7.4.4)
    // S_1 claims survive if dot not in D_2 or present in S_2
    for (const auto& c : siblings_) {
        bool in_other_siblings = false;
        for (const auto& oc : other.siblings_) {
            if (c == oc) {
                in_other_siblings = true;
                break;
            }
        }
        if (!other.causal_context_.contains(c.dot) || in_other_siblings) {
            result.siblings_.push_back(c);
        }
    }

    // S_2 claims survive if dot not in D_1 and not already added
    for (const auto& oc : other.siblings_) {
        bool already_added = false;
        for (const auto& rc : result.siblings_) {
            if (oc == rc) {
                already_added = true;
                break;
            }
        }
        if (!already_added && !causal_context_.contains(oc.dot)) {
            result.siblings_.push_back(oc);
        }
    }

    result.recompute_conflict_mass();
    return result;
}

void EpistemicMultiValueRegister::recompute_conflict_mass() {
    if (siblings_.empty()) {
        conflict_mass_ = 0.0;
        status_ = EpistemicStatus::RESOLVED;
        return;
    }

    // Sibling explosion defense (ADR-0019, Problem 6 §7.4.4 Case C)
    if (siblings_.size() > K_MAX_SIBLINGS) {
        siblings_.resize(K_MAX_SIBLINGS);
        conflict_mass_ = 1.0;
        status_ = EpistemicStatus::DEGRADED_UNRESOLVED;
        return;
    }

    if (siblings_.size() == 1) {
        conflict_mass_ = 0.0;
        status_ = EpistemicStatus::RESOLVED;
        return;
    }

    // Check for semantic consensus vs semantic contradiction
    std::unordered_set<std::string> distinct_assertions;
    for (const auto& c : siblings_) {
        distinct_assertions.insert(c.assertion);
    }

    if (distinct_assertions.size() == 1) {
        // Multi-witness unanimous agreement across independent peers
        conflict_mass_ = 0.0;
        status_ = EpistemicStatus::RESOLVED;
    } else {
        // Genuine epistemic contradiction (e.g. MALICIOUS vs BENIGN)
        // Conflict mass scales with distinct disagreement
        const double base_conflict = 0.50; // Minimum conflict on contradiction
        const double sibling_factor = static_cast<double>(siblings_.size() - 1) / static_cast<double>(K_MAX_SIBLINGS - 1);
        conflict_mass_ = std::min(1.0, base_conflict + 0.50 * sibling_factor);
        status_ = EpistemicStatus::CONTESTED;
    }
}

} // namespace kargus::assess
