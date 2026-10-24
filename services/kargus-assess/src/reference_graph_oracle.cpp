// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
// Copyright (c) 2026 Arpit. All rights reserved.

#include "kargus/assess/reference_graph_oracle.hpp"
#include <algorithm>
#include <cassert>
#include <iostream>

namespace kargus::assess {

OracleExpectedOutcome ReferenceGraphOracle::compute_expected(
    const std::vector<AdmissibleEvidenceRecord>& records,
    const std::string& target_entity_id,
    const std::string& hypothesis_claim,
    uint64_t current_time_ns) {
    OracleExpectedOutcome outcome;
    std::unordered_set<std::string> seen_message_ids;
    std::unordered_set<std::string> seen_sources;
    std::unordered_set<std::string> seen_conflicts;

    // Filter unexpired, non-duplicate records targeting target_entity_id
    std::vector<AdmissibleEvidenceRecord> valid_records;
    for (const auto& rec : records) {
        if (rec.temporal.t_v > 0 && current_time_ns > rec.temporal.t_v) {
            continue; // Expired
        }
        if (!seen_message_ids.insert(rec.message_id).second) {
            continue; // Duplicate message delivery
        }
        valid_records.push_back(rec);
    }

    // 1. Compute valid support set for hypothesis_claim
    for (const auto& rec : valid_records) {
        if (rec.target_entity_id == target_entity_id && rec.claim_value == hypothesis_claim) {
            const std::string& origin = !rec.source_origin_id.empty() ? rec.source_origin_id : rec.issuer_node_id;
            // Multiple copies/forwarded frames from the same origin only count once
            if (seen_sources.insert(origin).second) {
                outcome.valid_supporting_message_ids.push_back(rec.message_id);
                outcome.unique_independent_sources++;
            }
        }
    }
    std::sort(outcome.valid_supporting_message_ids.begin(), outcome.valid_supporting_message_ids.end());

    // 2. Compute retained conflicts (anti-LWW: contradictions are retained, never overwritten)
    for (size_t i = 0; i < valid_records.size(); ++i) {
        for (size_t j = i + 1; j < valid_records.size(); ++j) {
            const auto& a = valid_records[i];
            const auto& b = valid_records[j];
            if (a.target_entity_id == target_entity_id &&
                b.target_entity_id == target_entity_id &&
                a.claim_value != b.claim_value) {
                std::string first = std::min(a.message_id, b.message_id);
                std::string second = std::max(a.message_id, b.message_id);
                std::string key = first + "->" + second;
                if (seen_conflicts.insert(key).second) {
                    outcome.retained_conflict_pairs.emplace_back(first, second);
                }
            }
        }
    }
    std::sort(outcome.retained_conflict_pairs.begin(), outcome.retained_conflict_pairs.end());
    outcome.has_shield_veto = !outcome.retained_conflict_pairs.empty();

    return outcome;
}

void ReferenceGraphOracle::feed_graph(
    IncrementalEvidenceGraph& graph,
    BoundedQueryWindow& window,
    std::unordered_map<std::string, EpistemicMultiValueRegister>& registers,
    const std::vector<AdmissibleEvidenceRecord>& records) {
    (void)window;

    for (const auto& rec : records) {
        if (graph.lookup_by_message_id(rec.message_id).has_value()) {
            continue; // Already admitted
        }

        // Check for duplicate payload digest
        auto dup_handle = graph.lookup_by_payload_digest(rec.payload_digest);

        // Add node
        auto h_opt = graph.add_node(
            rec.message_id,
            rec.process_anchor,
            rec.temporal,
            rec.issuer_node_id,
            rec.claim_type,
            rec.claim_value,
            rec.confidence,
            rec.target_entity_id,
            rec.causal_root_id,
            rec.source_origin_id,
            rec.forwarded_by_node_id,
            rec.payload_digest,
            rec.is_peer);

        if (!h_opt.has_value()) {
            continue;
        }
        NodeHandle h = *h_opt;

        // If duplicate payload exists, link with DUPLICATES edge
        if (dup_handle.has_value() && *dup_handle != h) {
            graph.add_edge(*dup_handle, h, EdgeRelation::DUPLICATES, 1.0);
        }

        // Link derivation root if known
        if (!rec.causal_root_id.empty() && rec.causal_root_id != rec.message_id) {
            auto parent_h = graph.lookup_by_message_id(rec.causal_root_id);
            if (parent_h.has_value() && *parent_h != h) {
                graph.add_edge(*parent_h, h, EdgeRelation::DERIVES_FROM, 1.0);
                graph.add_edge(*parent_h, h, EdgeRelation::CAUSAL_TEMPORAL, 1.0);
            }
        }

        // Contradiction detection: connect opposing claims on same target entity (anti-LWW)
        graph.for_each_active_node([&](const EvidenceNodeSlot& slot) {
            if (slot.handle != h &&
                slot.target_entity_id == rec.target_entity_id &&
                slot.claim_value != rec.claim_value) {
                graph.add_edge(slot.handle, h, EdgeRelation::CONTRADICTS, 1.0);
                graph.add_edge(h, slot.handle, EdgeRelation::CONTRADICTS, 1.0);
            }
        });

        // Maintain state registers without Last-Write-Wins (ADR-0019 paraconsistent join ⊔)
        auto& reg = registers[rec.target_entity_id];
        uint64_t seq = rec.process_anchor.pidfd_birth_nsec + rec.temporal.t_e;
        if (seq == 0) seq = 1;
        const std::string& origin = !rec.source_origin_id.empty() ? rec.source_origin_id : rec.issuer_node_id;
        reg.update(rec.target_entity_id, rec.claim_value, rec.confidence, rec.temporal.t_o, origin, seq);
    }
}

bool ReferenceGraphOracle::verify_permutation_invariance(
    const std::vector<AdmissibleEvidenceRecord>& records,
    const std::string& target_entity_id,
    const std::string& hypothesis_claim,
    uint64_t current_time_ns) {
    auto expected = compute_expected(records, target_entity_id, hypothesis_claim, current_time_ns);

    // Generate 6 distinct permutations of records
    std::vector<std::vector<AdmissibleEvidenceRecord>> permutations;
    // P0: identity
    permutations.push_back(records);

    // P1: reversed
    auto p1 = records;
    std::reverse(p1.begin(), p1.end());
    permutations.push_back(p1);

    // P2: odd-even interleave
    std::vector<AdmissibleEvidenceRecord> p2;
    for (size_t i = 1; i < records.size(); i += 2) p2.push_back(records[i]);
    for (size_t i = 0; i < records.size(); i += 2) p2.push_back(records[i]);
    permutations.push_back(p2);

    // P3: even-odd interleave
    std::vector<AdmissibleEvidenceRecord> p3;
    for (size_t i = 0; i < records.size(); i += 2) p3.push_back(records[i]);
    for (size_t i = 1; i < records.size(); i += 2) p3.push_back(records[i]);
    permutations.push_back(p3);

    // P4: rotated by 1
    if (records.size() > 1) {
        auto p4 = records;
        std::rotate(p4.begin(), p4.begin() + 1, p4.end());
        permutations.push_back(p4);
    }

    // P5: rotated by 3
    if (records.size() > 3) {
        auto p5 = records;
        std::rotate(p5.begin(), p5.begin() + 3, p5.end());
        permutations.push_back(p5);
    }

    // Verify all permutations produce identical support sets and retained conflicts
    for (size_t idx = 0; idx < permutations.size(); ++idx) {
        const auto& perm = permutations[idx];
        IncrementalEvidenceGraph g(1000, 5000);
        BoundedQueryWindow w(g, 1000, 60'000'000'000ULL);
        std::unordered_map<std::string, EpistemicMultiValueRegister> regs;

        feed_graph(g, w, regs, perm);

        auto supp_handles = g.get_valid_support_set(target_entity_id, hypothesis_claim, current_time_ns);
        if (supp_handles.size() != expected.unique_independent_sources) {
            std::cerr << "[ORACLE_FAIL] Permutation " << idx
                      << " support count mismatch: got " << supp_handles.size()
                      << " expected " << expected.unique_independent_sources << "\n";
            return false;
        }

        auto conf_pairs = g.get_retained_conflicts(target_entity_id);
        std::vector<std::pair<std::string, std::string>> actual_conflicts;
        for (const auto& cp : conf_pairs) {
            const auto* a = g.get_node(cp.first);
            const auto* b = g.get_node(cp.second);
            if (a && b) {
                std::string first = std::min(a->message_id, b->message_id);
                std::string second = std::max(a->message_id, b->message_id);
                actual_conflicts.emplace_back(first, second);
            }
        }
        std::sort(actual_conflicts.begin(), actual_conflicts.end());

        if (actual_conflicts.size() != expected.retained_conflict_pairs.size()) {
            std::cerr << "[ORACLE_FAIL] Permutation " << idx
                      << " retained conflict count mismatch: got " << actual_conflicts.size()
                      << " expected " << expected.retained_conflict_pairs.size() << "\n";
            return false;
        }

        for (size_t c = 0; c < actual_conflicts.size(); ++c) {
            if (actual_conflicts[c] != expected.retained_conflict_pairs[c]) {
                std::cerr << "[ORACLE_FAIL] Permutation " << idx
                          << " conflict pair mismatch at " << c << "\n";
                return false;
            }
        }

        const auto& reg = regs[target_entity_id];
        if (reg.is_shield_triggered() != expected.has_shield_veto) {
            std::cerr << "[ORACLE_FAIL] Permutation " << idx
                      << " shield veto mismatch: got " << reg.is_shield_triggered()
                      << " expected " << expected.has_shield_veto << "\n";
            return false;
        }
    }

    return true;
}

bool ReferenceGraphOracle::verify_forwarding_deduplication(
    const std::vector<AdmissibleEvidenceRecord>& base_records,
    const std::vector<AdmissibleEvidenceRecord>& forwarded_or_duplicate_records,
    const std::string& target_entity_id,
    const std::string& hypothesis_claim,
    uint64_t current_time_ns) {
    IncrementalEvidenceGraph g(1000, 5000);
    BoundedQueryWindow w(g, 1000, 60'000'000'000ULL);
    std::unordered_map<std::string, EpistemicMultiValueRegister> regs;

    // 1. Feed base records
    feed_graph(g, w, regs, base_records);
    auto base_supp = g.get_valid_support_set(target_entity_id, hypothesis_claim, current_time_ns);
    const size_t base_count = base_supp.size();

    // 2. Feed forwarded copies and duplicate deliveries
    feed_graph(g, w, regs, forwarded_or_duplicate_records);
    auto after_supp = g.get_valid_support_set(target_entity_id, hypothesis_claim, current_time_ns);
    const size_t after_count = after_supp.size();

    // Forwarded copies and duplicate deliveries MUST NOT inflate support!
    if (after_count != base_count) {
        std::cerr << "[ORACLE_FAIL] Forwarded copies inflated support: base=" << base_count
                  << " after=" << after_count << "\n";
        return false;
    }

    // DUPLICATES edges must exist for duplicates with matching digests
    bool found_duplicate_edge = false;
    for (size_t i = 0; i < g.edge_count(); ++i) {
        const auto* e = g.get_edge(static_cast<uint32_t>(i));
        if (e && e->relation == EdgeRelation::DUPLICATES) {
            found_duplicate_edge = true;
            break;
        }
    }
    if (!forwarded_or_duplicate_records.empty() && !found_duplicate_edge) {
        std::cerr << "[ORACLE_FAIL] Missing EdgeRelation::DUPLICATES edge after duplicate ingestion\n";
        return false;
    }

    return true;
}

bool ReferenceGraphOracle::verify_eviction_and_dependency_preservation(
    IncrementalEvidenceGraph& graph,
    BoundedQueryWindow& window,
    uint64_t advance_time_ns,
    const std::string& downstream_message_id,
    const std::string& expected_root_id) {
    // 1. Evict expired nodes
    size_t evicted = window.evict_expired(advance_time_ns);
    if (evicted == 0) {
        std::cerr << "[ORACLE_FAIL] Expected at least 1 eviction\n";
        return false;
    }

    // 2. Downstream node must still exist and preserve its causal_root_id
    auto down_h = graph.lookup_by_message_id(downstream_message_id);
    if (!down_h.has_value()) {
        std::cerr << "[ORACLE_FAIL] Downstream node was erroneously evicted!\n";
        return false;
    }

    const auto* down_slot = graph.get_node(*down_h);
    if (!down_slot || down_slot->is_tombstone) {
        std::cerr << "[ORACLE_FAIL] Downstream node slot is tombstoned!\n";
        return false;
    }

    if (down_slot->causal_root_id != expected_root_id) {
        std::cerr << "[ORACLE_FAIL] Eviction corrupted causal_root_id: got "
                  << down_slot->causal_root_id << " expected " << expected_root_id << "\n";
        return false;
    }

    // 3. Root node should be tombstoned in the window audit log
    auto tombstone_opt = window.lookup_tombstone(expected_root_id);
    if (!tombstone_opt.has_value()) {
        std::cerr << "[ORACLE_FAIL] Evicted root node missing from tombstone audit log!\n";
        return false;
    }
    if (tombstone_opt->payload_digest.empty()) {
        std::cerr << "[ORACLE_FAIL] Tombstone missing BLAKE3 payload digest!\n";
        return false;
    }

    return true;
}

} // namespace kargus::assess
