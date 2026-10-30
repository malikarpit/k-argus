#include "kargus/assess/independence.hpp"
#include "kargus/assess/evidence_graph.hpp"
#include "blake3.h"

#include <chrono>
#include <cstdio>
#include <numeric>

namespace kargus::assess {

namespace {
std::string uuid_to_hex(const std::array<uint8_t, 16>& uuid) {
    static const char hex_chars[] = "0123456789abcdef";
    std::string out;
    out.reserve(32);
    for (uint8_t b : uuid) {
        out.push_back(hex_chars[(b >> 4) & 0x0F]);
        out.push_back(hex_chars[b & 0x0F]);
    }
    return out;
}
} // namespace

EvidenceItemView EvidenceItemView::from_graph_node(
    const EvidenceNodeSlot& slot,
    const std::string& target_id,
    const IncrementalEvidenceGraph* graph) {
    EvidenceItemView item;
    item.evidence_id = slot.message_id;

    // Check if cgroup_uuid is all zeros (unassigned)
    const bool is_zero_cgroup = std::all_of(
        slot.process_anchor.cgroup_uuid.begin(),
        slot.process_anchor.cgroup_uuid.end(),
        [](uint8_t b) { return b == 0; });
    if (!target_id.empty()) {
        item.target_entity_id = target_id;
    } else if (!is_zero_cgroup) {
        item.target_entity_id = uuid_to_hex(slot.process_anchor.cgroup_uuid);
    } else {
        item.target_entity_id = "";
    }

    // Multi-hop causal root resolution via Forward-Star incoming derivation edges
    std::string root_id = slot.message_id;
    if (graph != nullptr) {
        NodeHandle curr = slot.handle;
        size_t depth = 0;
        while (depth < 64) {
            NodeHandle next_parent = curr;
            bool found_parent = false;
            graph->for_each_incoming_edge(curr, [&](const EdgeEntry& edge) {
                if (!found_parent &&
                    (edge.relation == EdgeRelation::DERIVES_FROM ||
                     edge.relation == EdgeRelation::DUPLICATES ||
                     edge.relation == EdgeRelation::CAUSAL_TEMPORAL)) {
                    next_parent = edge.source;
                    found_parent = true;
                }
            });
            if (!found_parent || next_parent == curr) {
                break;
            }
            const auto* parent_slot = graph->get_node(next_parent);
            if (!parent_slot || parent_slot->is_tombstone) {
                break;
            }
            root_id = parent_slot->message_id;
            curr = next_parent;
            depth++;
        }
    }
    item.causal_root_id = root_id;

    item.source_sensor_id = slot.claim_type;
    item.upstream_input_id = slot.claim_type + "_" + std::to_string(slot.process_anchor.host_pid);

    // Check if host_boot_uuid is all zeros (unassigned)
    const bool is_zero_host = std::all_of(
        slot.process_anchor.host_boot_uuid.begin(),
        slot.process_anchor.host_boot_uuid.end(),
        [](uint8_t b) { return b == 0; });
    item.host_identity = is_zero_host ? "" : uuid_to_hex(slot.process_anchor.host_boot_uuid);

    item.administrative_domain_id = slot.issuer_node_id;
    item.signing_key_id = slot.issuer_node_id + "_key";
    item.occurred_at_ns = slot.temporal.t_e;
    item.confidence = slot.confidence;
    item.trust_rating = 1.0;
    item.is_malicious_claim = (slot.claim_value == "MALICIOUS" || slot.claim_value == "COMPROMISED");
    return item;
}

IndependenceVector CandidateIndependenceModel::compute_independence_vector(
    const EvidenceItemView& a,
    const EvidenceItemView& b,
    uint64_t temporal_window_ns) const noexcept {
    IndependenceVector vec;

    // Algorithm P3-MISS (INV-PROJ-07): Missing metadata defaults to UNKNOWN (0.0)
    // 1. Lineage Independence (I_L)
    if (a.causal_root_id.empty() || b.causal_root_id.empty()) {
        vec.lineage = 0.0; // Missing lineage -> conservative coupling
    } else if (a.causal_root_id == b.causal_root_id ||
               a.evidence_id == b.causal_root_id ||
               b.evidence_id == a.causal_root_id) {
        vec.lineage = 0.0; // Shared causal ancestor or direct derivation
    } else {
        vec.lineage = 1.0; // Distinct causal lineage
    }

    // 2. Measurement-Path Independence (I_M)
    if (a.source_sensor_id.empty() || b.source_sensor_id.empty()) {
        vec.measurement_path = 0.0; // Missing sensor ID
    } else if (a.source_sensor_id == b.source_sensor_id) {
        vec.measurement_path = 0.0; // Same collection instrument
    } else {
        vec.measurement_path = 1.0; // Heterogeneous sensor modalities
    }

    // 3. Upstream-Input Independence (I_U)
    if (!a.upstream_input_id.empty() && !b.upstream_input_id.empty() &&
        a.upstream_input_id == b.upstream_input_id) {
        vec.upstream_input = 0.0; // Shared socket buffer or ring buffer
    } else {
        vec.upstream_input = 1.0;
    }

    // 4. Failure-Domain Independence (I_F)
    if (a.host_identity.empty() || b.host_identity.empty()) {
        vec.failure_domain = 0.0; // Missing host identity
    } else if (a.host_identity == b.host_identity) {
        vec.failure_domain = 0.0; // Same host OS kernel
    } else {
        vec.failure_domain = 1.0; // Disjoint physical host kernels
    }

    // 5. Trust / Key Domain Independence (I_T)
    if (a.signing_key_id.empty() || b.signing_key_id.empty()) {
        vec.trust_domain = 0.0;
    } else if (a.signing_key_id == b.signing_key_id) {
        vec.trust_domain = 0.0; // Shared signing key
    } else {
        vec.trust_domain = 1.0; // Disjoint cryptographic identities
    }

    // 6. Statistical Independence (I_S)
    vec.statistical = 1.0;

    // 7. Temporal Isolation (INV-IND-05 & INV-IND-11: Scoped to same target workload)
    if (!a.target_entity_id.empty() && !b.target_entity_id.empty() &&
        a.target_entity_id == b.target_entity_id) {
        const uint64_t time_diff = (a.occurred_at_ns >= b.occurred_at_ns)
            ? (a.occurred_at_ns - b.occurred_at_ns)
            : (b.occurred_at_ns - a.occurred_at_ns);
        if (time_diff <= temporal_window_ns) {
            vec.temporal = 0.0; // Concurrent observation of same target
        } else {
            vec.temporal = 1.0;
        }
    } else {
        vec.temporal = 1.0; // Distinct targets -> no temporal coupling
    }

    return vec;
}

TripartiteProjection CandidateIndependenceModel::project_tripartite(
    const EvidenceItemView& a,
    const EvidenceItemView& b,
    uint64_t temporal_window_ns) const noexcept {
    TripartiteProjection proj;

    // Self-comparison invariant: R_ii = 1.0, C_fail_ii = 1.0
    if (a.evidence_id == b.evidence_id && !a.evidence_id.empty()) {
        proj.r_info = 1.0;
        proj.c_fail = 1.0;
        proj.u_low = 1.0;
        proj.u_high = 1.0;
        return proj;
    }

    const auto vec = compute_independence_vector(a, b, temporal_window_ns);

    // 1. Informational Redundancy: Noisy-OR over F_info {lineage, sensor, input, temporal}
    const double p_lineage = 1.0 - weights_.w_lineage * (1.0 - vec.lineage);
    const double p_sensor = 1.0 - weights_.w_sensor * (1.0 - vec.measurement_path);
    const double p_input = 1.0 - weights_.w_input * (1.0 - vec.upstream_input);
    const double p_temporal = 1.0 - weights_.w_temporal * (1.0 - vec.temporal);
    proj.r_info = 1.0 - (p_lineage * p_sensor * p_input * p_temporal);
    proj.r_info = std::clamp(proj.r_info, 0.0, 1.0);

    // 2. Common Failure Coupling: Noisy-OR over F_fail {host, domain, trust}
    const double domain_ind = (a.administrative_domain_id.empty() || b.administrative_domain_id.empty() ||
                               a.administrative_domain_id == b.administrative_domain_id) ? 0.0 : 1.0;
    const double p_host = 1.0 - weights_.w_host * (1.0 - vec.failure_domain);
    const double p_domain = 1.0 - weights_.w_domain * (1.0 - domain_ind);
    const double p_trust = 1.0 - weights_.w_trust * (1.0 - vec.trust_domain);
    proj.c_fail = 1.0 - (p_host * p_domain * p_trust);
    proj.c_fail = std::clamp(proj.c_fail, 0.0, 1.0);

    // 3. Epistemic Uncertainty Interval (Algorithm P3-MISS, INV-PROJ-07)
    // Any missing core provenance metadata forces conservative upper bound R^+ = 1.0
    proj.u_low = proj.r_info;
    const bool has_missing = a.causal_root_id.empty() || b.causal_root_id.empty() ||
                             a.source_sensor_id.empty() || b.source_sensor_id.empty() ||
                             a.host_identity.empty() || b.host_identity.empty();
    proj.u_high = has_missing ? 1.0 : proj.r_info;

    return proj;
}

double CandidateIndependenceModel::compute_pairwise_redundancy(
    const EvidenceItemView& a,
    const EvidenceItemView& b,
    uint64_t temporal_window_ns) const noexcept {
    return project_tripartite(a, b, temporal_window_ns).r_info;
}

double CandidateIndependenceModel::compute_pairwise_failure_coupling(
    const EvidenceItemView& a,
    const EvidenceItemView& b) const noexcept {
    return project_tripartite(a, b).c_fail;
}

void CandidateIndependenceModel::compute_redundancy_matrices(
    const std::vector<EvidenceItemView>& evidence_set,
    std::vector<double>& out_r_info,
    std::vector<double>& out_c_fail,
    uint64_t temporal_window_ns) const {
    const size_t n = evidence_set.size();
    out_r_info.assign(n * n, 0.0);
    out_c_fail.assign(n * n, 0.0);

    for (size_t i = 0; i < n; ++i) {
        // Enforce unit diagonal invariant (Theorem 1): R_ii = 1.0, C_fail_ii = 1.0
        out_r_info[i * n + i] = 1.0;
        out_c_fail[i * n + i] = 1.0;

        for (size_t j = i + 1; j < n; ++j) {
            const auto proj = project_tripartite(evidence_set[i], evidence_set[j], temporal_window_ns);
            out_r_info[i * n + j] = proj.r_info;
            out_r_info[j * n + i] = proj.r_info;
            out_c_fail[i * n + j] = proj.c_fail;
            out_c_fail[j * n + i] = proj.c_fail;
        }
    }
}

double CandidateIndependenceModel::compute_continuous_n_eff(
    const std::vector<double>& weights,
    const std::vector<double>& matrix) const noexcept {
    const size_t n = weights.size();
    if (n == 0) return 0.0;
    if (n == 1) {
        double w = weights[0];
        if (std::isnan(w) || std::isinf(w) || w <= 1e-9) return 0.0;
        return 1.0;
    }
    if (matrix.size() < n * n) return 0.0;

    double s = 0.0;
    double denominator = 0.0;
    for (double w : weights) {
        if (!std::isnan(w) && !std::isinf(w) && w > 0.0) {
            s += w;
            denominator += w * w;
        }
    }
    if (s <= 1e-9) return 0.0;

    for (size_t i = 0; i < n; ++i) {
        double w_i = weights[i];
        const double a_i = (!std::isnan(w_i) && !std::isinf(w_i)) ? std::max(0.0, w_i) : 0.0;
        if (a_i <= 1e-9) continue;

        for (size_t j = i + 1; j < n; ++j) {
            double w_j = weights[j];
            const double a_j = (!std::isnan(w_j) && !std::isinf(w_j)) ? std::max(0.0, w_j) : 0.0;
            if (a_j <= 1e-9) continue;
            double m_ij = matrix[i * n + j];
            // Missingness & nonfinite entry handling (EV-F05): default to conservative R^+ = 1.0
            if (std::isnan(m_ij) || std::isinf(m_ij)) {
                m_ij = 1.0;
            }
            // Semantic redundancy bounded in [0, 1] (EV-F02)
            m_ij = std::clamp(m_ij, 0.0, 1.0);
            denominator += 2.0 * a_i * a_j * m_ij;
        }
    }

    // Conservative Non-PSD disposition (ADR-0018 / EV-F02):
    // If quadratic form produces denominator <= 1e-12 or is corrupted, default to conservative 1.0.
    if (std::isnan(denominator) || std::isinf(denominator) || denominator <= 1e-12) {
        return 1.0;
    }

    const double n_eff = (s * s) / denominator;
    return std::clamp(n_eff, 1.0, static_cast<double>(n));
}

double CandidateIndependenceModel::compute_continuous_n_eff(
    const std::vector<EvidenceItemView>& evidence_set,
    const std::vector<double>& matrix) const noexcept {
    const size_t n = evidence_set.size();
    if (n == 0) return 0.0;
    std::vector<double> weights(n);
    for (size_t i = 0; i < n; ++i) {
        weights[i] = evidence_set[i].confidence * evidence_set[i].trust_rating;
    }
    return compute_continuous_n_eff(weights, matrix);
}

double CandidateIndependenceModel::compute_sparse_n_eff_low(
    const std::vector<double>& weights,
    const std::vector<std::pair<std::pair<size_t, size_t>, double>>& evaluated_r_high,
    size_t pair_budget) const noexcept {
    const size_t n = weights.size();
    if (n == 0) return 0.0;
    if (n == 1) {
        double w = weights[0];
        if (std::isnan(w) || std::isinf(w) || w <= 1e-9) return 0.0;
        return 1.0;
    }

    double s = 0.0;
    double sum_sq = 0.0;
    for (double w : weights) {
        if (!std::isnan(w) && !std::isinf(w) && w > 0.0) {
            s += w;
            sum_sq += w * w;
        }
    }
    if (s <= 1e-9) return 0.0;

    double subtraction_sum = 0.0;
    size_t count = 0;
    for (const auto& pair_entry : evaluated_r_high) {
        if (count >= pair_budget) break;
        size_t i = pair_entry.first.first;
        size_t j = pair_entry.first.second;
        if (i < n && j < n && i != j) {
            double w_i = weights[i];
            double w_j = weights[j];
            const double a_i = (!std::isnan(w_i) && !std::isinf(w_i)) ? std::max(0.0, w_i) : 0.0;
            const double a_j = (!std::isnan(w_j) && !std::isinf(w_j)) ? std::max(0.0, w_j) : 0.0;
            double r_high = pair_entry.second;
            if (std::isnan(r_high) || std::isinf(r_high)) r_high = 1.0;
            r_high = std::clamp(r_high, 0.0, 1.0);
            subtraction_sum += 2.0 * a_i * a_j * (1.0 - r_high);
            count++;
        }
    }

    double denominator = (s * s) - subtraction_sum;
    if (denominator < sum_sq) {
        denominator = sum_sq;
    }
    if (std::isnan(denominator) || std::isinf(denominator) || denominator <= 1e-12) return 1.0;

    const double n_eff_low = (s * s) / denominator;
    return std::clamp(n_eff_low, 1.0, static_cast<double>(n));
}

double CandidateIndependenceModel::compute_sparse_n_eff_low(
    const std::vector<EvidenceItemView>& evidence_set,
    size_t pair_budget,
    uint64_t temporal_window_ns) const noexcept {
    const size_t n = evidence_set.size();
    if (n == 0) return 0.0;
    if (n == 1) return 1.0;

    double s = 0.0;
    double sum_sq = 0.0;
    for (const auto& item : evidence_set) {
        const double w = std::max(0.0, item.confidence * item.trust_rating);
        s += w;
        sum_sq += w * w;
    }
    if (s <= 1e-9) return 0.0;

    // Theorem 3 Sparse Denominator Identity:
    // a^T R^+ a = S^2 - 2 * sum_{(i,j) in K} a_i * a_j * (1 - R^+_{ij})
    double subtraction_sum = 0.0;
    size_t evaluated_pairs = 0;

    for (size_t i = 0; i < n && evaluated_pairs < pair_budget; ++i) {
        const double a_i = std::max(0.0, evidence_set[i].confidence * evidence_set[i].trust_rating);
        for (size_t j = i + 1; j < n && evaluated_pairs < pair_budget; ++j) {
            const double a_j = std::max(0.0, evidence_set[j].confidence * evidence_set[j].trust_rating);
            const auto proj = project_tripartite(evidence_set[i], evidence_set[j], temporal_window_ns);
            subtraction_sum += 2.0 * a_i * a_j * (1.0 - proj.u_high);
            evaluated_pairs++;
        }
    }

    double denominator = (s * s) - subtraction_sum;
    if (denominator < sum_sq) {
        denominator = sum_sq;
    }
    if (std::isnan(denominator) || std::isinf(denominator) || denominator <= 1e-12) return 1.0;

    const double n_eff_low = (s * s) / denominator;
    return std::clamp(n_eff_low, 1.0, static_cast<double>(n));
}

namespace {
// Disjoint-set union helper for single-linkage clustering
struct DisjointSet {
    std::vector<size_t> parent;
    explicit DisjointSet(size_t n) : parent(n) {
        std::iota(parent.begin(), parent.end(), 0);
    }
    size_t find(size_t i) noexcept {
        if (parent[i] == i) return i;
        return parent[i] = find(parent[i]);
    }
    void unite(size_t i, size_t j) noexcept {
        const size_t root_i = find(i);
        const size_t root_j = find(j);
        if (root_i != root_j) {
            parent[root_i] = root_j;
        }
    }
};
} // namespace

std::vector<std::vector<size_t>> CandidateIndependenceModel::cluster_evidence(
    size_t n,
    const std::vector<double>& r_matrix,
    double tau) const {
    if (n == 0) return {};
    if (r_matrix.size() < n * n) return {};
    DisjointSet dsu(n);

    for (size_t i = 0; i < n; ++i) {
        for (size_t j = i + 1; j < n; ++j) {
            if (r_matrix[i * n + j] >= tau) {
                dsu.unite(i, j);
            }
        }
    }

    std::vector<std::vector<size_t>> cluster_map(n);
    for (size_t i = 0; i < n; ++i) {
        cluster_map[dsu.find(i)].push_back(i);
    }

    std::vector<std::vector<size_t>> clusters;
    for (auto& group : cluster_map) {
        if (!group.empty()) {
            clusters.push_back(std::move(group));
        }
    }
    return clusters;
}

SubjectiveOpinion CandidateIndependenceModel::to_opinion(
    const EvidenceItemView& item,
    double dirichlet_prior_w) const noexcept {
    SubjectiveOpinion op;
    const double conf = std::isfinite(item.confidence) ? std::max(0.0, item.confidence) : 0.0;
    const double trust = std::isfinite(item.trust_rating) ? std::max(0.0, item.trust_rating) : 0.0;
    const double effective_weight = std::clamp(conf * trust, 0.0, 1.0) * 2.0;

    double r = item.is_malicious_claim ? effective_weight : 0.0;
    double s = (!item.is_malicious_claim) ? effective_weight : 0.0;
    const double total = r + s + dirichlet_prior_w;
    if (total <= 1e-9) {
        op.belief = 0.0;
        op.disbelief = 0.0;
        op.uncertainty = 1.0;
        op.base_rate = 0.5;
        return op;
    }

    op.belief = r / total;
    op.disbelief = s / total;
    op.uncertainty = std::max(dirichlet_prior_w / total, SubjectiveOpinion::EPSILON_U);
    op.base_rate = 0.5;

    // Normalize to exact sum of 1.0
    const double sum = op.belief + op.disbelief + op.uncertainty;
    op.belief /= sum;
    op.disbelief /= sum;
    op.uncertainty /= sum;

    return op;
}

SubjectiveOpinion CandidateIndependenceModel::fuse_abf(
    const std::vector<SubjectiveOpinion>& opinions,
    double dirichlet_prior_w) const noexcept {
    if (opinions.empty()) return SubjectiveOpinion{0.0, 0.0, 1.0, 0.5};
    if (opinions.size() == 1) return opinions[0];

    const double m = static_cast<double>(opinions.size());
    double sum_r = 0.0;
    double sum_s = 0.0;
    double sum_a = 0.0;

    for (const auto& op : opinions) {
        const double u_safe = std::max(op.uncertainty, SubjectiveOpinion::EPSILON_U);
        sum_r += (dirichlet_prior_w * op.belief) / u_safe;
        sum_s += (dirichlet_prior_w * op.disbelief) / u_safe;
        sum_a += op.base_rate;
    }

    const double avg_r = sum_r / m;
    const double avg_s = sum_s / m;
    const double denom = avg_r + avg_s + dirichlet_prior_w;

    SubjectiveOpinion fused;
    fused.belief = avg_r / denom;
    fused.disbelief = avg_s / denom;
    fused.uncertainty = std::max(dirichlet_prior_w / denom, SubjectiveOpinion::EPSILON_U);
    fused.base_rate = std::clamp(sum_a / m, 0.0, 1.0);

    const double sum = fused.belief + fused.disbelief + fused.uncertainty;
    fused.belief /= sum;
    fused.disbelief /= sum;
    fused.uncertainty /= sum;

    return fused;
}

SubjectiveOpinion CandidateIndependenceModel::fuse_cbf(
    const std::vector<SubjectiveOpinion>& cluster_opinions) const noexcept {
    if (cluster_opinions.empty()) return SubjectiveOpinion{0.0, 0.0, 1.0, 0.5};
    if (cluster_opinions.size() == 1) return cluster_opinions[0];

    // Vacuous opinion neutrality (identity element under CBF, C07-B03):
    // An opinion is vacuous if u >= 1.0 - 1e-6, b <= 1e-6, d <= 1e-6.
    std::vector<SubjectiveOpinion> informative;
    informative.reserve(cluster_opinions.size());
    for (const auto& op : cluster_opinions) {
        if (op.uncertainty < 1.0 - 1e-6 || op.belief > 1e-6 || op.disbelief > 1e-6) {
            informative.push_back(op);
        }
    }
    if (informative.empty()) {
        return cluster_opinions[0]; // All opinions are vacuous
    }
    if (informative.size() < cluster_opinions.size()) {
        return fuse_cbf(informative);
    }

    const size_t k = cluster_opinions.size();
    std::vector<double> u(k);
    std::vector<double> raw_u(k);
    double sum_a = 0.0;
    bool all_dogmatic = true;

    for (size_t i = 0; i < k; ++i) {
        raw_u[i] = std::max(0.0, cluster_opinions[i].uncertainty);
        u[i] = std::max(raw_u[i], SubjectiveOpinion::EPSILON_U);
        sum_a += cluster_opinions[i].base_rate;
        if (raw_u[i] > 1e-4) {
            all_dogmatic = false;
        }
    }
    const double avg_a = std::clamp(sum_a / static_cast<double>(k), 0.0, 1.0);

    // Product of all uncertainties
    double prod_all_u = 1.0;
    for (double val : u) {
        prod_all_u *= val;
    }

    // Partial products: P_j = prod_{m != j} u_m
    std::vector<double> p_partial(k, 1.0);
    for (size_t j = 0; j < k; ++j) {
        for (size_t m = 0; m < k; ++m) {
            if (m != j) {
                p_partial[j] *= u[m];
            }
        }
    }

    double sum_p = 0.0;
    for (double p : p_partial) {
        sum_p += p;
    }

    const double kappa = sum_p - (static_cast<double>(k) - 1.0) * prod_all_u;

    // Dogmatic Consensus Singularity Guard (ADR-0019)
    // Fires when uncertainties are dogmatic (raw_u -> 0) or numerical kappa underflows
    if (all_dogmatic || kappa <= 1e-9) {
        double max_b = 0.0;
        double max_d = 0.0;
        for (const auto& op : cluster_opinions) {
            max_b = std::max(max_b, op.belief);
            max_d = std::max(max_d, op.disbelief);
        }

        // Case 1: Dogmatic Paraconsistent Contradiction (Belnap-Dunn Top, ADR-0019)
        // If there is significant belief AND significant disbelief across dogmatic opinions
        if (max_b >= 1e-2 && max_d >= 1e-2) {
            return SubjectiveOpinion{0.5, 0.5, SubjectiveOpinion::EPSILON_U, avg_a};
        }
        // Case 2: Dogmatic Agreement on Belief
        if (max_d <= 1e-2) {
            return SubjectiveOpinion{1.0 - SubjectiveOpinion::EPSILON_U, 0.0, SubjectiveOpinion::EPSILON_U, avg_a};
        }
        // Case 3: Dogmatic Agreement on Disbelief
        if (max_b <= 1e-2) {
            return SubjectiveOpinion{0.0, 1.0 - SubjectiveOpinion::EPSILON_U, SubjectiveOpinion::EPSILON_U, avg_a};
        }
    }

    double sum_b = 0.0;
    double sum_d = 0.0;
    for (size_t j = 0; j < k; ++j) {
        sum_b += cluster_opinions[j].belief * p_partial[j];
        sum_d += cluster_opinions[j].disbelief * p_partial[j];
    }

    const double safe_kappa = std::max(kappa, 1e-9);
    SubjectiveOpinion fused;
    fused.belief = sum_b / safe_kappa;
    fused.disbelief = sum_d / safe_kappa;
    fused.uncertainty = std::max(prod_all_u / safe_kappa, SubjectiveOpinion::EPSILON_U);
    fused.base_rate = avg_a;

    const double sum = fused.belief + fused.disbelief + fused.uncertainty;
    fused.belief /= sum;
    fused.disbelief /= sum;
    fused.uncertainty /= sum;

    return fused;
}

std::string SupportCertificate::compute_digest() const {
    blake3_hasher hasher;
    blake3_hasher_init(&hasher);

    blake3_hasher_update(&hasher, certificate_id.data(), certificate_id.size());
    blake3_hasher_update(&hasher, target_entity_id.data(), target_entity_id.size());
    blake3_hasher_update(&hasher, hypothesis.data(), hypothesis.size());
    blake3_hasher_update(&hasher, &window_start_ns, sizeof(window_start_ns));
    blake3_hasher_update(&hasher, &window_end_ns, sizeof(window_end_ns));
    for (const auto& ev_id : evidence_ids) {
        blake3_hasher_update(&hasher, ev_id.data(), ev_id.size());
    }
    blake3_hasher_update(&hasher, analytical_model_version.data(), analytical_model_version.size());
    blake3_hasher_update(&hasher, &n_eff_info, sizeof(n_eff_info));
    blake3_hasher_update(&hasher, &n_eff_low, sizeof(n_eff_low));
    blake3_hasher_update(&hasher, &n_div_fail, sizeof(n_div_fail));
    blake3_hasher_update(&hasher, &conflict_mass, sizeof(conflict_mass));
    blake3_hasher_update(&hasher, &fused_opinion.belief, sizeof(fused_opinion.belief));
    blake3_hasher_update(&hasher, &fused_opinion.disbelief, sizeof(fused_opinion.disbelief));
    blake3_hasher_update(&hasher, &fused_opinion.uncertainty, sizeof(fused_opinion.uncertainty));
    blake3_hasher_update(&hasher, verdict.data(), verdict.size());

    uint8_t out[32];
    blake3_hasher_finalize(&hasher, out, 32);

    char hex[65];
    for (size_t i = 0; i < 32; ++i) {
        snprintf(hex + i * 2, 3, "%02x", out[i]);
    }
    hex[64] = '\0';
    return std::string(hex);
}

IndependenceEvaluationResult CandidateIndependenceModel::evaluate(
    const std::vector<EvidenceItemView>& evidence_set,
    double admission_threshold,
    uint64_t temporal_window_ns) const {
    const auto start = std::chrono::steady_clock::now();
    IndependenceEvaluationResult res;
    res.raw_evidence_count = evidence_set.size();

    if (evidence_set.empty()) {
        res.verdict = "REJECT";
        res.fused_opinion = SubjectiveOpinion{0.0, 0.0, 1.0, 0.5};
        return res;
    }

    const size_t n = evidence_set.size();

    // Hypothesis / Target Scoping Invariant (INV-IND-05 & INV-IND-11, C07-B03)
    // Support for one hypothesis/target cannot authorize another.
    std::string primary_target = evidence_set[0].target_entity_id;
    bool scope_violation = primary_target.empty();
    for (size_t i = 1; i < n; ++i) {
        if (evidence_set[i].target_entity_id.empty() ||
            evidence_set[i].target_entity_id != primary_target) {
            scope_violation = true;
            break;
        }
    }
    res.scope_violation = scope_violation;
    res.target_entity_id = primary_target;

    // Compute dense matrices if n <= max_matrix_dim, otherwise sparse accumulator
    if (n <= weights_.max_matrix_dim) {
        compute_redundancy_matrices(evidence_set, res.redundancy_matrix_flat, res.failure_coupling_flat, temporal_window_ns);
        res.n_eff_info = compute_continuous_n_eff(evidence_set, res.redundancy_matrix_flat);
        res.n_div_fail = compute_continuous_n_eff(evidence_set, res.failure_coupling_flat);
        // Enforce INV-PROJ-13: n_eff_low gates on conservative upper bound R^+
        res.n_eff_low = compute_sparse_n_eff_low(evidence_set, weights_.pair_budget, temporal_window_ns);
    } else {
        res.budget_exhausted = (n * (n - 1) / 2) > weights_.pair_budget;
        res.n_eff_info = compute_sparse_n_eff_low(evidence_set, weights_.pair_budget, temporal_window_ns);
        res.n_eff_low = res.n_eff_info;
        res.n_div_fail = 1.0; // Conservative fallback under budget exhaustion
    }

    // Single-linkage clustering using threshold tau
    if (!res.redundancy_matrix_flat.empty()) {
        res.clusters = cluster_evidence(n, res.redundancy_matrix_flat, weights_.tau);
    } else {
        // Fallback: each node forms its own cluster
        res.clusters.resize(n);
        for (size_t i = 0; i < n; ++i) {
            res.clusters[i].push_back(i);
        }
    }
    res.discrete_cluster_count = res.clusters.size();

    // Two-level fusion: ABF within clusters, CBF across clusters
    std::vector<SubjectiveOpinion> cluster_opinions;
    cluster_opinions.reserve(res.clusters.size());

    for (const auto& cluster : res.clusters) {
        std::vector<SubjectiveOpinion> intra_opinions;
        intra_opinions.reserve(cluster.size());
        for (size_t idx : cluster) {
            intra_opinions.push_back(to_opinion(evidence_set[idx]));
        }
        cluster_opinions.push_back(fuse_abf(intra_opinions));
    }

    res.fused_opinion = fuse_cbf(cluster_opinions);
    res.projected_probability = res.fused_opinion.projected_probability();

    // Paraconsistent conflict mass (ADR-0019)
    const double sum_bd = res.fused_opinion.belief + res.fused_opinion.disbelief;
    if (sum_bd > 1e-9) {
        res.conflict_mass = (2.0 * std::min(res.fused_opinion.belief, res.fused_opinion.disbelief)) / sum_bd;
    } else {
        res.conflict_mass = 0.0;
    }

    // Verdict determination (EV-F02, EV-F03, EV-F04, EV-F05, C07-B03)
    if (res.conflict_mass >= 0.50) {
        res.verdict = "CONTESTED"; // Acute multi-witness contradiction (EV-F04, ADR-0019)
    } else if (res.scope_violation) {
        res.verdict = "REJECT"; // Mismatched target/hypothesis cannot authorize action (C07-B03)
        res.conflict_mass = std::max(res.conflict_mass, 1.0);
    } else if (res.n_eff_low < weights_.min_support_low && n > 1 && res.projected_probability < 0.70) {
        res.verdict = "CONTESTED"; // Collapsed support, contested verdict
    } else if (res.projected_probability >= admission_threshold &&
               res.n_eff_low >= weights_.min_support_low &&
               res.n_div_fail >= weights_.min_failure_diversity) {
        res.verdict = "ADMIT";
    } else {
        res.verdict = "REJECT";
    }

    const auto end = std::chrono::steady_clock::now();
    const auto count = std::chrono::duration_cast<std::chrono::nanoseconds>(end - start).count();
    res.duration_ns = static_cast<uint64_t>(std::max<int64_t>(0, count));

    // Construct tamper-evident cryptographic support certificate (C07-B03)
    res.certificate.certificate_id = "cert-" + primary_target + "-" + std::to_string(res.duration_ns);
    res.certificate.target_entity_id = primary_target;
    res.certificate.hypothesis = (res.fused_opinion.belief >= res.fused_opinion.disbelief) ? "MALICIOUS" : "BENIGN";
    res.certificate.window_start_ns = evidence_set.front().occurred_at_ns;
    res.certificate.window_end_ns = evidence_set.back().occurred_at_ns;
    for (const auto& ev : evidence_set) {
        res.certificate.evidence_ids.push_back(ev.evidence_id);
    }
    res.certificate.analytical_model_version = "T1-v2.1.0";
    res.certificate.n_eff_info = res.n_eff_info;
    res.certificate.n_eff_low = res.n_eff_low;
    res.certificate.n_div_fail = res.n_div_fail;
    res.certificate.conflict_mass = res.conflict_mass;
    res.certificate.fused_opinion = res.fused_opinion;
    res.certificate.verdict = res.verdict;
    res.certificate.canonical_digest = res.certificate.compute_digest();

    return res;
}

} // namespace kargus::assess
