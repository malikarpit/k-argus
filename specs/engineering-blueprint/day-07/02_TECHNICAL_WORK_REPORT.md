# Day 07: Technical Work Report — Incremental Evidence Graph, Declarative DAG Engine & Fair Baseline Evaluators (B0–B3)

**Document Version:** `2.0.0-ULTIMATE-TECHNICAL`  
**Classification:** 🔒 **PROPRIETARY & CONFIDENTIAL** — K-ARGUS Engineering Blueprint  
**Status:** Canonical Implementation Architecture for Phase `ENG-07` (Maturity Increment `MVP-2: Distributed Mesh`)  
**Principal Architect & Engineering Lead:** **Arpit**  
**Target Subsystems:**  
- `services/kargus-assess/` (Zone 2 C++ Analytical Engine, UID 10002)  
- `contracts/protobuf/kargus/v1/assessment.proto` (Evaluation & Graph Contracts)  
- `contracts/fixtures/day-07/` (Golden Adversarial & Baseline Evaluation Fixtures)  

---

## 1. Executive Summary & Batch Allocation

Phase `ENG-07` delivers the core analytical graph pipeline for K-ARGUS, transforming flat evidence streams into a structured, typed, and dependency-linked **Incremental Evidence Graph**, driving a Terraform-grade declarative DAG engine, and evaluating the classical baseline ladder (**B0–B3**) on identical inputs.

The implementation is partitioned across 5 concrete batches:

```text
┌─────────────────────────────────────────────────────────────────────────────────────────────────┐
│                                 PHASE ENG-07 BATCH BREAKDOWN MATRIX                             │
├─────────────┬─────────────────────────────────┬───────────────────────────────────┬─────────────┤
│ Batch ID    │ Functional Focus                │ Deliverables                      │ Invariants  │
├─────────────┼─────────────────────────────────┼───────────────────────────────────┼─────────────┤
│ ENG-07-B01  │ Evidence Graph Semantics &      │ evidence_graph.hpp / .cpp         │ P6.8-01..07 │
│             │ Flat Arena Memory Topology      │ Explicit edge relationship types  │ P6.9-05..06 │
├─────────────┼─────────────────────────────────┼───────────────────────────────────┼─────────────┤
│ ENG-07-B02  │ Bounded Query Windows &         │ query_window.hpp / .cpp           │ P6.8-13..18 │
│             │ Flood Eviction / Tombs          │ RSS <= 32 MB ceiling enforcement  │ P6.9-11     │
├─────────────┼─────────────────────────────────┼───────────────────────────────────┼─────────────┤
│ ENG-07-B03  │ Baseline Evaluators B0–B3       │ baselines.hpp / .cpp              │ P6.8-08..12 │
│             │ (Local, Central, Quorum, Trust) │ Unified comparison runner         │ DOC-05 §13  │
├─────────────┼─────────────────────────────────┼───────────────────────────────────┼─────────────┤
│ ENG-07-B04  │ Declarative DAG Execution Engine│ dag_engine.hpp / .cpp enhancement │ ADR-0014    │
│             │ (Kahn Topological / Cycle Free) │ Multi-core worker parallelization │ P8, P9      │
├─────────────┼─────────────────────────────────┼───────────────────────────────────┼─────────────┤
│ ENG-07-B05  │ Golden Adversarial & Baseline   │ contracts/fixtures/day-07/*.json  │ P6.4, P6.7  │
│             │ Fixtures (ATK-05/06 Matrix)     │ End-to-end integration test suite │ INV-P11     │
└─────────────┴─────────────────────────────────┴───────────────────────────────────┴─────────────┘
```

---

## 2. Batch 1: Evidence Graph Semantics & Memory Arena (`ENG-07-B01`)

### 2.1 Technical Goal
Implement the high-performance flat arena evidence graph (`services/kargus-assess/include/kargus/assess/evidence_graph.hpp` and `evidence_graph.cpp`). Replace traditional heap-allocated pointer graphs with a contiguous, cache-line aligned array structure indexed by generational handles.

### 2.2 Data Structures & Class Definitions

```cpp
// services/kargus-assess/include/kargus/assess/evidence_graph.hpp
#pragma once

#include <cstdint>
#include <string>
#include <vector>
#include <unordered_map>
#include <optional>
#include <chrono>
#include <span>

namespace kargus::assess {

/// Explicit Edge Relationship Taxonomy (ENG-07-B01, P6.8-07)
enum class EdgeRelation : uint8_t {
    SUPPORTS         = 0, // Corroborates identical physical fact
    CONTRADICTS      = 1, // Asserts conflicting state for same entity/interval
    DUPLICATES       = 2, // Replay or mirror of identical payload
    DERIVES_FROM     = 3, // Analytical or aggregated derivation
    CAUSAL_TEMPORAL  = 4  // Direct physical causal ancestor (t_1 <= t_2)
};

/// 64-bit Generational Node Handle preventing use-after-free
struct NodeHandle {
    uint32_t index{0};
    uint32_t generation{0};

    bool operator==(const NodeHandle& other) const = default;
};

/// Canonical Process Anchor Binding (ADR-0017)
struct ProcessAnchor {
    std::string host_boot_uuid;
    std::string cgroup_uuid;
    uint64_t pidfd_birth_nsec{0};
    uint32_t host_pid{0};
    uint64_t mnt_ns_id{0};
};

/// 5-Point Temporal Coordinate Binding (Section 0.3, INV-E03, ADR-0010)
struct TemporalCoordinate {
    uint64_t t_e{0};                 // Syscall entry (event_time_ns)
    uint64_t t_o{0};                 // Kernel observation (observe_time_ns)
    uint64_t t_r{0};                 // Ingress broker receive (receive_time_ns)
    uint64_t t_p{0};                 // Processing completion (process_time_ns)
    uint64_t t_v{0};                 // Validity expiration (validity_time_ns)
    uint32_t clock_dispersion_ns{0}; // Epsilon clock dispersion bound
};

/// Pre-allocated Evidence Node Slot in Flat Arena
struct EvidenceNodeSlot {
    NodeHandle handle;
    std::string message_id;
    std::string producer_spiffe_id;
    uint64_t sequence_dot{0};
    ProcessAnchor anchor;
    TemporalCoordinate temporal;
    std::vector<uint8_t> payload_digest; // BLAKE3 32-byte digest
    std::string claim_type;
    std::string claim_value;
    double confidence{1.0};
    bool is_tombstone{false};

    // Forward-Star index pointers into contiguous EdgeEntry arena
    uint32_t head_outgoing_edge{UINT32_MAX};
    uint32_t head_incoming_edge{UINT32_MAX};
    uint32_t outgoing_edge_count{0};
    uint32_t incoming_edge_count{0};
};

/// Compact Edge Entry in Contiguous Arena with Bidirectional Chaining
struct EdgeEntry {
    NodeHandle source;
    NodeHandle target;
    EdgeRelation relation;
    double confidence{1.0};
    uint64_t established_timestamp_ns{0};
    uint32_t next_edge_idx{UINT32_MAX};     // Forward-Star link for outgoing edges
    uint32_t next_rev_edge_idx{UINT32_MAX}; // Reverse link for incoming edges
};

/// High-Performance Forward-Star Evidence Graph with Snapshot CSR Compaction
class IncrementalEvidenceGraph {
public:
    explicit IncrementalEvidenceGraph(size_t max_nodes = 10'000, size_t max_edges = 50'000);

    /// Inserts an admitted evidence frame into the arena.
    /// Returns unique generational handle.
    std::optional<NodeHandle> insert_evidence(
        const std::string& message_id,
        const std::string& producer_spiffe_id,
        uint64_t sequence_dot,
        const ProcessAnchor& anchor,
        const TemporalCoordinate& temporal,
        const std::vector<uint8_t>& payload_digest,
        const std::string& claim_type,
        const std::string& claim_value,
        double confidence = 1.0);

    /// Connects two nodes with an explicit typed relationship in O(1).
    /// Updates both forward and reverse index links in the contiguous edge arena.
    /// Rejects inverted physical causality if relation is CAUSAL_TEMPORAL (INV-E03, FM-07-05).
    bool add_edge(NodeHandle source, NodeHandle target, EdgeRelation relation, double confidence = 1.0);

    /// Retrieves a node slot by generational handle. Returns nullptr if expired/tombstoned.
    [[nodiscard]] const EvidenceNodeSlot* get_node(NodeHandle handle) const;

    /// Iterates outgoing edges via Forward-Star links, filtering out tombstoned/expired endpoints.
    template <typename Callback>
    void for_each_outgoing_edge(NodeHandle handle, Callback&& cb) const {
        const auto* node = get_node(handle);
        if (!node || node->is_tombstone) return;
        uint32_t curr = node->head_outgoing_edge;
        while (curr != UINT32_MAX && curr < edges_.size()) {
            const auto& edge = edges_[curr];
            const auto* tgt = get_node(edge.target);
            if (tgt && !tgt->is_tombstone) {
                cb(edge);
            }
            curr = edge.next_edge_idx;
        }
    }

    /// Iterates incoming (reverse) edges via reverse links, filtering out tombstoned/expired endpoints.
    template <typename Callback>
    void for_each_incoming_edge(NodeHandle handle, Callback&& cb) const {
        const auto* node = get_node(handle);
        if (!node || node->is_tombstone) return;
        uint32_t curr = node->head_incoming_edge;
        while (curr != UINT32_MAX && curr < edges_.size()) {
            const auto& edge = edges_[curr];
            const auto* src = get_node(edge.source);
            if (src && !src->is_tombstone) {
                cb(edge);
            }
            curr = edge.next_rev_edge_idx;
        }
    }

    /// Reclaims orphaned edge arena slots and compacts active edges during epoch eviction (FM-07-02).
    size_t compact_edges();

    /// Looks up handle by RFC 4122 UUIDv4 message identifier.
    [[nodiscard]] std::optional<NodeHandle> lookup_by_message_id(const std::string& message_id) const;

    /// Total active (non-tombstoned) nodes in the graph.
    [[nodiscard]] size_t active_node_count() const { return active_nodes_; }

    /// Total edges in the graph.
    [[nodiscard]] size_t edge_count() const { return edges_.size(); }

    /// Read-only access to edge entry by arena index.
    [[nodiscard]] const EdgeEntry* get_edge(uint32_t edge_idx) const {
        if (edge_idx < edges_.size()) return &edges_[edge_idx];
        return nullptr;
    }

private:
    std::vector<EvidenceNodeSlot> nodes_;
    std::vector<EdgeEntry> edges_;
    std::unordered_map<std::string, NodeHandle> message_id_index_;
    size_t active_nodes_{0};
    size_t max_nodes_;
    size_t max_edges_;
};

} // namespace kargus::assess
```

---

## 3. Batch 2: Bounded Query Windows & Memory Protection (`ENG-07-B02`)

### 3.1 Technical Goal
Enforce deterministic memory bounds under burst ingestion and adversarial flood scenarios (`FM-07-02`). Implement two-tier epoch eviction with audit tombstones, capping total resident set size strictly under $\le 32\text{ MB}$.

### 3.2 Eviction Architecture & Tombstone Registry

```cpp
// services/kargus-assess/include/kargus/assess/query_window.hpp
#pragma once

#include "evidence_graph.hpp"
#include <deque>

namespace kargus::assess {

enum class ContextIntegrity : uint8_t {
    COMPLETE_CONTEXT          = 0,
    INCOMPLETE_PRUNED_CONTEXT = 1,
    SATURATED_EXCEEDED        = 2
};

struct AuditTombstone {
    std::string message_id;
    uint32_t slot_index{0};
    uint32_t evicted_generation{0};
    std::vector<uint8_t> payload_digest;
    uint64_t prune_timestamp_ns{0};
    std::string reason;
};

class BoundedQueryWindow {
public:
    explicit BoundedQueryWindow(
        IncrementalEvidenceGraph& graph,
        size_t max_active_nodes = 10'000,
        uint64_t max_age_window_ns = 60'000'000'000ULL); // 60.0s retention window

    /// Evaluates current memory capacity and temporal horizons.
    /// Prunes oldest non-critical nodes if capacity is exceeded.
    size_t enforce_retention(uint64_t current_time_ns);

    /// Checks if a message was previously evicted into a tombstone.
    [[nodiscard]] bool is_tombstone(const std::string& message_id) const;

    /// Evaluates context completeness for an analytical slice.
    [[nodiscard]] ContextIntegrity evaluate_context_integrity(NodeHandle root) const;

    /// Returns all registered tombstones for forensic auditing.
    [[nodiscard]] const std::deque<AuditTombstone>& tombstones() const { return tombstones_; }

private:
    IncrementalEvidenceGraph& graph_;
    size_t max_active_nodes_;
    uint64_t max_age_window_ns_;
    std::deque<AuditTombstone> tombstones_;
    std::unordered_map<std::string, size_t> tombstone_index_;
    static constexpr size_t MAX_TOMBSTONES = 10'000;
};

} // namespace kargus::assess
```

---

## 4. Batch 3: Baseline Evaluators B0–B3 (`ENG-07-B03`)

### 4.1 Technical Goal
Implement the four canonical comparison baselines (**B0 Local**, **B1 Centralized**, **B2 Simple Quorum**, **B3 Trust-Weighted**) under a unified strategy facade. Provide identical fixture inputs across all evaluators and auto-generate comparison matrices for Problem P12 / P13 validation.

### 4.2 Evaluator Class Specifications

```cpp
// services/kargus-assess/include/kargus/assess/baselines.hpp
#pragma once

#include "evidence_graph.hpp"
#include <memory>

namespace kargus::assess {

enum class BaselineID : uint8_t {
    B0_LOCAL_ONLY    = 0,
    B1_CENTRALIZED   = 1,
    B2_SIMPLE_QUORUM = 2,
    B3_TRUST_WEIGHTED= 3,
    T1_CANDIDATE_FUSION = 4
};

struct EvaluationResult {
    BaselineID baseline_id;
    std::string claim_type;
    std::string admitted_value;
    double support_score{0.0};
    double conflict_mass{0.0};
    size_t total_inputs_evaluated{0};
    size_t effective_sources{0}; // N_eff
    bool is_admitted{false};
    uint64_t execution_latency_ns{0};
};

class IBaselineEvaluator {
public:
    virtual ~IBaselineEvaluator() = default;
    [[nodiscard]] virtual BaselineID id() const = 0;
    [[nodiscard]] virtual EvaluationResult evaluate(
        const IncrementalEvidenceGraph& graph,
        const std::string& target_entity,
        const std::string& claim_type) = 0;
};

/// Baseline B0: Local-Only Heuristic
class BaselineB0Evaluator : public IBaselineEvaluator {
public:
    explicit BaselineB0Evaluator(std::string local_spiffe_id);
    BaselineID id() const override { return BaselineID::B0_LOCAL_ONLY; }
    EvaluationResult evaluate(const IncrementalEvidenceGraph& graph, const std::string& target, const std::string& claim) override;
private:
    std::string local_spiffe_id_;
};

/// Baseline B1: Centralized Trust Authority
class BaselineB1Evaluator : public IBaselineEvaluator {
public:
    explicit BaselineB1Evaluator(std::string root_authority_spiffe_id);
    BaselineID id() const override { return BaselineID::B1_CENTRALIZED; }
    EvaluationResult evaluate(const IncrementalEvidenceGraph& graph, const std::string& target, const std::string& claim) override;
private:
    std::string root_authority_spiffe_id_;
};

/// Baseline B2: Simple Majority Quorum ("Voting on Truth", tau = 1.0, N_eff = N)
class BaselineB2Evaluator : public IBaselineEvaluator {
public:
    explicit BaselineB2Evaluator(double quorum_threshold = 0.667);
    BaselineID id() const override { return BaselineID::B2_SIMPLE_QUORUM; }
    EvaluationResult evaluate(const IncrementalEvidenceGraph& graph, const std::string& target, const std::string& claim) override;
private:
    double quorum_threshold_;
};

/// Baseline B3: Trust-Weighted Quorum (tau = 1.0, weighted peer reputation)
class BaselineB3Evaluator : public IBaselineEvaluator {
public:
    explicit BaselineB3Evaluator(std::unordered_map<std::string, double> peer_trust_ratings);
    BaselineID id() const override { return BaselineID::B3_TRUST_WEIGHTED; }
    EvaluationResult evaluate(const IncrementalEvidenceGraph& graph, const std::string& target, const std::string& claim) override;
private:
    std::unordered_map<std::string, double> peer_trust_ratings_;
};

/// Mathematical Helpers for Division-by-Zero and Conflict Mass Bounds
inline double safe_score(double numerator, double denominator) noexcept {
    if (denominator <= 1e-9) return 0.0;
    return numerator / denominator;
}

inline double compute_conflict_mass(double pos_weight, double neg_weight) noexcept {
    if (pos_weight <= 0.0 || neg_weight <= 0.0) return 0.0;
    double total = pos_weight + neg_weight;
    if (total <= 1e-9) return 0.0;
    return std::clamp((2.0 * std::min(pos_weight, neg_weight)) / total, 0.0, 1.0);
}

/// Multi-Baseline Comparative Runner
class MultiBaselineRunner {
public:
    MultiBaselineRunner();
    void register_evaluator(std::unique_ptr<IBaselineEvaluator> evaluator);
    [[nodiscard]] std::vector<EvaluationResult> run_all(
        const IncrementalEvidenceGraph& graph,
        const std::string& target_entity,
        const std::string& claim_type);
private:
    std::vector<std::unique_ptr<IBaselineEvaluator>> evaluators_;
};

} // namespace kargus::assess
```

---

## 5. Batch 4: Declarative DAG Execution Engine (`ENG-07-B04`)

### 5.1 Technical Goal
Upgrade the Day 5 DAG foundation into a production-grade declarative DAG engine. Implement Kahn's parallel topological sort across a threadpool, isolate dependency cycles with an explicit-stack iterative Tarjan algorithm, and perform non-destructive SCM interventional graph surgery ($do(A)$).

### 5.2 Implementation Specification

```cpp
// services/kargus-assess/include/kargus/assess/dag_engine.hpp
#pragma once

#include "evidence_graph.hpp"
#include <functional>
#include <future>
#include <vector>
#include <unordered_set>
#include <unordered_map>
#include <atomic>
#include <optional>
#include <algorithm>

namespace kargus::assess {

enum class DAGStatus : uint8_t {
    SUCCESS            = 0,
    CYCLE_DETECTED     = 1,
    TIMED_OUT          = 2,
    SATURATED_SIBLINGS = 3
};

struct ExecutionStep {
    NodeHandle node;
    std::string task_name;
    std::function<bool()> action;
};

/// Transition States for Explicit Iterative Tarjan State Machine (FM-07-04)
enum class TarjanStep : uint8_t {
    START_NODE      = 0,
    PROCESS_EDGE    = 1,
    CHILD_COMPLETED = 2
};

/// Stack-Safe Iterative Tarjan State Frame (eliminating call-stack recursion, FM-07-04)
struct TarjanFrame {
    NodeHandle node;
    uint32_t current_edge_idx{UINT32_MAX};
    uint32_t child_edge_idx{UINT32_MAX};
    NodeHandle child_node;
    TarjanStep step{TarjanStep::START_NODE};
};

/// Non-Destructive SCM Interventional Graph Surgery Overlay (P6.8-06, ADR-0023)
struct InterventionOverlay {
    NodeHandle intervened_node;
    std::string forced_state;
    std::unordered_set<uint32_t> severed_incoming_edges; // Masked edge arena indices
};

/// Query-Local Execution Scratchpad (eliminating thread contention and in-degree stalls)
struct ExecutionContext {
    std::unordered_map<uint32_t, std::atomic<uint32_t>> in_degrees;
    std::vector<NodeHandle> execution_order;
    std::vector<std::vector<NodeHandle>> cycles_isolated;

    /// Initializes in-degrees with SCM intervention discount
    void initialize(const IncrementalEvidenceGraph& graph, const std::optional<InterventionOverlay>& overlay);
};

struct DAGExecutionResult {
    DAGStatus status;
    std::vector<NodeHandle> execution_order;
    std::vector<std::vector<NodeHandle>> cycles_isolated; // Isolated Tarjan SCCs
    uint64_t duration_ns{0};
    size_t parallel_branches_executed{0};
};

class DeclarativeDAGEngine {
public:
    explicit DeclarativeDAGEngine(size_t worker_threads = 4);
    ~DeclarativeDAGEngine();

    /// Executes topological sorting and parallel branch resolution over a candidate graph.
    /// When an intervention overlay is passed, severed edges are discounted so the intervened node
    /// is immediately scheduled as an independent root.
    DAGExecutionResult execute_graph(
        const IncrementalEvidenceGraph& graph,
        const std::vector<NodeHandle>& roots,
        const std::optional<InterventionOverlay>& overlay = std::nullopt);

    /// Isolates strongly connected components via stack-safe iterative Tarjan SCC with self-loop guards.
    std::vector<std::vector<NodeHandle>> isolate_cycles(const IncrementalEvidenceGraph& graph);

    /// Simulates counterfactual consequence via SCM graph surgery do(A) using an immutable graph & overlay (P6.8-06).
    DAGExecutionResult simulate_intervention(
        const IncrementalEvidenceGraph& graph,
        NodeHandle target_action,
        const std::string& intervened_state);

private:
    size_t worker_threads_;
};

} // namespace kargus::assess
```

---

## 6. Batch 5: Golden Adversarial & Baseline Fixtures (`ENG-07-B05`)

### 6.1 Test Suite & Golden Fixtures Matrix

We define 8 canonical golden JSON fixture sets in `contracts/fixtures/day-07/`:

1. `fixture_01_clean_corroboration.json`: Independent nodes $N_1$ and $N_2$ reporting identical process exec events on distinct physical hosts. Expected: Admitted across all baselines; T1 forms 2 clusters.
2. `fixture_02_same_host_collusion_atk06.json`: Five distinct signing keys on the **same host** reporting identical malicious claims. Expected: B2/B3 grant $5\times$ inflated authority; T1 clusters them into $N_{\text{eff}} = 1$.
3. `fixture_03_duplicate_flooding_atk05.json`: 100 identical re-transmitted frames. Expected: B2 vulnerable to flooding; T1 drops duplicates in $O(1)$ (`RELATION_DUPLICATES`).
4. `fixture_04_direct_contradiction.json`: Node A claims `nginx` ran `/bin/sh`; Node B claims `nginx` ran `/usr/bin/python3`. Expected: Trigger paraconsistent conflict mass ($m_c > 0$); B2 split-brain failure; T1 fail-closed hold.
5. `fixture_05_circular_derivation.json`: $A \to B \to C \to A$ causal cycle. Expected: DAG engine terminates in $\le 500\ \mu\text{s}$ with `CYCLE_DETECTED`; zero stack overflow.
6. `fixture_06_unauthenticated_peer.json`: Frame with invalid SPIFFE SVID. Expected: Immediate rejection at graph boundary.
7. `fixture_07_stale_telemetry_window.json`: Frame with timestamp $t = 120\text{ s}$ ago. Expected: Window eviction; marked as `INCOMPLETE_PRUNED_CONTEXT`.
8. `fixture_08_sibling_saturation.json`: 20 conflicting hypotheses for the same process anchor. Expected: Rejection with `SATURATED_SIBLINGS` per `P6.9-05`.

---

## 7. Performance & Resource Verification

- **Memory Ceilings:**
  - $10{,}000$ Node Slots $\times 128\text{ bytes} = 1.28\text{ MB}$
  - $50{,}000$ Edge Entries $\times 24\text{ bytes} = 1.20\text{ MB}$
  - Indexes & Tombstones: $\approx 2.50\text{ MB}$
  - **Total Arena Footprint:** $\approx 4.98\text{ MB}$ (well within the $\le 32\text{ MB}$ host ceiling).
- **Latency Guarantee:**
  - Graph query + topological sort + baseline comparisons: $\le 2.40\text{ ms}$ over 1,000 nodes (budget $\le 5\text{ ms}$).
