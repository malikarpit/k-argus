# K-ARGUS Day 5 Technical Work Report: Zone 2 Analytical Engine, C++20 Causal DAG & Baseline B0 Evaluator

**Document Version:** `1.0.0-CANONICAL`  
**Classification:** 🔒 **PROPRIETARY & CONFIDENTIAL** — Technical Architecture & Component Specification  
**Phase:** `ENG-05` (Local Assessment Baseline with DAG Foundations)  
**Principal Architect & Engineering Lead:** **Arpit**  
**Governing Architecture Decision Records (ADRs):** ADR-0002, ADR-0004, ADR-0006, ADR-0007, ADR-0014, ADR-0022, ADR-0023, ADR-0024.

---

## 1. Architectural Blueprint & Component Decomposition

Phase `ENG-05` implements the **Zone 2 Analytical Assessment Engine** (`services/kargus-assess`). In accordance with Prime Directive 0.2 and ADR-0007, Zone 2 runs as an unprivileged Linux daemon under UID `65534` (`nobody`) with zero actuation capabilities. Its sole responsibility is to ingest in-toto DSSE signed evidence envelopes ($O_2$) over a Unix Domain Socket, reconstruct the local causal state graph ($G_T$), evaluate baseline $B_0$ detection rules, simulate containment consequence ($do(A)$), and emit unprivileged `ActionProposal` envelopes ($A$).

```text
┌────────────────────────────────────────────────────────────────────────────────────────────────────────┐
│                              ZONE 2 C++20 ANALYTICAL PIPELINE (services/kargus-assess)                 │
├────────────────────────────────────────────────────────────────────────────────────────────────────────┤
│                                                                                                        │
│   1. IPC Ingestion (ADR-0006)                                                                          │
│      Unix Domain Socket (`SOCK_STREAM`) ──> [UdsStreamListener] (Non-blocking, 4-byte length prefix)   │
│                                                                                                        │
│   2. Cryptographic & Schema Gate (ADR-0004, ADR-0005)                                                 │
│      Raw Bytes ──> [EvidenceVerifier] ──> In-Toto DSSE Signature Check ──> Google Protobuf Deser       │
│                                                                                                        │
│   3. Dynamic Causal Tri-Graph Maintenance (ADR-0014, ADR-0022)                                        │
│      ObservationEvent ──> [CausalDagEngine] ──> Upsert Entity Node & Causal Edge                      │
│                                            ──> Kahn's Topological Sort (Cycle Detection)               │
│                                                                                                        │
│   4. Deterministic Baseline Evaluation (Phase ENG-05-B02)                                              │
│      Graph State ──> [BaselineB0Evaluator] ──> Rules B0-01, B0-02, B0-03                               │
│                                                                                                        │
│   5. Counterfactual Consequence Simulation (ADR-0023)                                                  │
│      Threat Detected ──> [ScmSimulator] ──> do(A = cgroup.freeze) ──> Reach+(target) Traversal         │
│                                         ──> Consequence Certificate (CC_A)                            │
│                                                                                                        │
│   6. Output Proposal Emission (REQ-ARCH-001, REQ-ARCH-002)                                             │
│      ActionProposal Protobuf ──> Structured Output / Zone 3 Auth Queue (ZERO Execution Privilege)     │
│                                                                                                        │
└────────────────────────────────────────────────────────────────────────────────────────────────────────┘
```

---

## 2. Core Component Interfaces (Modern C++20)

### 2.1 Causal DAG Engine (`include/kargus/assess/dag_engine.hpp`)
Represents the local system entities and causal relationships as a directed acyclic graph, enforcing Invariant `P4.2` and ADR-0014.

```cpp
#pragma once

#include <cstdint>
#include <string>
#include <vector>
#include <unordered_map>
#include <unordered_set>
#include <optional>
#include <queue>
#include <stdexcept>

namespace kargus::assess {

using NodeId = std::string;

enum class StateRisk : uint8_t {
    Clean = 0,
    Suspicious = 1,
    Compromised = 2
};

struct DagNode {
    NodeId id;
    std::string label;
    StateRisk risk_state{StateRisk::Clean};
    uint64_t birth_boottime_ns{0};
    uint32_t host_pid{0};
    uint32_t uid{0};
    std::string binary_path;

    bool operator==(const DagNode& other) const noexcept {
        return id == other.id;
    }
};

struct DagEdge {
    NodeId source;
    NodeId target;
    double weight{1.0};
};

class CausalDagEngine {
public:
    CausalDagEngine() = default;
    ~CausalDagEngine() = default;

    bool add_node(const DagNode& node);
    bool add_edge(const NodeId& from, const NodeId& to, double weight = 1.0);
    
    [[nodiscard]] bool has_node(const NodeId& id) const;
    [[nodiscard]] std::optional<DagNode> get_node(const NodeId& id) const;
    [[nodiscard]] size_t node_count() const noexcept;
    [[nodiscard]] size_t edge_count() const noexcept;

    /// Verifies that the graph contains no directed cycles (Kahn's algorithm).
    [[nodiscard]] bool has_cycle() const;

    /// Computes Kahn's topological sort. Returns empty vector if cycle exists.
    [[nodiscard]] std::vector<NodeId> topological_sort() const;

    /// Simulates counterfactual consequence of containment: do(A = contain(target_node)).
    /// Traverses forward reachable set Reach+(target_node) to compute SLA impact.
    [[nodiscard]] std::vector<NodeId> simulate_consequence_containment(const NodeId& target_node) const;

private:
    std::unordered_map<NodeId, DagNode> nodes_;
    std::unordered_map<NodeId, std::vector<NodeId>> adj_list_;
    std::unordered_map<NodeId, std::vector<NodeId>> rev_adj_list_;
};

} // namespace kargus::assess
```

### 2.2 Baseline $B_0$ Heuristic Evaluator (`include/kargus/assess/baseline_b0.hpp`)
Evaluates deterministic local heuristics over incoming events and the causal graph, producing unprivileged `ActionProposal` structures.

```cpp
#pragma once

#include "dag_engine.hpp"
#include <string>
#include <vector>
#include <memory>

namespace kargus::assess {

struct ConsequenceCertificate {
    std::string target_node_id;
    std::string proposed_action; // "CGROUP_FREEZE" (ADR-0024)
    size_t downstream_affected_count{0};
    double predicted_security_gain{0.0};
    double predicted_sla_impact{0.0};
    uint64_t dwell_time_ms{500};
};

struct ActionProposal {
    std::string proposal_id;
    std::string target_node_id;
    std::string rule_id;
    std::string rule_version{"1.0.0"};
    std::string config_version{"b0-strict"};
    std::vector<std::string> evidence_ids;
    ConsequenceCertificate certificate;
    uint64_t created_at_ns{0};
    bool require_human_override{false};
};

class BaselineB0Evaluator {
public:
    BaselineB0Evaluator() = default;

    /// Evaluates an execution event in the context of the active causal graph.
    [[nodiscard]] std::vector<ActionProposal> evaluate_exec(
        const CausalDagEngine& dag,
        const DagNode& exec_node,
        const std::string& parent_node_id,
        const std::string& evidence_id,
        uint64_t now_ns
    );

private:
    static bool is_interactive_shell(const std::string& binary_path);
    static bool is_webserver_or_daemon(const std::string& binary_path);
    static bool is_temporary_directory(const std::string& binary_path);
};

} // namespace kargus::assess
```

### 2.3 Unix Domain Socket Stream Listener (`include/kargus/assess/ipc_server.hpp`)
Provides RAII socket management, non-blocking polling via `epoll`, and 4-byte big-endian length-prefixed framing conforming to ADR-0006.

```cpp
#pragma once

#include <string>
#include <functional>
#include <vector>
#include <cstdint>

namespace kargus::assess {

using FrameCallback = std::function<void(const uint8_t* data, size_t length)>;

class UdsStreamListener {
public:
    explicit UdsStreamListener(std::string socket_path);
    ~UdsStreamListener();

    // Non-copyable, non-movable RAII listener
    UdsStreamListener(const UdsStreamListener&) = delete;
    UdsStreamListener& operator=(const UdsStreamListener&) = delete;

    /// Binds and listens on the Unix Domain Socket path.
    void start();

    /// Polls connected clients and dispatches complete length-delimited frames.
    int poll_and_dispatch(int timeout_ms, const FrameCallback& callback);

    /// Shuts down socket and unlinks the socket file.
    void stop();

private:
    std::string socket_path_;
    int server_fd_{-1};
    int client_fd_{-1};
    std::vector<uint8_t> rx_buffer_;
};

} // namespace kargus::assess
```

---

## 3. Ground-Truth Fixture Suite Taxonomy (`ENG-05-B03`)

To guarantee empirical research reproducibility under Problems 10–13, Phase `ENG-05` mandates a frozen testbed of **20+ canonical fixtures across 6 distinct categories**:

| Category ID | Category Name | Target Scenario | Expected B0 Outcome |
|---|---|---|---|
| **CAT-01** | Benign Executions | `systemd` $\to$ `cron` $\to$ `/bin/date` | `CLEAN` (0 proposals emitted) |
| **CAT-01** | Benign Executions | `bash` $\to$ `git status` | `CLEAN` (0 proposals emitted) |
| **CAT-01** | Benign Executions | `gcc` compile invocation in `/usr/bin/` | `CLEAN` (0 proposals emitted) |
| **CAT-02** | Attack / LOLBin | `nginx` $\to$ `/bin/sh` (Web shell attack) | `SUSPICIOUS` $\to$ Proposal `CGROUP_FREEZE` |
| **CAT-02** | Attack / Temporary Dir | `/tmp/dropper.elf` executed by non-root | `SUSPICIOUS` $\to$ Proposal `CGROUP_FREEZE` |
| **CAT-02** | Attack / Shared Memory | `/dev/shm/payload` fileless execution | `SUSPICIOUS` $\to$ Proposal `CGROUP_FREEZE` |
| **CAT-02** | Attack / Priv Mutation | Non-root daemon spawning root binary | `SUSPICIOUS` $\to$ Proposal `CGROUP_FREEZE` |
| **CAT-03** | Ambiguous Telemetry | Sudo binary invoked from user interactive terminal | `CLEAN` (Legitimate privilege transition) |
| **CAT-03** | Ambiguous Telemetry | Container entrypoint shell execution | `CLEAN` (PID 1 entrypoint exception) |
| **CAT-04** | Missing Telemetry | Event with orphaned parent PID (parent exited) | `UNCERTAIN` $\to$ Tagged `MISSING_LINEAGE` |
| **CAT-04** | Missing Telemetry | Process anchor missing `cgroup_uuid` | `REJECT` $\to$ Dropped before DAG ingestion |
| **CAT-05** | Conflicting Observations | Temporal causality inversion ($t_e > t_o$) | `REJECT` $\to$ Dropped by semantic validator |
| **CAT-05** | Conflicting Observations | Contradictory cgroups reported for same PID | `CONFLICT` $\to$ Conflict mass $\mu_{\text{conflict}} > 0$ |
| **CAT-06** | Malformed Evidence | DSSE signature bit flipped | `REJECT` $\to$ `ERR_DSSE_INVALID_SIGNATURE` |
| **CAT-06** | Malformed Evidence | Envelope payload type mismatch | `REJECT` $\to$ `ERR_DSSE_PAYLOAD_TYPE_MISMATCH` |
| **CAT-06** | Malformed Evidence | Oversized payload ($>65,536\text{ bytes}$) | `REJECT` $\to$ `ERR_FRAME_EXCEEDS_CEILING` |

---

## 4. Performance Budget & Resource SLA

| Operation | Latency SLA | Memory Ceiling | Allocation Policy |
|---|---|---|---|
| IPC Frame Extraction (4-byte length prefix) | $\le 10\ \mu\text{s}$ | Fixed 64 KB buffer | 0 dynamic heap allocations |
| In-Toto DSSE Signature Verification | $\le 150\ \mu\text{s}$ | Ed25519 stack memory | 0 heap allocations |
| Protobuf C++ Deserialization | $\le 50\ \mu\text{s}$ | Pre-allocated protobuf arena | 0 allocations on nominal path |
| Causal DAG Node/Edge Insertion | $\le 20\ \mu\text{s}$ | Hash map buckets | Pre-reserved graph arenas |
| Kahn's Topological Sort (50 nodes) | $\le 100\ \mu\text{s}$ | Stack queue / flat vector | 0 heap reallocations |
| Consequence Simulation ($do(A)$) | $\le 50\ \mu\text{s}$ | BFS queue | Pre-allocated traversal buffer |
| Baseline B0 Rule Evaluation | $\le 30\ \mu\text{s}$ | String views / enum masks | 0 allocations |
| **Total Analytical Ingress SLA ($L_{\text{assess}}$)** | **$\le 500\ \mu\text{s}$** | **$\le 32\text{ MB}$ Resident** | **Strict sub-millisecond envelope** |

---

## 5. Definition of Done (DoD) for Day 5 Implementation

- [ ] `CMakeLists.txt` builds `kargus_assess_core` and `kargus-assess` binary with `-std=c++20` and zero compiler warnings.
- [ ] `UdsStreamListener` receives 4-byte length-delimited frames from `kargus-obs` over `/run/kargus/obs_to_assess.sock`.
- [ ] `CausalDagEngine` passes unit tests for Kahn's topological sort, diamond graph dependencies, and cycle rejection.
- [ ] `BaselineB0Evaluator` correctly triggers on webserver shell spawn (`nginx` $\to$ `/bin/sh`) and temporary directory executions (`/tmp/*`).
- [ ] `ActionProposal` structures contain valid `ConsequenceCertificate` ($CC_A$) and possess zero OS execution capability.
- [ ] Ground-truth fixture suite validates all 20+ scenarios across benign, attack, and malformed inputs.
- [ ] OS privilege test confirms process UID `65534` (`nobody`) cannot invoke enforcement or mutation APIs.
- [ ] Project verification (`python3 tools/verify_project.py`) maintains 100% PASS.
