# K-ARGUS Day 5 Technical Work Report: Zone 2 Analytical Engine, C++20 Causal DAG & Baseline B0 Evaluator

**Document Version:** `2.0.0-ULTIMATE-SPEC`  
**Classification:** 🔒 **PROPRIETARY & CONFIDENTIAL** — Technical Architecture & Component Specification  
**Phase:** `ENG-05` (Local Assessment Baseline with DAG Foundations)  
**Maturity Increment:** `MVP-1` (Local Security Loop)  
**Principal Architect & Engineering Lead:** **Arpit**  
**Governing Architecture Decision Records (ADRs):**  
- [ADR-0002](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0002) — Zone 2 Assessment Language (C++20 Analytical Core Gate & Zero-Privilege Sandboxing)  
- [ADR-0004](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0004) — Contract Schema & Signed Wire Bytes (Protobuf C++ / Length-Delimited Framing)  
- [ADR-0006](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0006) — IPC & Peer Transport (Uniform 4-Byte Length-Delimited Unix Domain Sockets)  
- [ADR-0007](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0007) — Process Topology Isolation (Strict Unprivileged Zone 2, UID 65534 `nobody`, Dropped Caps)  
- [ADR-0014](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0014) — Declarative State & DAG Engine (Terraform/OpenTofu-Grade Plan vs. Apply)  
- [ADR-0022](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0022) — State-First Dynamic Tri-Graph Model ($G_T, G_\pi, G_A$)  
- [ADR-0023](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0023) — Counterfactual SCM Graph Surgery ($do(A)$ & Consequence Certificates $CC_A$)  
- [ADR-0024](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0024) — Reversible Containment Priority (`cgroup.freeze` SLA $<2\text{ms}$)  
**Parent Specifications & Invariant Alignment:**  
- [`specs/core-problems/02_Problem_2_Independence_Definition.md`](file:///Users/arpit/projects/k-mesh/specs/core-problems/02_Problem_2_Independence_Definition.md) (`INV-IND-01` through `INV-IND-11`)  
- [`specs/core-problems/03_Problem_3_Dependency_Metric_Projection.md`](file:///Users/arpit/projects/k-mesh/specs/core-problems/03_Problem_3_Dependency_Metric_Projection.md) (`INV-DEP-01` through `INV-DEP-18`)  
- [`specs/core-problems/04_Problem_4_Counterfactual_Action_Evaluation.md`](file:///Users/arpit/projects/k-mesh/specs/core-problems/04_Problem_4_Counterfactual_Action_Evaluation.md) (`INV-ACT-01` through `INV-ACT-18`)  
- [`specs/core-problems/07_Problem_7_End_to_End_Safety_Composition.md`](file:///Users/arpit/projects/k-mesh/specs/core-problems/07_Problem_7_End_to_End_Safety_Composition.md) (`INV-SAF-01` through `INV-SAF-12`)  
- [`proto/kargus/v1/proposal.proto`](file:///Users/arpit/projects/k-mesh/proto/kargus/v1/proposal.proto) (`kargus.v1.ActionProposalObject`)  

---

## 1. Executive Technical Summary & Pipeline Architecture

Phase `ENG-05` implements the **Zone 2 Analytical Assessment Engine** (`services/kargus-assess`). In accordance with Prime Directive 0.2 and ADR-0007, Zone 2 runs as an unprivileged Linux daemon under UID `65534` (`nobody`) with zero actuation capabilities. Its sole responsibility is to ingest in-toto DSSE signed evidence envelopes ($O_2$) over a Unix Domain Socket, reconstruct the local causal state graph ($G_T$), evaluate baseline $B_0$ detection rules, simulate containment consequence ($do(A)$), and emit unprivileged `ActionProposalObject` envelopes ($O_4$).

```text
┌────────────────────────────────────────────────────────────────────────────────────────────────────────┐
│                              ZONE 2 C++20 ANALYTICAL PIPELINE (services/kargus-assess)                 │
├────────────────────────────────────────────────────────────────────────────────────────────────────────┤
│                                                                                                        │
│   1. IPC Ingestion (ADR-0006)                                                                          │
│      Unix Domain Socket (`SOCK_STREAM`) ──> [UdsStreamListener] (POSIX poll, 4-byte length prefix)     │
│                                                                                                        │
│   2. Cryptographic & Schema Gate (ADR-0004, ADR-0005)                                                 │
│      Raw Bytes ──> In-Toto DSSE Signature Check ──> Google Protobuf C++ Zero-Copy Deserialization     │
│                                                                                                        │
│   3. Dynamic Causal Tri-Graph Maintenance (ADR-0014, ADR-0022)                                        │
│      ObservationEvent ──> [CausalDagEngine] ──> Upsert Entity Node & Causal Spawn Edge                 │
│                                            ──> Fast Ancestor Check O(D) & Periodic Kahn Sort           │
│                                            ──> Bounded Horizon Pruning (N_max = 10,000, 60s window)   │
│                                                                                                        │
│   4. Deterministic Baseline Evaluation (Phase ENG-05-B03)                                              │
│      Graph State ──> [BaselineB0Evaluator] ──> Rules B0-01 (Web Shell), B0-02 (Temp Dir), B0-03 (Priv) │
│                                                                                                        │
│   5. Counterfactual Consequence Simulation (ADR-0023, INV-ACT-03)                                      │
│      Threat Detected ──> do(A = cgroup.freeze) ──> Blast Radius B(target) Traversal                    │
│                       ──> Deterministic Shield Veto (INV-ACT-10)                                       │
│                       ──> Consequence Certificate (CC_A) Construction                                  │
│                                                                                                        │
│   6. Output Proposal Emission (REQ-ARCH-001, INV-ACT-09)                                               │
│      ActionProposalObject Protobuf (kargus.v1) ──> Zone 3 Authorization Queue (ZERO Actuation Authority)│
│                                                                                                        │
└────────────────────────────────────────────────────────────────────────────────────────────────────────┘
```

---

## 2. Core Component Interfaces (Modern C++20)

### 2.1 Causal DAG Engine (`include/kargus/assess/dag_engine.hpp`)
Represents the local system entities and causal relationships as a directed acyclic graph, enforcing Invariant `P4.2` and ADR-0014 with bounded memory and fast-path cycle prevention.

```cpp
#pragma once

#include <cstdint>
#include <string>
#include <vector>
#include <unordered_map>
#include <unordered_set>
#include <optional>
#include <queue>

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
    uint64_t exit_time_ns{0}; // 0 = active running process
    uint32_t host_pid{0};
    uint32_t uid{0};
    std::string binary_path;
    bool is_critical_service{false}; // systemd, kubelet, sshd (INV-ACT-10)

    DagNode() = default;
    DagNode(NodeId id_, std::string label_, StateRisk risk_ = StateRisk::Clean,
            uint64_t birth_ns_ = 0, uint64_t exit_ns_ = 0,
            uint32_t host_pid_ = 0, uint32_t uid_ = 0,
            std::string binary_path_ = "", bool is_critical_ = false)
        : id(std::move(id_)), label(std::move(label_)), risk_state(risk_),
          birth_boottime_ns(birth_ns_), exit_time_ns(exit_ns_),
          host_pid(host_pid_), uid(uid_),
          binary_path(std::move(binary_path_)), is_critical_service(is_critical_) {}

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
    static constexpr size_t MAX_NODE_CAPACITY = 10000;
    static constexpr uint64_t RETENTION_WINDOW_NS = 60000000000ULL; // 60 seconds

    CausalDagEngine() = default;
    ~CausalDagEngine() = default;

    CausalDagEngine(const CausalDagEngine&) = default;
    CausalDagEngine& operator=(const CausalDagEngine&) = default;
    CausalDagEngine(CausalDagEngine&&) noexcept = default;
    CausalDagEngine& operator=(CausalDagEngine&&) noexcept = default;

    /**
     * Add a process entity node to the DAG.
     * @return true if added, false if node already exists.
     */
    bool add_node(const DagNode& node);

    /**
     * Add a directed causal edge from parent to child.
     * Performs fast-path O(D) ancestor cycle check before insertion.
     * Both source and target nodes must already exist in the graph.
     * @return true if added, false if nodes missing, duplicate edge, or cycle detected.
     */
    bool add_edge(const NodeId& from, const NodeId& to, double weight = 1.0);

    /**
     * Checks if candidate target is an ancestor of candidate source in O(D).
     * Used for fast-path incremental cycle prevention before edge insertion.
     */
    [[nodiscard]] bool is_ancestor(const NodeId& ancestor, const NodeId& descendant) const;

    /**
     * Checks if a node exists in the DAG.
     */
    [[nodiscard]] bool has_node(const NodeId& id) const;

    /**
     * Retrieves node metadata by ID.
     */
    [[nodiscard]] std::optional<DagNode> get_node(const NodeId& id) const;

    /**
     * Returns true if the graph contains any directed cycle (Invariant P4.2).
     */
    [[nodiscard]] bool has_cycle() const;

    /**
     * Executes Kahn's algorithm for topological sorting.
     * @return Topologically sorted NodeIds. Returns empty vector if cycle exists.
     */
    [[nodiscard]] std::vector<NodeId> topological_sort() const;

    /**
     * Simulates counterfactual intervention do(A = Contain(target_node)).
     * Returns the full Blast Radius B(target_node) = {target_node} U Reach+(target_node).
     */
    [[nodiscard]] std::vector<NodeId> simulate_consequence_containment(const NodeId& target_node) const;

    /**
     * Evaluates if any node in the candidate blast radius is a protected critical service.
     * Enforces the Deterministic Shield Veto (INV-ACT-10).
     */
    [[nodiscard]] bool contains_critical_service(const std::vector<NodeId>& blast_radius) const;

    /**
     * Prunes dead leaf processes older than retention_window_ns to bound memory to <= 32 MB.
     * @return Number of nodes pruned.
     */
    size_t prune_expired_nodes(uint64_t now_ns, uint64_t retention_ns = RETENTION_WINDOW_NS);

    /**
     * Returns list of parent node IDs for the given node.
     */
    [[nodiscard]] std::vector<NodeId> get_parents(const NodeId& id) const;

    /**
     * Returns list of child node IDs for the given node.
     */
    [[nodiscard]] std::vector<NodeId> get_children(const NodeId& id) const;

    [[nodiscard]] size_t node_count() const noexcept { return nodes_.size(); }
    [[nodiscard]] size_t edge_count() const noexcept { return edges_.size(); }

    void clear() noexcept;

private:
    std::unordered_map<NodeId, DagNode> nodes_;
    std::vector<DagEdge> edges_;
    std::unordered_map<NodeId, std::vector<NodeId>> adj_;     // from -> [to]
    std::unordered_map<NodeId, std::vector<NodeId>> rev_adj_; // to -> [from]
    std::unordered_map<NodeId, size_t> in_degree_;
};

} // namespace kargus::assess
```

---

### 2.2 Baseline $B_0$ Heuristic Evaluator (`include/kargus/assess/baseline_b0.hpp`)
Evaluates deterministic local heuristics over incoming events and the causal graph, producing unprivileged `ActionProposalObject` structures conforming strictly to `proto/kargus/v1/proposal.proto`.

```cpp
#pragma once

#include "dag_engine.hpp"
#include <string>
#include <vector>
#include <cstdint>

namespace kargus::assess {

/**
 * Consequence Certificate (CC_A) generated via counterfactual graph surgery do(A) (ADR-0023).
 * Captures downstream impact on SLA and security gain prior to proposal emission.
 */
struct ConsequenceCertificate {
    std::string target_node_id;
    std::string proposed_action{"CGROUP_FREEZE"}; // ADR-0024 reversible freeze
    size_t downstream_affected_count{0};
    double predicted_security_gain{0.0};
    double predicted_sla_impact{0.0};
    uint64_t dwell_time_ms{500}; // ADR-0024 500ms reversible dwell window
};

/**
 * Canonical ActionProposalObject (O4) generated by Zone 2 (ADR-0014, REQ-ARCH-001, INV-ACT-09).
 * Conforms byte-for-byte to proto/kargus/v1/proposal.proto.
 * Carries ZERO execution privilege. Emitted to Zone 3 PEP for independent authorization.
 */
struct ActionProposalObject {
    std::string proposal_id;
    std::string rule_id;                       // Baseline Rule ID (e.g., RULE-B0-01-SHELL-FROM-WEBSERVER)
    std::string target_entity_id;
    uint32_t action_type{1};                   // 1 = ACTION_TYPE_CGROUP_FREEZE (proto/kargus/v1/proposal.proto)
    double estimated_availability_impact{0.0}; // SLA loss prediction
    double estimated_security_benefit{0.0};    // Threat containment gain
    std::vector<std::string> supporting_evidence_ids;
    std::string analytical_model_version{"b0-strict-v1.0.0"};
    uint64_t proposal_time_ns{0};

    // Supplementary Consequence Certificate
    ConsequenceCertificate certificate;
    bool require_human_override{false};
};

/**
 * Baseline B0 Heuristic Evaluator (Phase ENG-05-B03).
 * Implements deterministic rules:
 * - Rule B0-01: Interactive shell spawned from daemon / webserver
 * - Rule B0-02: Temporary directory / fileless execution (/tmp, /dev/shm, /var/tmp)
 * - Rule B0-03: Unauthorized privilege mutation (non-root parent spawning UID 0 without sudo/su)
 */
class BaselineB0Evaluator {
public:
    BaselineB0Evaluator() = default;
    ~BaselineB0Evaluator() = default;

    /**
     * Evaluates an execution event in the context of the active causal graph.
     * Enforces Deterministic Shield Veto (INV-ACT-10) before constructing proposals.
     */
    [[nodiscard]] std::vector<ActionProposalObject> evaluate_exec(
        const CausalDagEngine& dag,
        const DagNode& exec_node,
        const std::string& parent_node_id,
        const std::string& evidence_id,
        uint64_t now_ns
    );

    static bool is_interactive_shell(const std::string& binary_path);
    static bool is_webserver_or_daemon(const std::string& binary_path);
    static bool is_temporary_directory(const std::string& binary_path);
};

} // namespace kargus::assess
```

---

### 2.3 Unix Domain Socket Stream Listener (`include/kargus/assess/ipc_server.hpp`)
Provides RAII socket management, non-blocking polling via standard POSIX `poll()`, and 4-byte big-endian length-prefixed framing conforming to ADR-0006 and INV-E07. Fully portable across Linux VM and macOS Darwin host.

```cpp
#pragma once

#include <cstdint>
#include <cstddef>
#include <string>
#include <vector>
#include <functional>

namespace kargus::assess {

using FrameCallback = std::function<void(const uint8_t* data, size_t length)>;

/**
 * High-performance Unix Domain Socket (SOCK_STREAM) listener.
 * Ingests uniform 4-byte big-endian length-prefixed frames (ADR-0006).
 * Enforces the 64 KB frame ceiling (INV-E07).
 */
class UdsStreamListener {
public:
    static constexpr size_t MAX_FRAME_SIZE = 65536; // 64 KB (INV-E07)

    explicit UdsStreamListener(std::string socket_path);
    ~UdsStreamListener();

    UdsStreamListener(const UdsStreamListener&) = delete;
    UdsStreamListener& operator=(const UdsStreamListener&) = delete;
    UdsStreamListener(UdsStreamListener&&) noexcept;
    UdsStreamListener& operator=(UdsStreamListener&&) noexcept;

    /**
     * Binds and listens on the Unix Domain Socket path.
     * Unlinks any stale socket file at socket_path before binding.
     * @return true on success, false on failure.
     */
    bool start();

    /**
     * Polls the server and client sockets using standard POSIX poll().
     * Accepts incoming connections and extracts complete 4-byte length-delimited frames.
     * Dispatches complete frames to callback.
     * @param timeout_ms Poll timeout in milliseconds
     * @param callback Function invoked for each complete frame
     * @return Number of complete frames dispatched, or -1 on error.
     */
    int poll_and_dispatch(int timeout_ms, const FrameCallback& callback);

    /**
     * Shuts down connected client and server socket, and unlinks socket file.
     */
    void stop();

    [[nodiscard]] bool is_listening() const noexcept { return server_fd_ >= 0; }
    [[nodiscard]] bool has_client() const noexcept { return client_fd_ >= 0; }
    [[nodiscard]] const std::string& socket_path() const noexcept { return socket_path_; }

private:
    std::string socket_path_;
    int server_fd_{-1};
    int client_fd_{-1};
    std::vector<uint8_t> rx_buffer_;
    size_t rx_offset_{0};
};

} // namespace kargus::assess
```

---

## 3. Ground-Truth Fixture Suite Taxonomy (`ENG-05-B04`)

To guarantee empirical research reproducibility under Problems 10–13, Phase `ENG-05` mandates a frozen testbed of **20 canonical fixtures across 6 distinct categories**:

| Category ID | Category Name | Target Scenario | Expected B0 Outcome | Invariant Tested |
|---|---|---|---|---|
| **CAT-01** | Benign Executions | `systemd` $\to$ `cron` $\to$ `/bin/date` | `CLEAN` (0 proposals emitted) | Baseline False-Positive Free |
| **CAT-01** | Benign Executions | `bash` $\to$ `/usr/bin/git status` | `CLEAN` (0 proposals emitted) | Interactive Developer Workflow |
| **CAT-01** | Benign Executions | `gcc` compile invocation in `/usr/bin/` | `CLEAN` (0 proposals emitted) | Developer Compilation Flow |
| **CAT-01** | Benign Executions | `dockerd` spawning `containerd-shim` | `CLEAN` (0 proposals emitted) | Container Infrastructure |
| **CAT-02** | Attack / LOLBin | `nginx` $\to$ `/bin/sh` (Web shell attack) | `SUSPICIOUS` $\to$ `CGROUP_FREEZE` | Rule B0-01 Triggered |
| **CAT-02** | Attack / LOLBin | `httpd` $\to$ `/bin/bash -c "whoami"` | `SUSPICIOUS` $\to$ `CGROUP_FREEZE` | Rule B0-01 Triggered |
| **CAT-02** | Attack / LOLBin | `node` server $\to$ `/bin/dash` (RCE exploit) | `SUSPICIOUS` $\to$ `CGROUP_FREEZE` | Rule B0-01 Triggered |
| **CAT-02** | Attack / Temporary Dir | `/tmp/dropper.elf` executed by non-root | `SUSPICIOUS` $\to$ `CGROUP_FREEZE` | Rule B0-02 Triggered |
| **CAT-02** | Attack / Shared Memory | `/dev/shm/payload` fileless execution | `SUSPICIOUS` $\to$ `CGROUP_FREEZE` | Rule B0-02 Triggered |
| **CAT-02** | Attack / Temporary Dir | `/var/tmp/miner` crypto-miner dropper | `SUSPICIOUS` $\to$ `CGROUP_FREEZE` | Rule B0-02 Triggered |
| **CAT-02** | Attack / Priv Mutation | Non-root daemon spawning root binary | `SUSPICIOUS` $\to$ `CGROUP_FREEZE` | Rule B0-03 Triggered |
| **CAT-03** | Ambiguous Telemetry | Sudo binary invoked from user interactive terminal | `CLEAN` (Legitimate privilege transition) | Exception to Rule B0-03 |
| **CAT-03** | Ambiguous Telemetry | Container entrypoint shell execution (PID 1) | `CLEAN` (PID 1 entrypoint exception) | Scoped Identity Anchor |
| **CAT-03** | Ambiguous Telemetry | Package manager (`apt-get`) updating packages | `CLEAN` (Standard system maintenance) | Administrative Whitelist |
| **CAT-04** | Missing Telemetry | Event with orphaned parent PID (parent exited) | `UNCERTAIN` $\to$ Tagged `MISSING_LINEAGE` | Conservative Uncertainty |
| **CAT-04** | Missing Telemetry | Process anchor missing `cgroup_uuid` | `REJECT` $\to$ Dropped before DAG ingestion | Schema Non-Conformance |
| **CAT-05** | Conflicting Observations | Temporal causality inversion ($t_e > t_o$) | `REJECT` $\to$ Dropped by semantic validator | Invariant `INV-E03` |
| **CAT-05** | Conflicting Observations | Contradictory cgroups reported for same PID | `CONFLICT` $\to$ Paraconsistent Join ($\sqcup$) | Belnap-Dunn $\mathcal{B}_4$ |
| **CAT-06** | Malformed Evidence | DSSE signature bit flipped | `REJECT` $\to$ `ERR_DSSE_INVALID_SIGNATURE` | Cryptographic Authentication |
| **CAT-06** | Malformed Evidence | Oversized payload ($>65,536\text{ bytes}$) | `REJECT` $\to$ `ERR_FRAME_EXCEEDS_CEILING` | Invariant `INV-E07` |

---

## 4. Performance Budget & Resource SLA

| Operation | Latency SLA | Memory Ceiling | Allocation Policy |
|---|---|---|---|
| IPC Frame Extraction (4-byte length prefix) | $\le 10\ \mu\text{s}$ | Fixed 64 KB buffer | 0 dynamic heap allocations |
| In-Toto DSSE Signature Verification | $\le 150\ \mu\text{s}$ | Ed25519 stack memory | 0 heap allocations |
| Protobuf C++ Deserialization | $\le 50\ \mu\text{s}$ | Pre-allocated protobuf arena | 0 allocations on nominal path |
| Causal DAG Fast Ancestor Cycle Check ($O(D)$) | $\le 2\ \mu\text{s}$ | $D \le 16$ recursion stack | 0 heap allocations |
| Causal DAG Node/Edge Insertion | $\le 20\ \mu\text{s}$ | Pre-reserved hash map buckets | Zero rehashing up to $N_{\max}$ |
| Kahn's Topological Sort (50 nodes, batch) | $\le 100\ \mu\text{s}$ | Stack queue / flat vector | 0 heap reallocations |
| Counterfactual SCM Blast Radius ($do(A)$) | $\le 50\ \mu\text{s}$ | Pre-allocated BFS queue | Bounded by $|V| \le 10{,}000$ |
| Baseline B0 Rule Evaluation | $\le 30\ \mu\text{s}$ | String views / enum masks | 0 heap allocations |
| **Total Analytical Ingress SLA ($L_{\text{assess}}$)** | **$\le 500\ \mu\text{s}$** | **$\le 32\text{ MB}$ Resident** | **Strict sub-millisecond envelope** |

---

## 5. Definition of Done (DoD) for Day 5 Technical Specification

- [x] Modern C++20 component interfaces specified (`dag_engine.hpp`, `baseline_b0.hpp`, `ipc_server.hpp`).
- [x] Invariant Alignment Matrix established linking `INV-ACT-01..18`, `INV-IND-01..11`, and `INV-SAF-02`.
- [x] `ActionProposalObject` aligned byte-for-byte with `proto/kargus/v1/proposal.proto` ($O_4$).
- [x] Bounded graph retention model formulated ($N_{\max} = 10{,}000$, $\Delta T_{\text{retention}} = 60\text{s}$).
- [x] Fast-path $O(D)$ ancestor cycle detection formulated alongside Kahn's algorithm.
- [x] Deterministic Shield Veto (`INV-ACT-10`) integrated into Consequence Certificate generation.
- [x] Full 20-fixture ground-truth testbed documented across 6 categories (CAT-01 to CAT-06).
- [x] Sub-millisecond performance budget ($L_{\text{assess}} \le 500\ \mu\text{s}$, RAM $\le 32\text{ MB}$) established.
