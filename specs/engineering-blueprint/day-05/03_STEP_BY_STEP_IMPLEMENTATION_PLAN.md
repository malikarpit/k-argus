# K-ARGUS Day 5 Step-by-Step Implementation Plan: Zone 2 C++20 Analytical Engine, Causal DAG & Baseline B0 Evaluator

**Document Version:** `2.0.0-ULTIMATE-PLAN`  
**Classification:** 🔒 **PROPRIETARY & CONFIDENTIAL** — Operational Implementation Guide  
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

## 1. Executive Summary & Sprint Goal

The goal of Day 5 is to implement and verify the **Zone 2 Analytical Assessment Engine** in modern C++20 (`services/kargus-assess`). In accordance with Prime Directive 0.2 and ADR-0007, Zone 2 executes strictly unprivileged (UID 65534 `nobody`, dropped capabilities, seccomp sandboxing), maintaining an in-memory Causal Dependency DAG ($G_T$), evaluating the deterministic baseline $B_0$ detection rules, simulating containment consequence ($do(A)$), and emitting unprivileged `ActionProposalObject` envelopes ($O_4$) with Consequence Certificates ($CC_A$).

The implementation is partitioned into **6 discrete, sequential batches**:

```text
┌────────────────────────────────────────────────────────────────────────────────────────────────────────┐
│                                 DAY 5 SPRINT BATCH PROGRESSION (ENG-05)                                │
├────────────────────────────────────────────────────────────────────────────────────────────────────────┤
│                                                                                                        │
│   Batch 1: C++20 IPC Socket Listener (services/kargus-assess/src/ipc_server.cpp)                       │
│            • Uniform 4-byte length-delimited UDS stream socket receiver (ADR-0006)                     │
│            • POSIX poll event loop, 64 KB frame ceiling check (INV-E07)                                │
│                                                                                                        │
│   Batch 2: Causal DAG Engine Foundations & Fast-Path Cycle Prevention (dag_engine.hpp / .cpp)          │
│            • Entity nodes, causal edges, O(D) ancestor reachability check, Kahn topological sort       │
│            • Bounded retention pruning (N_max = 10,000, 60s window) to defeat fork bombs               │
│                                                                                                        │
│   Batch 3: Baseline B0 Heuristic Evaluator (baseline_b0.hpp / .cpp)                                    │
│            • Rules B0-01 (shell spawn), B0-02 (temp dir), B0-03 (privilege mutation)                  │
│            • Counterfactual SCM surgery do(A) & Deterministic Shield Veto (INV-ACT-10)                 │
│            • Emits ActionProposalObject with ConsequenceCertificate (ZERO execution authority)        │
│                                                                                                        │
│   Batch 4: Comprehensive C++20 Unit Test Suite (tests/test_dag.cpp, tests/test_b0.cpp)                 │
│            • 20+ test scenarios across diamond graphs, cycles, LOLBin detection, and false positives   │
│                                                                                                        │
│   Batch 5: Daemon Integration & OS Privilege Quarantine Verification (src/main.cpp)                    │
│            • Stream signed DSSE evidence from kargus-obs to kargus-assess over UDS socket              │
│            • OS privilege test validating UID 65534 and dropped Linux capabilities                     │
│                                                                                                        │
│   Batch 6: Human Verification & Gated Commit Protocol (NO AUTO-COMMIT)                                 │
│            • Run full test matrix (CMake tests, Cargo tests, verify_project.py)                        │
│            • Present diffs and test results to Arpit for explicit review                               │
│                                                                                                        │
└────────────────────────────────────────────────────────────────────────────────────────────────────────┘
```

---

## 2. Detailed Batch Work Breakdown & Code Specifications

### Batch 1: C++20 IPC Socket Listener (`ENG-05-B01`)

#### 1.1 Goal
Implement a high-performance, non-blocking Unix Domain Socket (`SOCK_STREAM`) listener in C++20 that receives uniform 4-byte big-endian length-prefixed frames streamed by `kargus-obs` (ADR-0006), fully portable across Linux and macOS Darwin.

#### 1.2 Target Files
- `services/kargus-assess/include/kargus/assess/ipc_server.hpp`
- `services/kargus-assess/src/ipc_server.cpp`

#### 1.3 Concrete Code Implementation

```cpp
// services/kargus-assess/include/kargus/assess/ipc_server.hpp
#pragma once

#include <cstdint>
#include <cstddef>
#include <string>
#include <vector>
#include <functional>

namespace kargus::assess {

using FrameCallback = std::function<void(const uint8_t* data, size_t length)>;

class UdsStreamListener {
public:
    static constexpr size_t MAX_FRAME_SIZE = 65536; // 64 KB (INV-E07)

    explicit UdsStreamListener(std::string socket_path);
    ~UdsStreamListener();

    UdsStreamListener(const UdsStreamListener&) = delete;
    UdsStreamListener& operator=(const UdsStreamListener&) = delete;
    UdsStreamListener(UdsStreamListener&&) noexcept;
    UdsStreamListener& operator=(UdsStreamListener&&) noexcept;

    bool start();
    int poll_and_dispatch(int timeout_ms, const FrameCallback& callback);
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

```cpp
// services/kargus-assess/src/ipc_server.cpp
#include "kargus/assess/ipc_server.hpp"
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
#include <fcntl.h>
#include <poll.h>
#include <cstring>
#include <cerrno>

namespace kargus::assess {

UdsStreamListener::UdsStreamListener(std::string socket_path)
    : socket_path_(std::move(socket_path)), server_fd_(-1), client_fd_(-1), rx_offset_(0) {
    rx_buffer_.reserve(MAX_FRAME_SIZE);
}

UdsStreamListener::~UdsStreamListener() {
    stop();
}

UdsStreamListener::UdsStreamListener(UdsStreamListener&& other) noexcept
    : socket_path_(std::move(other.socket_path_)),
      server_fd_(other.server_fd_),
      client_fd_(other.client_fd_),
      rx_buffer_(std::move(other.rx_buffer_)),
      rx_offset_(other.rx_offset_) {
    other.server_fd_ = -1;
    other.client_fd_ = -1;
    other.rx_offset_ = 0;
}

UdsStreamListener& UdsStreamListener::operator=(UdsStreamListener&& other) noexcept {
    if (this != &other) {
        stop();
        socket_path_ = std::move(other.socket_path_);
        server_fd_ = other.server_fd_;
        client_fd_ = other.client_fd_;
        rx_buffer_ = std::move(other.rx_buffer_);
        rx_offset_ = other.rx_offset_;
        other.server_fd_ = -1;
        other.client_fd_ = -1;
        other.rx_offset_ = 0;
    }
    return *this;
}

bool UdsStreamListener::start() {
    if (server_fd_ >= 0) return true;

    ::unlink(socket_path_.c_str());

    server_fd_ = ::socket(AF_UNIX, SOCK_STREAM, 0);
    if (server_fd_ < 0) return false;

    int flags = ::fcntl(server_fd_, F_GETFL, 0);
    if (flags >= 0) {
        ::fcntl(server_fd_, F_SETFL, flags | O_NONBLOCK);
    }

    struct sockaddr_un addr;
    std::memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    std::strncpy(addr.sun_path, socket_path_.c_str(), sizeof(addr.sun_path) - 1);

    if (::bind(server_fd_, reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr)) < 0) {
        ::close(server_fd_);
        server_fd_ = -1;
        return false;
    }

    if (::listen(server_fd_, 5) < 0) {
        ::close(server_fd_);
        server_fd_ = -1;
        ::unlink(socket_path_.c_str());
        return false;
    }

    return true;
}

int UdsStreamListener::poll_and_dispatch(int timeout_ms, const FrameCallback& callback) {
    if (server_fd_ < 0) return -1;

    struct pollfd pfds[2];
    pfds[0].fd = server_fd_;
    pfds[0].events = POLLIN;
    pfds[0].revents = 0;

    nfds_t nfds = 1;
    if (client_fd_ >= 0) {
        pfds[1].fd = client_fd_;
        pfds[1].events = static_cast<short>(POLLIN | POLLHUP | POLLERR);
        pfds[1].revents = 0;
        nfds = 2;
    }

    int poll_ret = ::poll(pfds, nfds, timeout_ms);
    if (poll_ret <= 0) {
        if (poll_ret < 0 && errno != EINTR) return -1;
        return 0;
    }

    bool newly_accepted = false;
    if ((pfds[0].revents & POLLIN) != 0) {
        int new_fd = ::accept(server_fd_, nullptr, nullptr);
        if (new_fd >= 0) {
            if (client_fd_ >= 0) ::close(client_fd_);
            client_fd_ = new_fd;
            int client_flags = ::fcntl(client_fd_, F_GETFL, 0);
            if (client_flags >= 0) {
                ::fcntl(client_fd_, F_SETFL, client_flags | O_NONBLOCK);
            }
            rx_buffer_.clear();
            rx_offset_ = 0;
            newly_accepted = true;
        }
    }

    int frames_dispatched = 0;
    if (client_fd_ >= 0 && nfds == 2 && !newly_accepted) {
        if ((pfds[1].revents & (POLLHUP | POLLERR)) != 0) {
            ::close(client_fd_);
            client_fd_ = -1;
            rx_buffer_.clear();
            rx_offset_ = 0;
            return 0;
        }

        if ((pfds[1].revents & POLLIN) != 0) {
            uint8_t chunk[4096];
            ssize_t bytes_read = ::read(client_fd_, chunk, sizeof(chunk));
            if (bytes_read > 0) {
                size_t u_read = static_cast<size_t>(bytes_read);
                rx_buffer_.insert(rx_buffer_.end(), chunk, chunk + u_read);

                while (rx_buffer_.size() - rx_offset_ >= 4) {
                    const uint8_t* ptr = rx_buffer_.data() + rx_offset_;
                    uint32_t frame_len = (static_cast<uint32_t>(ptr[0]) << 24) |
                                         (static_cast<uint32_t>(ptr[1]) << 16) |
                                         (static_cast<uint32_t>(ptr[2]) << 8)  |
                                          static_cast<uint32_t>(ptr[3]);

                    if (frame_len > MAX_FRAME_SIZE) {
                        ::close(client_fd_);
                        client_fd_ = -1;
                        rx_buffer_.clear();
                        rx_offset_ = 0;
                        break;
                    }

                    size_t needed = 4 + static_cast<size_t>(frame_len);
                    if (rx_buffer_.size() - rx_offset_ >= needed) {
                        callback(ptr + 4, static_cast<size_t>(frame_len));
                        rx_offset_ += needed;
                        frames_dispatched++;
                    } else {
                        break;
                    }
                }

                // Compact buffer if fully drained or consumed offset exceeds 16 KB
                if (rx_offset_ > 0) {
                    if (rx_offset_ >= rx_buffer_.size()) {
                        rx_buffer_.clear();
                        rx_offset_ = 0;
                    } else if (rx_offset_ > 16384) {
                        rx_buffer_.erase(rx_buffer_.begin(), rx_buffer_.begin() + static_cast<ptrdiff_t>(rx_offset_));
                        rx_offset_ = 0;
                    }
                }
            } else if (bytes_read == 0 || (bytes_read < 0 && errno != EAGAIN && errno != EWOULDBLOCK)) {
                ::close(client_fd_);
                client_fd_ = -1;
                rx_buffer_.clear();
                rx_offset_ = 0;
            }
        }
    }

    return frames_dispatched;
}

void UdsStreamListener::stop() {
    if (client_fd_ >= 0) {
        ::close(client_fd_);
        client_fd_ = -1;
    }
    if (server_fd_ >= 0) {
        ::close(server_fd_);
        server_fd_ = -1;
        if (!socket_path_.empty()) {
            ::unlink(socket_path_.c_str());
        }
    }
    rx_buffer_.clear();
    rx_offset_ = 0;
}

} // namespace kargus::assess
```

---

### Batch 2: Causal DAG Engine Foundations & Fast-Path Cycle Prevention (`ENG-05-B02`)

#### 2.1 Goal
Refine `CausalDagEngine` to enforce Invariant `P4.2`: acyclicity verification, $O(D)$ fast-path ancestor reachability check, Kahn's topological sorting, counterfactual intervention simulation ($do(A)$), and bounded memory retention pruning.

#### 2.2 Target Files
- `services/kargus-assess/include/kargus/assess/dag_engine.hpp`
- `services/kargus-assess/src/dag_engine.cpp`

#### 2.3 Concrete Code Implementation

```cpp
// services/kargus-assess/src/dag_engine.cpp
#include "kargus/assess/dag_engine.hpp"
#include <unordered_set>
#include <algorithm>

namespace kargus::assess {

bool CausalDagEngine::add_node(const DagNode& node) {
    if (nodes_.find(node.id) != nodes_.end()) {
        return false;
    }
    nodes_[node.id] = node;
    in_degree_[node.id] = 0;
    adj_[node.id] = {};
    rev_adj_[node.id] = {};
    return true;
}

bool CausalDagEngine::is_ancestor(const NodeId& ancestor, const NodeId& descendant) const {
    if (ancestor == descendant) return true;
    std::unordered_set<NodeId> visited;
    std::queue<NodeId> q;
    q.push(descendant);
    visited.insert(descendant);

    while (!q.empty()) {
        NodeId curr = q.front();
        q.pop();

        auto it = rev_adj_.find(curr);
        if (it != rev_adj_.end()) {
            for (const auto& parent : it->second) {
                if (parent == ancestor) return true;
                if (visited.find(parent) == visited.end()) {
                    visited.insert(parent);
                    q.push(parent);
                }
            }
        }
    }
    return false;
}

bool CausalDagEngine::add_edge(const NodeId& from, const NodeId& to, double weight) {
    if (from == to) return false; // Self-cycles rejected (P4.2)
    if (nodes_.find(from) == nodes_.end() || nodes_.find(to) == nodes_.end()) return false;

    const auto& outgoing = adj_[from];
    if (std::find(outgoing.begin(), outgoing.end(), to) != outgoing.end()) {
        return false; // Duplicate edge
    }

    // Fast-path O(D) ancestor check: adding from -> to causes cycle if 'to' is already ancestor of 'from'
    if (is_ancestor(to, from)) {
        return false; // Cycle prevented!
    }

    edges_.push_back(DagEdge{from, to, weight});
    adj_[from].push_back(to);
    rev_adj_[to].push_back(from);
    in_degree_[to]++;
    return true;
}

bool CausalDagEngine::has_node(const NodeId& id) const {
    return nodes_.find(id) != nodes_.end();
}

bool CausalDagEngine::has_cycle() const {
    if (nodes_.empty()) return false;
    const auto sorted = topological_sort();
    return sorted.size() != nodes_.size();
}

std::vector<NodeId> CausalDagEngine::topological_sort() const {
    if (nodes_.empty()) return {};

    std::unordered_map<NodeId, size_t> temp_in_degree = in_degree_;
    std::queue<NodeId> zero_deg_queue;

    for (const auto& [id, deg] : temp_in_degree) {
        if (deg == 0) zero_deg_queue.push(id);
    }

    std::vector<NodeId> result;
    result.reserve(nodes_.size());

    while (!zero_deg_queue.empty()) {
        NodeId curr = zero_deg_queue.front();
        zero_deg_queue.pop();
        result.push_back(curr);

        auto it = adj_.find(curr);
        if (it != adj_.end()) {
            for (const auto& neighbor : it->second) {
                if (--temp_in_degree[neighbor] == 0) {
                    zero_deg_queue.push(neighbor);
                }
            }
        }
    }

    if (result.size() != nodes_.size()) return {};
    return result;
}

std::vector<NodeId> CausalDagEngine::simulate_consequence_containment(const NodeId& target_node) const {
    if (nodes_.find(target_node) == nodes_.end()) return {};

    std::vector<NodeId> blast_radius;
    std::unordered_set<NodeId> visited;
    std::queue<NodeId> q;

    q.push(target_node);
    visited.insert(target_node);
    blast_radius.push_back(target_node);

    while (!q.empty()) {
        NodeId curr = q.front();
        q.pop();

        auto it = adj_.find(curr);
        if (it != adj_.end()) {
            for (const auto& neighbor : it->second) {
                if (visited.find(neighbor) == visited.end()) {
                    visited.insert(neighbor);
                    blast_radius.push_back(neighbor);
                    q.push(neighbor);
                }
            }
        }
    }

    return blast_radius;
}

bool CausalDagEngine::contains_critical_service(const std::vector<NodeId>& blast_radius) const {
    for (const auto& id : blast_radius) {
        auto it = nodes_.find(id);
        if (it != nodes_.end() && it->second.is_critical_service) {
            return true;
        }
    }
    return false;
}

size_t CausalDagEngine::prune_expired_nodes(uint64_t now_ns, uint64_t retention_ns) {
    std::vector<NodeId> to_prune;
    for (const auto& [id, node] : nodes_) {
        if (node.exit_time_ns > 0 && now_ns > node.exit_time_ns + retention_ns) {
            // Only prune leaf nodes with no active children
            if (adj_[id].empty()) {
                to_prune.push_back(id);
            }
        }
    }

    for (const auto& id : to_prune) {
        for (const auto& parent : rev_adj_[id]) {
            auto& out = adj_[parent];
            out.erase(std::remove(out.begin(), out.end(), id), out.end());
        }
        nodes_.erase(id);
        adj_.erase(id);
        rev_adj_.erase(id);
        in_degree_.erase(id);
    }

    if (!to_prune.empty()) {
        std::unordered_set<NodeId> pruned_set(to_prune.begin(), to_prune.end());
        edges_.erase(
            std::remove_if(edges_.begin(), edges_.end(), [&](const DagEdge& e) {
                return pruned_set.count(e.source) > 0 || pruned_set.count(e.target) > 0;
            }),
            edges_.end()
        );
    }

    return to_prune.size();
}

std::vector<NodeId> CausalDagEngine::get_parents(const NodeId& id) const {
    auto it = rev_adj_.find(id);
    if (it != rev_adj_.end()) return it->second;
    return {};
}

std::vector<NodeId> CausalDagEngine::get_children(const NodeId& id) const {
    auto it = adj_.find(id);
    if (it != adj_.end()) return it->second;
    return {};
}

std::optional<DagNode> CausalDagEngine::get_node(const NodeId& id) const {
    auto it = nodes_.find(id);
    if (it != nodes_.end()) return it->second;
    return std::nullopt;
}

void CausalDagEngine::clear() noexcept {
    nodes_.clear();
    edges_.clear();
    adj_.clear();
    rev_adj_.clear();
    in_degree_.clear();
}

} // namespace kargus::assess
```

---

### Batch 3: Deterministic Baseline $B_0$ Heuristic Evaluator (`ENG-05-B03`)

#### 3.1 Goal
Implement the canonical heuristic baseline $B_0$ evaluating execution events against the causal graph, enforcing the Deterministic Shield Veto (`INV-ACT-10`) and producing unprivileged `ActionProposalObject` structures.

#### 3.2 Target Files
- `services/kargus-assess/include/kargus/assess/baseline_b0.hpp`
- `services/kargus-assess/src/baseline_b0.cpp`

#### 3.3 Concrete Code Implementation

```cpp
// services/kargus-assess/src/baseline_b0.cpp
#include "kargus/assess/baseline_b0.hpp"
#include <algorithm>

namespace kargus::assess {

bool BaselineB0Evaluator::is_interactive_shell(const std::string& binary_path) {
    if (binary_path.empty()) return false;
    static const std::vector<std::string> shells = {
        "/bin/sh", "/bin/bash", "/bin/dash", "/bin/zsh",
        "/usr/bin/sh", "/usr/bin/bash", "/usr/bin/dash", "/usr/bin/zsh",
        "/bin/busybox"
    };
    for (const auto& s : shells) {
        if (binary_path == s) return true;
    }
    auto slash = binary_path.find_last_of('/');
    std::string name = (slash == std::string::npos) ? binary_path : binary_path.substr(slash + 1);
    return (name == "sh" || name == "bash" || name == "dash" || name == "zsh");
}

bool BaselineB0Evaluator::is_webserver_or_daemon(const std::string& binary_path) {
    if (binary_path.empty()) return false;
    static const std::vector<std::string> daemons = {
        "nginx", "httpd", "apache2", "node", "python", "python3",
        "redis-server", "gunicorn", "uvicorn", "envoy", "caddy",
        "lighttpd", "mysqld", "postgres"
    };
    auto slash = binary_path.find_last_of('/');
    std::string name = (slash == std::string::npos) ? binary_path : binary_path.substr(slash + 1);
    for (const auto& d : daemons) {
        if (name == d || name.rfind(d, 0) == 0) return true;
    }
    return false;
}

bool BaselineB0Evaluator::is_temporary_directory(const std::string& binary_path) {
    if (binary_path.empty()) return false;
    static const std::vector<std::string> temp_prefixes = {
        "/tmp/", "/var/tmp/", "/dev/shm/", "/run/user/", "memfd:", "/memfd:"
    };
    for (const auto& p : temp_prefixes) {
        if (binary_path.starts_with(p)) return true;
    }
    return false;
}

std::vector<ActionProposalObject> BaselineB0Evaluator::evaluate_exec(
    const CausalDagEngine& dag,
    const DagNode& exec_node,
    const std::string& parent_node_id,
    const std::string& evidence_id,
    uint64_t now_ns
) {
    std::vector<ActionProposalObject> proposals;
    auto parent_node_opt = dag.get_node(parent_node_id);

    // Rule B0-01: Interactive shell spawned from webserver / network daemon
    if (is_interactive_shell(exec_node.binary_path) && parent_node_opt.has_value()) {
        const auto& parent = parent_node_opt.value();
        if (is_webserver_or_daemon(parent.binary_path)) {
            auto blast_radius = dag.simulate_consequence_containment(exec_node.id);
            bool hits_critical = dag.contains_critical_service(blast_radius);
            double sla_impact = std::min(1.0, 0.1 * static_cast<double>(blast_radius.size()));

            ActionProposalObject p;
            p.proposal_id = "prop-" + exec_node.id + "-b0-01";
            p.rule_id = "RULE-B0-01-SHELL-FROM-WEBSERVER";
            p.target_entity_id = exec_node.id;
            p.action_type = 1; // ACTION_TYPE_CGROUP_FREEZE (proto/kargus/v1/proposal.proto)
            p.estimated_availability_impact = sla_impact;
            p.estimated_security_benefit = 0.95;
            p.supporting_evidence_ids = {evidence_id};
            p.analytical_model_version = "b0-strict-v1.0.0";
            p.proposal_time_ns = now_ns;

            p.certificate.target_node_id = exec_node.id;
            p.certificate.proposed_action = "CGROUP_FREEZE";
            p.certificate.downstream_affected_count = blast_radius.size();
            p.certificate.predicted_security_gain = 0.95;
            p.certificate.predicted_sla_impact = sla_impact;
            p.certificate.dwell_time_ms = 500;
            p.require_human_override = (sla_impact > 0.8 || hits_critical); // INV-ACT-10

            proposals.push_back(p);
        }
    }

    // Rule B0-02: Temporary directory / fileless memory execution
    if (is_temporary_directory(exec_node.binary_path)) {
        auto blast_radius = dag.simulate_consequence_containment(exec_node.id);
        bool hits_critical = dag.contains_critical_service(blast_radius);
        double sla_impact = std::min(1.0, 0.05 * static_cast<double>(blast_radius.size()));

        ActionProposalObject p;
        p.proposal_id = "prop-" + exec_node.id + "-b0-02";
        p.rule_id = "RULE-B0-02-TEMP-DIR-EXEC";
        p.target_entity_id = exec_node.id;
        p.action_type = 1; // ACTION_TYPE_CGROUP_FREEZE
        p.estimated_availability_impact = sla_impact;
        p.estimated_security_benefit = 0.90;
        p.supporting_evidence_ids = {evidence_id};
        p.analytical_model_version = "b0-strict-v1.0.0";
        p.proposal_time_ns = now_ns;

        p.certificate.target_node_id = exec_node.id;
        p.certificate.proposed_action = "CGROUP_FREEZE";
        p.certificate.downstream_affected_count = blast_radius.size();
        p.certificate.predicted_security_gain = 0.90;
        p.certificate.predicted_sla_impact = sla_impact;
        p.certificate.dwell_time_ms = 500;
        p.require_human_override = (sla_impact > 0.8 || hits_critical);

        proposals.push_back(p);
    }

    // Rule B0-03: Privilege mutation without legitimate sudo/su
    if (exec_node.uid == 0 && parent_node_opt.has_value()) {
        const auto& parent = parent_node_opt.value();
        if (parent.uid > 0) {
            bool is_legit_priv_escalation = (
                exec_node.binary_path == "/usr/bin/sudo" ||
                exec_node.binary_path == "/usr/bin/su" ||
                exec_node.binary_path == "/bin/su"
            );
            if (!is_legit_priv_escalation) {
                auto blast_radius = dag.simulate_consequence_containment(exec_node.id);
                bool hits_critical = dag.contains_critical_service(blast_radius);
                double sla_impact = std::min(1.0, 0.15 * static_cast<double>(blast_radius.size()));

                ActionProposalObject p;
                p.proposal_id = "prop-" + exec_node.id + "-b0-03";
                p.rule_id = "RULE-B0-03-PRIVILEGE-MUTATION";
                p.target_entity_id = exec_node.id;
                p.action_type = 1; // ACTION_TYPE_CGROUP_FREEZE
                p.estimated_availability_impact = sla_impact;
                p.estimated_security_benefit = 0.98;
                p.supporting_evidence_ids = {evidence_id};
                p.analytical_model_version = "b0-strict-v1.0.0";
                p.proposal_time_ns = now_ns;

                p.certificate.target_node_id = exec_node.id;
                p.certificate.proposed_action = "CGROUP_FREEZE";
                p.certificate.downstream_affected_count = blast_radius.size();
                p.certificate.predicted_security_gain = 0.98;
                p.certificate.predicted_sla_impact = sla_impact;
                p.certificate.dwell_time_ms = 500;
                p.require_human_override = (sla_impact > 0.8 || hits_critical); // INV-ACT-10

                proposals.push_back(p);
            }
        }
    }

    return proposals;
}

} // namespace kargus::assess
```

---

### Batch 4: Ground-Truth Fixture Suite & C++20 Unit Tests (`ENG-05-B04`)

#### 4.1 Goal
Establish comprehensive C++20 unit test suites in `services/kargus-assess/tests/` validating DAG operations, fast-path ancestor checks, cycle elimination, counterfactual consequence simulation, and baseline $B_0$ detection rules.

#### 4.2 Target Files
- `services/kargus-assess/tests/test_dag.cpp`
- `services/kargus-assess/tests/test_b0.cpp`
- `services/kargus-assess/CMakeLists.txt`

#### 4.3 Concrete Test Code

```cpp
// services/kargus-assess/tests/test_dag.cpp
#include <iostream>
#include <cassert>
#include <algorithm>
#include "kargus/assess/dag_engine.hpp"

static int g_tests_passed = 0;
static int g_tests_total = 0;

#define TEST_ASSERT(cond, msg) \
    do { \
        g_tests_total++; \
        if (!(cond)) { \
            std::cerr << "  [\033[31mFAIL\033[0m] " << msg << " (" << #cond << " at " << __FILE__ << ":" << __LINE__ << ")\n"; \
            return false; \
        } else { \
            std::cout << "  [\033[32mPASS\033[0m] " << msg << "\n"; \
            g_tests_passed++; \
        } \
    } while (0)

bool test_empty_dag() {
    kargus::assess::CausalDagEngine dag;
    TEST_ASSERT(dag.node_count() == 0, "Empty DAG has 0 nodes");
    TEST_ASSERT(dag.edge_count() == 0, "Empty DAG has 0 edges");
    TEST_ASSERT(!dag.has_cycle(), "Empty DAG has no cycle");
    auto sorted = dag.topological_sort();
    TEST_ASSERT(sorted.empty(), "Empty DAG sort is empty");
    return true;
}

bool test_linear_chain() {
    kargus::assess::CausalDagEngine dag;
    dag.add_node({"A", "Node A", kargus::assess::StateRisk::Clean});
    dag.add_node({"B", "Node B", kargus::assess::StateRisk::Clean});
    dag.add_node({"C", "Node C", kargus::assess::StateRisk::Clean});

    TEST_ASSERT(dag.add_edge("A", "B"), "Add edge A -> B");
    TEST_ASSERT(dag.add_edge("B", "C"), "Add edge B -> C");
    TEST_ASSERT(!dag.has_cycle(), "Linear chain has no cycle");

    auto sorted = dag.topological_sort();
    TEST_ASSERT(sorted.size() == 3, "Linear chain sorted size is 3");
    TEST_ASSERT(sorted[0] == "A" && sorted[1] == "B" && sorted[2] == "C", "Linear chain exact order: A -> B -> C");
    return true;
}

bool test_diamond_dag() {
    kargus::assess::CausalDagEngine dag;
    dag.add_node({"A", "Root", kargus::assess::StateRisk::Clean});
    dag.add_node({"B", "Left Branch", kargus::assess::StateRisk::Clean});
    dag.add_node({"C", "Right Branch", kargus::assess::StateRisk::Clean});
    dag.add_node({"D", "Sink", kargus::assess::StateRisk::Clean});

    dag.add_edge("A", "B");
    dag.add_edge("A", "C");
    dag.add_edge("B", "D");
    dag.add_edge("C", "D");

    TEST_ASSERT(!dag.has_cycle(), "Diamond graph has no cycle");
    auto sorted = dag.topological_sort();
    TEST_ASSERT(sorted.size() == 4, "Diamond sorted size is 4");
    TEST_ASSERT(sorted.front() == "A", "Diamond root is A");
    TEST_ASSERT(sorted.back() == "D", "Diamond sink is D");
    return true;
}

bool test_fast_path_cycle_prevention() {
    kargus::assess::CausalDagEngine dag;
    dag.add_node({"X", "Node X", kargus::assess::StateRisk::Clean});
    dag.add_node({"Y", "Node Y", kargus::assess::StateRisk::Clean});
    dag.add_node({"Z", "Node Z", kargus::assess::StateRisk::Clean});

    TEST_ASSERT(dag.add_edge("X", "Y"), "Add edge X -> Y");
    TEST_ASSERT(dag.add_edge("Y", "Z"), "Add edge Y -> Z");

    // Fast-path O(D) ancestor check: Z -> X must be immediately rejected before insertion
    bool added = dag.add_edge("Z", "X");
    TEST_ASSERT(!added, "Fast-path O(D) ancestor check rejected cyclic edge Z -> X");
    TEST_ASSERT(!dag.has_cycle(), "Graph remains strictly acyclic after rejected cycle insertion");
    return true;
}

bool test_self_cycle_rejection() {
    kargus::assess::CausalDagEngine dag;
    dag.add_node({"Alpha", "Self Node", kargus::assess::StateRisk::Clean});
    bool added = dag.add_edge("Alpha", "Alpha");
    TEST_ASSERT(!added, "Self-edge Alpha -> Alpha immediately rejected");
    return true;
}

bool test_counterfactual_intervention() {
    kargus::assess::CausalDagEngine dag;
    dag.add_node({"parent", "Parent Process", kargus::assess::StateRisk::Clean});
    dag.add_node({"target", "Compromised Worker", kargus::assess::StateRisk::Compromised});
    dag.add_node({"child1", "Downstream Socket", kargus::assess::StateRisk::Clean});
    dag.add_node({"child2", "Downstream File", kargus::assess::StateRisk::Clean});
    dag.add_node({"sibling", "Benign Sibling", kargus::assess::StateRisk::Clean});

    dag.add_edge("parent", "target");
    dag.add_edge("parent", "sibling");
    dag.add_edge("target", "child1");
    dag.add_edge("child1", "child2");

    auto impact = dag.simulate_consequence_containment("target");
    // Blast Radius B(target) = {target} U Reach+(target) -> target, child1, child2 (size 3)
    TEST_ASSERT(impact.size() == 3, "Blast radius B(target) reaches target + 2 downstream dependents");
    bool found_target = std::find(impact.begin(), impact.end(), "target") != impact.end();
    bool found_child1 = std::find(impact.begin(), impact.end(), "child1") != impact.end();
    bool found_child2 = std::find(impact.begin(), impact.end(), "child2") != impact.end();
    bool found_sibling = std::find(impact.begin(), impact.end(), "sibling") != impact.end();

    TEST_ASSERT(found_target && found_child1 && found_child2, "Target and dependents identified in blast radius");
    TEST_ASSERT(!found_sibling, "Benign sibling is unaffected by target containment");
    return true;
}

bool test_bounded_memory_pruning() {
    kargus::assess::CausalDagEngine dag;
    dag.add_node({"root", "Root Process", kargus::assess::StateRisk::Clean, 1000, 0, 1, 0, "/sbin/init", true});
    dag.add_node({"worker", "Worker Process", kargus::assess::StateRisk::Clean, 2000, 5000, 2, 1000, "/usr/bin/worker", false});
    dag.add_edge("root", "worker");

    TEST_ASSERT(dag.node_count() == 2, "2 nodes before pruning");
    TEST_ASSERT(dag.edge_count() == 1, "1 edge before pruning");

    // Prune with current time 100000, retention 60000 -> worker exited at 5000, expired
    size_t pruned = dag.prune_expired_nodes(100000, 60000);
    TEST_ASSERT(pruned == 1, "Pruned exactly 1 expired worker node");
    TEST_ASSERT(dag.node_count() == 1, "1 node remains after pruning");
    TEST_ASSERT(dag.edge_count() == 0, "edges_ vector cleanly pruned of dangling edge");
    return true;
}

int main() {
    std::cout << "\n======================================================================\n";
    std::cout << "  K-ARGUS Zone 2 C++20 Causal DAG Engine Unit Tests (ADR-0014)\n";
    std::cout << "======================================================================\n";

    bool ok = true;
    ok &= test_empty_dag();
    ok &= test_linear_chain();
    ok &= test_diamond_dag();
    ok &= test_fast_path_cycle_prevention();
    ok &= test_self_cycle_rejection();
    ok &= test_counterfactual_intervention();
    ok &= test_bounded_memory_pruning();

    std::cout << "======================================================================\n";
    std::cout << "  Tests Run: " << g_tests_total << " | Passed: " << g_tests_passed 
              << " | Failed: " << (g_tests_total - g_tests_passed) << "\n";
    std::cout << "======================================================================\n";

    return (ok && (g_tests_total == g_tests_passed)) ? 0 : 1;
}
```

```cpp
// services/kargus-assess/tests/test_b0.cpp
#include "kargus/assess/dag_engine.hpp"
#include "kargus/assess/baseline_b0.hpp"
#include <iostream>
#include <cassert>

using namespace kargus::assess;

void test_b0_detects_web_shell() {
    CausalDagEngine dag;
    BaselineB0Evaluator evaluator;

    DagNode webserver{"node-web", "nginx", StateRisk::Clean, 1000, 0, 1001, 1000, "/usr/sbin/nginx", false};
    dag.add_node(webserver);

    DagNode shell{"node-shell", "sh", StateRisk::Clean, 2000, 0, 1002, 1000, "/bin/sh", false};
    dag.add_node(shell);
    dag.add_edge("node-web", "node-shell");

    auto proposals = evaluator.evaluate_exec(dag, shell, "node-web", "evid-001", 5000);
    assert(proposals.size() == 1);
    assert(proposals[0].rule_id == "RULE-B0-01-SHELL-FROM-WEBSERVER");
    assert(proposals[0].certificate.proposed_action == "CGROUP_FREEZE");
    assert(proposals[0].certificate.predicted_security_gain >= 0.90);
    std::cout << "  [PASS] Rule B0-01: Detected web shell execution (nginx -> /bin/sh)\n";
}

void test_b0_detects_temporary_dir_execution() {
    CausalDagEngine dag;
    BaselineB0Evaluator evaluator;

    DagNode parent{"node-user", "bash", StateRisk::Clean, 1000, 0, 500, 1000, "/bin/bash", false};
    dag.add_node(parent);

    DagNode dropper{"node-dropper", "dropper.elf", StateRisk::Clean, 2000, 0, 501, 1000, "/tmp/dropper.elf", false};
    dag.add_node(dropper);
    dag.add_edge("node-user", "node-dropper");

    auto proposals = evaluator.evaluate_exec(dag, dropper, "node-user", "evid-002", 5000);
    assert(proposals.size() == 1);
    assert(proposals[0].rule_id == "RULE-B0-02-TEMP-DIR-EXEC");
    std::cout << "  [PASS] Rule B0-02: Detected dropper execution in /tmp\n";
}

void test_b0_detects_privilege_mutation() {
    CausalDagEngine dag;
    BaselineB0Evaluator evaluator;

    DagNode parent{"node-user", "app", StateRisk::Clean, 1000, 0, 600, 1000, "/usr/bin/app", false};
    dag.add_node(parent);

    DagNode exploit{"node-root", "exploit", StateRisk::Clean, 2000, 0, 601, 0, "/usr/bin/pwn", false};
    dag.add_node(exploit);
    dag.add_edge("node-user", "node-root");

    auto proposals = evaluator.evaluate_exec(dag, exploit, "node-user", "evid-003", 5000);
    assert(proposals.size() == 1);
    assert(proposals[0].rule_id == "RULE-B0-03-PRIVILEGE-MUTATION");
    std::cout << "  [PASS] Rule B0-03: Detected unauthorized privilege mutation (UID 1000 -> 0)\n";
}

void test_b0_permits_legitimate_sudo() {
    CausalDagEngine dag;
    BaselineB0Evaluator evaluator;

    DagNode user_shell{"node-bash", "bash", StateRisk::Clean, 1000, 0, 700, 1000, "/bin/bash", false};
    dag.add_node(user_shell);

    DagNode sudo_exec{"node-sudo", "sudo", StateRisk::Clean, 2000, 0, 701, 0, "/usr/bin/sudo", false};
    dag.add_node(sudo_exec);
    dag.add_edge("node-bash", "node-sudo");

    auto proposals = evaluator.evaluate_exec(dag, sudo_exec, "node-bash", "evid-004", 5000);
    assert(proposals.empty());
    std::cout << "  [PASS] Benign Exception: Legitimate /usr/bin/sudo permitted without alert\n";
}

void test_b0_deterministic_shield_veto() {
    CausalDagEngine dag;
    BaselineB0Evaluator evaluator;

    DagNode webserver{"node-web", "nginx", StateRisk::Clean, 1000, 0, 800, 1000, "/usr/sbin/nginx", false};
    dag.add_node(webserver);

    DagNode shell{"node-shell", "sh", StateRisk::Clean, 2000, 0, 801, 1000, "/bin/sh", false};
    dag.add_node(shell);
    dag.add_edge("node-web", "node-shell");

    // Critical service spawned downstream (e.g. systemd component)
    DagNode critical{"node-crit", "systemd-journald", StateRisk::Clean, 3000, 0, 802, 0, "/lib/systemd/systemd-journald", true};
    dag.add_node(critical);
    dag.add_edge("node-shell", "node-crit");

    auto proposals = evaluator.evaluate_exec(dag, shell, "node-web", "evid-005", 5000);
    assert(proposals.size() == 1);
    assert(proposals[0].require_human_override == true); // VETOED from autonomous containment!
    std::cout << "  [PASS] Deterministic Shield Veto (INV-ACT-10): Autonomous freeze vetoed for critical service\n";
}

int main() {
    std::cout << "======================================================================\n";
    std::cout << "  K-ARGUS Zone 2 Baseline B0 Heuristic Evaluator Unit Tests\n";
    std::cout << "======================================================================\n";
    test_b0_detects_web_shell();
    test_b0_detects_temporary_dir_execution();
    test_b0_detects_privilege_mutation();
    test_b0_permits_legitimate_sudo();
    test_b0_deterministic_shield_veto();
    std::cout << "======================================================================\n";
    std::cout << "  All Baseline B0 Evaluator Unit Tests Passed (100%)\n";
    std::cout << "======================================================================\n";
    return 0;
}
```

---

### Batch 5: Daemon Integration & OS Privilege Verification (`ENG-05-B05`)

#### 5.1 Goal
Wire the IPC listener, DAG engine, and baseline evaluator into `services/kargus-assess/src/main.cpp`, and verify that the daemon operates strictly unprivileged under UID `65534` (`nobody`).

#### 5.2 Verification Steps
1. Verify `getuid() == 65534` in production mode.
2. Verify process cannot open raw sockets or send signals to other processes.
3. Stream framed DSSE evidence over `/run/kargus/obs_to_assess.sock` and observe unprivileged `ActionProposalObject` emission.

---

### Batch 6: Human Verification & Gated Commit Protocol (`ENG-05-B06`)

#### 6.1 Strict Zero-Commit Rule
Under Prime Directive 0.1 and the Human Gating Protocol:
- **NO COMMITS:** Do NOT run `git commit` or `git push`.
- All code and blueprint enhancements remain uncommitted in the working tree for explicit review by Arpit.

#### 6.2 Verification Command Matrix
```bash
# 1. Build C++20 core library and test suites
export PATH="/opt/homebrew/bin:/usr/local/bin:$PATH"
make build-cpp

# 2. Execute C++20 unit tests (DAG Engine & Baseline B0)
make test-cpp

# 3. Verify BPF kernel memory layout and cache alignment
make test-bpf-layout

# 4. Verify canonical system-wide invariants
python3 tools/verify_project.py

# 5. Review git working tree status
git status
```
